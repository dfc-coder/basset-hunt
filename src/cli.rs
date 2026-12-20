use std::collections::{BTreeMap, HashSet};
use std::io::{self, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use crate::detect::{Confidence, Detector};
use crate::scan::{self, Audit, Location};
use crate::{
    audit, baseline, config, deadline, decode, evidence, git, hook, inputs, report, sarif, serve,
    verify, view,
};
use crate::{confluence, git_url, image, jira, s3, slack};
use anyhow::{Context, Result, ensure};
use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use serde_json::json;

#[derive(Parser)]
#[command(
    name = "basset",
    version,
    about = "Scan local content and correlate findings with trusted credential inventory"
)]
struct Cli {
    #[command(subcommand)]
    command: Source,
    #[arg(long, global = true, value_name = "FILE", conflicts_with = "baseline")]
    write_baseline: Option<PathBuf>,
    #[arg(
        long,
        global = true,
        value_name = "FILE",
        conflicts_with = "write_baseline"
    )]
    baseline: Option<PathBuf>,
    /// After a complete scan, remove the `--baseline` entries that matched nothing. Never adds entries.
    #[arg(long, global = true)]
    prune_baseline: bool,
    #[arg(long, global = true)]
    inventory: Option<PathBuf>,
    #[arg(long, global = true, default_value_t = 86400)]
    max_age_seconds: u64,
    #[arg(
        long,
        global = true,
        value_enum,
        default_value = "all",
        conflicts_with = "only_verified"
    )]
    results: Filter,
    #[arg(long, global = true)]
    only_verified: bool,
    /// Ask each credential's provider whether it is still active. Sends the value to that provider only.
    #[arg(long, global = true)]
    verify: bool,
    /// Map what each verified credential can reach. Needs --verify and --format html.
    #[arg(long, global = true)]
    blast_radius: bool,
    /// Maximum bytes per document. Oversized inputs cause exit 2.
    #[arg(long, global = true, default_value_t = 8388608, value_parser = clap::value_parser!(u64).range(1..=268435456))]
    max_bytes: u64,
    /// Maximum nested decoding layers for encoded content (0 disables decoding).
    #[arg(long, global = true, default_value_t = 5)]
    max_decode_depth: u32,
    /// Maximum nested archive levels to open (0 disables archive scanning).
    #[arg(long, global = true, default_value_t = 3)]
    max_archive_depth: u32,
    /// Hide findings that match entries of a TOML allowlist you own. Needs a scan command.
    #[arg(long, global = true, value_name = "FILE")]
    allowlist: Option<PathBuf>,
    /// Hide findings whose line, or the line above, contains `basset:ignore`. Not for `git-range`.
    #[arg(long, global = true)]
    inline_ignore: bool,
    /// Stop the scan after this many seconds: findings so far are kept, the report is incomplete (exit 2).
    #[arg(long, global = true, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=31_536_000))]
    scan_timeout: Option<u64>,
    /// Read defaults from this TOML file; options given on the command line win. Never found automatically.
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Add validated detection rules from a TOML file to the bundled catalog.
    #[arg(long, global = true, value_name = "FILE")]
    rules: Option<PathBuf>,
    /// Lowest rule confidence that runs: `low` runs every rule, `high` only the strongest.
    #[arg(long, global = true, value_enum, default_value = "medium")]
    confidence: ConfidenceLevel,
    /// Output format. `auto` is the default for the destination; SARIF needs `git-range`.
    #[arg(long, global = true, value_enum, default_value = "auto")]
    format: OutputFormat,
    /// File written by `--format html`. It must not exist and is readable only by its owner.
    #[arg(long, global = true, value_name = "FILE")]
    output: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Filter {
    All,
    Verified,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

impl From<ConfidenceLevel> for Confidence {
    fn from(level: ConfidenceLevel) -> Self {
        match level {
            ConfidenceLevel::Low => Confidence::Low,
            ConfidenceLevel::Medium => Confidence::Medium,
            ConfidenceLevel::High => Confidence::High,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Auto,
    Jsonl,
    Text,
    Sarif,
    Html,
}

/// Worker threads never exceed this, whatever the machine offers.
const MAX_THREADS: usize = 4;

#[derive(clap::Args)]
struct Threads {
    /// Worker threads for local scans, from 1 to 4 (default: available cores, at most 4).
    #[arg(long = "threads", value_name = "N", value_parser = clap::value_parser!(u8).range(1..=MAX_THREADS as i64))]
    count: Option<u8>,
}

impl Threads {
    fn resolve(&self) -> usize {
        self.count.map_or_else(default_threads, usize::from)
    }
}

fn default_threads() -> usize {
    std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_THREADS)
}

#[derive(Subcommand)]
enum Source {
    /// Scan a local file or directory, including hidden files.
    Fs {
        path: PathBuf,
        #[command(flatten)]
        threads: Threads,
    },
    /// Scan Git-visible working-tree files while reporting ignored paths.
    Audit {
        repo: PathBuf,
        #[command(flatten)]
        threads: Threads,
    },
    /// Scan stdin as a single document.
    Stdin {
        #[arg(long, default_value = "stdin.txt")]
        name: String,
    },
    /// Stream exported documents as JSON Lines from stdin.
    Records,
    /// Scan file versions reachable from local Git refs and HEAD.
    Git { repo: PathBuf },
    /// Clone and scan a repository over HTTPS
    GitUrl {
        url: String,
        #[arg(long, default_value_t = 600, value_parser = clap::value_parser!(u64).range(1..))]
        clone_timeout: u64,
        /// Stop the clone if its temporary directory grows past this many bytes (sampled, not a quota).
        #[arg(long, value_name = "BYTES", value_parser = clap::value_parser!(u64).range(1..))]
        max_clone_bytes: Option<u64>,
    },
    /// Scan added lines between two commits in a local repository.
    GitRange {
        repo: PathBuf,
        #[arg(long)]
        base: String,
        #[arg(long)]
        head: String,
    },
    /// Scan objects under a prefix in an AWS S3 bucket
    S3 {
        uri: String,
        #[arg(long)]
        region: Option<String>,
        #[arg(long, default_value_t = s3::DEFAULT_MAX_OBJECTS)]
        max_objects: usize,
    },
    /// Search Slack messages matching an explicit query.
    Slack {
        #[arg(long)]
        query: Option<String>,
        #[arg(long, default_value_t = slack::DEFAULT_MAX_ITEMS)]
        max_items: usize,
    },
    /// Search Jira Cloud issues and comments with JQL.
    Jira {
        base_url: String,
        #[arg(long)]
        jql: Option<String>,
        #[arg(long, default_value_t = jira::DEFAULT_MAX_ITEMS)]
        max_items: usize,
    },
    /// Search Confluence Cloud content with CQL.
    Confluence {
        base_url: String,
        #[arg(long)]
        cql: Option<String>,
        #[arg(long, default_value_t = confluence::DEFAULT_MAX_ITEMS)]
        max_items: usize,
    },
    /// Scan the configuration and layers of a local container image
    Image {
        #[arg(allow_hyphen_values = true)]
        name: String,
        #[arg(long, value_enum, default_value = "docker")]
        engine: image::Engine,
        #[arg(long, default_value_t = image::DEFAULT_MAX_BYTES, value_parser = clap::value_parser!(u64).range(1..))]
        max_image_bytes: u64,
    },
    /// Scan changed files from the Git index.
    Staged { repo: PathBuf },
    /// Print the number of compiled detectors.
    Rules {
        #[arg(long)]
        list: bool,
    },
    /// Review a local Basset SARIF report in the terminal.
    View { file: PathBuf },
    /// Serve one HTML report on 127.0.0.1 until interrupted.
    Serve {
        file: PathBuf,
        #[arg(long)]
        port: Option<u16>,
    },
    /// Install a Git pre-commit hook that blocks commits staging a credential.
    InstallHook {
        #[arg(default_value = ".")]
        repo: PathBuf,
    },
    /// HMAC the exact bytes of an owner-managed value received on stdin.
    Fingerprint,
}

const MAX_RULES_FILE_BYTES: u64 = 8 * 1024 * 1024;

fn read_rules_file(path: &Path) -> Result<String> {
    read_text_file(path, "--rules", "custom rules file", MAX_RULES_FILE_BYTES)
}

fn read_allowlist_file(path: &Path) -> Result<String> {
    read_text_file(path, "--allowlist", "allowlist file", MAX_RULES_FILE_BYTES)
}

pub(crate) fn read_text_file(path: &Path, flag: &str, label: &str, max: u64) -> Result<String> {
    let metadata = std::fs::metadata(path).with_context(|| format!("checking {label} {path:?}"))?;
    ensure!(metadata.is_file(), "{flag} must refer to a regular file");
    let mut reader = std::fs::File::open(path)
        .with_context(|| format!("opening {label} {path:?}"))?
        .take(max + 1);
    let mut bytes = Vec::new();
    reader
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {label} {path:?}"))?;
    ensure!(
        bytes.len() as u64 <= max,
        "{label} exceeds {} MiB",
        max >> 20
    );
    String::from_utf8(bytes).with_context(|| format!("{label} must be UTF-8"))
}

fn preflight_failure<T>(error: anyhow::Error, sarif_output: bool) -> Result<T> {
    if sarif_output {
        let mut out = BufWriter::new(io::stdout().lock());
        sarif::Writer::default().write(&mut out, false)?;
        out.flush()?;
    }
    Err(error)
}

/// Rejects `--format` where it has no meaning, before anything is read or scanned.
fn check_format(cli: &Cli, matches: &clap::ArgMatches) -> Result<()> {
    let explicit = matches.value_source("format") == Some(ValueSource::CommandLine);
    let rejecting = match cli.command {
        Source::Records => Some("records"),
        Source::Rules { .. } => Some("rules"),
        Source::Fingerprint => Some("fingerprint"),
        _ => None,
    };
    if let (true, Some(command)) = (explicit, rejecting) {
        return Err(anyhow::anyhow!("--format is not accepted by {command}"));
    }
    if cli.format == OutputFormat::Sarif && !matches!(cli.command, Source::GitRange { .. }) {
        return Err(anyhow::anyhow!("sarif output requires git-range"));
    }
    let html = cli.format == OutputFormat::Html;
    if cli.blast_radius {
        ensure!(
            cli.verify && html,
            "--blast-radius requires --verify and --format html"
        );
    }
    if html && cli.output.is_none() {
        return Err(anyhow::anyhow!("--format html requires --output FILE"));
    }
    ensure!(
        !(html && cli.write_baseline.is_some()),
        "--format html cannot be combined with --write-baseline"
    );
    if let Some(path) = cli.output.as_deref() {
        ensure!(html, "--output requires --format html");
        ensure!(
            std::fs::symlink_metadata(path).is_err(),
            "{} already exists; choose a new --output file",
            path.display()
        );
    }
    Ok(())
}

fn check_audit_options(cli: &Cli) -> Result<()> {
    if !matches!(cli.command, Source::Audit { .. }) {
        return Ok(());
    }
    ensure!(
        matches!(cli.format, OutputFormat::Auto | OutputFormat::Text),
        "basset audit supports text output only"
    );
    ensure!(
        cli.output.is_none(),
        "--output is not accepted by basset audit"
    );
    ensure!(
        !cli.verify
            && cli.inventory.is_none()
            && !cli.only_verified
            && cli.results == Filter::All
            && !cli.blast_radius
            && cli.baseline.is_none()
            && cli.write_baseline.is_none(),
        "verification, inventory, and baseline options are not accepted by basset audit"
    );
    Ok(())
}

/// Fill options the command line left unset from `--config`. Returns its inline allowlist entries.
fn apply_config(cli: &mut Cli, matches: &clap::ArgMatches) -> Result<Option<String>> {
    let Some(path) = cli.config.clone() else {
        return Ok(None);
    };
    ensure!(
        !matches!(
            cli.command,
            Source::Fingerprint
                | Source::Rules { .. }
                | Source::View { .. }
                | Source::Serve { .. }
                | Source::InstallHook { .. }
        ),
        "--config requires a scan command"
    );
    let config = config::Config::load(&path)?;
    let given = |id: &str| matches.value_source(id) == Some(ValueSource::CommandLine);
    if !given("allowlist") {
        cli.allowlist = cli.allowlist.take().or(config.allowlist.clone());
    }
    if !given("baseline") && !given("write_baseline") {
        cli.baseline = cli.baseline.take().or(config.baseline.clone());
    }
    if !given("rules") {
        cli.rules = cli.rules.take().or(config.rules.clone());
    }
    if !given("confidence") {
        cli.confidence = config.confidence.unwrap_or(cli.confidence);
    }
    if !given("max_bytes") {
        cli.max_bytes = config.max_bytes.unwrap_or(cli.max_bytes);
    }
    if !given("inline_ignore") {
        cli.inline_ignore = config.inline_ignore.unwrap_or(cli.inline_ignore);
    }
    if let Source::Fs { threads, .. } | Source::Audit { threads, .. } = &mut cli.command {
        threads.count = threads.count.or(config.threads);
    }
    config.inline_allowlist()
}

fn run() -> Result<u8> {
    let matches = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches)?;
    let config_allowlist = apply_config(&mut cli, &matches)?;
    // Checked after the config is applied, because `baseline` may come from it.
    ensure!(
        !cli.prune_baseline || (cli.baseline.is_some() && cli.write_baseline.is_none()),
        "--prune-baseline needs --baseline and cannot be combined with --write-baseline"
    );
    // A baseline written next to an allowlist would silently omit whatever the allowlist hides.
    ensure!(
        cli.write_baseline.is_none() || (cli.allowlist.is_none() && config_allowlist.is_none()),
        "--write-baseline cannot be combined with --allowlist"
    );
    // These scans see only part of the content, so every baseline entry outside it would look stale.
    ensure!(
        !cli.prune_baseline
            || !matches!(
                cli.command,
                Source::Stdin { .. }
                    | Source::Records
                    | Source::GitRange { .. }
                    | Source::Staged { .. }
                    | Source::Slack { .. }
                    | Source::Jira { .. }
                    | Source::Confluence { .. }
            ),
        "--prune-baseline needs a scan of the whole source; it is not available for stdin, records, git-range, staged, slack, jira or confluence"
    );
    ensure!(
        cli.scan_timeout.is_none()
            || (!cli.verify
                && matches!(
                    cli.command,
                    Source::Fs { .. }
                        | Source::Audit { .. }
                        | Source::Staged { .. }
                        | Source::Git { .. }
                        | Source::GitRange { .. }
                        | Source::GitUrl { .. }
                        | Source::Image { .. }
                )),
        "--scan-timeout is available for fs, audit, staged, git, git-range, git-url and image, and not with --verify"
    );
    check_audit_options(&cli)?;
    if matches!(
        cli.command,
        Source::View { .. } | Source::Serve { .. } | Source::InstallHook { .. }
    ) {
        const SCAN_OPTIONS: [&str; 19] = [
            "allowlist",
            "scan_timeout",
            "config",
            "inline_ignore",
            "write_baseline",
            "baseline",
            "inventory",
            "max_age_seconds",
            "results",
            "only_verified",
            "verify",
            "blast_radius",
            "max_bytes",
            "max_decode_depth",
            "max_archive_depth",
            "rules",
            "confidence",
            "format",
            "output",
        ];
        let name = match cli.command {
            Source::View { .. } => "view",
            Source::Serve { .. } => "serve",
            _ => "install-hook",
        };
        ensure!(
            !SCAN_OPTIONS
                .iter()
                .any(|id| matches.value_source(id) == Some(ValueSource::CommandLine)),
            "scan-only options cannot be used with basset {name}"
        );
        match &cli.command {
            Source::View { file } => view::run(file)?,
            Source::Serve { file, port } => serve::run(file, *port)?,
            Source::InstallHook { repo } => println!(
                "installed the pre-commit hook at {}",
                hook::install(repo)?.display()
            ),
            _ => unreachable!("only these commands reach here"),
        }
        return Ok(0);
    }
    check_format(&cli, &matches)?;
    let sarif_output = cli.format == OutputFormat::Sarif;
    let text_output = match cli.format {
        OutputFormat::Text => true,
        // Records is a machine stream, so it keeps JSONL even on a terminal.
        OutputFormat::Auto => {
            matches!(cli.command, Source::Audit { .. })
                || (!matches!(cli.command, Source::Records) && io::stdout().is_terminal())
        }
        OutputFormat::Jsonl | OutputFormat::Sarif | OutputFormat::Html => false,
    };
    // Text and HTML both group findings by credential, so both keep the collector.
    let grouped_output = text_output || cli.format == OutputFormat::Html;
    if (cli.write_baseline.is_some() || cli.baseline.is_some())
        && matches!(cli.command, Source::Fingerprint | Source::Rules { .. })
    {
        return preflight_failure(
            anyhow::anyhow!("baseline options require a scan source"),
            sarif_output,
        );
    }
    if cli.allowlist.is_some() && matches!(cli.command, Source::Fingerprint | Source::Rules { .. })
    {
        return preflight_failure(
            anyhow::anyhow!("--allowlist requires a scan command"),
            sarif_output,
        );
    }
    if cli.inline_ignore
        && matches!(
            cli.command,
            Source::Fingerprint | Source::Rules { .. } | Source::GitRange { .. }
        )
    {
        return preflight_failure(
            anyhow::anyhow!("--inline-ignore needs a scan command other than git-range"),
            sarif_output,
        );
    }
    if cli.rules.is_some() && matches!(cli.command, Source::Fingerprint) {
        return preflight_failure(
            anyhow::anyhow!("--rules requires a scan or rules command"),
            sarif_output,
        );
    }
    if matches!(cli.command, Source::Fingerprint) {
        let key = evidence::key()?.context("set BASSET_HMAC_KEY to fingerprint a value")?;
        let bytes = inputs::bounded(io::stdin().lock(), cli.max_bytes)?
            .context("input exceeds --max-bytes")?;
        ensure!(!bytes.is_empty(), "empty fingerprint input");
        println!("{}", evidence::fingerprint(&key, &bytes));
        return Ok(0);
    }
    let baseline_filter = match cli
        .baseline
        .as_deref()
        .map(baseline::Filter::load)
        .transpose()
    {
        Ok(filter) => filter,
        Err(error) => return preflight_failure(error, sarif_output),
    };
    // `rules --list` shows the whole catalog whatever the threshold; every other command runs at it.
    let listing = matches!(cli.command, Source::Rules { list: true });
    let minimum = if listing {
        Confidence::Low
    } else {
        cli.confidence.into()
    };
    let custom = match cli.rules.as_deref().map(read_rules_file).transpose() {
        Ok(rules) => rules,
        Err(error) => return preflight_failure(error, sarif_output),
    };
    let user_allowlist = match cli
        .allowlist
        .as_deref()
        .map(read_allowlist_file)
        .transpose()
    {
        Ok(text) => text,
        Err(error) => return preflight_failure(error, sarif_output),
    };
    let (engine, catalog_rules) = match Detector::from_bundled(custom.as_deref(), minimum)
        .and_then(|(engine, count)| {
            let mut engine = engine;
            for text in user_allowlist.iter().chain(&config_allowlist) {
                engine = engine.with_user_allowlist(text)?;
            }
            Ok((engine, count))
        })
        .map(|(engine, count)| (engine.with_inline_ignore(cli.inline_ignore), count))
    {
        Ok((engine, count)) => (Arc::new(engine), count),
        Err(error) => return preflight_failure(error, sarif_output),
    };
    let count = engine.rule_count();
    if let Source::Rules { list } = &cli.command {
        if *list {
            let mut out = BufWriter::new(io::stdout().lock());
            for rule in engine.rules() {
                writeln!(
                    out,
                    "{}",
                    json!({
                        "id": rule.id,
                        "description": rule.description,
                        "confidence": rule.confidence.as_str()
                    })
                )?;
            }
            out.flush()?;
            return Ok(0);
        }
        println!(
            "{}",
            json!({
                "catalog_rules": catalog_rules,
                "compiled_rules": count,
                "engine": concat!("basset/", env!("CARGO_PKG_VERSION"))
            })
        );
        return Ok(0);
    }
    let baseline_path = cli.write_baseline.clone();
    let verified_only = cli.only_verified || cli.results == Filter::Verified;
    let key = match evidence::key() {
        Ok(key) => key,
        Err(error) => return preflight_failure(error, sarif_output),
    };
    if verified_only && cli.inventory.is_none() && !cli.verify {
        return preflight_failure(
            anyhow::anyhow!("verified filtering requires --inventory or --verify"),
            sarif_output,
        );
    }
    if cli.inventory.is_some() && key.is_none() {
        return preflight_failure(
            anyhow::anyhow!("--inventory requires BASSET_HMAC_KEY"),
            sarif_output,
        );
    }
    let inventory = match cli
        .inventory
        .as_deref()
        .map(evidence::Inventory::load)
        .transpose()
    {
        Ok(inventory) => inventory.unwrap_or_default(),
        Err(error) => return preflight_failure(error, sarif_output),
    };
    let now = match evidence::now() {
        Ok(now) => now,
        Err(error) => return preflight_failure(error, sarif_output),
    };
    let safelist_rule_ids: HashSet<String> = engine
        .rules()
        .iter()
        .filter(|rule| rule.confidence != Confidence::High)
        .map(|rule| rule.id.clone())
        .collect();
    let mut audit = Audit {
        config: scan::ScanConfig {
            engine,
            key,
            inventory,
            verified_only,
            safelist_rule_ids,
            blast_radius: cli.blast_radius,
            now,
            max_age: cli.max_age_seconds,
            limit: cli.max_bytes,
            max_decode_depth: cli.max_decode_depth,
            max_archive_depth: cli.max_archive_depth,
        },
        state: scan::ScanState {
            verifier: cli.verify.then(|| verify::Engine::new(cli.blast_radius)),
            decode_bytes_left: decode::MAX_DECODED_BYTES,
            entry: None,
            field: None,
            out: BufWriter::new(io::stdout().lock()),
            sarif: sarif_output.then(sarif::Writer::default),
            report: grouped_output.then(report::Collector::new),
            baseline_writer: baseline_path.map(|path| (path, baseline::Writer::default())),
            baseline_filter,
            baselined: 0,
            documents: 0,
            candidates: 0,
            emitted: 0,
            incomplete: 0,
            skipped: BTreeMap::new(),
            not_read: BTreeMap::new(),
            scope_details: Vec::new(),
            scope: None,
            disk_incomplete: false,
            staged_incomplete: false,
            history_incomplete: false,
        },
    };
    let source_scope = match &cli.command {
        Source::Audit { .. } => Some("Git-aware working tree".to_owned()),
        Source::Slack { .. } => {
            Some("Slack messages matching query scanned; files and attachments not read".to_owned())
        }
        Source::Jira { .. } => Some(
            "Jira issues matching JQL scanned; edit history and attachments not read".to_owned(),
        ),
        Source::Confluence { .. } => Some(
            "Confluence content matching CQL scanned; version history and attachments not read"
                .to_owned(),
        ),
        _ => None,
    };
    let git_history = matches!(
        cli.command,
        Source::Git { .. } | Source::GitUrl { .. } | Source::GitRange { .. }
    );
    let query_limited = matches!(
        cli.command,
        Source::Slack { .. } | Source::Jira { .. } | Source::Confluence { .. }
    );
    let show_partial_summary =
        source_scope.is_some() || matches!(cli.command, Source::Image { .. } | Source::S3 { .. });
    let _signals = match cli.scan_timeout {
        Some(seconds) => {
            deadline::start(seconds);
            Some(git_url::InterruptGuard::install()?)
        }
        None => None,
    };
    let result = match cli.command {
        Source::Fs { path, threads } => inputs::files(&path, &mut audit, threads.resolve()),
        Source::Audit { repo, threads } => audit::scan(&repo, &mut audit, threads.resolve()),
        Source::Stdin { name } => inputs::stream(
            io::stdin().lock(),
            Location {
                source: "stdin",
                path: &name,
                revision: None,
                blob: None,
            },
            &mut audit,
        ),
        Source::Records => inputs::records(io::stdin().lock(), &mut audit),
        Source::Git { repo } => git::scan(&repo, false, &mut audit),
        Source::GitUrl {
            url,
            clone_timeout,
            max_clone_bytes,
        } => git_url::scan(&url, clone_timeout, max_clone_bytes, &mut audit),
        Source::GitRange { repo, base, head } => git::scan_range(&repo, &base, &head, &mut audit),
        Source::Image {
            name,
            engine,
            max_image_bytes,
        } => image::scan(&name, engine, max_image_bytes, &mut audit),
        Source::S3 {
            uri,
            region,
            max_objects,
        } => s3::scan(&mut audit, &uri, region.as_deref(), max_objects),
        Source::Slack { query, max_items } => {
            let query = query
                .as_deref()
                .filter(|q| !q.trim().is_empty())
                .context("basset slack requires --query")?;
            let token = std::env::var("BASSET_SLACK_TOKEN")
                .ok()
                .filter(|v| !v.is_empty())
                .context("set BASSET_SLACK_TOKEN")?;
            slack::scan(&mut audit, query, &token, max_items)
        }
        Source::Jira {
            base_url,
            jql,
            max_items,
        } => {
            let jql = jql
                .as_deref()
                .filter(|q| !q.trim().is_empty())
                .context("basset jira requires --jql")?;
            let email = std::env::var("BASSET_ATLASSIAN_EMAIL")
                .ok()
                .filter(|v| !v.is_empty())
                .context("set BASSET_ATLASSIAN_EMAIL")?;
            let token = std::env::var("BASSET_ATLASSIAN_TOKEN")
                .ok()
                .filter(|v| !v.is_empty())
                .context("set BASSET_ATLASSIAN_TOKEN")?;
            jira::scan(&mut audit, &base_url, jql, &email, &token, max_items)
        }
        Source::Confluence {
            base_url,
            cql,
            max_items,
        } => {
            let cql = cql
                .as_deref()
                .filter(|q| !q.trim().is_empty())
                .context("basset confluence requires --cql")?;
            let email = std::env::var("BASSET_ATLASSIAN_EMAIL")
                .ok()
                .filter(|v| !v.is_empty())
                .context("set BASSET_ATLASSIAN_EMAIL")?;
            let token = std::env::var("BASSET_ATLASSIAN_TOKEN")
                .ok()
                .filter(|v| !v.is_empty())
                .context("set BASSET_ATLASSIAN_TOKEN")?;
            confluence::scan(&mut audit, &base_url, cql, &email, &token, max_items)
        }
        Source::Staged { repo } => git::scan(&repo, true, &mut audit),
        _ => unreachable!("handled before scanning"),
    };
    if result.is_err() {
        audit.state.incomplete += 1;
        audit
            .state
            .skipped
            .entry("scan stopped early")
            .or_default()
            .count += 1;
    }
    if let Some(collector) = audit.state.report.as_mut().filter(|_| git_history) {
        collector.leave_presence_unknown();
    }
    if let Some(sarif) = audit.state.sarif.take() {
        sarif.write(&mut audit.state.out, audit.state.incomplete == 0)?;
    }
    if let Some(collector) = audit.state.report.take() {
        if collector.truncated() {
            audit.state.incomplete += 1;
            audit
                .state
                .skipped
                .entry("report truncated")
                .or_default()
                .count += 1;
        }
        let scope = report::Scope {
            not_read: std::mem::take(&mut audit.state.not_read),
            rules_run: count,
            catalog_rules,
            custom_rules: cli.rules.is_some(),
            allowlisted: audit.config.engine.allowlisted(),
            inline_ignored: audit.config.engine.inline_ignored(),
            confidence: match cli.confidence {
                ConfidenceLevel::Low => None,
                ConfidenceLevel::Medium => Some("medium"),
                ConfidenceLevel::High => Some("high"),
            },
            verification_requested: cli.verify || cli.inventory.is_some(),
            source_scope: source_scope.clone(),
            scope_details: std::mem::take(&mut audit.state.scope_details),
        };
        if audit.state.baseline_writer.is_some() {
            // A baseline run lists nothing, so say what it recorded instead of "No credentials found."
            let complete = result.is_ok() && audit.state.incomplete == 0;
            let written = match audit.state.baseline_writer.take() {
                Some((path, baseline)) if complete => {
                    baseline.write(&path)?;
                    Some((path.to_string_lossy().into_owned(), audit.state.candidates))
                }
                // Left in place: the incomplete-scan check below refuses it with exit 2.
                other => {
                    audit.state.baseline_writer = other;
                    None
                }
            };
            let written = written
                .as_ref()
                .map(|(path, count)| (path.as_str(), *count));
            let header = report::baseline_header(
                audit.state.documents,
                &audit.state.skipped,
                &scope,
                written,
            );
            writeln!(audit.state.out, "{header}")?;
        } else {
            let header = report::header(
                audit.state.documents,
                &audit.state.skipped,
                &scope,
                audit.state.baselined,
                &collector,
            );
            match cli.output.as_deref() {
                Some(path) => report::html::write(
                    path,
                    &report::html::document(&header, &collector.ordered(), cli.blast_radius),
                )?,
                None => {
                    let entries: Vec<String> = collector
                        .ordered()
                        .into_iter()
                        .enumerate()
                        .map(|(index, entry)| report::render_entry(index + 1, entry))
                        .collect();
                    writeln!(audit.state.out, "{header}")?;
                    if !entries.is_empty() {
                        writeln!(audit.state.out, "\n{}", entries.join("\n\n"))?;
                    }
                }
            }
        }
    }
    audit.state.out.flush()?;
    if result.is_ok()
        && let Some((path, baseline)) = audit.state.baseline_writer.take()
    {
        ensure!(
            audit.state.incomplete == 0,
            "cannot write a baseline from an incomplete scan"
        );
        baseline.write(&path)?;
    }
    // Only a complete scan knows which entries are stale; an incomplete one exits 2 below and leaves the file alone.
    let pruned = match audit.state.baseline_filter.take() {
        Some(filter) if cli.prune_baseline && result.is_ok() && audit.state.incomplete == 0 => {
            let path = cli
                .baseline
                .as_deref()
                .expect("--prune-baseline requires --baseline");
            Some(filter.prune(path)?)
        }
        _ => None,
    };
    if let Some(removed) = pruned.filter(|_| grouped_output) {
        eprintln!("basset: removed {removed} stale baseline entries");
    }
    if show_partial_summary && !grouped_output {
        if let Err(error) = result {
            eprintln!("basset: {error:#}");
        }
    } else {
        result?;
    }
    if !grouped_output {
        let mut summary = json!({"documents":audit.state.documents, "candidates":audit.state.candidates,
            "baselined":audit.state.baselined,"reported":audit.state.emitted,"incomplete":audit.state.incomplete});
        if cli.allowlist.is_some() || config_allowlist.is_some() {
            summary["allowlisted"] = json!(audit.config.engine.allowlisted());
        }
        if let Some(removed) = pruned {
            summary["pruned"] = json!(removed);
        }
        if cli.inline_ignore {
            summary["inline_ignored"] = json!(audit.config.engine.inline_ignored());
        }
        eprintln!("{summary}");
    }
    if query_limited {
        eprintln!(
            "{}",
            json!({"scope":"query-limited","documents":audit.state.documents,"incomplete":audit.state.incomplete})
        );
    }
    Ok(if audit.state.incomplete > 0 {
        2
    } else if audit.state.emitted > 0 {
        1
    } else {
        0
    })
}

pub(crate) fn entry_point() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("basset: {error:#}");
            ExitCode::from(2)
        }
    }
}
