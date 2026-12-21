use std::collections::{BTreeMap, HashSet};
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::Path;
use std::sync::Arc;

use crate::detect::{Confidence, Detector};
use crate::scan::{self, Audit, Location};
use crate::{
    audit, baseline, config, deadline, decode, evidence, git, hook, incident, inputs, report,
    sarif, serve, verify, view,
};
use crate::{confluence, git_url, image, jira, s3, slack};
use anyhow::{Context, Result, ensure};
use clap::parser::ValueSource;
use serde_json::json;

use super::{Cli, ConfidenceLevel, Filter, OutputFormat, Source, read_text_file};

const MAX_RULES_FILE_BYTES: u64 = 8 * 1024 * 1024;

fn read_rules_file(path: &Path) -> Result<String> {
    read_text_file(path, "--rules", "custom rules file", MAX_RULES_FILE_BYTES)
}

fn read_allowlist_file(path: &Path) -> Result<String> {
    read_text_file(path, "--allowlist", "allowlist file", MAX_RULES_FILE_BYTES)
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
                | Source::Incident { .. }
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

fn check_scan_options(cli: &Cli, config_allowlist: &Option<String>) -> Result<()> {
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
    Ok(())
}

fn run_tool_command(cli: &Cli, matches: &clap::ArgMatches) -> Result<()> {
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
        Source::Incident { .. } => "incident",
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
        Source::Incident { db, action } => match action {
            super::IncidentAction::Import {
                report,
                detected_at,
            } => incident::import(db, report, *detected_at)?,
            super::IncidentAction::List { status } => incident::list(db, status.clone())?,
            super::IncidentAction::Show { id } => incident::show(db, *id)?,
            super::IncidentAction::Update { id, status, notes } => {
                incident::update(db, *id, status.clone(), notes.clone())?
            }
        },
        _ => unreachable!("only these commands reach here"),
    }
    Ok(())
}

fn run_fingerprint(cli: &Cli) -> Result<()> {
    let key = evidence::key()?.context("set BASSET_HMAC_KEY to fingerprint a value")?;
    let bytes =
        inputs::bounded(io::stdin().lock(), cli.max_bytes)?.context("input exceeds --max-bytes")?;
    ensure!(!bytes.is_empty(), "empty fingerprint input");
    println!("{}", evidence::fingerprint(&key, &bytes));
    Ok(())
}

fn run_rules_command(
    list: bool,
    engine: &Detector,
    catalog_rules: usize,
    count: usize,
) -> Result<()> {
    if list {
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
        return Ok(());
    }
    println!(
        "{}",
        json!({
            "catalog_rules": catalog_rules,
            "compiled_rules": count,
            "engine": concat!("basset/", env!("CARGO_PKG_VERSION"))
        })
    );
    Ok(())
}

struct Prepared {
    audit: Audit<BufWriter<io::StdoutLock<'static>>>,
    count: usize,
    catalog_rules: usize,
}

fn build_audit(
    cli: &Cli,
    config_allowlist: &Option<String>,
    sarif_output: bool,
    grouped_output: bool,
) -> Result<Option<Prepared>> {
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
            for text in user_allowlist.iter().chain(config_allowlist) {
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
        run_rules_command(*list, &engine, catalog_rules, count)?;
        return Ok(None);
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
    let audit = Audit {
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
    Ok(Some(Prepared {
        audit,
        count,
        catalog_rules,
    }))
}

fn scan_source<W: Write>(command: Source, audit: &mut Audit<W>) -> Result<()> {
    match command {
        Source::Fs { path, threads } => inputs::files(&path, audit, threads.resolve()),
        Source::Audit { repo, threads } => audit::scan(&repo, audit, threads.resolve()),
        Source::Stdin { name } => inputs::stream(
            io::stdin().lock(),
            Location {
                source: "stdin",
                path: &name,
                revision: None,
                blob: None,
            },
            audit,
        ),
        Source::Records => inputs::records(io::stdin().lock(), audit),
        Source::Git { repo } => git::scan(&repo, false, audit),
        Source::GitUrl {
            url,
            clone_timeout,
            max_clone_bytes,
        } => git_url::scan(&url, clone_timeout, max_clone_bytes, audit),
        Source::GitRange { repo, base, head } => git::scan_range(&repo, &base, &head, audit),
        Source::Image {
            name,
            engine,
            max_image_bytes,
        } => image::scan(&name, engine, max_image_bytes, audit),
        Source::S3 {
            uri,
            region,
            max_objects,
        } => s3::scan(audit, &uri, region.as_deref(), max_objects),
        Source::Slack { query, max_items } => {
            let query = query
                .as_deref()
                .filter(|q| !q.trim().is_empty())
                .context("basset slack requires --query")?;
            let token = std::env::var("BASSET_SLACK_TOKEN")
                .ok()
                .filter(|v| !v.is_empty())
                .context("set BASSET_SLACK_TOKEN")?;
            slack::scan(audit, query, &token, max_items)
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
            jira::scan(audit, &base_url, jql, &email, &token, max_items)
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
            confluence::scan(audit, &base_url, cql, &email, &token, max_items)
        }
        Source::Staged { repo } => git::scan(&repo, true, audit),
        _ => unreachable!("handled before scanning"),
    }
}

struct ReportOptions<'a> {
    custom_rules: bool,
    confidence: ConfidenceLevel,
    verify: bool,
    inventory: bool,
    output: Option<&'a Path>,
    blast_radius: bool,
    count: usize,
    catalog_rules: usize,
    source_scope: Option<&'a str>,
    git_history: bool,
}

fn finish_report(
    options: ReportOptions<'_>,
    audit: &mut Audit<BufWriter<io::StdoutLock<'static>>>,
    result: &Result<()>,
) -> Result<()> {
    if result.is_err() {
        audit.mark_incomplete("scan stopped early");
    }
    if let Some(collector) = audit.state.report.as_mut().filter(|_| options.git_history) {
        collector.leave_presence_unknown();
    }
    if let Some(sarif) = audit.state.sarif.take() {
        sarif.write(&mut audit.state.out, audit.state.incomplete == 0)?;
    }
    if let Some(collector) = audit.state.report.take() {
        if collector.truncated() {
            audit.mark_incomplete("report truncated");
        }
        let scope = report::Scope {
            not_read: std::mem::take(&mut audit.state.not_read),
            rules_run: options.count,
            catalog_rules: options.catalog_rules,
            custom_rules: options.custom_rules,
            allowlisted: audit.config.engine.allowlisted(),
            inline_ignored: audit.config.engine.inline_ignored(),
            confidence: match options.confidence {
                ConfidenceLevel::Low => None,
                ConfidenceLevel::Medium => Some("medium"),
                ConfidenceLevel::High => Some("high"),
            },
            verification_requested: options.verify || options.inventory,
            source_scope: options.source_scope.map(str::to_owned),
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
            match options.output {
                Some(path) => report::html::write(
                    path,
                    &report::html::document(&header, &collector.ordered(), options.blast_radius),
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
    Ok(())
}

fn finish_baseline(
    prune_baseline: bool,
    baseline_path: Option<&Path>,
    audit: &mut Audit<BufWriter<io::StdoutLock<'static>>>,
    result: &Result<()>,
    grouped_output: bool,
) -> Result<Option<usize>> {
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
        Some(filter) if prune_baseline && result.is_ok() && audit.state.incomplete == 0 => {
            let path = baseline_path.expect("--prune-baseline requires --baseline");
            Some(filter.prune(path)?)
        }
        _ => None,
    };
    if let Some(removed) = pruned.filter(|_| grouped_output) {
        eprintln!("basset: removed {removed} stale baseline entries");
    }
    Ok(pruned)
}

struct SummaryOptions<'a> {
    allowlist: bool,
    inline_ignore: bool,
    pruned: Option<usize>,
    grouped_output: bool,
    show_partial_summary: bool,
    query_limited: bool,
    config_allowlist: &'a Option<String>,
}

fn print_summary(
    options: SummaryOptions<'_>,
    audit: &Audit<BufWriter<io::StdoutLock<'static>>>,
    result: Result<()>,
) -> Result<()> {
    if options.show_partial_summary && !options.grouped_output {
        if let Err(error) = result {
            eprintln!("basset: {error:#}");
        }
    } else {
        result?;
    }
    if !options.grouped_output {
        let mut summary = json!({"documents":audit.documents(), "candidates":audit.state.candidates,
            "baselined":audit.state.baselined,"reported":audit.emitted(),"incomplete":audit.incomplete()});
        if options.allowlist || options.config_allowlist.is_some() {
            summary["allowlisted"] = json!(audit.config.engine.allowlisted());
        }
        if let Some(removed) = options.pruned {
            summary["pruned"] = json!(removed);
        }
        if options.inline_ignore {
            summary["inline_ignored"] = json!(audit.config.engine.inline_ignored());
        }
        eprintln!("{summary}");
    }
    if options.query_limited {
        eprintln!(
            "{}",
            json!({"scope":"query-limited","documents":audit.documents(),"incomplete":audit.incomplete()})
        );
    }
    Ok(())
}

fn exit_code<W: Write>(audit: &Audit<W>) -> u8 {
    if audit.incomplete() > 0 {
        2
    } else if audit.emitted() > 0 {
        1
    } else {
        0
    }
}

pub(super) fn run(mut cli: Cli, matches: &clap::ArgMatches) -> Result<u8> {
    let config_allowlist = apply_config(&mut cli, matches)?;
    check_scan_options(&cli, &config_allowlist)?;
    check_audit_options(&cli)?;
    if matches!(
        cli.command,
        Source::View { .. }
            | Source::Serve { .. }
            | Source::InstallHook { .. }
            | Source::Incident { .. }
    ) {
        run_tool_command(&cli, matches)?;
        return Ok(0);
    }
    check_format(&cli, matches)?;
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
        run_fingerprint(&cli)?;
        return Ok(0);
    }
    let Some(Prepared {
        mut audit,
        count,
        catalog_rules,
    }) = build_audit(&cli, &config_allowlist, sarif_output, grouped_output)?
    else {
        return Ok(0);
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
    let result = scan_source(cli.command, &mut audit);
    finish_report(
        ReportOptions {
            custom_rules: cli.rules.is_some(),
            confidence: cli.confidence,
            verify: cli.verify,
            inventory: cli.inventory.is_some(),
            output: cli.output.as_deref(),
            blast_radius: cli.blast_radius,
            count,
            catalog_rules,
            source_scope: source_scope.as_deref(),
            git_history,
        },
        &mut audit,
        &result,
    )?;
    let pruned = finish_baseline(
        cli.prune_baseline,
        cli.baseline.as_deref(),
        &mut audit,
        &result,
        grouped_output,
    )?;
    print_summary(
        SummaryOptions {
            allowlist: cli.allowlist.is_some(),
            inline_ignore: cli.inline_ignore,
            pruned,
            grouped_output,
            show_partial_summary,
            query_limited,
            config_allowlist: &config_allowlist,
        },
        &audit,
        result,
    )?;
    Ok(exit_code(&audit))
}
