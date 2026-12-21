use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::detect::Confidence;
use crate::{confluence, image, jira, s3, slack};
use anyhow::{Context, Result, ensure};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};

mod run;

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

#[derive(Subcommand)]
enum IncidentAction {
    Import {
        report: PathBuf,
        /// When the scan ran, in Unix seconds. Reports do not record it; without it no detection date is kept.
        #[arg(long, value_name = "UNIX_SECONDS")]
        detected_at: Option<u64>,
    },
    List {
        #[arg(long)]
        status: Option<String>,
    },
    Show {
        id: i64,
    },
    Update {
        id: i64,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        notes: Option<String>,
    },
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
    /// Track findings from Basset reports in a local SQLite database.
    Incident {
        #[arg(long, value_name = "FILE")]
        db: PathBuf,
        #[command(subcommand)]
        action: IncidentAction,
    },
    /// HMAC the exact bytes of an owner-managed value received on stdin.
    Fingerprint,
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

pub(crate) fn entry_point() -> ExitCode {
    let matches = Cli::command().get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(error) => {
            eprintln!("basset: {error:#}");
            return ExitCode::from(2);
        }
    };
    match run::run(cli, &matches) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("basset: {error:#}");
            ExitCode::from(2)
        }
    }
}
