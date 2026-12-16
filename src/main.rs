mod archive;
mod audit;
mod baseline;
mod config;
mod confine;
mod deadline;
mod decode;
mod detect;
mod evidence;
mod git;
mod hook;
#[cfg(test)]
mod fuzz_util;
mod inputs;
mod report;
mod safelist;
mod sarif;
mod serve;
#[path = "sources/git_url.rs"]
mod git_url;
#[path = "sources/image.rs"]
mod image;
#[path = "sources/http.rs"]
mod http;
#[path = "sources/s3.rs"]
mod s3;
#[path = "sources/slack.rs"]
mod slack;
#[path = "sources/jira.rs"]
mod jira;
#[path = "sources/confluence.rs"]
mod confluence;
mod verify;
mod view;

use std::collections::{BTreeMap, HashSet};
use std::io::{self, BufWriter, IsTerminal, Read, Write};
use std::sync::Arc;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, ensure};
use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use detect::{Confidence, Detector};
use serde::Serialize;
use serde_json::json;

#[derive(Parser)]
#[command(name = "basset", version, about = "Scan local content and correlate findings with trusted credential inventory")]
struct Cli {
    #[command(subcommand)]
    command: Source,
    #[arg(long, global = true, value_name = "FILE", conflicts_with = "baseline")]
    write_baseline: Option<PathBuf>,
    #[arg(long, global = true, value_name = "FILE", conflicts_with = "write_baseline")]
    baseline: Option<PathBuf>,
    /// After a complete scan, remove the `--baseline` entries that matched nothing. Never adds entries.
    #[arg(long, global = true)]
    prune_baseline: bool,
    #[arg(long, global = true)]
    inventory: Option<PathBuf>,
    #[arg(long, global = true, default_value_t = 86400)]
    max_age_seconds: u64,
    #[arg(long, global = true, value_enum, default_value = "all", conflicts_with = "only_verified")]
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
enum Filter { All, Verified }

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum ConfidenceLevel {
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
enum OutputFormat { Auto, Jsonl, Text, Sarif, Html }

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
    std::thread::available_parallelism().map_or(1, usize::from).min(MAX_THREADS)
}

#[derive(Subcommand)]
enum Source {
    /// Scan a local file or directory, including hidden files.
    Fs { path: PathBuf, #[command(flatten)] threads: Threads },
    /// Scan Git-visible working-tree files while reporting ignored paths.
    Audit { repo: PathBuf, #[command(flatten)] threads: Threads },
    /// Scan stdin as a single document.
    Stdin { #[arg(long, default_value = "stdin.txt")] name: String },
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
    GitRange { repo: PathBuf, #[arg(long)] base: String, #[arg(long)] head: String },
    /// Scan objects under a prefix in an AWS S3 bucket
    S3 {
        uri: String,
        #[arg(long)] region: Option<String>,
        #[arg(long, default_value_t = s3::DEFAULT_MAX_OBJECTS)]
        max_objects: usize,
    },
    /// Search Slack messages matching an explicit query.
    Slack { #[arg(long)] query: Option<String>, #[arg(long, default_value_t = slack::DEFAULT_MAX_ITEMS)] max_items: usize },
    /// Search Jira Cloud issues and comments with JQL.
    Jira { base_url: String, #[arg(long)] jql: Option<String>, #[arg(long, default_value_t = jira::DEFAULT_MAX_ITEMS)] max_items: usize },
    /// Search Confluence Cloud content with CQL.
    Confluence { base_url: String, #[arg(long)] cql: Option<String>, #[arg(long, default_value_t = confluence::DEFAULT_MAX_ITEMS)] max_items: usize },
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
    Rules { #[arg(long)] list: bool },
    /// Review a local Basset SARIF report in the terminal.
    View { file: PathBuf },
    /// Serve one HTML report on 127.0.0.1 until interrupted.
    Serve { file: PathBuf, #[arg(long)] port: Option<u16> },
    /// Install a Git pre-commit hook that blocks commits staging a credential.
    InstallHook { #[arg(default_value = ".")] repo: PathBuf },
    /// HMAC the exact bytes of an owner-managed value received on stdin.
    Fingerprint,
}

#[derive(Serialize)]
pub struct Location<'a> {
    source: &'a str,
    path: &'a str,
    revision: Option<&'a str>,
    blob: Option<&'a str>,
}

#[derive(Default, Serialize)]
pub(crate) struct FindingMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) encoding: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) archive_entry: Option<String>,
    /// Commit metadata field (`message`, `notes`, `author`, `committer`) instead of file content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) field: Option<String>,
    /// Present only with `--verify`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) verification: Option<verify::Verification>,
}

#[derive(Serialize)]
struct FindingReport<'a> {
    location: &'a Location<'a>,
    line: usize,
    column: usize,
    detector: &'a str,
    classification: &'a str,
    status: &'a str,
    fingerprint: Option<&'a str>,
    inventory: Option<&'a evidence::Record>,
    #[serde(flatten)]
    metadata: &'a FindingMetadata,
}

/// A filtered hit that owns its data, so a worker thread can hand it to the emitter.
struct AnalyzedHit {
    rule_id: String,
    rule_description: String,
    replaces: Vec<String>,
    secret_start_offset: usize,
    secret_end_offset: usize,
    line: usize,
    col: usize,
    col_utf16: usize,
    /// Index into the segments of the layer the hit belongs to.
    segment: Option<usize>,
}

struct LayerAnalysis {
    document: Option<decode::Document>,
    hits: Vec<AnalyzedHit>,
    unmapped_decoded_hit: bool,
}

/// Everything detection finds in one document, in emission order.
pub(crate) struct Analysis {
    hits: Vec<AnalyzedHit>,
    layers: Vec<LayerAnalysis>,
    truncated: bool,
}

const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<Analysis>();
};

fn detect_candidates(
    engine: &Detector,
    path: &str,
    bytes: &[u8],
    added: Option<&[RangeInclusive<usize>]>,
    segments: Option<&[decode::Segment]>,
    safelist_rule_ids: &HashSet<String>,
) -> Result<(Vec<AnalyzedHit>, bool)> {
    let mut hits = Vec::new();
    let mut unmapped_decoded_hit = false;
    if segments.is_some_and(|segments| segments.is_empty()) {
        return Ok((hits, unmapped_decoded_hit));
    }
    for hit in engine.scan(path, bytes)? {
        if segments.is_some() && hit.secret_start_offset == hit.secret_end_offset {
            continue;
        }
        let raw = bytes.get(hit.secret_start_offset..hit.secret_end_offset)
            .context("invalid detector offsets")?;
        let segment = segments.and_then(|segments| segments.iter().position(|segment| {
            hit.secret_start_offset >= segment.decoded_range.start
                && hit.secret_end_offset <= segment.decoded_range.end
        }));
        if segments.is_some() && segment.is_none() {
            unmapped_decoded_hit = true;
            continue;
        }
        if let Some(added) = added {
            let included = if let Some(segment) = segment.and_then(|index| segments?.get(index)) {
                added.iter().any(|range| {
                    *range.start() <= segment.line && *range.end() >= segment.line
                })
            } else {
                overlaps_added_lines(bytes, hit.secret_start_offset, raw, added)
            };
            if !included {
                continue;
            }
        }
        if safelist_rule_ids.contains(hit.rule_id) && safelist::is_placeholder(raw) {
            continue;
        }
        hits.push(AnalyzedHit {
            rule_id: hit.rule_id.to_owned(),
            rule_description: hit.rule_description.to_owned(),
            replaces: hit.replaces.to_vec(),
            secret_start_offset: hit.secret_start_offset,
            secret_end_offset: hit.secret_end_offset,
            line: hit.line,
            col: hit.col,
            col_utf16: hit.col_utf16,
            segment,
        });
    }
    Ok((hits, unmapped_decoded_hit))
}

/// Detection only: touches no `Audit` state, so it can run on any thread.
pub(crate) fn analyze_document(
    engine: &Detector,
    path: &str,
    bytes: &[u8],
    added: Option<&[RangeInclusive<usize>]>,
    max_decode_depth: u32,
    decode_bytes_left: &mut usize,
    safelist_rule_ids: &HashSet<String>,
) -> Result<Analysis> {
    let (hits, _) = detect_candidates(engine, path, bytes, added, None, safelist_rule_ids)?;
    let mut layers = Vec::new();
    let mut truncated = false;
    for document in decode::expand(bytes, max_decode_depth, decode_bytes_left) {
        truncated |= document.truncated;
        let (hits, unmapped_decoded_hit) = detect_candidates(
            engine, path, &document.bytes, added, Some(&document.segments), safelist_rule_ids,
        )?;
        let document = (!hits.is_empty()).then_some(document);
        layers.push(LayerAnalysis { document, hits, unmapped_decoded_hit });
    }
    Ok(Analysis { hits, layers, truncated })
}

impl Analysis {
    pub(crate) fn has_hits(&self) -> bool {
        !self.hits.is_empty() || self.layers.iter().any(|layer| !layer.hits.is_empty())
    }
}

pub(crate) struct WorkerContext {
    pub(crate) engine: Arc<Detector>,
    pub(crate) safelist_rule_ids: HashSet<String>,
    pub(crate) max_bytes: u64,
    pub(crate) max_decode_depth: u32,
    pub(crate) max_archive_depth: u32,
}

pub struct Audit<W> {
    engine: Arc<Detector>,
    key: Option<evidence::Key>,
    inventory: evidence::Inventory,
    verified_only: bool,
    /// Rules below `high` whose candidates the placeholder safe-list may discard.
    safelist_rule_ids: HashSet<String>,
    verifier: Option<verify::Engine>,
    blast_radius: bool,
    now: u64,
    max_age: u64,
    limit: u64,
    max_decode_depth: u32,
    max_archive_depth: u32,
    decode_bytes_left: usize,
    entry: Option<String>,
    field: Option<&'static str>,
    out: W,
    sarif: Option<sarif::Writer>,
    report: Option<report::Collector>,
    baseline_writer: Option<(PathBuf, baseline::Writer)>,
    baseline_filter: Option<baseline::Filter>,
    baselined: u64,
    documents: u64,
    candidates: u64,
    emitted: u64,
    incomplete: u64,
    /// Skipped inputs and aborts, counted by fixed reason so untrusted names never become keys.
    skipped: BTreeMap<&'static str, report::Skip>,
    /// Inputs deliberately not opened (symbolic links, `.git` items), by singular noun.
    not_read: BTreeMap<&'static str, u64>,
    scope_details: Vec<String>,
    scope: Option<&'static str>,
    disk_incomplete: bool,
    staged_incomplete: bool,
    history_incomplete: bool,
}

fn overlaps_added_lines(
    bytes: &[u8],
    secret_start_offset: usize,
    secret: &[u8],
    added: &[RangeInclusive<usize>],
) -> bool {
    let first_line = 1 + bytes[..secret_start_offset].iter().filter(|&&byte| byte == b'\n').count();
    let covered_lines = secret.iter().filter(|&&byte| byte == b'\n').count();
    let trailing_newline = usize::from(secret.last() == Some(&b'\n'));
    let last_line = first_line + covered_lines.saturating_sub(trailing_newline);
    added.iter().any(|range| *range.start() <= last_line && *range.end() >= first_line)
}

impl<W: Write> Audit<W> {
    pub(crate) fn set_sarif_root(&mut self, path: &str) {
        if let Some(sarif) = &mut self.sarif { sarif.set_source_root(path); }
    }

    fn document(&mut self, loc: Location<'_>, bytes: &[u8]) -> Result<()> {
        self.document_with_budget(loc, bytes, &mut archive::Budget::new())
    }

    fn document_with_budget(&mut self, loc: Location<'_>, bytes: &[u8], budget: &mut archive::Budget) -> Result<()> {
        deadline::check()?;
        self.documents += 1;
        self.decode_bytes_left = decode::MAX_DECODED_BYTES;
        if self.max_archive_depth > 0 && archive::detect(bytes).is_some() {
            return self.scan_archive(&loc, bytes, "", 0, budget);
        }
        self.scan_content(&loc, bytes, None)
    }

    fn document_added_lines(&mut self, loc: Location<'_>, bytes: &[u8], added: &[RangeInclusive<usize>]) -> Result<()> {
        deadline::check()?;
        self.documents += 1;
        self.decode_bytes_left = decode::MAX_DECODED_BYTES;
        self.scan_content(&loc, bytes, Some(added))
    }

    fn scan_archive(
        &mut self,
        loc: &Location<'_>,
        bytes: &[u8],
        prefix: &str,
        depth: u32,
        budget: &mut archive::Budget,
    ) -> Result<()> {
        let Some(kind) = archive::detect(bytes).filter(|_| depth < self.max_archive_depth) else {
            return Ok(());
        };
        let limit = self.limit;
        let stop = archive::for_each(kind, bytes, budget, &mut |name, data, budget| {
            let entry = match (name, prefix) {
                (Some(name), "") => name.to_owned(),
                (Some(name), prefix) => format!("{prefix}!{name}"),
                (None, "") => "(gzip)".to_owned(),
                (None, prefix) => prefix.to_owned(),
            };
            if archive::detect(&data).is_some() {
                if depth + 1 < self.max_archive_depth {
                    let nested = if name.is_none() && prefix.is_empty() { "" } else { &entry };
                    return self.scan_archive(loc, &data, nested, depth + 1, budget);
                }
                // Not opened, so a secret inside it would go unseen: never report that as clean.
                self.skip_detail(loc, "archive nesting limit", &format!("archive nesting limit at {entry}"))?;
            }
            if data.len() as u64 > limit {
                return self.skip_detail(loc, "archive entry exceeds --max-bytes", &format!("archive entry {entry} exceeds --max-bytes"));
            }
            self.documents += 1;
            self.entry = Some(entry);
            let result = self.scan_content(loc, &data, None);
            self.entry = None;
            result
        })?;
        if let Some(reason) = stop {
            self.skip_detail(loc, reason, &format!("{reason} in {}", if prefix.is_empty() { loc.path } else { prefix }))?;
        }
        Ok(())
    }

    pub(crate) fn worker_context(&self) -> WorkerContext {
        WorkerContext {
            engine: Arc::clone(&self.engine),
            safelist_rule_ids: self.safelist_rule_ids.clone(),
            max_bytes: self.limit,
            max_decode_depth: self.max_decode_depth,
            max_archive_depth: self.max_archive_depth,
        }
    }

    pub(crate) fn emit_worker_analysis(
        &mut self,
        loc: &Location<'_>,
        bytes: Option<&[u8]>,
        analysis: Analysis,
    ) -> Result<()> {
        self.documents += 1;
        self.emit_analysis(loc, bytes.unwrap_or_default(), analysis)
    }

    fn scan_content(&mut self, loc: &Location<'_>, bytes: &[u8], added: Option<&[RangeInclusive<usize>]>) -> Result<()> {
        let analysis = analyze_document(
            &self.engine, loc.path, bytes, added, self.max_decode_depth,
            &mut self.decode_bytes_left, &self.safelist_rule_ids,
        )?;
        self.emit_analysis(loc, bytes, analysis)
    }

    fn emit_analysis(&mut self, loc: &Location<'_>, bytes: &[u8], analysis: Analysis) -> Result<()> {
        self.emit_hits(loc, bytes, &analysis.hits, None)?;
        for layer in &analysis.layers {
            if let Some(document) = &layer.document {
                self.emit_hits(loc, &document.bytes, &layer.hits, Some(&document.segments))?;
            }
            if layer.unmapped_decoded_hit {
                self.skip(loc, "decoded finding crosses segment boundary")?;
            }
        }
        if analysis.truncated {
            self.skip(loc, "encoded content limits")?;
        }
        Ok(())
    }

    fn emit_hits(
        &mut self,
        loc: &Location<'_>,
        bytes: &[u8],
        hits: &[AnalyzedHit],
        segments: Option<&[decode::Segment]>,
    ) -> Result<()> {
        for hit in hits {
            let segment = hit.segment.and_then(|index| segments?.get(index));
            let raw = bytes.get(hit.secret_start_offset..hit.secret_end_offset)
                .context("invalid detector offsets")?;
            let (line, column, column_utf16, encoding) = match segment {
                Some(segment) => (
                    segment.line,
                    segment.column,
                    segment.column_utf16,
                    Some(segment.chain.as_str()),
                ),
                None => (hit.line, hit.col, hit.col_utf16, None),
            };
            self.candidates += 1;
            let entry = self.entry.as_deref();
            if let Some((_, baseline)) = &mut self.baseline_writer {
                baseline.add(&hit.rule_id, loc.path, entry, line, column)?;
                continue;
            }
            if let Some(baseline) = &mut self.baseline_filter {
                let ids = std::iter::once(hit.rule_id.as_str()).chain(hit.replaces.iter().map(String::as_str));
                if baseline.contains_any(ids, loc.path, entry, line, column)? {
                    self.baselined += 1;
                    continue;
                }
            }
            let digest = self.key.as_ref().filter(|_| !raw.is_empty())
                .map(|key| evidence::fingerprint(key, raw));
            let (status, record) = self.inventory.lookup(digest.as_deref(), self.now, self.max_age);
            let mut radius = None;
            let (status, verification) = match &mut self.verifier {
                Some(_) if status == "verified" => {
                    (status, Some(verify::Verification { status: "active", source: "inventory" }))
                }
                Some(engine) if !raw.is_empty() => {
                    let candidate = verify::Candidate { secret: raw, document: bytes };
                    let live = engine.check(&hit.rule_id, &candidate);
                    if self.blast_radius {
                        radius = engine.radius(&hit.rule_id, &candidate);
                    }
                    (verify::effective_status(status, live),
                     Some(verify::Verification { status: live.as_str(), source: "live" }))
                }
                _ => (status, None),
            };
            if self.verified_only && status != "verified" { continue; }
            let outcome = verification.as_ref().map(|found| (found.status, found.source)).or(match status {
                "verified" => Some(("active", "inventory")),
                "inactive" | "revoked" => Some(("inactive", "inventory")),
                _ => None,
            });
            let metadata = FindingMetadata {
                encoding: encoding.map(str::to_owned),
                archive_entry: self.entry.clone(),
                field: self.field.map(str::to_owned),
                verification,
            };
            if let Some(collector) = &mut self.report {
                collector.add(raw, &report::Occurrence {
                    rule_id: &hit.rule_id,
                    description: &hit.rule_description,
                    path: loc.path,
                    scope: self.scope,
                    entry: self.entry.as_deref(),
                    line,
                    revision: loc.revision,
                    blob: loc.blob,
                    encoding,
                    verification: outcome,
                    field: self.field,
                    radius: radius.as_ref(),
                });
                self.emitted += 1;
            } else if let Some(sarif) = &mut self.sarif {
                let was_truncated = sarif.is_truncated();
                let accepted = sarif.add(
                    &hit.rule_id,
                    &hit.rule_description,
                    sarif::FindingLocation {
                        path: loc.path,
                        line,
                        column: column_utf16,
                        commit: loc.revision,
                    },
                    &metadata,
                )?;
                if !accepted && !was_truncated { self.incomplete += 1; }
                self.emitted += u64::from(accepted);
            } else {
                let report = serde_json::to_value(FindingReport {
                    location: loc,
                    line,
                    column,
                    detector: &hit.rule_id,
                    classification: &hit.rule_description,
                    status,
                    fingerprint: digest.as_deref(),
                    inventory: record,
                    metadata: &metadata,
                })?;
                serde_json::to_writer(&mut self.out, &report)?;
                writeln!(self.out)?;
                self.emitted += 1;
            }
        }
        Ok(())
    }

    /// Records inputs left unopened on purpose. Unlike `skip`, this does not make the scan incomplete.
    fn note_not_read(&mut self, what: &'static str, count: u64) {
        if count > 0 {
            *self.not_read.entry(what).or_default() += count;
        }
    }

    fn skip(&mut self, loc: &Location<'_>, reason: &'static str) -> Result<()> {
        self.skip_detail(loc, reason, reason)
    }

    /// `detail` may name scanned content, so it goes only to stderr; counts use `reason`.
    /// The text report names up to three inputs in its header instead, so its stderr stays quiet.
    fn skip_detail(&mut self, loc: &Location<'_>, reason: &'static str, detail: &str) -> Result<()> {
        self.incomplete += 1;
        self.skipped.entry(reason).or_default().record(|| example(loc));
        if self.report.is_none() {
            writeln!(io::stderr().lock(), "{}", json!({"skipped": loc, "reason": detail}))?;
        }
        Ok(())
    }
}

/// How a skipped input is named in the text header: its path, and its commit when it has one.
fn example(loc: &Location<'_>) -> String {
    match loc.revision {
        Some(revision) => format!("{}  ({})", loc.path, revision.chars().take(7).collect::<String>()),
        None => loc.path.to_owned(),
    }
}

const MAX_RULES_FILE_BYTES: u64 = 8 * 1024 * 1024;

fn read_rules_file(path: &Path) -> Result<String> {
    read_text_file(path, "--rules", "custom rules file", MAX_RULES_FILE_BYTES)
}

fn read_allowlist_file(path: &Path) -> Result<String> {
    read_text_file(path, "--allowlist", "allowlist file", MAX_RULES_FILE_BYTES)
}

fn read_text_file(path: &Path, flag: &str, label: &str, max: u64) -> Result<String> {
    let metadata = std::fs::metadata(path).with_context(|| format!("checking {label} {path:?}"))?;
    ensure!(metadata.is_file(), "{flag} must refer to a regular file");
    let mut reader = std::fs::File::open(path)
        .with_context(|| format!("opening {label} {path:?}"))?
        .take(max + 1);
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).with_context(|| format!("reading {label} {path:?}"))?;
    ensure!(bytes.len() as u64 <= max, "{label} exceeds {} MiB", max >> 20);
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
    ensure!(matches!(cli.format, OutputFormat::Auto | OutputFormat::Text), "basset audit supports text output only");
    ensure!(cli.output.is_none(), "--output is not accepted by basset audit");
    ensure!(
        !cli.verify && cli.inventory.is_none() && !cli.only_verified && cli.results == Filter::All
            && !cli.blast_radius && cli.baseline.is_none() && cli.write_baseline.is_none(),
        "verification, inventory, and baseline options are not accepted by basset audit"
    );
    Ok(())
}

/// Fill options the command line left unset from `--config`. Returns its inline allowlist entries.
fn apply_config(cli: &mut Cli, matches: &clap::ArgMatches) -> Result<Option<String>> {
    let Some(path) = cli.config.clone() else { return Ok(None) };
    ensure!(
        !matches!(cli.command, Source::Fingerprint | Source::Rules { .. } | Source::View { .. } | Source::Serve { .. } | Source::InstallHook { .. }),
        "--config requires a scan command"
    );
    let config = config::Config::load(&path)?;
    let given = |id: &str| matches.value_source(id) == Some(ValueSource::CommandLine);
    if !given("allowlist") { cli.allowlist = cli.allowlist.take().or(config.allowlist.clone()); }
    if !given("baseline") && !given("write_baseline") { cli.baseline = cli.baseline.take().or(config.baseline.clone()); }
    if !given("rules") { cli.rules = cli.rules.take().or(config.rules.clone()); }
    if !given("confidence") { cli.confidence = config.confidence.unwrap_or(cli.confidence); }
    if !given("max_bytes") { cli.max_bytes = config.max_bytes.unwrap_or(cli.max_bytes); }
    if !given("inline_ignore") { cli.inline_ignore = config.inline_ignore.unwrap_or(cli.inline_ignore); }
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
        !cli.prune_baseline || !matches!(
            cli.command,
            Source::Stdin { .. } | Source::Records | Source::GitRange { .. } | Source::Staged { .. }
                | Source::Slack { .. } | Source::Jira { .. } | Source::Confluence { .. }
        ),
        "--prune-baseline needs a scan of the whole source; it is not available for stdin, records, git-range, staged, slack, jira or confluence"
    );
    ensure!(
        cli.scan_timeout.is_none() || (!cli.verify && matches!(
            cli.command,
            Source::Fs { .. } | Source::Audit { .. } | Source::Staged { .. } | Source::Git { .. }
                | Source::GitRange { .. } | Source::GitUrl { .. } | Source::Image { .. }
        )),
        "--scan-timeout is available for fs, audit, staged, git, git-range, git-url and image, and not with --verify"
    );
    check_audit_options(&cli)?;
    if matches!(cli.command, Source::View { .. } | Source::Serve { .. } | Source::InstallHook { .. }) {
        const SCAN_OPTIONS: [&str; 19] = [
            "allowlist", "scan_timeout", "config", "inline_ignore", "write_baseline", "baseline", "inventory", "max_age_seconds", "results",
            "only_verified", "verify", "blast_radius", "max_bytes", "max_decode_depth", "max_archive_depth",
            "rules", "confidence", "format", "output",
        ];
        let name = match cli.command {
            Source::View { .. } => "view",
            Source::Serve { .. } => "serve",
            _ => "install-hook",
        };
        ensure!(
            !SCAN_OPTIONS.iter().any(|id| matches.value_source(id) == Some(ValueSource::CommandLine)),
            "scan-only options cannot be used with basset {name}"
        );
        match &cli.command {
            Source::View { file } => view::run(file)?,
            Source::Serve { file, port } => serve::run(file, *port)?,
            Source::InstallHook { repo } => println!("installed the pre-commit hook at {}", hook::install(repo)?.display()),
            _ => unreachable!("only these commands reach here"),
        }
        return Ok(0);
    }
    check_format(&cli, &matches)?;
    let sarif_output = cli.format == OutputFormat::Sarif;
    let text_output = match cli.format {
        OutputFormat::Text => true,
        // Records is a machine stream, so it keeps JSONL even on a terminal.
        OutputFormat::Auto => matches!(cli.command, Source::Audit { .. })
            || (!matches!(cli.command, Source::Records) && io::stdout().is_terminal()),
        OutputFormat::Jsonl | OutputFormat::Sarif | OutputFormat::Html => false,
    };
    // Text and HTML both group findings by credential, so both keep the collector.
    let grouped_output = text_output || cli.format == OutputFormat::Html;
    if (cli.write_baseline.is_some() || cli.baseline.is_some())
        && matches!(cli.command, Source::Fingerprint | Source::Rules { .. })
    {
        return preflight_failure(anyhow::anyhow!("baseline options require a scan source"), sarif_output);
    }
    if cli.allowlist.is_some() && matches!(cli.command, Source::Fingerprint | Source::Rules { .. }) {
        return preflight_failure(anyhow::anyhow!("--allowlist requires a scan command"), sarif_output);
    }
    if cli.inline_ignore && matches!(cli.command, Source::Fingerprint | Source::Rules { .. } | Source::GitRange { .. }) {
        return preflight_failure(anyhow::anyhow!("--inline-ignore needs a scan command other than git-range"), sarif_output);
    }
    if cli.rules.is_some() && matches!(cli.command, Source::Fingerprint) {
        return preflight_failure(anyhow::anyhow!("--rules requires a scan or rules command"), sarif_output);
    }
    if matches!(cli.command, Source::Fingerprint) {
        let key = evidence::key()?.context("set BASSET_HMAC_KEY to fingerprint a value")?;
        let bytes = inputs::bounded(io::stdin().lock(), cli.max_bytes)?
            .context("input exceeds --max-bytes")?;
        ensure!(!bytes.is_empty(), "empty fingerprint input");
        println!("{}", evidence::fingerprint(&key, &bytes));
        return Ok(0);
    }
    let baseline_filter = match cli.baseline.as_deref().map(baseline::Filter::load).transpose() {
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
    let user_allowlist = match cli.allowlist.as_deref().map(read_allowlist_file).transpose() {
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
    let key = match evidence::key() { Ok(key) => key, Err(error) => return preflight_failure(error, sarif_output) };
    if verified_only && cli.inventory.is_none() && !cli.verify {
        return preflight_failure(anyhow::anyhow!("verified filtering requires --inventory or --verify"), sarif_output);
    }
    if cli.inventory.is_some() && key.is_none() {
        return preflight_failure(anyhow::anyhow!("--inventory requires BASSET_HMAC_KEY"), sarif_output);
    }
    let inventory = match cli.inventory.as_deref().map(evidence::Inventory::load).transpose() {
        Ok(inventory) => inventory.unwrap_or_default(),
        Err(error) => return preflight_failure(error, sarif_output),
    };
    let now = match evidence::now() { Ok(now) => now, Err(error) => return preflight_failure(error, sarif_output) };
    let safelist_rule_ids: HashSet<String> = engine
        .rules()
        .iter()
        .filter(|rule| rule.confidence != Confidence::High)
        .map(|rule| rule.id.clone())
        .collect();
    let mut audit = Audit {
        engine, key, inventory, verified_only, safelist_rule_ids, verifier: cli.verify.then(|| verify::Engine::new(cli.blast_radius)),
        blast_radius: cli.blast_radius, now, max_age: cli.max_age_seconds,
        limit: cli.max_bytes, max_decode_depth: cli.max_decode_depth,
        max_archive_depth: cli.max_archive_depth, decode_bytes_left: decode::MAX_DECODED_BYTES, entry: None, field: None, out: BufWriter::new(io::stdout().lock()),
        sarif: sarif_output.then(sarif::Writer::default),
        report: grouped_output.then(report::Collector::new),
        baseline_writer: baseline_path.map(|path| (path, baseline::Writer::default())),
        baseline_filter, baselined: 0, documents: 0, candidates: 0, emitted: 0, incomplete: 0, skipped: BTreeMap::new(), not_read: BTreeMap::new(), scope_details: Vec::new(), scope: None, disk_incomplete: false, staged_incomplete: false, history_incomplete: false,
    };
    let source_scope = match &cli.command {
        Source::Audit { .. } => Some("Git-aware working tree".to_owned()),
        Source::Slack { .. } => Some("Slack messages matching query scanned; files and attachments not read".to_owned()),
        Source::Jira { .. } => Some("Jira issues matching JQL scanned; edit history and attachments not read".to_owned()),
        Source::Confluence { .. } => Some("Confluence content matching CQL scanned; version history and attachments not read".to_owned()),
        _ => None,
    };
    let git_history = matches!(cli.command, Source::Git { .. } | Source::GitUrl { .. } | Source::GitRange { .. });
    let query_limited = matches!(cli.command, Source::Slack { .. } | Source::Jira { .. } | Source::Confluence { .. });
    let show_partial_summary = source_scope.is_some() || matches!(cli.command, Source::Image { .. } | Source::S3 { .. });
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
        Source::Stdin { name } => inputs::stream(io::stdin().lock(),
            Location { source: "stdin", path: &name, revision: None, blob: None }, &mut audit),
        Source::Records => inputs::records(io::stdin().lock(), &mut audit),
        Source::Git { repo } => git::scan(&repo, false, &mut audit),
        Source::GitUrl { url, clone_timeout, max_clone_bytes } => git_url::scan(&url, clone_timeout, max_clone_bytes, &mut audit),
        Source::GitRange { repo, base, head } => git::scan_range(&repo, &base, &head, &mut audit),
        Source::Image { name, engine, max_image_bytes } => image::scan(&name, engine, max_image_bytes, &mut audit),
        Source::S3 { uri, region, max_objects } => s3::scan(&mut audit, &uri, region.as_deref(), max_objects),
        Source::Slack { query, max_items } => {
            let query = query.as_deref().filter(|q| !q.trim().is_empty()).context("basset slack requires --query")?;
            let token = std::env::var("BASSET_SLACK_TOKEN").ok().filter(|v| !v.is_empty()).context("set BASSET_SLACK_TOKEN")?;
            slack::scan(&mut audit, query, &token, max_items)
        },
        Source::Jira { base_url, jql, max_items } => {
            let jql = jql.as_deref().filter(|q| !q.trim().is_empty()).context("basset jira requires --jql")?;
            let email = std::env::var("BASSET_ATLASSIAN_EMAIL").ok().filter(|v| !v.is_empty()).context("set BASSET_ATLASSIAN_EMAIL")?;
            let token = std::env::var("BASSET_ATLASSIAN_TOKEN").ok().filter(|v| !v.is_empty()).context("set BASSET_ATLASSIAN_TOKEN")?;
            jira::scan(&mut audit, &base_url, jql, &email, &token, max_items)
        },
        Source::Confluence { base_url, cql, max_items } => {
            let cql = cql.as_deref().filter(|q| !q.trim().is_empty()).context("basset confluence requires --cql")?;
            let email = std::env::var("BASSET_ATLASSIAN_EMAIL").ok().filter(|v| !v.is_empty()).context("set BASSET_ATLASSIAN_EMAIL")?;
            let token = std::env::var("BASSET_ATLASSIAN_TOKEN").ok().filter(|v| !v.is_empty()).context("set BASSET_ATLASSIAN_TOKEN")?;
            confluence::scan(&mut audit, &base_url, cql, &email, &token, max_items)
        },
        Source::Staged { repo } => git::scan(&repo, true, &mut audit),
        _ => unreachable!("handled before scanning"),
    };
    if result.is_err() {
        audit.incomplete += 1;
        audit.skipped.entry("scan stopped early").or_default().count += 1;
    }
    if let Some(collector) = audit.report.as_mut().filter(|_| git_history) {
        collector.leave_presence_unknown();
    }
    if let Some(sarif) = audit.sarif.take() {
        sarif.write(&mut audit.out, audit.incomplete == 0)?;
    }
    if let Some(collector) = audit.report.take() {
        if collector.truncated() {
            audit.incomplete += 1;
            audit.skipped.entry("report truncated").or_default().count += 1;
        }
        let scope = report::Scope {
            not_read: std::mem::take(&mut audit.not_read),
            rules_run: count,
            catalog_rules,
            custom_rules: cli.rules.is_some(),
            allowlisted: audit.engine.allowlisted(),
            inline_ignored: audit.engine.inline_ignored(),
            confidence: match cli.confidence {
                ConfidenceLevel::Low => None,
                ConfidenceLevel::Medium => Some("medium"),
                ConfidenceLevel::High => Some("high"),
            },
            verification_requested: cli.verify || cli.inventory.is_some(),
            source_scope: source_scope.clone(),
            scope_details: std::mem::take(&mut audit.scope_details),
        };
        if audit.baseline_writer.is_some() {
            // A baseline run lists nothing, so say what it recorded instead of "No credentials found."
            let complete = result.is_ok() && audit.incomplete == 0;
            let written = match audit.baseline_writer.take() {
                Some((path, baseline)) if complete => {
                    baseline.write(&path)?;
                    Some((path.to_string_lossy().into_owned(), audit.candidates))
                }
                // Left in place: the incomplete-scan check below refuses it with exit 2.
                other => {
                    audit.baseline_writer = other;
                    None
                }
            };
            let written = written.as_ref().map(|(path, count)| (path.as_str(), *count));
            let header = report::baseline_header(audit.documents, &audit.skipped, &scope, written);
            writeln!(audit.out, "{header}")?;
        } else {
            let header =
                report::header(audit.documents, &audit.skipped, &scope, audit.baselined, &collector);
            match cli.output.as_deref() {
                Some(path) => report::html::write(path, &report::html::document(&header, &collector.ordered(), cli.blast_radius))?,
                None => {
                    let entries: Vec<String> = collector.ordered().into_iter().enumerate()
                        .map(|(index, entry)| report::render_entry(index + 1, entry))
                        .collect();
                    writeln!(audit.out, "{header}")?;
                    if !entries.is_empty() {
                        writeln!(audit.out, "\n{}", entries.join("\n\n"))?;
                    }
                }
            }
        }
    }
    audit.out.flush()?;
    if result.is_ok() && let Some((path, baseline)) = audit.baseline_writer.take() {
        ensure!(audit.incomplete == 0, "cannot write a baseline from an incomplete scan");
        baseline.write(&path)?;
    }
    // Only a complete scan knows which entries are stale; an incomplete one exits 2 below and leaves the file alone.
    let pruned = match audit.baseline_filter.take() {
        Some(filter) if cli.prune_baseline && result.is_ok() && audit.incomplete == 0 => {
            let path = cli.baseline.as_deref().expect("--prune-baseline requires --baseline");
            Some(filter.prune(path)?)
        }
        _ => None,
    };
    if let Some(removed) = pruned.filter(|_| grouped_output) {
        eprintln!("basset: removed {removed} stale baseline entries");
    }
    if show_partial_summary && !grouped_output {
        if let Err(error) = result { eprintln!("basset: {error:#}"); }
    } else {
        result?;
    }
    if !grouped_output {
        let mut summary = json!({"documents":audit.documents, "candidates":audit.candidates,
            "baselined":audit.baselined,"reported":audit.emitted,"incomplete":audit.incomplete});
        if cli.allowlist.is_some() || config_allowlist.is_some() { summary["allowlisted"] = json!(audit.engine.allowlisted()); }
        if let Some(removed) = pruned { summary["pruned"] = json!(removed); }
        if cli.inline_ignore { summary["inline_ignored"] = json!(audit.engine.inline_ignored()); }
        eprintln!("{summary}");
    }
    if query_limited {
        eprintln!("{}", json!({"scope":"query-limited","documents":audit.documents,"incomplete":audit.incomplete}));
    }
    Ok(if audit.incomplete > 0 { 2 } else if audit.emitted > 0 { 1 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::{Audit, FindingMetadata, FindingReport, Location, overlaps_added_lines};
    use std::sync::Arc;

    pub(super) fn test_audit(limit: u64) -> Audit<Vec<u8>> {
        use crate::detect::{Confidence, Detector};
        use std::collections::{BTreeMap, HashSet};

        let (engine, _) = Detector::from_bundled(None, Confidence::Medium).unwrap();
        Audit {
            engine: Arc::new(engine), key: None, inventory: Default::default(), verified_only: false,
            safelist_rule_ids: HashSet::new(), verifier: None, blast_radius: false,
            now: 0, max_age: 0, limit, max_decode_depth: 5, max_archive_depth: 0,
            decode_bytes_left: 0, entry: None, field: None, out: Vec::new(), sarif: None,
            report: None, baseline_writer: None, baseline_filter: None, baselined: 0,
            documents: 0, candidates: 0, emitted: 0, incomplete: 0,
            skipped: BTreeMap::new(), not_read: BTreeMap::new(), scope_details: Vec::new(), scope: None,
            disk_incomplete: false, staged_incomplete: false, history_incomplete: false,
        }
    }

    #[test]
    fn range_filter_uses_secret_capture_start_line() {
        let bytes = b"match-prefix\nsecret\n";
        let secret_start = bytes.iter().position(|&byte| byte == b's').unwrap();
        assert!(overlaps_added_lines(bytes, secret_start, b"secret", &[2..=2]));
        assert!(!overlaps_added_lines(bytes, secret_start, b"secret", &[1..=1]));
    }

    #[test]
    fn s3_reports_incomplete_coverage() {
        use crate::s3::{Credentials, scan_with};
        use crate::verify::{Http, testing::{Reply, Server}};
        use std::time::Duration;

        let listing = "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>app/a</Key><Size>1</Size></Contents><Contents><Key>app/b</Key><Size>1</Size></Contents><Contents><Key>app/c</Key><Size>1</Size></Contents></ListBucketResult>";
        let token = ["ghp_", "0123456789abcdefghijklmnopqrstuvwxyz"].concat();
        let server = Server::start(vec![
            Reply::new(200, listing),
            Reply::new(200, &token),
            Reply::new(200, "clean"),
        ]);
        let http = Http::with_limits(Duration::from_secs(3), 1000.0, 1000.0);
        let access_key = ["AKIA", "EXAMPLEKEYID0000"].concat();
        let creds = Credentials {
            access_key: &access_key,
            secret_key: "secret-is-signing-only",
            session_token: None,
        };
        let mut audit = test_audit(1024);
        scan_with(&mut audit, &http, &server.base, "bucket", "app/", "us-east-1", &creds, 2).unwrap();
        assert_eq!(audit.documents, 2);
        assert_eq!(audit.incomplete, 1);
        assert_eq!(audit.skipped.get("--max-objects reached").unwrap().count, 1);
        assert!(audit.not_read.is_empty());
        let requests = server.requests();
        assert_eq!(requests.len(), 3, "third object must not be fetched");
        assert_eq!(requests[1].request_line, "GET /app/a HTTP/1.1");
        assert_eq!(requests[2].request_line, "GET /app/b HTTP/1.1");
        assert!(String::from_utf8(audit.out).unwrap().contains("s3://bucket/app/a"));
    }

    #[test]
    fn jsonl_report_omits_absent_metadata_and_emits_present_metadata() {
        let location = Location { source: "stdin", path: "input", revision: None, blob: None };
        let absent = FindingMetadata::default();
        let value = serde_json::to_value(FindingReport {
            location: &location, line: 1, column: 1, detector: "rule", classification: "Rule",
            status: "unknown", fingerprint: None, inventory: None, metadata: &absent,
        }).expect("serialize report");
        assert!(value.get("encoding").is_none());
        assert!(value.get("archive_entry").is_none());
        for field in ["location", "line", "column", "detector", "classification", "status", "fingerprint", "inventory"] {
            assert!(value.get(field).is_some());
        }
        assert_eq!(value.as_object().map(|object| object.len()), Some(8));

        let present = FindingMetadata {
            encoding: Some("base64".to_owned()),
            archive_entry: Some("archive.zip:entry.txt".to_owned()),
            ..Default::default()
        };
        let value = serde_json::to_value(FindingReport {
            location: &location, line: 1, column: 1, detector: "rule", classification: "Rule",
            status: "unknown", fingerprint: None, inventory: None, metadata: &present,
        }).expect("serialize report");
        assert_eq!(value["encoding"], "base64");
        assert_eq!(value["archive_entry"], "archive.zip:entry.txt");
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(error) => { eprintln!("basset: {error:#}"); ExitCode::from(2) }
    }
}
