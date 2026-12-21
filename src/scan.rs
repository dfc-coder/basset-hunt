use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::Arc;

use crate::detect::Detector;
use crate::{archive, baseline, deadline, decode, evidence, report, safelist, sarif, verify};
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::json;

#[derive(Serialize)]
pub(crate) struct Location<'a> {
    pub(crate) source: &'a str,
    pub(crate) path: &'a str,
    pub(crate) revision: Option<&'a str>,
    pub(crate) blob: Option<&'a str>,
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
    /// The inventory fingerprint, only when the trusted inventory matched. JSON Lines already
    /// prints it as `fingerprint`; SARIF takes it from here.
    #[serde(skip)]
    pub(crate) identity: Option<String>,
    /// JSON Lines counts the column in bytes, SARIF in UTF-16 units; SARIF keeps this one in
    /// `properties.position` so both formats name a finding alike.
    #[serde(skip)]
    pub(crate) byte_column: usize,
}

#[derive(Serialize)]
pub(crate) struct FindingReport<'a> {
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
pub(crate) struct AnalyzedHit {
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
        let raw = bytes
            .get(hit.secret_start_offset..hit.secret_end_offset)
            .context("invalid detector offsets")?;
        let segment = segments.and_then(|segments| {
            segments.iter().position(|segment| {
                hit.secret_start_offset >= segment.decoded_range.start
                    && hit.secret_end_offset <= segment.decoded_range.end
            })
        });
        if segments.is_some() && segment.is_none() {
            unmapped_decoded_hit = true;
            continue;
        }
        if let Some(added) = added {
            let included = if let Some(segment) = segment.and_then(|index| segments?.get(index)) {
                added
                    .iter()
                    .any(|range| *range.start() <= segment.line && *range.end() >= segment.line)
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
            engine,
            path,
            &document.bytes,
            added,
            Some(&document.segments),
            safelist_rule_ids,
        )?;
        let document = (!hits.is_empty()).then_some(document);
        layers.push(LayerAnalysis {
            document,
            hits,
            unmapped_decoded_hit,
        });
    }
    Ok(Analysis {
        hits,
        layers,
        truncated,
    })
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

impl WorkerContext {
    pub(crate) fn from_config(config: &ScanConfig) -> Self {
        Self {
            engine: Arc::clone(&config.engine),
            safelist_rule_ids: config.safelist_rule_ids.clone(),
            max_bytes: config.limit,
            max_decode_depth: config.max_decode_depth,
            max_archive_depth: config.max_archive_depth,
        }
    }
}

pub(crate) struct ScanConfig {
    pub(crate) engine: Arc<Detector>,
    pub(crate) key: Option<evidence::Key>,
    pub(crate) inventory: evidence::Inventory,
    pub(crate) verified_only: bool,
    /// Rules below `high` whose candidates the placeholder safe-list may discard.
    pub(crate) safelist_rule_ids: HashSet<String>,
    pub(crate) blast_radius: bool,
    pub(crate) now: u64,
    pub(crate) max_age: u64,
    pub(crate) limit: u64,
    pub(crate) max_decode_depth: u32,
    pub(crate) max_archive_depth: u32,
}

pub(crate) struct ScanState<W> {
    pub(crate) verifier: Option<verify::Engine>,
    pub(crate) decode_bytes_left: usize,
    pub(crate) entry: Option<String>,
    pub(crate) field: Option<&'static str>,
    pub(crate) out: W,
    pub(crate) sarif: Option<sarif::Writer>,
    pub(crate) report: Option<report::Collector>,
    pub(crate) baseline_writer: Option<(PathBuf, baseline::Writer)>,
    pub(crate) baseline_filter: Option<baseline::Filter>,
    pub(crate) baselined: u64,
    pub(crate) documents: u64,
    pub(crate) candidates: u64,
    pub(crate) emitted: u64,
    pub(crate) incomplete: u64,
    /// Skipped inputs and aborts, counted by fixed reason so untrusted names never become keys.
    pub(crate) skipped: BTreeMap<&'static str, report::Skip>,
    /// Inputs deliberately not opened (symbolic links, `.git` items), by singular noun.
    pub(crate) not_read: BTreeMap<&'static str, u64>,
    pub(crate) scope_details: Vec<String>,
    pub(crate) scope: Option<&'static str>,
    pub(crate) disk_incomplete: bool,
    pub(crate) staged_incomplete: bool,
    pub(crate) history_incomplete: bool,
}

pub(crate) struct Audit<W> {
    pub(crate) config: ScanConfig,
    pub(crate) state: ScanState<W>,
}

fn overlaps_added_lines(
    bytes: &[u8],
    secret_start_offset: usize,
    secret: &[u8],
    added: &[RangeInclusive<usize>],
) -> bool {
    let first_line = 1 + bytes[..secret_start_offset]
        .iter()
        .filter(|&&byte| byte == b'\n')
        .count();
    let covered_lines = secret.iter().filter(|&&byte| byte == b'\n').count();
    let trailing_newline = usize::from(secret.last() == Some(&b'\n'));
    let last_line = first_line + covered_lines.saturating_sub(trailing_newline);
    added
        .iter()
        .any(|range| *range.start() <= last_line && *range.end() >= first_line)
}

impl<W: Write> Audit<W> {
    pub(crate) fn incomplete(&self) -> u64 {
        self.state.incomplete
    }

    pub(crate) fn emitted(&self) -> u64 {
        self.state.emitted
    }

    pub(crate) fn documents(&self) -> u64 {
        self.state.documents
    }

    pub(crate) fn has_whole_blob_safety(&self, whole_blobs: bool) -> bool {
        whole_blobs && self.state.incomplete == 0 && self.state.baselined == 0
    }

    pub(crate) fn mark_incomplete(&mut self, reason: &'static str) {
        self.state.incomplete += 1;
        self.state.skipped.entry(reason).or_default().count += 1;
    }

    pub(crate) fn with_field<T>(
        &mut self,
        field: &'static str,
        f: impl FnOnce(&mut Self) -> T,
    ) -> T {
        self.state.field = Some(field);
        let result = f(self);
        self.state.field = None;
        result
    }

    pub(crate) fn set_sarif_root(&mut self, path: &str) {
        if let Some(sarif) = &mut self.state.sarif {
            sarif.set_source_root(path);
        }
    }

    pub(crate) fn document(&mut self, loc: Location<'_>, bytes: &[u8]) -> Result<()> {
        self.document_with_budget(loc, bytes, &mut archive::Budget::new())
    }

    pub(crate) fn document_with_budget(
        &mut self,
        loc: Location<'_>,
        bytes: &[u8],
        budget: &mut archive::Budget,
    ) -> Result<()> {
        deadline::check()?;
        self.state.documents += 1;
        self.state.decode_bytes_left = decode::MAX_DECODED_BYTES;
        if self.config.max_archive_depth > 0 && archive::detect(bytes).is_some() {
            return self.scan_archive(&loc, bytes, "", 0, budget);
        }
        self.scan_content(&loc, bytes, None)
    }

    pub(crate) fn document_added_lines(
        &mut self,
        loc: Location<'_>,
        bytes: &[u8],
        added: &[RangeInclusive<usize>],
    ) -> Result<()> {
        deadline::check()?;
        self.state.documents += 1;
        self.state.decode_bytes_left = decode::MAX_DECODED_BYTES;
        self.scan_content(&loc, bytes, Some(added))
    }

    pub(crate) fn scan_archive(
        &mut self,
        loc: &Location<'_>,
        bytes: &[u8],
        prefix: &str,
        depth: u32,
        budget: &mut archive::Budget,
    ) -> Result<()> {
        let Some(kind) = archive::detect(bytes).filter(|_| depth < self.config.max_archive_depth)
        else {
            return Ok(());
        };
        let limit = self.config.limit;
        let stop = archive::for_each(kind, bytes, budget, &mut |name, data, budget| {
            let entry = match (name, prefix) {
                (Some(name), "") => name.to_owned(),
                (Some(name), prefix) => format!("{prefix}!{name}"),
                (None, "") => "(gzip)".to_owned(),
                (None, prefix) => prefix.to_owned(),
            };
            if archive::detect(&data).is_some() {
                if depth + 1 < self.config.max_archive_depth {
                    let nested = if name.is_none() && prefix.is_empty() {
                        ""
                    } else {
                        &entry
                    };
                    return self.scan_archive(loc, &data, nested, depth + 1, budget);
                }
                // Not opened, so a secret inside it would go unseen: never report that as clean.
                self.skip_detail(
                    loc,
                    "archive nesting limit",
                    &format!("archive nesting limit at {entry}"),
                )?;
            }
            if data.len() as u64 > limit {
                return self.skip_detail(
                    loc,
                    "archive entry exceeds --max-bytes",
                    &format!("archive entry {entry} exceeds --max-bytes"),
                );
            }
            self.state.documents += 1;
            self.state.entry = Some(entry);
            let result = self.scan_content(loc, &data, None);
            self.state.entry = None;
            result
        })?;
        if let Some(reason) = stop {
            self.skip_detail(
                loc,
                reason,
                &format!(
                    "{reason} in {}",
                    if prefix.is_empty() { loc.path } else { prefix }
                ),
            )?;
        }
        Ok(())
    }

    pub(crate) fn worker_context(&self) -> WorkerContext {
        WorkerContext::from_config(&self.config)
    }

    pub(crate) fn emit_worker_analysis(
        &mut self,
        loc: &Location<'_>,
        bytes: Option<&[u8]>,
        analysis: Analysis,
    ) -> Result<()> {
        self.state.documents += 1;
        self.emit_analysis(loc, bytes.unwrap_or_default(), analysis)
    }

    pub(crate) fn scan_content(
        &mut self,
        loc: &Location<'_>,
        bytes: &[u8],
        added: Option<&[RangeInclusive<usize>]>,
    ) -> Result<()> {
        let analysis = analyze_document(
            &self.config.engine,
            loc.path,
            bytes,
            added,
            self.config.max_decode_depth,
            &mut self.state.decode_bytes_left,
            &self.config.safelist_rule_ids,
        )?;
        self.emit_analysis(loc, bytes, analysis)
    }

    pub(crate) fn emit_analysis(
        &mut self,
        loc: &Location<'_>,
        bytes: &[u8],
        analysis: Analysis,
    ) -> Result<()> {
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

    pub(crate) fn emit_hits(
        &mut self,
        loc: &Location<'_>,
        bytes: &[u8],
        hits: &[AnalyzedHit],
        segments: Option<&[decode::Segment]>,
    ) -> Result<()> {
        for hit in hits {
            let segment = hit.segment.and_then(|index| segments?.get(index));
            let raw = bytes
                .get(hit.secret_start_offset..hit.secret_end_offset)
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
            self.state.candidates += 1;
            let entry = self.state.entry.as_deref();
            if let Some((_, baseline)) = &mut self.state.baseline_writer {
                baseline.add(&hit.rule_id, loc.path, entry, line, column)?;
                continue;
            }
            if let Some(baseline) = &mut self.state.baseline_filter {
                let ids = std::iter::once(hit.rule_id.as_str())
                    .chain(hit.replaces.iter().map(String::as_str));
                if baseline.contains_any(ids, loc.path, entry, line, column)? {
                    self.state.baselined += 1;
                    continue;
                }
            }
            let digest = self
                .config
                .key
                .as_ref()
                .filter(|_| !raw.is_empty())
                .map(|key| evidence::fingerprint(key, raw));
            let (status, record) = self.config.inventory.lookup(
                digest.as_deref(),
                self.config.now,
                self.config.max_age,
            );
            let mut radius = None;
            let (status, verification) = match &mut self.state.verifier {
                Some(_) if status == "verified" => (
                    status,
                    Some(verify::Verification {
                        status: "active",
                        source: "inventory",
                    }),
                ),
                Some(engine) if !raw.is_empty() => {
                    let candidate = verify::Candidate {
                        secret: raw,
                        document: bytes,
                    };
                    let live = engine.check(&hit.rule_id, &candidate);
                    if self.config.blast_radius {
                        radius = engine.radius(&hit.rule_id, &candidate);
                    }
                    (
                        verify::effective_status(status, live),
                        Some(verify::Verification {
                            status: live.as_str(),
                            source: "live",
                        }),
                    )
                }
                _ => (status, None),
            };
            if self.config.verified_only && status != "verified" {
                continue;
            }
            let outcome = verification
                .as_ref()
                .map(|found| (found.status, found.source))
                .or(match status {
                    "verified" => Some(("active", "inventory")),
                    "inactive" | "revoked" => Some(("inactive", "inventory")),
                    _ => None,
                });
            let metadata = FindingMetadata {
                encoding: encoding.map(str::to_owned),
                archive_entry: self.state.entry.clone(),
                field: self.state.field.map(str::to_owned),
                verification,
                identity: record.and(digest.clone()),
                byte_column: column,
            };
            if let Some(collector) = &mut self.state.report {
                collector.add(
                    raw,
                    &report::Occurrence {
                        rule_id: &hit.rule_id,
                        description: &hit.rule_description,
                        path: loc.path,
                        scope: self.state.scope,
                        entry: self.state.entry.as_deref(),
                        line,
                        revision: loc.revision,
                        blob: loc.blob,
                        encoding,
                        verification: outcome,
                        field: self.state.field,
                        radius: radius.as_ref(),
                    },
                );
                self.state.emitted += 1;
            } else if let Some(sarif) = &mut self.state.sarif {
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
                if !accepted && !was_truncated {
                    self.state.incomplete += 1;
                }
                self.state.emitted += u64::from(accepted);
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
                serde_json::to_writer(&mut self.state.out, &report)?;
                writeln!(self.state.out)?;
                self.state.emitted += 1;
            }
        }
        Ok(())
    }

    /// Records inputs left unopened on purpose. Unlike `skip`, this does not make the scan incomplete.
    pub(crate) fn note_not_read(&mut self, what: &'static str, count: u64) {
        if count > 0 {
            *self.state.not_read.entry(what).or_default() += count;
        }
    }

    pub(crate) fn skip(&mut self, loc: &Location<'_>, reason: &'static str) -> Result<()> {
        self.skip_detail(loc, reason, reason)
    }

    /// `detail` may name scanned content, so it goes only to stderr; counts use `reason`.
    /// The text report names up to three inputs in its header instead, so its stderr stays quiet.
    pub(crate) fn skip_detail(
        &mut self,
        loc: &Location<'_>,
        reason: &'static str,
        detail: &str,
    ) -> Result<()> {
        self.state.incomplete += 1;
        self.state
            .skipped
            .entry(reason)
            .or_default()
            .record(|| example(loc));
        if self.state.report.is_none() {
            writeln!(
                io::stderr().lock(),
                "{}",
                json!({"skipped": loc, "reason": detail})
            )?;
        }
        Ok(())
    }
}

/// How a skipped input is named in the text header: its path, and its commit when it has one.
fn example(loc: &Location<'_>) -> String {
    match loc.revision {
        Some(revision) => format!(
            "{}  ({})",
            loc.path,
            revision.chars().take(7).collect::<String>()
        ),
        None => loc.path.to_owned(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{Audit, FindingMetadata, FindingReport, Location, overlaps_added_lines};

    use std::sync::Arc;

    pub(crate) fn test_audit(limit: u64) -> Audit<Vec<u8>> {
        use crate::detect::{Confidence, Detector};
        use std::collections::{BTreeMap, HashSet};

        let (engine, _) = Detector::from_bundled(None, Confidence::Medium).unwrap();
        Audit {
            config: super::ScanConfig {
                engine: Arc::new(engine),
                key: None,
                inventory: Default::default(),
                verified_only: false,
                safelist_rule_ids: HashSet::new(),
                blast_radius: false,
                now: 0,
                max_age: 0,
                limit,
                max_decode_depth: 5,
                max_archive_depth: 0,
            },
            state: super::ScanState {
                verifier: None,
                decode_bytes_left: 0,
                entry: None,
                field: None,
                out: Vec::new(),
                sarif: None,
                report: None,
                baseline_writer: None,
                baseline_filter: None,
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
        }
    }

    #[test]
    fn range_filter_uses_secret_capture_start_line() {
        let bytes = b"match-prefix\nsecret\n";
        let secret_start = bytes.iter().position(|&byte| byte == b's').unwrap();
        assert!(overlaps_added_lines(
            bytes,
            secret_start,
            b"secret",
            std::slice::from_ref(&(2..=2)),
        ));
        assert!(!overlaps_added_lines(
            bytes,
            secret_start,
            b"secret",
            std::slice::from_ref(&(1..=1)),
        ));
    }

    #[test]
    fn s3_reports_incomplete_coverage() {
        use crate::s3::{Credentials, S3Client, scan_with};
        use crate::verify::{
            Http,
            testing::{Reply, Server},
        };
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
        let client = S3Client::new(&http, &server.base, "us-east-1", &creds);
        let mut audit = test_audit(1024);
        scan_with(&mut audit, &client, "bucket", "app/", 2).unwrap();
        assert_eq!(audit.state.documents, 2);
        assert_eq!(audit.state.incomplete, 1);
        assert_eq!(
            audit
                .state
                .skipped
                .get("--max-objects reached")
                .unwrap()
                .count,
            1
        );
        assert!(audit.state.not_read.is_empty());
        let requests = server.requests();
        assert_eq!(requests.len(), 3, "third object must not be fetched");
        assert_eq!(requests[1].request_line, "GET /app/a HTTP/1.1");
        assert_eq!(requests[2].request_line, "GET /app/b HTTP/1.1");
        assert!(
            String::from_utf8(audit.state.out)
                .unwrap()
                .contains("s3://bucket/app/a")
        );
    }

    #[test]
    fn jsonl_report_omits_absent_metadata_and_emits_present_metadata() {
        let location = Location {
            source: "stdin",
            path: "input",
            revision: None,
            blob: None,
        };
        let absent = FindingMetadata::default();
        let value = serde_json::to_value(FindingReport {
            location: &location,
            line: 1,
            column: 1,
            detector: "rule",
            classification: "Rule",
            status: "unknown",
            fingerprint: None,
            inventory: None,
            metadata: &absent,
        })
        .expect("serialize report");
        assert!(value.get("encoding").is_none());
        assert!(value.get("archive_entry").is_none());
        for field in [
            "location",
            "line",
            "column",
            "detector",
            "classification",
            "status",
            "fingerprint",
            "inventory",
        ] {
            assert!(value.get(field).is_some());
        }
        assert_eq!(value.as_object().map(|object| object.len()), Some(8));

        let present = FindingMetadata {
            encoding: Some("base64".to_owned()),
            archive_entry: Some("archive.zip:entry.txt".to_owned()),
            ..Default::default()
        };
        let value = serde_json::to_value(FindingReport {
            location: &location,
            line: 1,
            column: 1,
            detector: "rule",
            classification: "Rule",
            status: "unknown",
            fingerprint: None,
            inventory: None,
            metadata: &present,
        })
        .expect("serialize report");
        assert_eq!(value["encoding"], "base64");
        assert_eq!(value["archive_entry"], "archive.zip:entry.txt");
    }
}
