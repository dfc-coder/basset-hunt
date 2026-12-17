//! Groups findings by credential for the terminal audit report.
//!
//! The grouping key is a salted SHA-256 of the exact matched bytes. It lives only in this
//! process and is never printed, logged or written; the matched bytes themselves are not kept.

mod host;
pub(crate) mod html;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};

use crate::verify;
use host::HostClass;
use sha2::{Digest, Sha256};

pub(crate) const MAX_ENTRIES: usize = 10_000;
pub(crate) const MAX_LOCATIONS: usize = 5;
pub(crate) const MAX_DISTINCT: usize = 256;
pub(crate) const MAX_TEXT: usize = 512;

/// One match as the scanner reports it. Every string comes from scanned content.
pub(crate) struct Occurrence<'a> {
    pub(crate) rule_id: &'a str,
    pub(crate) description: &'a str,
    pub(crate) path: &'a str,
    pub(crate) scope: Option<&'static str>,
    pub(crate) entry: Option<&'a str>,
    pub(crate) line: usize,
    pub(crate) revision: Option<&'a str>,
    pub(crate) blob: Option<&'a str>,
    /// How the credential was decoded (`base64`), or `None` when it was in plain text.
    pub(crate) encoding: Option<&'a str>,
    /// What verification said about this occurrence: `(outcome, source)`, e.g. `("active", "live")`.
    pub(crate) verification: Option<(&'static str, &'static str)>,
    /// Commit metadata field (`message`, `notes`, ...), or `None` for file content.
    pub(crate) field: Option<&'a str>,
    /// What the credential reaches, when `--blast-radius` mapped it.
    pub(crate) radius: Option<&'a verify::Radius>,
}

#[derive(Debug, Clone)]
pub(crate) struct Location {
    pub(crate) path: String,
    pub(crate) entry: Option<String>,
    pub(crate) line: usize,
    pub(crate) revision: Option<String>,
    pub(crate) encoding: Option<String>,
    pub(crate) field: Option<String>,
}

/// Bounds what is retained for display. Counting uses the full text, so clipped names still differ.
pub(crate) fn clip(text: &str) -> String {
    if text.len() <= MAX_TEXT {
        return text.to_owned();
    }
    // Leave room for the 3-byte ellipsis.
    let end = (0..=MAX_TEXT - 3)
        .rev()
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(0);
    format!("{}…", &text[..end])
}

impl Location {
    fn new(occurrence: &Occurrence<'_>) -> Self {
        Self {
            path: clip(occurrence.path),
            entry: occurrence.entry.map(clip),
            line: occurrence.line,
            revision: occurrence.revision.map(str::to_owned),
            encoding: occurrence.encoding.map(clip),
            field: occurrence.field.map(str::to_owned),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Detector {
    pub(crate) id: String,
    pub(crate) description: String,
}

/// How conclusive a verification outcome is: a live credential first, a failed attempt last.
fn strength(outcome: &str) -> u8 {
    match outcome {
        "active" => 3,
        "inactive" => 2,
        "error" => 1,
        _ => 0,
    }
}

/// Whether a credential still has a file version in the tree of `HEAD`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Presence {
    Present,
    Absent,
    /// Not established within the limits; never reported as absent.
    Unknown,
}

impl Presence {
    fn label(self) -> &'static str {
        match self {
            Presence::Present => "yes",
            Presence::Absent => "no",
            Presence::Unknown => "unknown",
        }
    }
}

/// Counts distinct items through 64-bit hashes, up to `MAX_DISTINCT`.
#[derive(Debug, Default)]
pub(crate) struct Distinct {
    hashes: HashSet<u64>,
    saturated: bool,
}

impl Distinct {
    fn add(&mut self, hash: u64) {
        if self.hashes.len() < MAX_DISTINCT {
            self.hashes.insert(hash);
        } else if !self.hashes.contains(&hash) {
            self.saturated = true;
        }
    }

    pub(crate) fn count(&self) -> usize {
        self.hashes.len()
    }

    /// True when more distinct items exist than `count` shows.
    pub(crate) fn saturated(&self) -> bool {
        self.saturated
    }
}

/// One distinct credential. Insertion order of entries is first occurrence in scan order.
#[derive(Debug)]
pub(crate) struct Entry {
    pub(crate) host: Option<HostClass>,
    pub(crate) detectors: Vec<Detector>,
    /// Set when more than `MAX_LOCATIONS` rules matched the same bytes.
    more_detectors: bool,
    pub(crate) occurrences: u64,
    pub(crate) scopes: BTreeSet<&'static str>,
    pub(crate) files: Distinct,
    pub(crate) commits: Distinct,
    pub(crate) versions: Distinct,
    /// `None` for scans that are not Git history.
    pub(crate) in_head: Option<Presence>,
    /// The strongest verification outcome among the occurrences, with its source.
    verification: Option<(&'static str, &'static str)>,
    /// What the credential reaches, when `--blast-radius` mapped it.
    pub(crate) radius: Option<verify::Radius>,
    pub(crate) first: Location,
    /// Commit dates (`2026-11-27`) of the first and latest copies, when Git could give them.
    first_date: Option<String>,
    latest_date: Option<String>,
    /// The most recent locations in scan order, oldest first.
    pub(crate) recent: VecDeque<Location>,
    /// The newest file location, kept apart so commit metadata cannot push it out of `recent`.
    latest_file: Option<Location>,
}

pub(crate) struct Collector {
    salt: [u64; 2],
    hasher: RandomState,
    index: HashMap<[u8; 32], usize>,
    entries: Vec<Entry>,
    occurrences: u64,
    truncated: bool,
    /// Hash of each tracked file version with the entry that holds it, sorted for lookup.
    by_version: Vec<(u64, usize)>,
}

impl Collector {
    pub(crate) fn new() -> Self {
        let state = RandomState::new();
        Self {
            salt: [state.hash_one(0u8), state.hash_one(1u8)],
            hasher: RandomState::new(),
            index: HashMap::new(),
            entries: Vec::new(),
            occurrences: 0,
            truncated: false,
            by_version: Vec::new(),
        }
    }

    /// Starts the `HEAD` presence check: afterwards `mark_in_tree` can match tree files.
    pub(crate) fn index_versions(&mut self) {
        self.by_version = self
            .entries
            .iter()
            .enumerate()
            .flat_map(|(position, entry)| {
                entry
                    .versions
                    .hashes
                    .iter()
                    .map(move |&hash| (hash, position))
            })
            .collect();
        self.by_version.sort_unstable();
    }

    /// The commits whose dates the report shows: the first and the latest copy of each entry.
    pub(crate) fn dated_commits(&self) -> Vec<String> {
        let mut commits = HashSet::new();
        for entry in &self.entries {
            commits.extend(entry.first.revision.clone());
            commits.extend(
                entry
                    .latest_copy()
                    .and_then(|latest| latest.revision.clone()),
            );
        }
        commits.into_iter().collect()
    }

    pub(crate) fn set_dates(&mut self, dates: &HashMap<String, String>) {
        let date_of = |location: &Location| {
            location
                .revision
                .as_ref()
                .and_then(|rev| dates.get(rev))
                .cloned()
        };
        for entry in &mut self.entries {
            entry.first_date = date_of(&entry.first);
            entry.latest_date = entry.latest_copy().and_then(date_of);
        }
    }

    /// Records that the tree of `HEAD` holds `blob` at `path`.
    pub(crate) fn mark_in_tree(&mut self, path: &str, blob: &str) {
        let hash = self.hasher.hash_one((path, blob));
        let first = self.by_version.partition_point(|&(other, _)| other < hash);
        for &(other, position) in &self.by_version[first..] {
            if other != hash {
                break;
            }
            self.entries[position].in_head = Some(Presence::Present);
        }
    }

    /// For a Git scan that stopped before reading the tree: presence is unknown, never absent.
    pub(crate) fn leave_presence_unknown(&mut self) {
        for entry in &mut self.entries {
            entry.in_head.get_or_insert(Presence::Unknown);
        }
    }

    /// Settles every entry once the tree was read, or `readable` is false when it could not be.
    pub(crate) fn finish_presence(&mut self, readable: bool) {
        for entry in &mut self.entries {
            entry.in_head = Some(match entry.in_head {
                Some(Presence::Present) => Presence::Present,
                _ if !readable || entry.versions.saturated() => Presence::Unknown,
                _ => Presence::Absent,
            });
        }
        self.by_version = Vec::new();
    }

    pub(crate) fn add(&mut self, secret: &[u8], occurrence: &Occurrence<'_>) {
        self.occurrences += 1;
        let key = self.key(secret);
        let position = match self.index.get(&key) {
            Some(&position) => position,
            None if self.entries.len() >= MAX_ENTRIES => {
                self.truncated = true;
                return;
            }
            None => {
                self.entries
                    .push(Entry::new(occurrence, host::classify(secret)));
                self.index.insert(key, self.entries.len() - 1);
                self.entries.len() - 1
            }
        };
        if self.entries[position].radius.is_none() {
            self.entries[position].radius = occurrence.radius.cloned();
        }
        self.entries[position].record(occurrence, &self.hasher);
    }

    /// Entries in first-occurrence order.
    pub(crate) fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Entries as the report lists them: active first, then present in `HEAD`, then scan order.
    pub(crate) fn ordered(&self) -> Vec<&Entry> {
        let mut entries: Vec<&Entry> = self.entries.iter().collect();
        entries.sort_by_key(|entry| {
            let active = entry
                .verification
                .is_some_and(|(outcome, _)| outcome == "active");
            (!active, entry.in_head != Some(Presence::Present))
        });
        entries
    }

    /// Every occurrence added, including those that did not fit in a new entry.
    pub(crate) fn occurrences(&self) -> u64 {
        self.occurrences
    }

    /// True when new credentials were dropped because `MAX_ENTRIES` was reached.
    pub(crate) fn truncated(&self) -> bool {
        self.truncated
    }

    fn key(&self, secret: &[u8]) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(self.salt[0].to_le_bytes());
        digest.update(self.salt[1].to_le_bytes());
        digest.update((secret.len() as u64).to_le_bytes());
        digest.update(secret);
        digest.finalize().into()
    }
}

impl Entry {
    fn new(occurrence: &Occurrence<'_>, host: Option<HostClass>) -> Self {
        Self {
            host,
            detectors: Vec::new(),
            more_detectors: false,
            occurrences: 0,
            scopes: BTreeSet::new(),
            files: Distinct::default(),
            commits: Distinct::default(),
            versions: Distinct::default(),
            in_head: None,
            verification: None,
            radius: None,
            first: Location::new(occurrence),
            first_date: None,
            latest_date: None,
            recent: VecDeque::new(),
            latest_file: None,
        }
    }

    fn record(&mut self, occurrence: &Occurrence<'_>, hasher: &RandomState) {
        self.occurrences += 1;
        if let Some(scope) = occurrence.scope {
            self.scopes.extend(scope.split(", "));
        }
        if !self
            .detectors
            .iter()
            .any(|detector| same_id(&detector.id, occurrence.rule_id))
        {
            if self.detectors.len() < MAX_LOCATIONS {
                self.detectors.push(Detector {
                    id: clip(occurrence.rule_id),
                    description: clip(occurrence.description),
                });
            } else {
                self.more_detectors = true;
            }
        }
        // Commit metadata is not a file; its path is only a label.
        if occurrence.field.is_none() {
            self.files
                .add(hasher.hash_one((occurrence.path, occurrence.entry)));
        }
        if let Some(revision) = occurrence.revision {
            self.commits.add(hasher.hash_one(revision));
        }
        if let Some(found) = occurrence.verification
            && self
                .verification
                .is_none_or(|kept| strength(found.0) > strength(kept.0))
        {
            self.verification = Some(found);
        }
        if let Some(blob) = occurrence.blob {
            // A file version is the path and blob; an archive entry inside it shares both.
            self.versions.add(hasher.hash_one((occurrence.path, blob)));
        }
        if self.recent.len() == MAX_LOCATIONS {
            self.recent.pop_front();
        }
        let location = Location::new(occurrence);
        if occurrence.field.is_none() {
            // The first file copy stands for "first seen" even if a message was scanned before it.
            if self.first.field.is_some() {
                self.first = location.clone();
            }
            self.latest_file = Some(location.clone());
        }
        self.recent.push_back(location);
    }

    /// The newest file copy; commit metadata only when no file copy is retained.
    fn latest_copy(&self) -> Option<&Location> {
        self.latest_file.as_ref().or(self.recent.back())
    }
}

/// Makes text from scanned content safe to print: controls, line breaks and bidirectional
/// controls become visible escapes, so they cannot start a line or reorder what is shown.
pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || is_bidi_control(c) || is_invisible(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Line breaks Unicode adds to the C0/C1 controls, and characters that print as nothing, which
/// would let two different names look identical.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}' | '\u{034F}' | '\u{0600}'..='\u{0605}' | '\u{06DD}' | '\u{070F}' | '\u{08E2}'
            | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}' | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200D}' | '\u{2028}' | '\u{2029}'
            | '\u{2060}'..='\u{2064}' | '\u{206A}'..='\u{206F}' | '\u{3164}' | '\u{FEFF}'
            | '\u{2800}' | '\u{FE00}'..='\u{FE0F}' | '\u{FFA0}' | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0000}'..='\u{E007F}' | '\u{E0100}'..='\u{E01EF}'
    )
}

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// What a run looked at and left out by design. None of it makes a scan incomplete.
pub(crate) struct Scope {
    /// Inputs that were not opened, by singular noun (`symbolic link`).
    pub(crate) not_read: BTreeMap<&'static str, u64>,
    pub(crate) rules_run: usize,
    pub(crate) catalog_rules: usize,
    pub(crate) custom_rules: bool,
    /// The minimum confidence when it hides catalog rules (`medium`, `high`); `None` for `low`.
    pub(crate) confidence: Option<&'static str>,
    /// Whether `--verify` or `--inventory` was given.
    pub(crate) verification_requested: bool,
    pub(crate) source_scope: Option<String>,
    /// Occurrences hidden by `--allowlist`.
    pub(crate) allowlisted: u64,
    /// Occurrences hidden by `--inline-ignore`.
    pub(crate) inline_ignored: u64,
    pub(crate) scope_details: Vec<String>,
}

impl Scope {
    fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.not_read.is_empty() {
            let items: Vec<String> = self
                .not_read
                .iter()
                .map(|(noun, count)| quantity(*count, false, noun))
                .collect();
            lines.push(format!("Not read: {}", items.join(" · ")));
        }
        let mut notes = Vec::new();
        if let Some(scope) = &self.source_scope {
            lines.push(format!("Scope: {}", escape(scope)));
        }
        lines.extend(self.scope_details.iter().map(|detail| escape(detail)));
        if self.custom_rules {
            notes.push("includes custom rules".to_owned());
        }
        if let Some(level) = self.confidence {
            notes.push(format!(
                "confidence {level} or higher; --confidence low runs all"
            ));
        }
        let of_catalog = if !self.custom_rules && self.rules_run != self.catalog_rules {
            format!(" of {}", self.catalog_rules)
        } else {
            String::new()
        };
        let notes = if notes.is_empty() {
            String::new()
        } else {
            format!(" ({})", notes.join("; "))
        };
        lines.push(format!("Rules: {}{of_catalog} run{notes}", self.rules_run));
        lines
    }
}

/// Whether `id` is the rule whose (possibly clipped) id is `stored`.
fn same_id(stored: &str, id: &str) -> bool {
    stored == id || (id.len() > MAX_TEXT && stored == clip(id))
}

/// Inputs skipped for one reason: how many, and the first few names in sorted order, so the
/// report does not depend on the order the filesystem lists them.
#[derive(Default)]
pub(crate) struct Skip {
    pub(crate) count: u64,
    pub(crate) examples: Vec<String>,
}

const SKIP_EXAMPLES: usize = 3;

impl Skip {
    pub(crate) fn record(&mut self, example: impl FnOnce() -> String) {
        self.count += 1;
        let name = clip(&example());
        let at = self.examples.partition_point(|kept| *kept <= name);
        if at < SKIP_EXAMPLES {
            self.examples.insert(at, name);
            self.examples.truncate(SKIP_EXAMPLES);
        }
    }

    fn examples_text(&self) -> String {
        if self.examples.is_empty() {
            return String::new();
        }
        let names: Vec<String> = self.examples.iter().map(|name| escape(name)).collect();
        format!(" (e.g. {})", names.join(", "))
    }
}

fn coverage(documents: u64, skipped: &BTreeMap<&'static str, Skip>, scope: &Scope) -> Vec<String> {
    let status = if skipped.is_empty() {
        "COMPLETE"
    } else {
        "INCOMPLETE"
    };
    let mut lines = vec![format!(
        "Coverage: {status} · {} analyzed",
        quantity(documents, false, "document")
    )];
    lines.extend(
        skipped
            .iter()
            .map(|(reason, skip)| format!("  {}  {reason}{}", skip.count, skip.examples_text())),
    );
    lines.extend(scope.lines());
    lines
}

/// Opens the text output of a run that records a baseline instead of listing findings.
/// `written` is the file and occurrence count, or `None` when the scan was incomplete.
pub(crate) fn baseline_header(
    documents: u64,
    skipped: &BTreeMap<&'static str, Skip>,
    scope: &Scope,
    written: Option<(&str, u64)>,
) -> String {
    let mut lines = coverage(documents, skipped, scope);
    lines.push(match written {
        Some((path, count)) => {
            format!(
                "Baseline written: {} to {}",
                quantity(count, false, "occurrence"),
                escape(path)
            )
        }
        None => "Baseline not written: the scan is incomplete.".to_owned(),
    });
    lines.join("\n")
}

/// The lines that open the text report: coverage first, then what was found.
pub(crate) fn header(
    documents: u64,
    skipped: &BTreeMap<&'static str, Skip>,
    scope: &Scope,
    baselined: u64,
    collector: &Collector,
) -> String {
    let complete = skipped.is_empty();
    let mut lines = coverage(documents, skipped, scope);
    let credentials = collector.entries().len();
    lines.push(match (credentials, complete) {
        (0, true) if documents == 0 => "Nothing to scan: no documents were found.".to_owned(),
        (0, true) => "No credentials found.".to_owned(),
        (0, false) => "No credentials found in the analyzed part; not a clean result.".to_owned(),
        _ => format!(
            "{} in {}{}",
            quantity(collector.occurrences(), false, "occurrence"),
            quantity(credentials as u64, collector.truncated(), "credential"),
            if scope.verification_requested {
                ""
            } else {
                " · verification not requested (add --verify)"
            },
        ),
    });
    if baselined > 0 {
        lines.push(format!(
            "{} hidden by --baseline",
            quantity(baselined, false, "occurrence")
        ));
    }
    if scope.allowlisted > 0 {
        lines.push(format!(
            "{} hidden by --allowlist",
            quantity(scope.allowlisted, false, "occurrence")
        ));
    }
    if scope.inline_ignored > 0 {
        lines.push(format!(
            "{} hidden by inline ignore",
            quantity(scope.inline_ignored, false, "occurrence")
        ));
    }
    lines.join("\n")
}

/// One entry as plain text. `index` is the number shown to the reader, starting at 1.
pub(crate) fn render_entry(index: usize, entry: &Entry) -> String {
    let mut lines = Vec::new();
    for (i, detector) in entry.detectors.iter().enumerate() {
        let prefix = if i == 0 {
            format!("{index}  ")
        } else {
            "   ".to_owned()
        };
        lines.push(format!(
            "{prefix}{}  {}",
            escape(&detector.id),
            escape(&detector.description)
        ));
    }
    if entry.more_detectors {
        lines.push("   +more detectors".to_owned());
    }
    lines.push(row("Verification", &verification_text(entry)));
    if let Some(presence) = entry.in_head {
        lines.push(row("In HEAD", presence.label()));
    }
    if let Some(host) = entry.host {
        lines.push(row("Host", host.label()));
    }
    if !entry.scopes.is_empty() {
        lines.push(row(
            "Scopes",
            &entry.scopes.iter().copied().collect::<Vec<_>>().join(", "),
        ));
    }
    lines.push(row("Seen", &seen(entry)));
    if let Some(first) = entry.first.revision.as_deref() {
        lines.push(row(
            "First seen",
            &commit_text(first, entry.first_date.as_deref()),
        ));
    }
    if let Some(latest) = entry
        .latest_copy()
        .and_then(|location| location.revision.as_deref())
    {
        lines.push(row(
            "Latest copy",
            &commit_text(latest, entry.latest_date.as_deref()),
        ));
    }
    for (i, location) in entry.recent.iter().rev().enumerate() {
        let label = if i == 0 { "Where" } else { "" };
        lines.push(row(label, &location_text(location)));
    }
    let omitted = entry.occurrences - entry.recent.len() as u64;
    if omitted > 0 {
        lines.push(row("", &format!("+{omitted} more")));
    }
    lines.join("\n")
}

/// The verification outcome as both reports show it, e.g. `active (live)`.
fn verification_text(entry: &Entry) -> String {
    match entry.verification {
        Some((outcome, source)) => format!("{outcome} ({source})"),
        None => "not verified".to_owned(),
    }
}

fn row(label: &str, value: &str) -> String {
    format!("   {label:<14}{value}")
}

fn seen(entry: &Entry) -> String {
    let mut parts = vec![quantity(entry.occurrences, false, "occurrence")];
    if entry.files.count() > 0 {
        parts.push(quantity(
            entry.files.count() as u64,
            entry.files.saturated(),
            "file",
        ));
    }
    if entry.commits.count() > 0 {
        parts.push(quantity(
            entry.commits.count() as u64,
            entry.commits.saturated(),
            "commit",
        ));
    }
    parts.join(" · ")
}

fn quantity(count: u64, saturated: bool, noun: &str) -> String {
    let plus = if saturated { "+" } else { "" };
    let plural = if count == 1 && !saturated { "" } else { "s" };
    format!("{count}{plus} {noun}{plural}")
}

fn location_text(location: &Location) -> String {
    let mut text = match (&location.field, &location.revision) {
        // The commit ID is already the revision, so it is named once, not repeated as a path.
        (Some(field), Some(revision)) => {
            format!(
                "commit {} · {}:{}",
                short_id(revision),
                escape(field),
                location.line
            )
        }
        _ => {
            let path = escape(&location.path);
            let mut text = match &location.entry {
                Some(entry) => format!("{path}[{}]:{}", escape(entry), location.line),
                None => format!("{path}:{}", location.line),
            };
            if let Some(revision) = &location.revision {
                text.push_str(&format!("  ({})", short_id(revision)));
            }
            text
        }
    };
    if let Some(encoding) = &location.encoding {
        text.push_str(&format!("  via {}", escape(encoding)));
    }
    text
}

fn commit_text(revision: &str, date: Option<&str>) -> String {
    match date {
        Some(date) => format!("{}  {}", short_id(revision), escape(date)),
        None => short_id(revision),
    }
}

fn short_id(revision: &str) -> String {
    escape(revision).chars().take(7).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"SENTINEL-credential-0001";

    fn at<'a>(path: &'a str, line: usize, revision: Option<&'a str>) -> Occurrence<'a> {
        Occurrence {
            rule_id: "rule-a",
            description: "Rule A",
            path,
            scope: None,
            entry: None,
            line,
            revision,
            blob: revision,
            encoding: None,
            verification: None,
            field: None,
            radius: None,
        }
    }

    #[test]
    fn same_value_on_moving_lines_is_one_entry() {
        let mut collector = Collector::new();
        for (line, revision) in [(78, "r1"), (81, "r2"), (82, "r3"), (83, "r4")] {
            collector.add(SECRET, &at("compose.yaml", line, Some(revision)));
        }
        assert_eq!(collector.entries().len(), 1);
        let entry = &collector.entries()[0];
        assert_eq!(entry.occurrences, 4);
        assert_eq!(entry.files.count(), 1);
        assert_eq!(entry.commits.count(), 4);
        assert_eq!(collector.occurrences(), 4);
        let latest = entry.recent.back().expect("recent location");
        assert_eq!((latest.path.as_str(), latest.line), ("compose.yaml", 83));
        assert_eq!(latest.revision.as_deref(), Some("r4"));
        assert_eq!(latest.entry, None);
    }

    #[test]
    fn different_values_in_the_same_file_stay_separate() {
        let mut collector = Collector::new();
        collector.add(b"first-value-aaaa", &at("a.env", 1, None));
        collector.add(b"second-value-bbb", &at("a.env", 2, None));
        assert_eq!(collector.entries().len(), 2);
    }

    #[test]
    fn two_rules_on_the_same_bytes_list_both_detectors_once() {
        let mut collector = Collector::new();
        let mut other = at("a.env", 1, None);
        other.rule_id = "rule-b";
        other.description = "Rule B";
        collector.add(SECRET, &at("a.env", 1, None));
        collector.add(SECRET, &other);
        collector.add(SECRET, &at("b.env", 1, None));
        let ids: Vec<_> = collector.entries()[0]
            .detectors
            .iter()
            .map(|d| d.id.as_str())
            .collect();
        assert_eq!(ids, ["rule-a", "rule-b"]);
        assert_eq!(collector.entries()[0].detectors[1].description, "Rule B");
    }

    #[test]
    fn detectors_per_entry_and_their_descriptions_are_bounded() {
        let mut collector = Collector::new();
        let long = "d".repeat(2_000);
        for index in 0..=MAX_LOCATIONS {
            let id = format!("rule-{index}");
            let mut hit = at("a.env", 1, None);
            hit.rule_id = &id;
            hit.description = &long;
            collector.add(SECRET, &hit);
        }
        let entry = &collector.entries()[0];
        assert_eq!(entry.detectors.len(), MAX_LOCATIONS);
        assert!(entry.detectors[0].description.len() <= MAX_TEXT);
        assert!(render_entry(1, entry).contains("\n   +more detectors\n"));

        let mut collector = Collector::new();
        let long_id = "r".repeat(2_000);
        for _ in 0..2 {
            let mut hit = at("a.env", 1, None);
            hit.rule_id = &long_id;
            collector.add(SECRET, &hit);
        }
        let detectors = &collector.entries()[0].detectors;
        assert_eq!(detectors.len(), 1);
        assert!(detectors[0].id.len() <= MAX_TEXT);
    }

    #[test]
    fn keeps_the_first_location_and_the_five_most_recent() {
        let mut collector = Collector::new();
        for line in 1..=8 {
            collector.add(SECRET, &at("a.env", line, None));
        }
        let entry = &collector.entries()[0];
        assert_eq!(entry.first.line, 1);
        let recent: Vec<_> = entry.recent.iter().map(|location| location.line).collect();
        assert_eq!(recent, [4, 5, 6, 7, 8]);
    }

    #[test]
    fn distinct_counters_saturate_but_the_total_stays_exact() {
        let mut collector = Collector::new();
        let paths: Vec<String> = (0..5_000).map(|i| format!("dir/file-{i}.env")).collect();
        for path in &paths {
            collector.add(SECRET, &at(path, 1, None));
        }
        let entry = &collector.entries()[0];
        assert_eq!(entry.occurrences, 5_000);
        assert_eq!(entry.files.count(), MAX_DISTINCT);
        assert!(entry.files.saturated());
        assert_eq!(entry.recent.len(), MAX_LOCATIONS);
    }

    #[test]
    fn entries_beyond_the_cap_truncate_and_keep_counting() {
        let mut collector = Collector::new();
        for i in 0..MAX_ENTRIES + 3 {
            collector.add(format!("value-{i:08}").as_bytes(), &at("a.env", 1, None));
        }
        assert_eq!(collector.entries().len(), MAX_ENTRIES);
        assert!(collector.truncated());
        assert_eq!(collector.occurrences(), (MAX_ENTRIES + 3) as u64);
    }

    #[test]
    fn a_known_value_still_counts_after_the_cap() {
        let mut collector = Collector::new();
        collector.add(SECRET, &at("a.env", 1, None));
        for i in 0..MAX_ENTRIES {
            collector.add(format!("value-{i:08}").as_bytes(), &at("a.env", 1, None));
        }
        collector.add(SECRET, &at("a.env", 2, None));
        assert_eq!(collector.entries()[0].occurrences, 2);
    }

    #[test]
    fn long_paths_are_clipped_for_display_but_still_told_apart() {
        let mut collector = Collector::new();
        let long = "é".repeat(600);
        let other = format!("{long}x");
        collector.add(SECRET, &at(&long, 1, None));
        collector.add(SECRET, &at(&other, 1, None));
        let entry = &collector.entries()[0];
        assert!(entry.first.path.len() <= MAX_TEXT && entry.first.path.ends_with('…'));
        assert_eq!(entry.files.count(), 2);
    }

    #[test]
    fn entries_never_expose_the_value_or_its_digest() {
        let mut collector = Collector::new();
        collector.add(SECRET, &at("a.env", 1, Some("r1")));
        let shown = format!("{:?}", collector.entries());
        assert!(!shown.contains("SENTINEL"));
        let digest = collector.index.keys().next().expect("one entry");
        assert!(!shown.contains(&hex::encode(digest)));
        assert!(!shown.contains(&format!("{digest:?}")));
    }

    #[test]
    fn the_grouping_key_changes_between_runs() {
        let first = Collector::new();
        let second = Collector::new();
        assert_ne!(first.key(SECRET), second.key(SECRET));
    }

    fn url_occurrence(line: usize, revision: &str) -> Occurrence<'_> {
        Occurrence {
            rule_id: "database.postgres-uri",
            description: "Password inside a PostgreSQL connection URI",
            path: "compose.yaml",
            scope: None,
            entry: None,
            line,
            revision: Some(revision),
            blob: Some(revision),
            encoding: None,
            verification: None,
            field: None,
            radius: None,
        }
    }

    #[test]
    fn renders_a_url_credential_without_its_parts() {
        let url = [
            "postgres://appuser:",
            "Zx9fQ2mK7pLw",
            "@localhost:5432/appdb",
        ]
        .concat();
        let mut collector = Collector::new();
        collector.add(
            url.as_bytes(),
            &url_occurrence(82, "71ac0bd0a1b2c3d4e5f60718293a4b5c6d7e8f90"),
        );
        collector.add(
            url.as_bytes(),
            &url_occurrence(83, "bc25868aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        );
        let shown = render_entry(1, &collector.entries()[0]);
        assert_eq!(
            shown,
            "1  database.postgres-uri  Password inside a PostgreSQL connection URI\n\
             \x20\x20\x20Verification  not verified\n\
             \x20\x20\x20Host          loopback\n\
             \x20\x20\x20Seen          2 occurrences · 1 file · 2 commits\n\
             \x20\x20\x20First seen    71ac0bd\n\
             \x20\x20\x20Latest copy   bc25868\n\
             \x20\x20\x20Where         compose.yaml:83  (bc25868)\n\
             \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20compose.yaml:82  (71ac0bd)"
        );
    }

    #[test]
    fn presence_in_head_is_yes_no_or_unknown() {
        let mut collector = Collector::new();
        let mut kept = at("kept.env", 1, Some("r1"));
        kept.blob = Some("blob-kept");
        let mut gone = at("gone.env", 1, Some("r1"));
        gone.blob = Some("blob-gone");
        collector.add(b"value-kept-aaaaaaaa", &kept);
        collector.add(b"value-gone-aaaaaaaa", &gone);
        for index in 0..=MAX_DISTINCT {
            let path = format!("many-{index}.env");
            let blob = format!("blob-{index}");
            let mut many = at(&path, 1, Some("r1"));
            many.blob = Some(&blob);
            collector.add(b"value-many-aaaaaaaa", &many);
        }
        collector.index_versions();
        collector.mark_in_tree("kept.env", "blob-kept");
        collector.mark_in_tree("gone.env", "other-blob");
        collector.finish_presence(true);
        let found: Vec<_> = collector
            .entries()
            .iter()
            .map(|entry| entry.in_head)
            .collect();
        assert_eq!(
            found,
            [
                Some(Presence::Present),
                Some(Presence::Absent),
                Some(Presence::Unknown)
            ]
        );
    }

    #[test]
    fn latest_copy_prefers_a_file_over_commit_metadata() {
        let mut collector = Collector::new();
        collector.add(SECRET, &at("a.env", 1, Some("file-commit")));
        let mut message = at("m:message", 3, Some("message-commit"));
        message.field = Some("message");
        for _ in 0..=MAX_LOCATIONS {
            collector.add(SECRET, &message);
        }
        let entry = &collector.entries()[0];
        let latest = entry.latest_copy().expect("latest copy");
        assert_eq!(latest.revision.as_deref(), Some("file-commit"));
    }

    #[test]
    fn an_unfinished_git_scan_leaves_presence_unknown() {
        let mut collector = Collector::new();
        collector.add(SECRET, &at("a.env", 1, Some("r1")));
        collector.add(b"value-done-aaaaaaaa", &at("b.env", 1, Some("r1")));
        collector.entries[1].in_head = Some(Presence::Absent);
        collector.leave_presence_unknown();
        let found: Vec<_> = collector
            .entries()
            .iter()
            .map(|entry| entry.in_head)
            .collect();
        assert_eq!(found, [Some(Presence::Unknown), Some(Presence::Absent)]);
    }

    #[test]
    fn first_seen_prefers_a_file_over_commit_metadata() {
        let mut collector = Collector::new();
        let mut message = at("m:message", 3, Some("message-commit"));
        message.field = Some("message");
        collector.add(SECRET, &message);
        collector.add(SECRET, &at("a.env", 1, Some("file-commit")));
        collector.add(SECRET, &at("b.env", 1, Some("later-file-commit")));
        let entry = &collector.entries()[0];
        assert_eq!(entry.first.revision.as_deref(), Some("file-commit"));
    }

    #[test]
    fn first_seen_and_latest_copy_follow_scan_order() {
        let mut collector = Collector::new();
        for (line, revision) in [
            (78, "f5103ba0"),
            (81, "aaaaaaa1"),
            (82, "bbbbbbb2"),
            (83, "bc258680"),
        ] {
            collector.add(SECRET, &at("compose.yaml", line, Some(revision)));
        }
        let plain = render_entry(1, &collector.entries()[0]);
        assert!(plain.contains("First seen    f5103ba\n"), "{plain}");
        assert!(plain.contains("Latest copy   bc25868\n"), "{plain}");

        let dates = HashMap::from([
            ("f5103ba0".to_owned(), "2026-11-02".to_owned()),
            ("bc258680".to_owned(), "2026-11-27".to_owned()),
        ]);
        collector.set_dates(&dates);
        let dated = render_entry(1, &collector.entries()[0]);
        assert!(
            dated.contains("First seen    f5103ba  2026-11-02\n"),
            "{dated}"
        );
        assert!(
            dated.contains("Latest copy   bc25868  2026-11-27\n"),
            "{dated}"
        );
    }

    #[test]
    fn active_entries_come_first_and_unverified_ones_say_so() {
        let mut collector = Collector::new();
        collector.add(b"value-plain-aaaaaaa", &at("a.env", 1, None));
        let mut live = at("b.env", 1, None);
        live.verification = Some(("active", "live"));
        collector.add(b"value-live-aaaaaaaa", &live);
        let mut failed = at("b.env", 2, None);
        failed.verification = Some(("error", "live"));
        collector.add(b"value-live-aaaaaaaa", &failed);

        let ordered = collector.ordered();
        assert_eq!(ordered[0].first.path, "b.env");
        assert!(render_entry(1, ordered[0]).contains("Verification  active (live)\n"));
        assert!(render_entry(2, ordered[1]).contains("Verification  not verified\n"));
    }

    #[test]
    fn locations_beyond_the_shown_ones_are_counted() {
        let mut collector = Collector::new();
        for line in 1..=10 {
            collector.add(SECRET, &at("a.env", line, None));
        }
        let shown = render_entry(1, &collector.entries()[0]);
        assert!(shown.ends_with("\n                 +5 more"), "{shown}");

        let mut five = Collector::new();
        for line in 1..=5 {
            five.add(SECRET, &at("a.env", line, None));
        }
        assert!(!render_entry(1, &five.entries()[0]).contains("more"));
    }

    #[test]
    fn commit_metadata_locations_do_not_repeat_the_hash() {
        let oid = "0123456789abcdef0123456789abcdef01234567";
        let path = format!("{oid}:message");
        let mut occurrence = at(&path, 1, Some(oid));
        occurrence.field = Some("message");
        let mut collector = Collector::new();
        collector.add(SECRET, &occurrence);
        let shown = render_entry(1, &collector.entries()[0]);
        assert!(
            shown.ends_with("Where         commit 0123456 · message:1"),
            "{shown}"
        );
        assert!(
            shown.contains("Seen          1 occurrence · 1 commit\n"),
            "{shown}"
        );
    }

    #[test]
    fn encoded_locations_say_how_they_were_found() {
        let mut collector = Collector::new();
        let mut encoded = at("a.env", 1, None);
        encoded.encoding = Some("base64");
        collector.add(SECRET, &encoded);
        collector.add(SECRET, &at("b.env", 2, None));
        let shown = render_entry(1, &collector.entries()[0]);
        assert_eq!(shown.matches("via base64").count(), 1, "{shown}");
        assert!(shown.ends_with("a.env:1  via base64"), "{shown}");
        assert!(!shown.contains("b.env:2  via"), "{shown}");
    }

    #[test]
    fn hostile_names_stay_on_one_line_and_print_as_escapes() {
        let path = "a\u{1b}[2J\n9  FAKE\u{202e}gnp\u{7f}.env";
        let mut collector = Collector::new();
        collector.add(
            b"SENTINEL-credential-0002",
            &Occurrence {
                rule_id: "rule-h",
                description: "Rule\rX\u{85}",
                path,
                scope: None,
                entry: None,
                line: 1,
                revision: None,
                blob: None,
                encoding: None,
                verification: None,
                field: None,
                radius: None,
            },
        );
        let shown = render_entry(1, &collector.entries()[0]);
        assert_eq!(
            shown,
            "1  rule-h  Rule\\u{d}X\\u{85}\n\
             \x20\x20\x20Verification  not verified\n\
             \x20\x20\x20Seen          1 occurrence · 1 file\n\
             \x20\x20\x20Where         a\\u{1b}[2J\\u{a}9  FAKE\\u{202e}gnp\\u{7f}.env:1"
        );
        assert_eq!(escape("café · ñ"), "café · ñ");
    }

    #[test]
    fn unicode_line_breaks_and_invisible_characters_print_as_escapes() {
        let hidden = [
            '\u{2028}',
            '\u{2029}',
            '\u{200b}',
            '\u{200c}',
            '\u{200d}',
            '\u{2060}',
            '\u{2064}',
            '\u{feff}',
            '\u{ad}',
            '\u{180e}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e007f}',
            '\u{600}',
            '\u{605}',
            '\u{6dd}',
            '\u{70f}',
            '\u{8e2}',
            '\u{115f}',
            '\u{1160}',
            '\u{206a}',
            '\u{206f}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffb}',
            '\u{34f}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{2800}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{180b}',
            '\u{180d}',
            '\u{180f}',
            '\u{1bca0}',
            '\u{1bca3}',
        ];
        for c in hidden {
            let shown = escape(&format!("a{c}b"));
            assert_eq!(
                shown,
                format!("a{}b", c.escape_unicode()),
                "U+{:04X}",
                c as u32
            );
        }
        // Neighbouring visible characters and ordinary scripts are untouched.
        assert_eq!(
            escape("\u{2027}\u{202f}\u{2065}\u{e0080}\u{606}\u{fffc}\u{2801}日本語"),
            "\u{2027}\u{202f}\u{2065}\u{e0080}\u{606}\u{fffc}\u{2801}日本語"
        );
    }

    #[test]
    fn skipped_inputs_keep_three_examples_and_the_total() {
        let mut skip = Skip::default();
        for name in ["f.env", "d.env", "a.env", "e.env", "c.env", "b.env"] {
            skip.record(|| name.to_owned());
        }
        assert_eq!(skip.count, 6);
        assert_eq!(skip.examples, ["a.env", "b.env", "c.env"]);

        let mut long = Skip::default();
        long.record(|| "d".repeat(2_000));
        assert!(long.examples[0].len() <= MAX_TEXT && long.examples[0].ends_with('…'));
    }

    #[test]
    fn header_lists_skipped_examples_escaped() {
        let mut skip = Skip::default();
        skip.record(|| "b\u{1b}[2J.env".to_owned());
        skip.record(|| "c.env".to_owned());
        let skipped = BTreeMap::from([("file exceeds --max-bytes", skip)]);
        let scope = Scope {
            not_read: BTreeMap::new(),
            rules_run: 1,
            catalog_rules: 1,
            custom_rules: false,
            confidence: Some("high"),
            verification_requested: false,
            source_scope: None,
            allowlisted: 0,
            inline_ignored: 0,
            scope_details: Vec::new(),
        };
        let text = header(6, &skipped, &scope, 0, &Collector::new());
        assert!(
            text.contains("  2  file exceeds --max-bytes (e.g. b\\u{1b}[2J.env, c.env)\n"),
            "{text}"
        );
    }
}
