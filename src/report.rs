//! Groups findings by credential for the terminal audit report.
//!
//! The grouping key is a salted SHA-256 of the exact matched bytes. It lives only in this
//! process and is never printed, logged or written; the matched bytes themselves are not kept.

mod host;

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};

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
    pub(crate) entry: Option<&'a str>,
    pub(crate) line: usize,
    pub(crate) revision: Option<&'a str>,
    pub(crate) blob: Option<&'a str>,
}

#[derive(Debug)]
pub(crate) struct Location {
    pub(crate) path: String,
    pub(crate) entry: Option<String>,
    pub(crate) line: usize,
    pub(crate) revision: Option<String>,
}

/// Bounds what is retained for display. Counting uses the full text, so clipped names still differ.
fn clip(text: &str) -> String {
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
        }
    }
}

#[derive(Debug)]
pub(crate) struct Detector {
    pub(crate) id: String,
    pub(crate) description: String,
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
    pub(crate) detectors: Vec<Detector>,
    pub(crate) occurrences: u64,
    pub(crate) files: Distinct,
    pub(crate) commits: Distinct,
    pub(crate) versions: Distinct,
    pub(crate) first: Location,
    /// The most recent locations in scan order, oldest first.
    pub(crate) recent: VecDeque<Location>,
}

pub(crate) struct Collector {
    salt: [u64; 2],
    hasher: RandomState,
    index: HashMap<[u8; 32], usize>,
    entries: Vec<Entry>,
    occurrences: u64,
    truncated: bool,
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
        }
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
                self.entries.push(Entry::new(occurrence));
                self.index.insert(key, self.entries.len() - 1);
                self.entries.len() - 1
            }
        };
        self.entries[position].record(occurrence, &self.hasher);
    }

    /// Entries in first-occurrence order.
    pub(crate) fn entries(&self) -> &[Entry] {
        &self.entries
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
    fn new(occurrence: &Occurrence<'_>) -> Self {
        Self {
            detectors: Vec::new(),
            occurrences: 0,
            files: Distinct::default(),
            commits: Distinct::default(),
            versions: Distinct::default(),
            first: Location::new(occurrence),
            recent: VecDeque::new(),
        }
    }

    fn record(&mut self, occurrence: &Occurrence<'_>, hasher: &RandomState) {
        self.occurrences += 1;
        if !self
            .detectors
            .iter()
            .any(|detector| detector.id == occurrence.rule_id)
        {
            self.detectors.push(Detector {
                id: occurrence.rule_id.to_owned(),
                description: occurrence.description.to_owned(),
            });
        }
        self.files
            .add(hasher.hash_one((occurrence.path, occurrence.entry)));
        if let Some(revision) = occurrence.revision {
            self.commits.add(hasher.hash_one(revision));
        }
        if let Some(blob) = occurrence.blob {
            self.versions
                .add(hasher.hash_one((occurrence.path, occurrence.entry, blob)));
        }
        if self.recent.len() == MAX_LOCATIONS {
            self.recent.pop_front();
        }
        self.recent.push_back(Location::new(occurrence));
    }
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
            entry: None,
            line,
            revision,
            blob: revision,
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
}
