mod position;
mod rules;
#[cfg(test)]
mod tests;

use std::{
    collections::{HashMap, HashSet},
    ops::RangeInclusive,
    sync::atomic::{AtomicU64, Ordering},
};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind};
use anyhow::{Context, Result, ensure};
use regex::bytes::{RegexSet, RegexSetBuilder};

use position::positions;
pub(crate) use rules::Confidence;
use rules::Origin;

const OWN_ALLOWLIST: &str = include_str!("../../rules/allowlist.toml");
use rules::{Allowlist, Condition, Rule, Target};

#[derive(Debug, PartialEq)]
pub(crate) struct Finding<'a> {
    pub(crate) rule_id: &'a str,
    pub(crate) rule_description: &'a str,
    pub(crate) replaces: &'a [String],
    pub(crate) secret_start_offset: usize,
    pub(crate) secret_end_offset: usize,
    pub(crate) line: usize,
    pub(crate) col: usize,
    pub(crate) col_utf16: usize,
    pub(crate) end_line: usize,
    pub(crate) end_col: usize,
    pub(crate) end_col_utf16: usize,
}

pub(crate) struct Detector {
    rules: Vec<Rule>,
    allowlists: [Vec<Allowlist>; 2],
    /// Supplied with `--allowlist`; applies to every rule, whatever its origin.
    user_allowlists: Vec<Allowlist>,
    /// Findings only `--allowlist` hid, so a broad entry cannot hide them unnoticed.
    allowlisted: AtomicU64,
    /// Honor `basset:ignore` markers; only when the operator asked for it.
    inline_ignore: bool,
    inline_ignored: AtomicU64,
    keywords: Option<AhoCorasick>,
    keyword_rules: Vec<Vec<usize>>,
    fallback: RegexSet,
    fallback_rules: Vec<usize>,
    path_rules: Vec<usize>,
    keyed_rules: Vec<usize>,
}

impl Detector {
    pub(crate) fn from_bundled(
        custom: Option<&str>,
        threshold: Confidence,
    ) -> Result<(Self, usize)> {
        let own = include_str!(concat!(env!("OUT_DIR"), "/own-rules.toml"));
        let (detector, count) = Self::from_catalogs(own, Some(OWN_ALLOWLIST), custom, threshold)?;
        let default_count = detector.rules[..count]
            .iter()
            .filter(|rule| rule.enabled && rule.confidence >= Confidence::Medium)
            .count();
        ensure!(
            count >= 100 && default_count >= 100,
            "bundled catalog below minimum: {count} catalog rules, {default_count} at default confidence (100 each required)"
        );
        Ok((detector, count))
    }

    fn from_catalogs(
        own: &str,
        own_global: Option<&str>,
        custom: Option<&str>,
        threshold: Confidence,
    ) -> Result<(Self, usize)> {
        let (mut bundled, mut own_allowlists) =
            rules::load(own, Origin::Bundled).context("invalid bundled detector catalog")?;
        if let Some(text) = own_global {
            let (extra_rules, global) =
                rules::load(text, Origin::Bundled).context("invalid bundled allowlist")?;
            ensure!(
                extra_rules.is_empty(),
                "bundled allowlist must not contain rules"
            );
            own_allowlists.extend(global);
        }
        let count = bundled.len();
        if let Some(text) = custom {
            let (extra, _) = rules::load(text, Origin::Custom).context("invalid custom rules")?;
            let ids: HashSet<_> = bundled.iter().map(|rule| rule.id.as_str()).collect();
            if let Some(rule) = extra.iter().find(|rule| ids.contains(rule.id.as_str())) {
                anyhow::bail!("invalid custom rules: duplicate rule ID {:?}", rule.id);
            }
            bundled.extend(extra);
        }
        let allowlists = [Vec::new(), own_allowlists];
        Ok((Self::from_rules(bundled, allowlists, threshold)?, count))
    }

    #[cfg(test)]
    fn compile(text: &str, origin: Origin, threshold: Confidence) -> Result<Self> {
        let (rules, global) = rules::load(text, origin)?;
        let mut allowlists: [Vec<Allowlist>; 2] = Default::default();
        allowlists[origin as usize] = global;
        Self::from_rules(rules, allowlists, threshold)
    }

    fn from_rules(
        rules: Vec<Rule>,
        allowlists: [Vec<Allowlist>; 2],
        threshold: Confidence,
    ) -> Result<Self> {
        let mut patterns = Vec::new();
        let mut keyword_rules: Vec<Vec<usize>> = Vec::new();
        let mut keyword_ids = HashMap::new();
        let mut fallback = Vec::new();
        let mut fallback_rules = Vec::new();
        let mut path_rules = Vec::new();
        let mut keyed_rules = Vec::new();
        for (i, rule) in rules.iter().enumerate() {
            if !rule.enabled || rule.confidence < threshold {
                continue;
            }
            if rule.pattern.is_none() {
                path_rules.push(i);
                continue;
            };
            if rule.keywords.is_empty() {
                if let Some(pattern) = rule.regex()? {
                    fallback.push(pattern.as_str());
                    fallback_rules.push(i);
                }
                continue;
            }
            keyed_rules.push(i);
            for word in &rule.keywords {
                let word = word.to_ascii_lowercase();
                let p = *keyword_ids.entry(word.clone()).or_insert_with(|| {
                    let next = patterns.len();
                    patterns.push(word);
                    keyword_rules.push(Vec::new());
                    next
                });
                keyword_rules[p].push(i);
            }
        }
        let keywords = (!patterns.is_empty())
            .then(|| {
                let mut builder = AhoCorasickBuilder::new();
                builder.ascii_case_insensitive(true);
                // The small catalog's DFA is faster; don't force its memory cost on large --rules files.
                if patterns.iter().map(String::len).sum::<usize>() <= 16 * 1024 {
                    builder.kind(Some(AhoCorasickKind::DFA));
                }
                builder.build(patterns)
            })
            .transpose()
            .context("cannot build rule keyword index")?;
        let fallback = RegexSetBuilder::new(fallback)
            .size_limit(rules::PATTERN_SIZE_LIMIT)
            .build()
            .map_err(|_| anyhow::anyhow!("cannot build keywordless rule index"))?;
        Ok(Self {
            rules,
            allowlists,
            user_allowlists: Vec::new(),
            allowlisted: AtomicU64::new(0),
            inline_ignore: false,
            inline_ignored: AtomicU64::new(0),
            keywords,
            keyword_rules,
            fallback,
            fallback_rules,
            path_rules,
            keyed_rules,
        })
    }

    pub(crate) fn with_user_allowlist(mut self, text: &str) -> Result<Self> {
        self.user_allowlists
            .extend(rules::load_user(text).context("invalid allowlist")?);
        Ok(self)
    }

    pub(crate) fn with_inline_ignore(mut self, enabled: bool) -> Self {
        self.inline_ignore = enabled;
        self
    }

    pub(crate) fn inline_ignored(&self) -> u64 {
        self.inline_ignored.load(Ordering::Relaxed)
    }

    pub(crate) fn allowlisted(&self) -> u64 {
        self.allowlisted.load(Ordering::Relaxed)
    }

    pub(crate) fn rule_count(&self) -> usize {
        self.path_rules.len() + self.keyed_rules.len() + self.fallback_rules.len()
    }

    pub(crate) fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub(crate) fn scan(&self, path: &str, bytes: &[u8]) -> Result<Vec<Finding<'_>>> {
        let mut keyed_candidates = vec![false; self.rules.len()];
        if let Some(keywords) = &self.keywords {
            let mut seen = vec![false; self.keyword_rules.len()];
            for hit in keywords.find_overlapping_iter(bytes) {
                let p = hit.pattern().as_usize();
                if !seen[p] {
                    seen[p] = true;
                    for &i in &self.keyword_rules[p] {
                        keyed_candidates[i] = true;
                    }
                }
            }
        }
        let fallback = self.fallback.matches(bytes);
        let candidates = self
            .path_rules
            .iter()
            .copied()
            .chain(
                self.keyed_rules
                    .iter()
                    .copied()
                    .filter(|&i| keyed_candidates[i]),
            )
            .chain(fallback.iter().map(|i| self.fallback_rules[i]));
        let path = path.as_bytes();
        let mut hits = Vec::new();
        for i in candidates {
            let rule = &self.rules[i];
            if rule
                .path
                .as_ref()
                .is_some_and(|pattern| !pattern.is_match(path))
            {
                continue;
            }
            let mut allowlists: Vec<_> = rule
                .allowlists
                .iter()
                .chain(&self.allowlists[rule.origin as usize])
                .map(|list| (list, None))
                .collect();
            let mut user: Vec<_> = self
                .user_allowlists
                .iter()
                .map(|list| (list, None))
                .collect();
            // The marker verdict is per line, so reuse it for every hit on the same line.
            let mut marker_line: Option<(RangeInclusive<usize>, bool)> = None;
            let mut allowed = |whole, secret, start| {
                let candidate = MatchCandidate {
                    whole,
                    secret,
                    start,
                };
                let hides = |lists: &mut Vec<(&Allowlist, _)>| {
                    lists.iter_mut().any(|(list, line_cache)| {
                        list.allows(path, bytes, &rule.id, candidate, line_cache)
                    })
                };
                if hides(&mut allowlists) {
                    return true;
                }
                if hides(&mut user) {
                    self.allowlisted.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                let marked =
                    self.inline_ignore && has_ignore_marker(bytes, start, &mut marker_line);
                if marked {
                    self.inline_ignored.fetch_add(1, Ordering::Relaxed);
                }
                marked
            };
            if let Some(pattern) = rule
                .regex()
                .with_context(|| format!("rule {:?}", rule.id))?
            {
                for captures in pattern.captures_iter(bytes) {
                    let (Some(whole), Some(secret)) =
                        (captures.get(0), captures.get(rule.secret_group))
                    else {
                        continue;
                    };
                    if rule.entropy > 0.0 && !passes_entropy(secret.as_bytes(), rule.entropy) {
                        continue;
                    }
                    if !allowed(whole.as_bytes(), secret.as_bytes(), whole.start()) {
                        hits.push((rule, whole.range(), secret.range()));
                    }
                }
            } else if !allowed(b"", b"", 0) {
                hits.push((rule, 0..0, 0..0));
            }
        }
        let locations = positions(
            bytes,
            hits.iter().flat_map(|(_, span, _)| [span.start, span.end]),
        );
        Ok(hits
            .into_iter()
            .zip(locations.as_chunks::<2>().0)
            .map(|((rule, _, secret), [start, end])| Finding {
                rule_id: &rule.id,
                rule_description: &rule.description,
                replaces: &rule.replaces,
                secret_start_offset: secret.start,
                secret_end_offset: secret.end,
                line: start.line,
                col: start.col,
                col_utf16: start.col_utf16,
                end_line: end.line,
                end_col: end.col,
                end_col_utf16: end.col_utf16,
            })
            .collect())
    }
}

#[derive(Clone, Copy)]
struct MatchCandidate<'a> {
    whole: &'a [u8],
    secret: &'a [u8],
    start: usize,
}

impl Allowlist {
    fn allows(
        &self,
        path: &[u8],
        input: &[u8],
        rule: &str,
        candidate: MatchCandidate<'_>,
        line_cache: &mut Option<(RangeInclusive<usize>, bool)>,
    ) -> bool {
        if !self.rules.is_empty() && !self.rules.iter().any(|id| id == rule) {
            return false;
        }
        let checks = [
            (!self.paths.is_empty()).then(|| self.paths.iter().any(|regex| regex.is_match(path))),
            (!self.regexes.is_empty()).then(|| {
                let matches = |target| self.regexes.iter().any(|regex| regex.is_match(target));
                match self.target {
                    Target::Secret => matches(candidate.secret),
                    Target::Match => matches(candidate.whole),
                    Target::Line => {
                        if let Some((range, result)) = line_cache.as_ref()
                            && range.contains(&candidate.start)
                        {
                            return *result;
                        }
                        let line = line_at(input, candidate.start);
                        let result = matches(&input[*line.start()..*line.end()]);
                        *line_cache = Some((line, result));
                        result
                    }
                }
            }),
            (!self.stopwords.is_empty()).then(|| {
                self.stopwords.iter().any(|word| {
                    !word.is_empty()
                        && candidate
                            .secret
                            .windows(word.len())
                            .any(|span| span.eq_ignore_ascii_case(word.as_bytes()))
                })
            }),
        ];
        match self.condition {
            Condition::Or => checks.into_iter().flatten().any(|matched| matched),
            Condition::And => {
                checks.iter().any(Option::is_some)
                    && checks.into_iter().flatten().all(|matched| matched)
            }
        }
    }
}

const IGNORE_MARKER: &[u8] = b"basset:ignore";

/// The marker may sit on the finding's line, or start the comment on the line directly above it.
fn has_ignore_marker(
    input: &[u8],
    offset: usize,
    cache: &mut Option<(RangeInclusive<usize>, bool)>,
) -> bool {
    if let Some((range, marked)) = cache.as_ref()
        && range.contains(&offset)
    {
        return *marked;
    }
    let line = line_at(input, offset);
    let marked = marker_on_or_above(input, &line);
    *cache = Some((line, marked));
    marked
}

fn marker_on_or_above(input: &[u8], line: &RangeInclusive<usize>) -> bool {
    let contains = |range: &[u8]| {
        range
            .windows(IGNORE_MARKER.len())
            .any(|window| window == IGNORE_MARKER)
    };
    if contains(&input[*line.start()..*line.end()]) {
        return true;
    }
    // The line above counts only when its comment starts with the marker and holds nothing else,
    // so a code line that ends in a marker (`#define X ... // basset:ignore`) or follows a closed
    // block comment (`/* basset:ignore */ x = 1;`) cannot hide the line below it.
    const COMMENTS: [(&[u8], &[u8]); 8] = [
        (b"//", b""),
        (b"#", b""),
        (b"--", b""),
        (b";", b""),
        (b"%", b""),
        (b"/*", b"*/"),
        (b"*", b"*/"),
        (b"<!--", b"-->"),
    ];
    *line.start() > 0 && {
        let above = &input[*line_at(input, line.start() - 1).start()..line.start() - 1];
        let text = above.trim_ascii_start();
        COMMENTS.iter().any(|&(open, close)| {
            text.strip_prefix(open).is_some_and(|rest| {
                let rest = rest.trim_ascii_start();
                let rest = rest.strip_prefix(b"/").unwrap_or(rest).trim_ascii_start();
                let Some(rest) = rest.strip_prefix(IGNORE_MARKER) else {
                    return false;
                };
                // A closed block comment must end the line; an unclosed one continues below.
                close.is_empty()
                    || rest
                        .windows(close.len())
                        .position(|w| w == close)
                        .is_none_or(|at| rest[at + close.len()..].trim_ascii().is_empty())
            })
        })
    }
}

fn line_at(input: &[u8], offset: usize) -> RangeInclusive<usize> {
    let start = input[..offset]
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |i| i + 1);
    let end = input[offset..]
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(input.len(), |i| offset + i);
    // A match at the newline still belongs to this line; the regex does not read the newline.
    start..=end
}

fn passes_entropy(secret: &[u8], threshold: f64) -> bool {
    if secret.len() < 8 {
        return false;
    }
    let mut counts = [0usize; 256];
    for &byte in secret {
        counts[usize::from(byte)] += 1;
    }
    let entropy = counts
        .into_iter()
        .filter(|&count| count != 0)
        .fold(0.0, |sum, count| {
            let p = count as f64 / secret.len() as f64;
            sum - p * p.log2()
        });
    entropy >= threshold
}
