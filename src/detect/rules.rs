use anyhow::{Context, Result, bail, ensure};
use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    sync::OnceLock,
};

pub(super) const PATTERN_SIZE_LIMIT: usize = 100 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Origin {
    Custom,
    Bundled,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct AllowlistSpec {
    paths: Vec<String>,
    regexes: Vec<String>,
    stopwords: Vec<String>,
    target_rules: Vec<String>,
    regex_target: Target,
    condition: Condition,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Target {
    #[default]
    Secret,
    Match,
    Line,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub(super) enum Condition {
    #[default]
    Or,
    And,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct RuleSpec {
    id: String,
    description: String,
    regex: Option<String>,
    path: Option<String>,
    keywords: Vec<String>,
    secret_group: usize,
    entropy: f64,
    confidence: Option<String>,
    allowlist: Option<AllowlistSpec>,
    allowlists: Vec<AllowlistSpec>,
    provider: Option<String>,
    source: Option<String>,
    replaces: Vec<String>,
    #[serde(rename = "informed_by")]
    informed_by: Vec<String>,
    positives: Vec<Positive>,
    negatives: Vec<Negative>,
}

#[derive(Deserialize)]
struct Positive {
    before: String,
    secret: Vec<String>,
    after: String,
    fires: Vec<String>,
    #[cfg(test)]
    #[serde(default)]
    path: String,
}

impl Positive {
    fn bytes(&self) -> Vec<u8> {
        std::iter::once(&self.before)
            .chain(&self.secret)
            .chain(std::iter::once(&self.after))
            .flat_map(|part| part.bytes())
            .collect()
    }
}

#[derive(Deserialize)]
struct Negative {
    text: Vec<String>,
    #[cfg(test)]
    #[serde(default)]
    path: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RuleFile {
    rules: Vec<RuleSpec>,
    allowlist: Option<AllowlistSpec>,
    allowlists: Option<Vec<AllowlistSpec>>,
}

#[derive(Deserialize)]
pub(super) struct ReleasedIds {
    schema: u32,
    pub(super) providers: HashMap<String, String>,
    pub(super) verification: HashMap<String, String>,
}

impl ReleasedIds {
    pub(super) fn load() -> Result<Self> {
        let ids: Self = toml::from_str(include_str!("../../rules/released-ids.toml"))
            .map_err(|_| anyhow::anyhow!("invalid released ID registry"))?;
        ensure!(ids.schema == 1, "invalid released ID registry schema");
        Ok(ids)
    }

    fn validate(&self, spec: &RuleSpec) -> Result<()> {
        let route = crate::verify::provider_for_rule(&spec.id);
        if let Some(provider) = self.providers.get(&spec.id) {
            ensure!(
                spec.provider.as_ref() == Some(provider),
                "released ID belongs to provider {provider:?}"
            );
            ensure!(
                route == self.verification.get(&spec.id).map(String::as_str),
                "released ID changed verifiability or verification provider"
            );
        }
        for former in &spec.replaces {
            ensure!(
                self.providers.contains_key(former),
                "unknown released ID {former:?} in replaces"
            );
            ensure!(
                route == self.verification.get(former).map(String::as_str),
                "replaces {former:?} with different verifiability or verification provider"
            );
        }
        Ok(())
    }
}

pub(crate) struct Rule {
    pub(crate) id: String,
    pub(crate) description: String,
    pub(super) origin: Origin,
    pub(super) enabled: bool,
    pub(super) replaces: Vec<String>,
    pub(super) pattern: Option<RulePattern>,
    pub(super) path: Option<Regex>,
    pub(super) keywords: Vec<String>,
    pub(super) entropy: f64,
    pub(super) secret_group: usize,
    pub(crate) confidence: Confidence,
    pub(super) allowlists: Vec<Allowlist>,
}

pub(super) struct RulePattern {
    source: String,
    compiled: OnceLock<Result<Regex>>,
}

impl Rule {
    pub(super) fn regex(&self) -> Result<Option<&Regex>> {
        self.pattern
            .as_ref()
            .map(|pattern| {
                pattern
                    .compiled
                    .get_or_init(|| {
                        let compiled = compile_pattern(&pattern.source, "regex", true)?;
                        ensure!(
                            self.secret_group < compiled.captures_len(),
                            "secretGroup is not a capture group"
                        );
                        Ok(compiled)
                    })
                    .as_ref()
                    .map_err(|error| anyhow::anyhow!("{error}"))
            })
            .transpose()
    }
}

pub(super) struct Allowlist {
    pub(super) paths: Vec<Regex>,
    pub(super) regexes: Vec<Regex>,
    pub(super) stopwords: Vec<String>,
    pub(super) rules: Vec<String>,
    pub(super) target: Target,
    pub(super) condition: Condition,
}

fn compile_pattern(value: &str, what: &str, unicode: bool) -> Result<Regex> {
    let build = |pattern: &str| {
        RegexBuilder::new(pattern)
            .unicode(unicode)
            .size_limit(PATTERN_SIZE_LIMIT)
            .dfa_size_limit(if unicode { 2 << 20 } else { 8 << 20 })
            .build()
    };
    build(value)
        .or_else(|error| match error {
            regex::Error::Syntax(_) => {
                let escaped = escape_bare_open_braces(value);
                if escaped == value {
                    Err(error)
                } else {
                    build(&escaped)
                }
            }
            _ => Err(error),
        })
        .map_err(|_| anyhow::anyhow!("invalid {what} or compiled size exceeds limit"))
}

// Legacy files can use bare literal braces. Valid patterns are never rewritten.
fn escape_bare_open_braces(value: &str) -> String {
    let mut output = String::new();
    let mut escaped = false;
    let mut allows_braces = false;
    let mut classes: usize = 0;
    for (i, ch) in value.char_indices() {
        if escaped {
            allows_braces = matches!(ch, 'p' | 'P' | 'x' | 'u' | 'U' | 'b');
            escaped = false;
        } else {
            match ch {
                '\\' => escaped = true,
                '[' => classes += 1,
                ']' => classes = classes.saturating_sub(1),
                '{' if classes == 0 && !allows_braces => {
                    let following = value[i + 1..].bytes().find(|b| !b.is_ascii_whitespace());
                    if !following.is_some_and(|b| b.is_ascii_digit() || b == b',') {
                        output.push('\\');
                    }
                }
                _ => {}
            }
            allows_braces = false;
        }
        output.push(ch);
    }
    output
}

impl AllowlistSpec {
    fn compile(self) -> Result<Allowlist> {
        let compile = |values: Vec<String>, kind| {
            values
                .into_iter()
                .map(|value| compile_pattern(&value, kind, true))
                .collect::<Result<_>>()
        };
        Ok(Allowlist {
            paths: compile(self.paths, "allowlist path")?,
            regexes: compile(self.regexes, "allowlist regex")?,
            stopwords: self.stopwords,
            rules: self.target_rules,
            target: self.regex_target,
            condition: self.condition,
        })
    }
}

impl RuleSpec {
    fn validate_bundled(&self) -> Result<()> {
        let id_valid = self.id.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
        ensure!(
            self.id == "generic-api-key" || (self.id.contains('.') && id_valid),
            "expected a namespaced ID"
        );
        ensure!(
            self.provider
                .as_ref()
                .is_some_and(|value| !value.trim().is_empty()),
            "missing provider"
        );
        ensure!(!self.description.trim().is_empty(), "missing description");
        ensure!(
            self.regex.as_ref().is_some_and(|value| !value.is_empty()),
            "missing regex"
        );
        let source = self
            .source
            .as_deref()
            .and_then(|s| s.parse::<ureq::http::Uri>().ok());
        ensure!(
            source.is_some_and(|uri| uri.scheme_str() == Some("https")
                && uri
                    .authority()
                    .is_some_and(|a| !a.host().is_empty() && !a.as_str().contains('@'))),
            "missing or invalid HTTPS source"
        );
        ensure!(
            !self.positives.is_empty()
                && self.positives.iter().all(|example| {
                    example.secret.len() >= 2
                        && example.secret.iter().all(|part| !part.is_empty())
                        && example.fires.contains(&self.id)
                }),
            "expected a fragmented positive example naming this rule"
        );
        ensure!(
            self.negatives.len() >= 2
                && self
                    .negatives
                    .iter()
                    .all(|example| { example.text.iter().any(|part| !part.is_empty()) }),
            "expected at least two nonempty negative examples"
        );
        ensure!(
            !self.informed_by.is_empty() && self.informed_by.iter().all(|id| !id.trim().is_empty()),
            "expected informed_by naming the reference rules read"
        );
        let mut replaced = HashSet::new();
        ensure!(
            self.replaces
                .iter()
                .all(|id| !id.trim().is_empty() && replaced.insert(id)),
            "empty or duplicate ID in replaces"
        );
        ensure!(
            !self.keywords.is_empty()
                && self.keywords.iter().all(|keyword| {
                    keyword.len() >= 3 && !keyword.bytes().any(|b| b.is_ascii_uppercase())
                }),
            "bundled rules require keywords of at least three bytes in lowercase"
        );
        let keywords = aho_corasick::AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&self.keywords)
            .map_err(|_| anyhow::anyhow!("invalid keyword index"))?;
        let mut seen = HashSet::new();
        for example in &self.positives {
            let bytes = example.bytes();
            seen.extend(
                keywords
                    .find_overlapping_iter(&bytes)
                    .map(|hit| hit.pattern()),
            );
        }
        ensure!(
            seen.len() == self.keywords.len(),
            "keyword missing from all positive examples"
        );
        Ok(())
    }

    fn compile(self, origin: Origin, released: Option<&ReleasedIds>) -> Result<Rule> {
        let confidence = match self.confidence.as_deref() {
            Some("low") => Confidence::Low,
            Some("medium") => Confidence::Medium,
            Some("high") => Confidence::High,
            None if origin != Origin::Bundled => Confidence::High,
            _ => bail!("invalid or missing confidence"),
        };
        ensure!(
            self.keywords.iter().all(|keyword| !keyword.is_empty()),
            "empty keyword"
        );
        if let Some(released) = released {
            self.validate_bundled()?;
            released.validate(&self)?;
        }
        let path = self
            .path
            .as_deref()
            .map(|value| compile_pattern(value, "path", true))
            .transpose()?;
        ensure!(
            self.regex.is_some() || path.is_some(),
            "rule needs regex or path"
        );
        let allowlists = self
            .allowlist
            .into_iter()
            .chain(self.allowlists)
            .map(AllowlistSpec::compile)
            .collect::<Result<_>>()?;
        let rule = Rule {
            id: self.id,
            description: self.description,
            origin,
            enabled: true,
            replaces: if origin == Origin::Bundled {
                self.replaces
            } else {
                Vec::new()
            },
            pattern: self.regex.map(|source| RulePattern {
                source,
                compiled: OnceLock::new(),
            }),
            path,
            keywords: self.keywords,
            entropy: self.entropy,
            secret_group: self.secret_group,
            confidence,
            allowlists,
        };
        // Rules must fail before scanning.
        rule.regex()?;
        Ok(rule)
    }
}

/// Entries of a user-owned `--allowlist` file. Unknown keys fail so a typo cannot leave an entry inert.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserFile {
    allowlists: Vec<UserAllowlist>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct UserAllowlist {
    paths: Vec<String>,
    regexes: Vec<String>,
    stopwords: Vec<String>,
    target_rules: Vec<String>,
    regex_target: Target,
    condition: Option<Condition>,
}

/// An entry hides a finding only when every condition it declares matches, unless it says `OR`.
pub(super) fn load_user(text: &str) -> Result<Vec<Allowlist>> {
    let file: UserFile =
        toml::from_str(text).map_err(|_| anyhow::anyhow!("invalid allowlist TOML"))?;
    ensure!(!file.allowlists.is_empty(), "allowlist declares no entries");
    file.allowlists
        .into_iter()
        .map(|entry| {
            AllowlistSpec {
                paths: entry.paths,
                regexes: entry.regexes,
                stopwords: entry.stopwords,
                target_rules: entry.target_rules,
                regex_target: entry.regex_target,
                condition: entry.condition.unwrap_or(Condition::And),
            }
            .compile()
        })
        .collect()
}

pub(super) fn load(text: &str, origin: Origin) -> Result<(Vec<Rule>, Vec<Allowlist>)> {
    let file: RuleFile = toml::from_str(text).map_err(|_| anyhow::anyhow!("invalid rule TOML"))?;
    ensure!(
        origin != Origin::Custom || (file.allowlist.is_none() && file.allowlists.is_none()),
        "custom files cannot declare global allowlists"
    );
    let released = (origin == Origin::Bundled && !file.rules.is_empty())
        .then(ReleasedIds::load)
        .transpose()?;
    let mut ids = HashSet::new();
    let mut rules = Vec::new();
    for spec in file.rules {
        ensure!(!spec.id.trim().is_empty(), "rule has empty ID");
        ensure!(
            ids.insert(spec.id.clone()),
            "duplicate rule ID {:?}",
            spec.id
        );
        let id = spec.id.clone();
        rules.push(
            spec.compile(origin, released.as_ref())
                .with_context(|| format!("rule {id:?}"))?,
        );
    }
    let allowlists = file
        .allowlist
        .into_iter()
        .chain(file.allowlists.into_iter().flatten())
        .map(AllowlistSpec::compile)
        .collect::<Result<_>>()
        .context("global allowlists")?;
    Ok((rules, allowlists))
}

#[cfg(test)]
pub(super) fn check_examples(text: &str, global: Option<&str>) -> Result<()> {
    use std::collections::BTreeSet;
    let (detector, _) = super::Detector::from_catalogs(text, global, None, Confidence::Low)?;
    let catalog: RuleFile =
        toml::from_str(text).map_err(|_| anyhow::anyhow!("invalid rule TOML"))?;
    for rule in catalog.rules {
        for (index, example) in rule.positives.iter().enumerate() {
            let bytes = example.bytes();
            let hits = detector.scan(&example.path, &bytes)?;
            let start = example.before.len();
            let end = bytes.len() - example.after.len();
            ensure!(
                hits.iter().any(|hit| hit.rule_id == rule.id
                    && (hit.secret_start_offset, hit.secret_end_offset) == (start, end)),
                "rule {:?} positive {} did not report the exact secret span",
                rule.id,
                index + 1
            );
            let actual: BTreeSet<_> = hits.iter().map(|hit| hit.rule_id).collect();
            let expected: BTreeSet<_> = example.fires.iter().map(String::as_str).collect();
            ensure!(
                actual == expected,
                "rule {:?} positive {} expected rules {expected:?}, fired {actual:?}",
                rule.id,
                index + 1
            );
        }
        for (index, example) in rule.negatives.iter().enumerate() {
            let bytes = example.text.concat();
            ensure!(
                !detector
                    .scan(&example.path, bytes.as_bytes())?
                    .iter()
                    .any(|hit| hit.rule_id == rule.id),
                "rule {:?} matched negative {}",
                rule.id,
                index + 1
            );
        }
    }
    Ok(())
}
