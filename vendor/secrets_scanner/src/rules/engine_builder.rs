use std::collections::{BTreeSet, HashMap, HashSet};

use aho_corasick::AhoCorasick;
use log::{debug, info, warn};

use super::{CompiledRule, LazyRegex, RuleEngine, RuleRef};
use crate::error::ScannerError;
use crate::rules::allowlist::CompiledAllowlist;
use crate::rules::merge::{detection_equivalent, merge_sources, MergeSource};
use crate::rules::validation::{
    compile_bytes_regex, compile_bytes_regex_set, compile_regex, validate_rules_toml, Confidence,
    RulesetConfig,
};

/// Decoupled builder function that parses TOML rules and constructs the compiled `RuleEngine`.
pub(super) fn build_from_toml(
    toml_str: &str,
    lazy_detection_regexes: bool,
) -> Result<(RuleEngine, Vec<String>), ScannerError> {
    build_from_config(toml::from_str(toml_str)?, lazy_detection_regexes)
}

fn build_from_config(
    config: RulesetConfig,
    lazy_detection_regexes: bool,
) -> Result<(RuleEngine, Vec<String>), ScannerError> {
    let mut keyworded_rules = Vec::new();
    let mut unkeyworded_rules = Vec::new();
    let mut unkeyworded_set_patterns = Vec::new();
    let mut unkeyworded_set_rule_indices = Vec::new();
    let mut path_only_rules = Vec::new();
    let mut unique_keywords: Vec<String> = Vec::new();
    let mut keyword_to_rules: Vec<Vec<usize>> = Vec::new();
    let mut keyword_map = std::collections::HashMap::new();
    let mut skipped = 0usize;
    // Strict-validation report. Collected alongside the lenient build so a
    // strict caller can reject without a second pass; the build itself is
    // unaffected by what lands here.
    let mut issues: Vec<String> = Vec::new();

    // Structural ID checks (cheap, no regex) — mirror `validate_rules_toml`.
    let mut seen_ids = std::collections::HashSet::new();
    for rule_config in &config.rules {
        if rule_config.id.trim().is_empty() {
            issues.push("a rule has an empty ID".to_string());
        } else if !seen_ids.insert(rule_config.id.as_str()) {
            issues.push(format!("duplicate rule ID: '{}'", rule_config.id));
        }
        if rule_config.regex.is_none() && rule_config.path.is_none() {
            issues.push(format!(
                "rule '{}' must define at least one detection predicate: regex or path",
                rule_config.id
            ));
        }
        for (kw_idx, keyword) in rule_config.keywords.iter().enumerate() {
            if keyword.trim().is_empty() {
                issues.push(format!(
                    "rule '{}' has an empty keyword at index {}",
                    rule_config.id, kw_idx
                ));
            }
        }
    }

    for rule_config in &config.rules {
        // An invalid confidence drops the rule; it must not default to `high`.
        let confidence = match rule_config.resolved_confidence() {
            Ok(confidence) => confidence,
            Err(message) => {
                warn!("[engine] Warning: {message}; skipping rule");
                issues.push(message);
                skipped += 1;
                continue;
            }
        };

        // The bundled engine defers detection regexes until a keyword candidate;
        // strict/eager engine construction still validates and compiles them now.
        let regex = if let Some(ref reg_str) = rule_config.regex {
            if lazy_detection_regexes {
                Some(LazyRegex::new(&rule_config.id, reg_str))
            } else {
                match compile_bytes_regex(reg_str) {
                    Ok(re) => Some(LazyRegex::with_compiled(&rule_config.id, reg_str, re)),
                    Err(e) => {
                        warn!(
                            "[engine] Warning: skipping rule '{}' — invalid regex: {}",
                            rule_config.id, e
                        );
                        issues.push(format!(
                            "rule '{}' has an invalid detection regex: {}",
                            rule_config.id, e
                        ));
                        skipped += 1;
                        continue;
                    }
                }
            }
        } else {
            None
        };

        // Validate that secret_group index is within bounds of the regex's capture groups
        let mut secret_group = rule_config.secret_group;
        if !lazy_detection_regexes {
            if let (Some(ref re), Some(g)) = (&regex, secret_group) {
                let re = re.get().expect("eager regex is initialized");
                if g >= re.captures_len() {
                    warn!(
                        "[engine] Warning: rule '{}' has secret_group {} but regex only has {} capture groups. Falling back to default group selection.",
                        rule_config.id,
                        g,
                        re.captures_len()
                    );
                    // Record for the strict report so `Scanner::from_toml`/`from_file`
                    // rejects an explicit `--rules` file with an out-of-range group
                    // (it silently shifts the entropy/redaction/fingerprint span). The
                    // lenient bundled/cached tiers ignore `issues` and still downgrade.
                    issues.push(format!(
                        "rule '{}' has secret_group {} but its regex has only {} capture group(s)",
                        rule_config.id,
                        g,
                        re.captures_len()
                    ));
                    secret_group = None;
                }
            }
        }

        // Compile path filter
        let path_filter = match &rule_config.path {
            Some(p) => match compile_regex(p) {
                Ok(re) => Some(re),
                Err(e) => {
                    warn!(
                        "[engine] Warning: rule '{}' has invalid path regex: {}",
                        rule_config.id, e
                    );
                    issues.push(format!(
                        "rule '{}' has an invalid path regex: {}",
                        rule_config.id, e
                    ));
                    None
                }
            },
            None => None,
        };

        // Compile per-rule allowlists. A compiled allowlist that ends up with
        // fewer paths/regexes than the source had means one failed to compile
        // (logged inside the compile fn); surface it in the strict report.
        let mut allowlists = Vec::new();
        for al in &rule_config.allowlists {
            let compiled = CompiledAllowlist::compile_rule_allowlist(al, &rule_config.id);
            if compiled.paths.len() < al.paths.len() || compiled.regexes.len() < al.regexes.len() {
                issues.push(format!(
                    "rule '{}' has an invalid allowlist regex",
                    rule_config.id
                ));
            }
            allowlists.push(compiled);
        }

        let compiled_rule = CompiledRule {
            id: rule_config.id.clone(),
            description: rule_config.description.clone().unwrap_or_default(),
            regex,
            entropy_threshold: rule_config.entropy,
            keywords: rule_config
                .keywords
                .iter()
                .map(|k| k.to_lowercase())
                .collect(),
            path_filter,
            allowlists,
            secret_group,
            confidence,
        };

        let is_path_only = compiled_rule.regex.is_none() && compiled_rule.path_filter.is_some();

        if rule_config.keywords.is_empty() {
            let rule_idx = unkeyworded_rules.len();
            if is_path_only {
                path_only_rules.push(RuleRef::Unkeyworded(rule_idx));
            } else if !lazy_detection_regexes {
                if let Some(ref reg_str) = rule_config.regex {
                    unkeyworded_set_patterns.push(reg_str.clone());
                    unkeyworded_set_rule_indices.push(rule_idx);
                }
            }
            unkeyworded_rules.push(compiled_rule);
        } else {
            let rule_idx = keyworded_rules.len();
            if is_path_only {
                path_only_rules.push(RuleRef::Keyworded(rule_idx));
            }
            let mut seen_rule_keywords = std::collections::BTreeSet::new();
            for kw in &rule_config.keywords {
                let kw_lower = kw.to_lowercase();
                if !seen_rule_keywords.insert(kw_lower.clone()) {
                    continue;
                }
                let idx = *keyword_map.entry(kw_lower.clone()).or_insert_with(|| {
                    unique_keywords.push(kw_lower);
                    keyword_to_rules.push(Vec::new());
                    unique_keywords.len() - 1
                });
                keyword_to_rules[idx].push(rule_idx);
            }
            keyworded_rules.push(compiled_rule);
        }
    }

    if skipped > 0 {
        warn!("[engine] Skipped {skipped} rules with invalid regex patterns");
    }

    let unkeyworded_regex_set = if lazy_detection_regexes {
        None
    } else if unkeyworded_set_patterns.is_empty() {
        None
    } else {
        match compile_bytes_regex_set(&unkeyworded_set_patterns) {
            Ok(set) => Some(set),
            Err(e) => {
                warn!(
                    "[engine] Warning: unkeyworded RegexSet prefilter disabled; falling back to per-rule scans: {e}"
                );
                unkeyworded_set_rule_indices.clear();
                None
            }
        }
    };

    // Compute unique first bytes for memchr pre-filter
    let mut first_bytes: Vec<u8> = unique_keywords
        .iter()
        .filter_map(|kw| kw.as_bytes().first().copied())
        .collect();
    first_bytes.sort_unstable();
    first_bytes.dedup();

    // Build Aho-Corasick automaton (case-insensitive for keywords, DFA for speed)
    let ac = AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .kind(Some(aho_corasick::AhoCorasickKind::DFA))
        .build(&unique_keywords)?;
    debug!(
        "[engine] Aho-Corasick DFA built for {} unique keywords",
        unique_keywords.len()
    );

    // Compile global allowlists (same drop-detection as per-rule allowlists).
    let mut global_allowlists = Vec::new();
    if let Some(ref al) = config.allowlist {
        let compiled = CompiledAllowlist::compile_global_allowlist(al);
        if compiled.paths.len() < al.paths.len() || compiled.regexes.len() < al.regexes.len() {
            issues.push("global allowlist has an invalid regex".to_string());
        }
        global_allowlists.push(compiled);
    }
    for al in &config.allowlists {
        let compiled = CompiledAllowlist::compile_global_allowlist(al);
        if compiled.paths.len() < al.paths.len() || compiled.regexes.len() < al.regexes.len() {
            let label = al.id.as_deref().unwrap_or("(unnamed)");
            issues.push(format!("global allowlist '{label}' has an invalid regex"));
        }
        global_allowlists.push(compiled);
    }

    info!(
        "[engine] Loaded {} rules ({} keyworded, {} unkeyworded, {} unique keywords, {} first-bytes for memchr)",
        keyworded_rules.len() + unkeyworded_rules.len(),
        keyworded_rules.len(),
        unkeyworded_rules.len(),
        unique_keywords.len(),
        first_bytes.len(),
    );

    Ok((
        RuleEngine {
            ac,
            keyword_to_rules,
            keyworded_rules,
            unkeyworded_rules,
            unkeyworded_regex_set,
            unkeyworded_set_rule_indices,
            path_only_rules,
            global_allowlists,
            keyword_first_bytes: first_bytes,
        },
        issues,
    ))
}

/// One rule of a rules TOML, with what the bundled filter and merge need.
struct SourceRule {
    id: String,
    regex: Option<String>,
    confidence: Confidence,
    value: toml::Value,
}

/// A rules TOML split into its rules and its remaining top-level keys.
struct SourceRules {
    table: toml::Table,
    rules: Vec<SourceRule>,
}

fn split_source_rules(toml_str: &str) -> Result<SourceRules, ScannerError> {
    let config: RulesetConfig = toml::from_str(toml_str)?;
    let mut table: toml::Table = toml::from_str(toml_str)?;
    let values = match table.remove("rules") {
        Some(toml::Value::Array(values)) => values,
        _ => Vec::new(),
    };
    let rules = values
        .into_iter()
        .zip(config.rules)
        .map(|(value, rule)| {
            let confidence = rule
                .resolved_confidence()
                .map_err(|message| ScannerError::InvalidRules(vec![message]))?;
            Ok(SourceRule {
                id: rule.id,
                regex: rule.regex,
                confidence,
                value,
            })
        })
        .collect::<Result<Vec<_>, ScannerError>>()?;
    Ok(SourceRules { table, rules })
}

/// Serializes a source back to TOML with only `rules` replaced by `rules`.
fn source_toml(mut table: toml::Table, rules: Vec<SourceRule>) -> Result<String, ScannerError> {
    let values = rules.into_iter().map(|rule| rule.value).collect();
    table.insert("rules".to_string(), toml::Value::Array(values));
    toml::to_string(&toml::Value::Table(table)).map_err(|_| merge_failure())
}

fn duplicate_id_error(ids: BTreeSet<&str>) -> ScannerError {
    ScannerError::InvalidRules(vec![format!(
        "duplicate custom rule ID(s): {:?}",
        ids.into_iter().collect::<Vec<_>>()
    )])
}

fn merge_failure() -> ScannerError {
    ScannerError::InvalidRules(vec![
        "could not merge custom rules with the bundled catalog".into(),
    ])
}

/// Index bundled rules by their exact regex so equivalent-rule checks only
/// inspect candidates with the same pattern.
fn index_bundled_by_regex(bundled: &[SourceRule]) -> HashMap<&str, Vec<&SourceRule>> {
    let mut by_regex = HashMap::new();
    for rule in bundled {
        if let Some(regex) = rule.regex.as_deref() {
            by_regex.entry(regex).or_insert_with(Vec::new).push(rule);
        }
    }
    by_regex
}

/// Whether a bundled rule of higher confidence is detection-equivalent to `custom`.
/// Such a custom rule is dropped so the bundled rule keeps its confidence.
fn dominated_by_bundled(
    custom: &SourceRule,
    bundled_by_regex: &HashMap<&str, Vec<&SourceRule>>,
) -> bool {
    let Some(regex) = custom.regex.as_deref() else {
        return false;
    };
    bundled_by_regex.get(regex).is_some_and(|candidates| {
        candidates.iter().any(|rule| {
            rule.confidence > custom.confidence && detection_equivalent(&rule.value, &custom.value)
        })
    })
}

/// Builds the engine from the bundled catalog plus `custom_toml`, keeping only
/// rules at or above `minimum_confidence`. Every custom rule is validated and
/// every custom ID is checked against the whole catalog before any rule is
/// dropped, so a filtered-out rule cannot smuggle an invalid or duplicate ID.
pub(super) fn build_from_bundled_with_rules(
    custom_toml: &str,
    minimum_confidence: Confidence,
) -> Result<RuleEngine, ScannerError> {
    if let Err(errors) = validate_rules_toml(custom_toml) {
        return Err(ScannerError::InvalidRules(errors));
    }
    let custom_config: RulesetConfig = toml::from_str(custom_toml)?;
    if custom_config.allowlist.is_some() || !custom_config.allowlists.is_empty() {
        return Err(ScannerError::InvalidRules(vec![
            "custom global allowlists are not allowed in an additive rules file".into(),
        ]));
    }
    // Without custom rules nothing needs merging: parse the catalog once instead of
    // round-tripping it through TOML, which dominated startup time.
    if custom_config.rules.is_empty() {
        let mut bundled: RulesetConfig = toml::from_str(crate::rules::BUNDLED_RULES)?;
        bundled.rules.retain(|rule| {
            rule.resolved_confidence()
                .map_or(true, |confidence| confidence >= minimum_confidence)
        });
        return build_from_config(bundled, true).map(|(engine, _)| engine);
    }
    let custom = split_source_rules(custom_toml)?;
    let bundled = split_source_rules(crate::rules::BUNDLED_RULES)?;

    let bundled_ids = bundled
        .rules
        .iter()
        .map(|rule| rule.id.as_str())
        .collect::<HashSet<_>>();
    let duplicate_ids = custom
        .rules
        .iter()
        .map(|rule| rule.id.as_str())
        .filter(|id| bundled_ids.contains(id))
        .collect::<BTreeSet<_>>();
    if !duplicate_ids.is_empty() {
        return Err(duplicate_id_error(duplicate_ids));
    }

    let SourceRules {
        table: bundled_table,
        rules: bundled_rules,
    } = bundled;
    let kept_bundled = bundled_rules
        .into_iter()
        .filter(|rule| rule.confidence >= minimum_confidence)
        .collect::<Vec<_>>();
    let bundled_by_regex = index_bundled_by_regex(&kept_bundled);
    let kept_custom = custom
        .rules
        .into_iter()
        .filter(|rule| rule.confidence >= minimum_confidence)
        .filter(|rule| !dominated_by_bundled(rule, &bundled_by_regex))
        .collect::<Vec<_>>();

    let custom_toml = source_toml(custom.table, kept_custom)?;
    let bundled_toml = source_toml(bundled_table, kept_bundled)?;
    let (merged, report) = merge_sources(vec![
        MergeSource {
            name: "custom".into(),
            priority: 1,
            toml: custom_toml,
        },
        MergeSource {
            name: "bundled".into(),
            priority: 0,
            toml: bundled_toml,
        },
    ])
    .map_err(|_| merge_failure())?;

    if !report.id_collisions.is_empty() {
        return Err(duplicate_id_error(
            report
                .id_collisions
                .iter()
                .map(|collision| collision.dropped_id.as_str())
                .collect(),
        ));
    }

    build_from_toml(&merged, true).map(|(engine, _)| engine)
}
