use super::rules::{Condition, Target};
use super::{Confidence, Detector, Origin};
use crate::{archive, decode};
use secrets_scanner::rules::BUNDLED_RULES;
use secrets_scanner::rules::validation::Confidence as PublishedConfidence;
use secrets_scanner::{ScanConfig, Scanner};
use std::{path::Path, process::Command};
use toml::Value;

fn text<'a>(value: &'a Value, field: &str) -> Option<&'a str> {
    value.get(field).and_then(Value::as_str)
}

fn list<'a>(value: &'a Value, field: &str) -> &'a [Value] {
    value
        .get(field)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn assert_patterns(compiled: Option<&str>, raw: Option<&str>, field: &str) {
    if compiled == raw {
        return;
    }
    // A legacy file can contain literal brace syntax that wasn't escaped.
    let original = raw.expect("no pattern should have been added");
    assert!(
        original.contains('{'),
        "unexpected normalization in {field}"
    );
    assert_eq!(
        compiled.map(|pattern| pattern.replace("\\{", "{")),
        Some(original.replace("\\{", "{")),
        "compiled {field} differs beyond escaping a literal brace"
    );
}

fn assert_catalog_structure(detector: &Detector) {
    let source: Value = toml::from_str(BUNDLED_RULES).unwrap();
    let rules = list(&source, "rules");
    let released = super::rules::ReleasedIds::load().unwrap();
    assert_eq!(detector.rules().len(), rules.len());
    for (rule, spec) in detector.rules().iter().zip(rules) {
        assert!(
            released.providers.contains_key(&rule.id),
            "missing released ID {:?}",
            rule.id
        );
        assert_eq!(
            released.verification.get(&rule.id).map(String::as_str),
            crate::verify::provider_for_rule(&rule.id),
            "route changed for {:?}",
            rule.id
        );
        assert_eq!(Some(rule.id.as_str()), text(spec, "id"));
        assert_eq!(rule.description, text(spec, "description").unwrap_or(""));
        assert_eq!(
            rule.keywords,
            list(spec, "keywords")
                .iter()
                .map(|x| x.as_str().unwrap())
                .collect::<Vec<_>>()
        );
        assert_patterns(
            rule.regex().unwrap().map(|r| r.as_str()),
            text(spec, "regex"),
            "regex",
        );
        assert_patterns(
            rule.path.as_ref().map(|r| r.as_str()),
            text(spec, "path"),
            "path",
        );
        assert_eq!(
            rule.entropy,
            spec.get("entropy")
                .and_then(|v| v.as_float().or_else(|| v.as_integer().map(|n| n as f64)))
                .unwrap_or(0.0)
        );
        assert_eq!(
            rule.secret_group,
            spec.get("secretGroup")
                .and_then(Value::as_integer)
                .unwrap_or(0) as usize
        );
        assert_eq!(
            rule.confidence,
            match text(spec, "confidence") {
                Some("low") => Confidence::Low,
                Some("high") | None => Confidence::High,
                _ => Confidence::Medium,
            }
        );
        assert_allowlists(&rule.allowlists, spec);
    }
    assert_allowlists(&detector.allowlists[Origin::Transitional as usize], &source);
}

fn assert_allowlists(compiled: &[super::Allowlist], spec: &Value) {
    let raw: Vec<_> = spec
        .get("allowlist")
        .into_iter()
        .chain(list(spec, "allowlists"))
        .collect();
    assert_eq!(compiled.len(), raw.len());
    for (actual, expected) in compiled.iter().zip(raw) {
        for (patterns, field) in [(&actual.paths, "paths"), (&actual.regexes, "regexes")] {
            assert_eq!(patterns.len(), list(expected, field).len());
            for (regex, before) in patterns.iter().zip(list(expected, field)) {
                assert_patterns(Some(regex.as_str()), before.as_str(), field);
            }
        }
        assert_eq!(
            actual.stopwords,
            list(expected, "stopwords")
                .iter()
                .map(|x| x.as_str().unwrap())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            actual.rules,
            list(expected, "targetRules")
                .iter()
                .map(|x| x.as_str().unwrap())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            matches!(actual.condition, Condition::And),
            text(expected, "condition") == Some("AND")
        );
        assert_eq!(
            match actual.target {
                Target::Secret => "secret",
                Target::Match => "match",
                Target::Line => "line",
            },
            text(expected, "regexTarget").unwrap_or("secret")
        );
    }
}

fn expand_case(
    path: &str,
    bytes: Vec<u8>,
    depth: u32,
    budget: &mut archive::Budget,
    cases: &mut Vec<(String, Vec<u8>)>,
) {
    if let Some(kind) = archive::detect(&bytes).filter(|_| depth < 3) {
        let stop = archive::for_each(kind, &bytes, budget, &mut |name, data, budget| {
            let nested = name.map_or_else(|| path.to_owned(), |name| format!("{path}!{name}"));
            expand_case(&nested, data, depth + 1, budget, cases);
            Ok(())
        })
        .unwrap();
        assert!(stop.is_none(), "incomplete internal archive fixture");
    } else {
        let mut remaining = decode::MAX_DECODED_BYTES;
        let decoded = decode::expand(&bytes, 5, &mut remaining);
        cases.push((path.to_owned(), bytes));
        for layer in decoded {
            assert!(!layer.truncated);
            cases.push((path.to_owned(), layer.bytes));
        }
    }
}

fn append_history(root: &Path, cases: &mut Vec<(String, Vec<u8>)>) {
    let labels: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("labels.json")).unwrap()).unwrap();
    for case in labels["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["source"] == "git")
    {
        let commit = case["commit"].as_str().unwrap();
        let mut git = Command::new("git");
        git.arg("-C").arg(root.join("repo"));
        let path = match case["field"].as_str().unwrap() {
            "message" => {
                git.args(["show", "-s", "--format=%B", commit]);
                format!("{commit}:message")
            }
            "notes" => {
                git.args(["notes", "show", commit]);
                format!("{commit}:notes")
            }
            "file" => {
                let path = case["path"].as_str().unwrap();
                git.args(["show", &format!("{commit}:{path}")]);
                path.to_owned()
            }
            _ => panic!("unexpected internal Git fixture field"),
        };
        let output = git.output().unwrap();
        assert!(
            output.status.success(),
            "could not read internal Git fixture"
        );
        expand_case(&path, output.stdout, 0, &mut archive::Budget::new(), cases);
    }
}

#[test]
#[ignore = "compiles the entire transitional catalog; run explicitly before CLI integration"]
fn transitional_catalog_and_static_corpus_match() {
    let previous = Scanner::from_bundled_with_confidence(PublishedConfidence::Medium)
        .unwrap()
        .with_config(ScanConfig {
            honor_allow_markers: false,
            ..ScanConfig::default()
        });
    let current =
        Detector::compile(BUNDLED_RULES, Origin::Transitional, Confidence::Medium).unwrap();
    assert_eq!(
        current.rules().len(),
        Scanner::bundled_rule_count().unwrap()
    );
    assert_eq!(current.rule_count(), previous.engine().rule_count());
    let mut cases = Vec::new();
    let corpus = std::env::var_os("BASSET_DIFFERENTIAL_CORPUS");
    if let Some(root) = &corpus {
        let root = Path::new(root);
        for subdir in ["files", "encoded", "archives"] {
            for entry in walkdir::WalkDir::new(root.join(subdir)) {
                let entry = entry.unwrap();
                if entry.file_type().is_file() {
                    let data = std::fs::read(entry.path()).unwrap();
                    let path = entry.path().strip_prefix(root).unwrap().to_string_lossy();
                    expand_case(&path, data, 0, &mut archive::Budget::new(), &mut cases);
                }
            }
        }
        append_history(root, &mut cases);
    }
    let sample = [
        b"ghp_".as_slice(),
        b"tKq48jWv5GTrGmT09aBq",
        b"9Cd3ZFpQ2WmF0E15",
    ]
    .concat();
    cases.push((
        "sample.cfg".to_owned(),
        [b"\xc3\xa9\xff\0token = ".as_slice(), &sample, b"\r\n"].concat(),
    ));
    cases.push((
        "ordinary.txt".to_owned(),
        b"ignored fixture\nline two\n".to_vec(),
    ));

    let mut matched_rules = std::collections::BTreeSet::new();
    for (path, bytes) in cases {
        let first = previous.scan_bytes_detailed(&path, &bytes);
        assert!(!first.findings_truncated);
        let second = current.scan(&path, &bytes).unwrap();
        let reference: Vec<_> = first
            .findings
            .iter()
            .map(|m| {
                (
                    m.rule_id.as_str(),
                    m.secret_start_offset,
                    m.secret_end_offset,
                    m.line,
                    m.col,
                    m.col_utf16,
                )
            })
            .collect();
        let actual: Vec<_> = second
            .iter()
            .map(|m| {
                (
                    m.rule_id,
                    m.secret_start_offset,
                    m.secret_end_offset,
                    m.line,
                    m.col,
                    m.col_utf16,
                )
            })
            .collect();
        assert_eq!(reference, actual, "detection differed for {path}");
        matched_rules.extend(second.iter().map(|hit| hit.rule_id));
    }
    // Still validate every embedded pattern, including ones the corpus never selected.
    assert_catalog_structure(&current);
    let minimum = if corpus.is_some() { 20 } else { 1 };
    assert!(
        matched_rules.len() >= minimum,
        "the corpus must exercise at least {minimum} distinct rules"
    );
    eprintln!(
        "detectors agreed on {} distinct firing rules",
        matched_rules.len()
    );
}
