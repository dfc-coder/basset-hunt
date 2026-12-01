use super::{Confidence, Detector, Origin};

#[path = "../../build.rs"]
mod catalog_build;

#[test]
fn rule_files_are_assembled_in_byte_order() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "basset-catalog-test-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    for (name, body) in [
        ("z.toml", "schema = 1\n[[rules]]\nid = 'z1'\n"),
        (
            "A.toml",
            "schema = 1\n[[rules]]\nid = 'a1'\n[[rules]]\nid = 'a2'\n",
        ),
        ("families.toml", "not a rule file"),
        ("released-ids.toml", "not a rule file"),
        ("allowlist.toml", "not a rule file"),
        ("notes.txt", "not a rule file"),
    ] {
        std::fs::write(dir.join(name), body).unwrap();
    }
    let joined = catalog_build::concatenate(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
    let catalog: toml::Value = toml::from_str(&joined.unwrap()).unwrap();
    let ids: Vec<_> = catalog["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["a1", "a2", "z1"]);
}

const RULE: &str = r"
[[rules]]
id = 'local-config'
description = 'Local configuration value'
regex = 'FIELD:([0-9a-f]+)'
keywords = ['field:']
secretGroup = 1
entropy = 1.75
path = '\.cfg$'
";

#[test]
fn unknown_confidence_is_medium_only_for_transitional_rules() {
    let text = format!("{RULE}\nconfidence = 'legacy'\n");
    let detector = Detector::compile(&text, Origin::Transitional, Confidence::Medium).unwrap();
    let rule = &detector.rules()[0];
    assert_eq!(rule.confidence, Confidence::Medium);
    assert!(!rule.pattern.as_ref().unwrap().is_compiled());
    assert!(
        detector
            .scan("test.cfg", b"other content")
            .unwrap()
            .is_empty()
    );
    assert!(!rule.pattern.as_ref().unwrap().is_compiled());
    assert_eq!(
        detector.scan("test.cfg", b"FIELD:ab12fc39").unwrap().len(),
        1
    );
    assert!(rule.pattern.as_ref().unwrap().is_compiled());
    let error = Detector::compile(&text, Origin::Custom, Confidence::Low)
        .err()
        .unwrap();
    assert!(error.to_string().contains("local-config"));
    assert!(format!("{error:#}").contains("confidence"));
}

#[test]
fn literal_braces_remain_compatible_with_existing_rules() {
    let text = r"[[rules]]
id = 'brace-fixture'
regex = 'LABEL\s*{literal}[{}]a{2}'
keywords = ['LABEL']
";
    let detector = Detector::compile(text, Origin::Custom, Confidence::High).unwrap();
    let hits = detector.scan("test.cfg", b"LABEL {literal}}aa").unwrap();
    assert_eq!(hits.len(), 1);
}

#[test]
fn listing_keeps_rules_below_the_threshold_without_scanning_them() {
    let low = RULE.replace("local-config", "low-config");
    let text = format!("{RULE}\n{low}\nconfidence = 'low'\n");
    let detector = Detector::compile(&text, Origin::Transitional, Confidence::High).unwrap();
    assert_eq!(detector.rules().len(), 2);
    assert_eq!(detector.rule_count(), 1);
    let hits = detector.scan("test.cfg", b"FIELD:ab12fc39").unwrap();
    assert_eq!(
        hits.iter().map(|hit| hit.rule_id).collect::<Vec<_>>(),
        ["local-config"]
    );
}

#[test]
fn validation_precedes_scanning_and_does_not_echo_patterns() {
    for (rules, message) in [
        (RULE.replace("'local-config'", "' '"), "empty ID"),
        (format!("{RULE}\n{RULE}"), "duplicate rule ID"),
        (
            RULE.replace("FIELD:([0-9a-f]+)", "private-pattern:["),
            "invalid regex",
        ),
        (
            RULE.replace("FIELD:([0-9a-f]+)", r"\w{10000000}"),
            "invalid regex",
        ),
        (
            RULE.replace("secretGroup = 1", "secretGroup = 2"),
            "secretGroup",
        ),
        (
            format!("[allowlist]\npaths = ['scratch']\n{RULE}"),
            "global allowlists",
        ),
        (
            format!("{RULE}\n[[rules.allowlists]]\nregexes = ['private-pattern:[']\n"),
            "invalid allowlist regex",
        ),
    ] {
        let error = Detector::compile(&rules, Origin::Custom, Confidence::Medium)
            .err()
            .unwrap();
        let error = format!("{error:#}");
        assert!(error.contains(message), "expected {message}: {error}");
        assert!(!error.contains("private-pattern"));
    }
}

#[test]
fn existing_custom_rule_loads_and_scans() {
    let detector = Detector::compile(RULE, Origin::Custom, Confidence::High).unwrap();
    let input = b"prefix FIELD:ab12fc39!";
    assert!(detector.scan("test.txt", input).unwrap().is_empty());
    assert!(
        detector
            .scan("test.cfg", b"no field here")
            .unwrap()
            .is_empty()
    );
    let results = detector.scan("test.cfg", input).unwrap();
    let [hit] = results.as_slice() else {
        panic!("expected one finding")
    };
    assert_eq!(hit.rule_id, "local-config");
    assert_eq!(hit.rule_description, "Local configuration value");
    assert_eq!(
        &input[hit.secret_start_offset..hit.secret_end_offset],
        b"ab12fc39"
    );
    assert_eq!((hit.line, hit.col, hit.col_utf16), (1, 8, 8));
}

#[test]
fn entropy_and_minimum_apply_to_the_selected_group() {
    let detector = Detector::compile(RULE, Origin::Custom, Confidence::Medium).unwrap();
    let input = b"FIELD:abc12\nFIELD:aaaaaaaa\nFIELD:ab12fc39";
    let hits = detector.scan("test.cfg", input).unwrap();
    assert_eq!(hits.iter().map(|hit| hit.line).collect::<Vec<_>>(), [3]);
}

#[test]
fn path_then_keyworded_rules_then_keywordless_in_catalog_order() {
    let text = r"
[[rules]]
id = 'fallback'
regex = 'X[12]'
[[rules]]
id = 'first-keyworded'
regex = 'X1'
keywords = ['x']
[[rules]]
id = 'second-keyworded'
regex = 'X2'
keywords = ['X']
[[rules]]
id = 'path'
path = '\.cfg$'
";
    let detector = Detector::compile(text, Origin::Custom, Confidence::Low).unwrap();
    let result = detector.scan("test.cfg", b"X2 X1 X1").unwrap();
    assert_eq!(detector.scan("test.cfg", b"X2 X1 X1").unwrap(), result);
    assert_eq!(
        result
            .iter()
            .map(|hit| (hit.rule_id, hit.col))
            .collect::<Vec<_>>(),
        [
            ("path", 1),
            ("first-keyworded", 4),
            ("first-keyworded", 7),
            ("second-keyworded", 1),
            ("fallback", 1),
            ("fallback", 4),
            ("fallback", 7)
        ]
    );
    assert_eq!(
        (result[0].secret_start_offset, result[0].secret_end_offset),
        (0, 0)
    );
    assert!(Detector::compile(text, Origin::Transitional, Confidence::Low).is_ok());
}

const BUNDLED_FIXTURE: &str = r"
[[rules]]
id = 'sample.field'
provider = 'sample'
description = 'Synthetic configuration field'
regex = 'FIELD:([0-9a-f]+)'
secretGroup = 1
confidence = 'high'
keywords = ['field:']
source = 'https://example.invalid/docs/configuration'
informed_by = ['sample-reference']

[[rules.positives]]
before = 'FIELD:'
secret = ['ab12', 'fc39']
after = ''
fires = ['sample.field']

[[rules.negatives]]
text = ['FIELD:', 'Z']

[[rules.negatives]]
text = ['FIELD:', '[unset]']
";

#[test]
fn bundled_metadata_rejects_unverifiable_examples() {
    let valid = BUNDLED_FIXTURE;
    Detector::compile(valid, Origin::Bundled, Confidence::Medium).unwrap();
    let reused = valid.replace("sample.field", "generic-api-key");
    let error = Detector::compile(&reused, Origin::Bundled, Confidence::Medium)
        .err()
        .unwrap();
    assert!(format!("{error:#}").contains("generic-api-key"));
    assert!(format!("{error:#}").contains("released ID belongs"));
    for (text, expected) in [
        (
            valid.replace(
                "https://example.invalid/docs/configuration",
                "http://example.invalid",
            ),
            "source",
        ),
        (
            valid.replace("informed_by = ['sample-reference']", ""),
            "informed_by",
        ),
        (
            valid.replace("[[rules.positives]]", "[[rules.other]]"),
            "positive",
        ),
        (
            valid
                .rsplit_once("[[rules.negatives]]")
                .unwrap()
                .0
                .to_owned(),
            "negative",
        ),
        (valid.replace("keywords = ['field:']", ""), "keyword"),
        (valid.replace("'field:'", "'absent'"), "keyword"),
        (valid.replace("'field:'", "'fi'"), "keyword"),
        (valid.replace("confidence = 'high'", ""), "confidence"),
        (
            valid.replace(
                "provider = 'sample'",
                "provider = 'sample'\nreplaces = ['github-pat', 'github-app-token']",
            ),
            "verifiability",
        ),
        (
            valid.replace(
                "provider = 'sample'",
                "provider = 'sample'\nreplaces = ['no-such-released-id']",
            ),
            "unknown released ID",
        ),
        (format!("{valid}\n{valid}"), "duplicate"),
    ] {
        let err = Detector::compile(&text, Origin::Bundled, Confidence::Medium)
            .err()
            .unwrap();
        let error = format!("{err:#}");
        assert!(
            error.contains("sample.field") && error.contains(expected),
            "{error}"
        );
    }
}

#[test]
fn bundled_examples_require_exact_spans_and_declared_overlaps() {
    use super::rules::check_examples;

    check_examples(BUNDLED_FIXTURE, None).unwrap();
    let overlap = format!(
        "{BUNDLED_FIXTURE}\n{}",
        BUNDLED_FIXTURE.replace("sample.field", "sample.overlap")
    );
    for (catalog, expected) in [
        (
            BUNDLED_FIXTURE.replace("[0-9a-f]+", "[a-f]+"),
            "secret span",
        ),
        (
            BUNDLED_FIXTURE.replace("secretGroup = 1", "secretGroup = 0"),
            "secret span",
        ),
        (BUNDLED_FIXTURE.replace("'Z'", "'ab12', 'fc39'"), "negative"),
        (overlap, "sample.overlap"),
    ] {
        let error = check_examples(&catalog, None).unwrap_err().to_string();
        assert!(
            error.contains("sample.field") && error.contains(expected),
            "{error}"
        );
        assert!(!error.contains("ab12fc39"));
    }
    check_examples(
        include_str!(concat!(env!("OUT_DIR"), "/own-rules.toml")),
        Some(super::OWN_ALLOWLIST),
    )
    .unwrap();
}

#[test]
#[cfg(feature = "transitional")]
fn replaced_legacy_rules_are_listed_but_not_run() {
    let legacy = r"
[[rules]]
id = 'github-app-token'
regex = 'FIELD:[0-9a-f]+'
keywords = ['field:']
[[rules]]
id = 'generic-api-key'
regex = 'SAMPLE:[0-9a-f]+'
keywords = ['sample:']
[[rules]]
id = 'different'
regex = 'FIELD:'
keywords = ['field:']
";
    let first = BUNDLED_FIXTURE.replace(
        "provider = 'sample'",
        "provider = 'sample'\nreplaces = ['github-app-token']",
    );
    let generic = BUNDLED_FIXTURE
        .replace("sample.field", "generic-api-key")
        .replace("'sample'", "'generic-api-key'")
        .replace("FIELD:", "SAMPLE:")
        .replace("field:", "sample:");
    let (detector, count) = Detector::from_catalogs(
        Some(legacy),
        &format!("{first}\n{generic}"),
        Some(include_str!("../../rules/allowlist.toml")),
        Some("[[rules]]\nid = 'custom-fixture'\nregex = 'FIELD:'\nkeywords = ['field:']\n"),
        Confidence::Medium,
    )
    .unwrap();
    assert_eq!(count, 5);
    assert_eq!(detector.rules().len(), count + 1);
    assert_eq!(detector.rule_count(), 4);
    let hits = detector
        .scan("fixture", b"FIELD:ab12fc39 SAMPLE:ab12fc39")
        .unwrap();
    assert_eq!(
        hits.iter().map(|h| h.rule_id).collect::<Vec<_>>(),
        [
            "different",
            "sample.field",
            "generic-api-key",
            "custom-fixture"
        ]
    );
    assert_eq!(hits[1].replaces, ["github-app-token"]);
    let generic_hit = &hits[2];
    let allowed = detector
        .scan("project/Cargo.lock", b"FIELD:ab12fc39 SAMPLE:ab12fc39")
        .unwrap();
    assert_eq!(
        allowed.iter().map(|h| h.rule_id).collect::<Vec<_>>(),
        ["different", "custom-fixture"]
    );
    assert_eq!(
        (generic_hit.secret_end_offset - generic_hit.secret_start_offset),
        8
    );
}

#[test]
fn allowlists_can_test_the_path_match_line_and_secret() {
    let text = format!(
        r"{RULE}
[[rules.allowlists]]
condition = 'AND'
paths = ['^samples/']
regexTarget = 'line'
regexes = ['sample only']
[[rules.allowlists]]
regexTarget = 'match'
regexes = ['^FIELD:dead']
[[rules.allowlists]]
stopwords = ['CAFEBABE']
"
    );
    let detector = Detector::compile(&text, Origin::Custom, Confidence::Medium).unwrap();
    let input = b"FIELD:ab12fc39 sample only\nFIELD:deadab12\nFIELD:cafebabe\nFIELD:1234abcd";
    let lines = |path| {
        detector
            .scan(path, input)
            .unwrap()
            .iter()
            .map(|hit| hit.line)
            .collect::<Vec<_>>()
    };
    assert_eq!(lines("samples/test.cfg"), [4]);
    assert_eq!(lines("outside/test.cfg"), [1, 4]);
}

#[test]
fn bundled_allowlist_is_scoped_to_named_rules() {
    let second = RULE.replace("local-config", "other-local");
    let text = format!(
        r"
[[allowlists]]
paths = ['^samples/']
targetRules = ['local-config']
{RULE}
{second}"
    );
    let detector = Detector::compile(&text, Origin::Transitional, Confidence::Medium).unwrap();
    let hits = detector
        .scan("samples/test.cfg", b"FIELD:ab12fc39")
        .unwrap();
    assert_eq!(
        hits.iter().map(|hit| hit.rule_id).collect::<Vec<_>>(),
        ["other-local"]
    );
}

#[test]
fn large_input_and_dense_matches_stay_within_the_local_budget() {
    let text = format!("{RULE}\n[[rules.allowlists]]\nregexTarget = 'line'\nregexes = ['skip$']\n");
    let detector = Detector::compile(&text, Origin::Custom, Confidence::Medium).unwrap();
    for (input, expected) in [
        (vec![b'a'; 1 << 20], 0),
        (
            [b"FIELD:".as_slice(), &vec![b'a'; (1 << 20) - 6]].concat(),
            0,
        ),
        (
            [b"FIELD:ab12fc39 ".repeat(4096), vec![b'x'; 1 << 20]].concat(),
            4096,
        ),
    ] {
        let start = std::time::Instant::now();
        assert_eq!(detector.scan("test.cfg", &input).unwrap().len(), expected);
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
    }
}

#[test]
fn locations_use_whole_match_start_and_end_but_only_secret_offsets() {
    let text = r"[[rules]]
id = 'block'
regex = '(?s:BLOCK:(.+?)\r?\nEND)'
secretGroup = 1
keywords = ['block']
";
    let detector = Detector::compile(text, Origin::Custom, Confidence::Medium).unwrap();
    let input = b"line0\r\n\xc3\xa9\xf0\x9f\x98\x80\xff\0BLOCK:first\r\nsecond\r\nEND!";
    let hits = detector.scan("test.cfg", input).unwrap();
    let [hit] = hits.as_slice() else {
        panic!("expected one finding")
    };
    assert_eq!((hit.line, hit.col, hit.col_utf16), (2, 9, 6));
    assert_eq!((hit.end_line, hit.end_col, hit.end_col_utf16), (4, 4, 4));
    assert_eq!(
        &input[hit.secret_start_offset..hit.secret_end_offset],
        b"first\r\nsecond"
    );
}

#[test]
fn oversized_and_pathological_rules_are_rejected_and_named() {
    let oversized = BUNDLED_FIXTURE.replace("FIELD:([0-9a-f]+)", r"\w{10000000}");
    let error = Detector::compile(&oversized, Origin::Bundled, Confidence::Medium)
        .err()
        .unwrap();
    let message = format!("{error:#}");
    assert!(message.contains("sample.field"), "{message}");
    assert!(!message.contains(r"\w{10000000}"), "{message}");
}

#[test]
fn every_own_rule_finishes_a_one_mebibyte_stress_input_within_budget() {
    let (detector, _) = Detector::from_catalogs(
        None,
        include_str!(concat!(env!("OUT_DIR"), "/own-rules.toml")),
        Some(super::OWN_ALLOWLIST),
        None,
        Confidence::Low,
    )
    .unwrap();
    let stress = [
        vec![b'a'; 1 << 20],
        [b"FIELD:".as_slice(), &vec![b'9'; (1 << 20) - 6]].concat(),
    ];
    for rule in detector.rules() {
        let Some(pattern) = rule.regex().unwrap() else {
            continue;
        };
        for input in &stress {
            let start = std::time::Instant::now();
            let _ = pattern.captures_iter(input).count();
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "rule {:?} exceeded its budget",
                rule.id
            );
        }
    }
}
