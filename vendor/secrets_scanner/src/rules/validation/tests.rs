// Test code legitimately asserts on error paths via `unwrap_err`; opt out of the
// crate-wide `deny(clippy::unwrap_used)` here rather than peppering each assertion.
#![allow(clippy::unwrap_used)]

use super::*;

const VALID_TOML: &str = r#"
title = "Valid ruleset"

[allowlist]
description = "Global allow"
paths = ['\.md$', '\.txt$']
regexes = ['^dummy_key$']

[[rules]]
id = "rule-1"
description = "A valid rule"
regex = 'ghp_[A-Za-z0-9_]{36}'
keywords = ["ghp_"]

[[rules]]
id = "rule-2"
description = "Another valid rule"
regex = '(?i)aws'
keywords = ["aws"]
path = 'aws_config\.json'
allowlists = [
    { description = "allow tests", regexes = ['test_key'] }
]
"#;

#[test]
fn test_valid_ruleset() {
    assert!(validate_rules_toml(VALID_TOML).is_ok());
}

#[test]
fn compile_helpers_preserve_valid_brace_syntax() {
    assert!(compile_bytes_regex(r"\p{L}{2,}").is_ok());
    assert!(compile_bytes_regex(r"\x{7F}").is_ok());
    assert!(compile_bytes_regex(r"[{}]").is_ok());
}

#[test]
fn compile_helpers_repair_loose_literal_braces() {
    let regex = compile_bytes_regex("token_{name}").expect("loose braces should be repaired");
    assert!(regex.is_match(b"token_{name}"));
}

#[test]
fn regex_set_repair_preserves_other_valid_brace_patterns() {
    let patterns = vec![r"\p{L}{2,}".to_string(), "token_{name}".to_string()];
    let set = compile_bytes_regex_set(&patterns).expect("set should repair only loose braces");

    assert!(set.is_match(b"az"));
    assert!(set.is_match(b"token_{name}"));
}

#[test]
fn test_invalid_toml() {
    let invalid = "this is not TOML";
    let res = validate_rules_toml(invalid);
    assert!(res.is_err());
    assert!(res.unwrap_err()[0].contains("TOML deserialization failed"));
}

#[test]
fn test_empty_ruleset() {
    let empty = "title = \"empty\"";
    let res = validate_rules_toml(empty);
    assert!(res.is_ok());
}

#[test]
fn test_duplicate_rule_ids() {
    let duplicate = r#"
[[rules]]
id = "rule-1"
regex = 'a'
keywords = ["a"]

[[rules]]
id = "rule-1"
regex = 'b'
keywords = ["b"]
"#;
    let res = validate_rules_toml(duplicate);
    assert!(res.is_err());
    assert_eq!(res.unwrap_err()[0], "Duplicate rule ID found: \"rule-1\"");
}

#[test]
fn test_invalid_regex_in_rule() {
    let bad_regex = r#"
[[rules]]
id = "bad-rule"
regex = '[unclosed-class'
keywords = ["bad"]
"#;
    let res = validate_rules_toml(bad_regex);
    assert!(res.is_err());
    assert!(res.unwrap_err()[0].contains("has invalid detection regex"));
}

#[test]
fn test_unsupported_detection_regex_is_invalid() {
    let bad_regex = r#"
[[rules]]
id = "lookahead-rule"
regex = 'foo(?=bar)'
keywords = ["foo"]
"#;
    let res = validate_rules_toml(bad_regex);
    assert!(res.is_err());
    assert!(res.unwrap_err()[0].contains("has invalid detection regex"));
}

#[test]
fn test_invalid_regex_in_allowlist() {
    let bad_regex = r#"
[[rules]]
id = "bad-rule"
regex = 'good'
keywords = ["good"]
allowlists = [
    { regexes = ['(unclosed-group'] }
]
"#;
    let res = validate_rules_toml(bad_regex);
    assert!(res.is_err());
    assert!(res.unwrap_err()[0].contains("allowlist at index 0 has invalid regex"));
}

#[test]
fn test_unsupported_rule_allowlist_regex_is_invalid() {
    let bad_regex = r#"
[[rules]]
id = "bad-rule"
regex = 'good'
keywords = ["good"]
allowlists = [
    { regexes = ['foo(?=bar)'] }
]
"#;
    let res = validate_rules_toml(bad_regex);
    assert!(res.is_err());
    assert!(res.unwrap_err()[0].contains("allowlist at index 0 has invalid regex"));
}

#[test]
fn test_unsupported_global_allowlist_regex_is_invalid() {
    let bad_regex = r#"
[allowlist]
regexes = ['foo(?=bar)']

[[rules]]
id = "good-rule"
regex = 'good'
keywords = ["good"]
"#;
    let res = validate_rules_toml(bad_regex);
    assert!(res.is_err());
    assert!(res.unwrap_err()[0].contains("regex pattern at index 0 is invalid"));
}

#[test]
fn test_invalid_regex_in_global_allowlist() {
    let bad_regex = r#"
[allowlist]
regexes = ['*invalid-star-regex']

[[rules]]
id = "good-rule"
regex = 'good'
keywords = ["good"]
"#;
    let errors = validate_rules_toml(bad_regex).unwrap_err();
    assert!(
        errors[0].contains("Global allowlist path pattern at index 0 is invalid")
            || errors[0]
                .contains("Global allowlist at index 0 regex pattern at index 0 is invalid")
            || errors[0].contains("Global allowlist \"legacy-global-allowlist\"")
            || errors[0].contains("is invalid")
    );
}

#[test]
fn test_modern_allowlist_syntax() {
    let toml_content = r#"
title = "Modern Config"

[[allowlists]]
id = "allow-tests"
description = "Skip test files"
paths = ['test_fixtures/']
targetRules = ["rule-1"]

[[allowlists]]
id = "allow-safe"
condition = "and"
regexTarget = "match"
regexes = ['safe-token']

[[rules]]
id = "rule-1"
regex = 'secret-[a-z]+'
keywords = ["secret-"]
allowlists = [
    { condition = "AND", regexTarget = "line", regexes = ['ok-token'] }
]
"#;
    let res = validate_rules_toml(toml_content);
    assert!(
        res.is_ok(),
        "Should parse modern allowlist syntax: {:?}",
        res
    );
}

#[test]
fn test_invalid_regex_in_modern_global_allowlist() {
    let bad_regex = r#"
[[allowlists]]
id = "bad-al"
regexes = ['*invalid']

[[rules]]
id = "good-rule"
regex = 'good'
keywords = ["good"]
"#;
    let res = validate_rules_toml(bad_regex);
    assert!(res.is_err());
    assert!(res.unwrap_err()[0]
        .contains("Global allowlist \"bad-al\" regex pattern at index 0 is invalid"));
}

#[test]
fn test_invalid_path_in_rule_allowlist() {
    // Per-rule allowlist `paths` are compiled at load time, so they must be
    // validated too (not just `regexes`).
    let bad = r#"
[[rules]]
id = "r"
regex = 'good'
keywords = ["good"]
allowlists = [
    { paths = ['(unclosed'] }
]
"#;
    let res = validate_rules_toml(bad);
    assert!(res.is_err());
    assert!(res.unwrap_err()[0].contains("invalid path regex"));
}

#[test]
fn test_empty_keywords_are_invalid() {
    let bad = r#"
[[rules]]
id = "r"
regex = 'good'
keywords = ["good", "  "]
"#;
    let res = validate_rules_toml(bad);
    assert!(res.is_err());
    assert!(
        res.unwrap_err()[0].contains("empty keyword"),
        "empty keyword should be reported clearly"
    );
}

#[test]
fn test_rule_without_regex_or_path_is_invalid() {
    let bad = r#"
[[rules]]
id = "r"
keywords = ["r"]
"#;
    let res = validate_rules_toml(bad);
    assert!(res.is_err());
    let errors = res.unwrap_err();
    assert!(
        errors[0].contains("regex") && errors[0].contains("path"),
        "inert rule should be reported clearly"
    );
}

#[test]
fn invalid_regex_validation_does_not_echo_pattern_text() {
    let toml = r#"
[[rules]]
id = "sensitive-pattern-rule"
regex = '[sensitive-pattern-marker'
keywords = ["sensitive_"]
"#;
    let errors = validate_rules_toml(toml).expect_err("invalid regex must fail validation");
    let message = errors.join("\n");
    assert!(message.contains("sensitive-pattern-rule"));
    assert!(message.contains("invalid detection regex"));
    assert!(!message.contains("sensitive-pattern-marker"));
}

#[test]
fn validates_custom_secret_group_bounds() {
    let toml = r#"
[[rules]]
id = "invalid-secret-group"
regex = 'token_([A-Z0-9]{8})'
secretGroup = 2
keywords = ["token_"]
"#;
    let errors = validate_rules_toml(toml).expect_err("out-of-range capture group must fail");
    assert!(errors
        .iter()
        .any(|error| { error.contains("invalid-secret-group") && error.contains("secret_group") }));
}

#[test]
fn bundled_catalog_regexes_validate_and_invalid_injection_fails() {
    let bundled = crate::rules::BUNDLED_RULES;
    assert!(
        validate_rules_toml(bundled).is_ok(),
        "the complete bundled catalog must compile"
    );

    let injected = format!(
        "{bundled}\n[[rules]]\nid = 'basset-test-invalid-catalog-regex-guard'\nregex = '['\nkeywords = ['invalid-test-keyword']\n"
    );
    let errors = validate_rules_toml(&injected).expect_err("injected invalid regex must fail");
    assert!(
        errors.iter().any(|error| {
            error.contains("basset-test-invalid-catalog-regex-guard")
                && error.contains("invalid detection regex")
        }),
        "validation should identify the injected invalid regex: {errors:?}"
    );
}

fn single_rule(rule_toml: &str) -> RuleConfig {
    let ruleset: RulesetConfig = toml::from_str(rule_toml).expect("ruleset should parse");
    ruleset.rules.into_iter().next().expect("one rule")
}

#[test]
fn confidence_orders_from_low_to_high() {
    assert!(Confidence::Low < Confidence::Medium);
    assert!(Confidence::Medium < Confidence::High);
}

#[test]
fn confidence_names_round_trip_through_parse() {
    for (level, name) in [
        (Confidence::Low, "low"),
        (Confidence::Medium, "medium"),
        (Confidence::High, "high"),
    ] {
        assert_eq!(level.as_str(), name);
        assert_eq!(Confidence::parse(name), Some(level));
    }
}

#[test]
fn rule_without_confidence_resolves_to_high() {
    let rule = single_rule(
        r#"
[[rules]]
id = "no-confidence"
regex = 'tok_[a-z]+'
keywords = ["tok_"]
"#,
    );
    assert_eq!(rule.resolved_confidence(), Ok(Confidence::High));
}

#[test]
fn explicit_confidence_levels_resolve_exactly() {
    for (level, expected) in [
        ("low", Confidence::Low),
        ("medium", Confidence::Medium),
        ("high", Confidence::High),
    ] {
        let rule = single_rule(&format!(
            r#"
[[rules]]
id = "leveled"
regex = 'tok_[a-z]+'
keywords = ["tok_"]
confidence = "{level}"
"#
        ));
        assert_eq!(rule.resolved_confidence(), Ok(expected), "level {level}");
    }
}

#[test]
fn invalid_confidence_fails_validation_naming_rule_without_value() {
    let toml = r#"
[[rules]]
id = "custom-token-rule"
regex = 'tok_[a-z]+'
keywords = ["tok_"]
confidence = "alta"
"#;
    let errors = validate_rules_toml(toml).expect_err("invalid confidence must fail validation");
    let message = errors.join("\n");
    assert!(message.contains("\"custom-token-rule\""), "{message}");
    assert!(message.contains("confidence"), "{message}");
    assert!(
        !message.contains("alta"),
        "value must not be echoed: {message}"
    );
}

#[test]
fn non_string_confidence_fails_validation_naming_rule() {
    let toml = r#"
[[rules]]
id = "custom-token-rule"
regex = 'tok_[a-z]+'
keywords = ["tok_"]
confidence = 7
"#;
    let errors = validate_rules_toml(toml).expect_err("non-string confidence must fail");
    assert!(
        errors.iter().any(|e| e.contains("\"custom-token-rule\"")),
        "{errors:?}"
    );
}

#[test]
fn invalid_confidence_names_rule_id_with_escapes() {
    let toml = r#"
[[rules]]
id = "bad\nconfidence-rule"
regex = 'tok_[a-z]+'
keywords = ["tok_"]
confidence = "alta"
"#;
    let errors = validate_rules_toml(toml).expect_err("invalid confidence must fail");
    assert!(
        errors
            .iter()
            .any(|e| e.contains(r#""bad\nconfidence-rule""#)),
        "ID must be escaped: {errors:?}"
    );
}

#[test]
fn bundled_catalog_low_confidence_rules_are_exactly_the_expected_ids() {
    const EXPECTED_LOW_IDS: [&str; 20] = [
        "generic-api-key",
        "kingfisher.credentials.1",
        "kingfisher.curl.1",
        "kingfisher.curl.2",
        "kingfisher.filezilla.1",
        "kingfisher.filezilla.2",
        "kingfisher.generic.1",
        "kingfisher.generic.2",
        "kingfisher.generic.3",
        "kingfisher.generic.4",
        "kingfisher.generic.6",
        "kingfisher.generic.8",
        "kingfisher.generic.9",
        "kingfisher.http.1",
        "kingfisher.http.2",
        "kingfisher.jdbc.1",
        "kingfisher.redis.3",
        "kingfisher.samsara.2",
        "kingfisher.smtp.1",
        "kingfisher.sshpass.1",
    ];
    let catalog: RulesetConfig =
        toml::from_str(crate::rules::BUNDLED_RULES).expect("bundled catalog should parse");
    let mut low_ids: Vec<&str> = catalog
        .rules
        .iter()
        .filter(|rule| rule.resolved_confidence() == Ok(Confidence::Low))
        .map(|rule| rule.id.as_str())
        .collect();
    low_ids.sort_unstable();
    let mut expected_ids = EXPECTED_LOW_IDS.to_vec();
    expected_ids.sort_unstable();
    assert_eq!(low_ids, expected_ids);

    for rule in catalog.rules.iter().filter(|rule| {
        rule.id.starts_with("kingfisher.") && rule.resolved_confidence() == Ok(Confidence::Low)
    }) {
        assert!(
            rule.description
                .as_deref()
                .unwrap_or_default()
                .contains("kingfisher, confidence: low"),
            "{} description disagrees with its low confidence",
            rule.id
        );
    }
}
