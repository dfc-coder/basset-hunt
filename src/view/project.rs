//! Flattens validated Basset occurrences for triage with one fixed `jq` filter.
//! The filter only reshapes and orders rows; Rust checks every row before the viewer uses it.

use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, ensure};
use serde::Deserialize;
use serde_json::Value;

use super::{ExecutionStatus, Report};

/// Occurrences in report order, except that active verifications come first.
const FILTER: &str = r#"
to_entries
| map(
    .value as $r
    | $r.locations[0] as $loc
    | $r.properties as $p
    | ($p.verification.status) as $s
    | {
        index: (.key + 1),
        rule: $r.ruleId,
        active: ($s == "active" or $s == "verified"),
        uri: $loc.physicalLocation.artifactLocation.uri,
        line: ($loc.physicalLocation.region.startLine // $p.line),
        column: $loc.physicalLocation.region.startColumn,
        field: $loc.logicalLocations[0].name,
        logical: $loc.logicalLocations[0].fullyQualifiedName,
        commit: $p.commit,
        encoding: $p.encoding,
        archive_entry: $p.archive_entry,
        verification: (if $p.verification == null then null
                       else { status: $p.verification.status, source: $p.verification.source } end)
      }
  )
| sort_by([(if .active then 0 else 1 end), .index])
"#;

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Occurrence {
    pub(crate) index: usize,
    pub(crate) rule: String,
    pub(crate) active: bool,
    pub(crate) uri: Option<String>,
    pub(crate) line: Option<u64>,
    pub(crate) column: Option<u64>,
    pub(crate) field: Option<String>,
    pub(crate) logical: Option<String>,
    pub(crate) commit: Option<String>,
    pub(crate) encoding: Option<String>,
    pub(crate) archive_entry: Option<String>,
    pub(crate) verification: Option<Verification>,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Verification {
    pub(crate) status: String,
    pub(crate) source: Option<String>,
}

#[derive(Debug)]
pub(crate) struct Projection {
    pub(crate) execution: ExecutionStatus,
    pub(crate) occurrences: Vec<Occurrence>,
}

pub(crate) fn format_row(occurrence: &Occurrence) -> String {
    let state = verification_label(occurrence);
    let location = location_label(occurrence);
    format!(
        "{:04} [{state}] {} — {location}",
        occurrence.index,
        terminal_text(&occurrence.rule)
    )
}

pub(crate) fn format_detail(occurrence: &Occurrence) -> String {
    let mut lines = vec![
        format!("Rule: {}", terminal_text(&occurrence.rule)),
        format!("Verification: {}", verification_label(occurrence)),
        format!("Location: {}", location_label(occurrence)),
    ];
    if let Some(commit) = &occurrence.commit {
        lines.push(format!("Commit: {}", terminal_text(commit)));
    }
    if let Some(entry) = &occurrence.archive_entry {
        lines.push(format!("Archive entry: {}", terminal_text(entry)));
    }
    if let Some(encoding) = &occurrence.encoding {
        lines.push(format!("Encoding: {}", terminal_text(encoding)));
    }
    lines.join("\n")
}

fn verification_label(occurrence: &Occurrence) -> String {
    match &occurrence.verification {
        Some(verification) => match &verification.source {
            Some(source) => format!(
                "{} ({})",
                terminal_text(&verification.status),
                terminal_text(source)
            ),
            None => terminal_text(&verification.status),
        },
        None => "Not verified".to_owned(),
    }
}

fn location_label(occurrence: &Occurrence) -> String {
    if let Some(uri) = &occurrence.uri {
        let mut location = terminal_text(uri);
        if let Some(line) = occurrence.line {
            location.push_str(&format!(":{line}"));
            if let Some(column) = occurrence.column {
                location.push_str(&format!(":{column}"));
            }
        }
        location
    } else if let Some(field) = &occurrence.field {
        match occurrence.line {
            Some(line) => format!("{}:{line}", terminal_text(field)),
            None => terminal_text(field),
        }
    } else if let Some(logical) = &occurrence.logical {
        terminal_text(logical)
    } else {
        "(unknown location)".to_owned()
    }
}

/// Escape terminal controls and bidi formatting characters before adding untrusted text to a UI string.
fn terminal_text(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() || matches!(character, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}') {
                format!(r"\u{{{:x}}}", u32::from(character))
            } else {
                character.to_string()
            }
        })
        .collect()
}

#[cfg(test)]
pub(crate) fn project(report: &Report) -> Result<Projection> {
    let jq = super::find_tool("jq")?;
    project_with_jq(report, &jq)
}

pub(crate) fn project_with_jq(report: &Report, jq: &Path) -> Result<Projection> {
    let input = serde_json::to_vec(&report.results)?;
    let rows: Vec<Value> = serde_json::from_slice(&run_jq(jq, input)?)
        .context("jq returned a document that is not JSON")?;
    ensure!(
        rows.len() == report.results.len(),
        "jq returned {} occurrences for {} results",
        rows.len(),
        report.results.len()
    );
    let mut seen = vec![false; rows.len()];
    let mut occurrences = Vec::with_capacity(rows.len());
    for (position, row) in rows.into_iter().enumerate() {
        // Serde messages can quote values from the report, so the row number is the only detail kept.
        let occurrence: Occurrence = serde_json::from_value(row)
            .map_err(|_| anyhow!("occurrence {} is invalid", position + 1))?;
        let slot = occurrence
            .index
            .checked_sub(1)
            .filter(|&slot| slot < seen.len());
        ensure!(
            slot.is_some_and(|slot| !seen[slot]),
            "occurrence {} has an invalid index",
            position + 1
        );
        seen[slot.unwrap_or_default()] = true;
        occurrences.push(occurrence);
    }
    Ok(Projection {
        execution: report.execution,
        occurrences,
    })
}

fn run_jq(jq: &Path, input: Vec<u8>) -> Result<Vec<u8>> {
    let mut child = Command::new(jq)
        .args(["--monochrome-output", "--compact-output", FILTER])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => anyhow!("jq is required by basset view; install jq"),
            _ => anyhow!("cannot start jq"),
        })?;
    let mut stdin = child.stdin.take().context("jq stdin is unavailable")?;
    // Writing on another thread keeps a large report from blocking while jq fills its output pipe.
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output().context("cannot read jq output")?;
    // A failed write only means jq stopped reading early; its exit status decides the outcome.
    let _ = writer.join();
    ensure!(output.status.success(), "jq could not project the report");
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use serde_json::{Value, json};

    use super::super::{ExecutionStatus, Report, parse_report};
    use super::project;

    /// These tests run the real `jq` binary. Machines without it skip them and say so.
    fn jq_installed() -> bool {
        let installed = Command::new("jq").arg("--version").output().is_ok();
        if !installed {
            eprintln!("skipping jq projection test: jq is not installed");
        }
        installed
    }

    fn report(results: Value, success: Option<Value>) -> Report {
        let mut run = json!({
            "tool": { "driver": { "name": "Basset", "version": "1.0.2" } },
            "results": results
        });
        if let Some(success) = success {
            run["invocations"] = json!([{ "executionSuccessful": success }]);
        }
        let document = json!({ "version": "2.1.0", "runs": [run] });
        parse_report(&serde_json::to_vec(&document).expect("serialize")).expect("valid fixture")
    }

    fn file_result(rule: &str, verification: Option<Value>) -> Value {
        let mut properties = json!({ "commit": "abc123", "encoding": "utf-8" });
        if let Some(verification) = verification {
            properties["verification"] = verification;
        }
        json!({
            "ruleId": rule,
            "level": "warning",
            "message": { "text": "Potential secret detected." },
            "locations": [{ "physicalLocation": {
                "artifactLocation": { "uri": "config/app.env", "uriBaseId": "%SRCROOT%" },
                "region": { "startLine": 3, "startColumn": 5 }
            } }],
            "partialFingerprints": { "primaryLocationLineHash": "sha256:00" },
            "properties": properties
        })
    }

    fn commit_result(rule: &str, commit: &str, field: &str, line: u64) -> Value {
        json!({
            "ruleId": rule,
            "level": "warning",
            "message": { "text": "Potential secret detected." },
            "locations": [{ "logicalLocations": [{
                "name": field,
                "fullyQualifiedName": format!("{commit}:{field}"),
                "kind": "member"
            }] }],
            "partialFingerprints": { "primaryLocationLineHash": "sha256:00" },
            "properties": { "commit": commit, "field": field, "line": line }
        })
    }

    #[test]
    fn execution_state_is_carried_over_for_every_recorded_value() {
        if !jq_installed() {
            return;
        }
        let cases = [
            (Some(json!(true)), ExecutionStatus::Complete),
            (Some(json!(false)), ExecutionStatus::Incomplete),
            (None, ExecutionStatus::Unknown),
            (Some(json!("yes")), ExecutionStatus::Unknown),
        ];
        for (success, expected) in cases {
            let projection = project(&report(json!([]), success)).expect("empty report projects");
            assert_eq!(projection.execution, expected);
            assert!(projection.occurrences.is_empty());
        }
    }

    #[test]
    fn active_occurrences_lead_and_others_keep_report_order() {
        if !jq_installed() {
            return;
        }
        let results = json!([
            file_result(
                "aws-key",
                Some(json!({ "status": "inactive", "source": "live" }))
            ),
            file_result("github-token", None),
            file_result(
                "slack-webhook-url",
                Some(json!({ "status": "active", "source": "inventory" }))
            ),
            file_result(
                "stripe-key",
                Some(json!({ "status": "verified", "source": "live" }))
            ),
            file_result(
                "npm-token",
                Some(json!({ "status": "error", "source": "live" }))
            ),
        ]);
        let projection = project(&report(results, Some(json!(true)))).expect("projects");
        let order: Vec<usize> = projection.occurrences.iter().map(|row| row.index).collect();
        assert_eq!(order, [3, 4, 1, 2, 5]);
        assert!(projection.occurrences[0].active && projection.occurrences[1].active);
        assert!(!projection.occurrences[2].active && !projection.occurrences[4].active);
        assert_eq!(
            projection.occurrences[0]
                .verification
                .as_ref()
                .map(|v| (v.status.as_str(), v.source.as_deref())),
            Some(("active", Some("inventory")))
        );
    }

    #[test]
    fn file_and_commit_metadata_locations_keep_their_own_fields() {
        if !jq_installed() {
            return;
        }
        let results = json!([
            file_result("aws-key", None),
            commit_result("github-token", "0123456789abcdef", "message", 7),
        ]);
        let projection = project(&report(results, Some(json!(true)))).expect("projects");
        let file = &projection.occurrences[0];
        assert_eq!(
            (file.uri.as_deref(), file.line, file.column),
            (Some("config/app.env"), Some(3), Some(5))
        );
        assert_eq!(
            (file.field.as_deref(), file.logical.as_deref()),
            (None, None)
        );
        assert_eq!(file.encoding.as_deref(), Some("utf-8"));
        assert_eq!(file.commit.as_deref(), Some("abc123"));

        let commit = &projection.occurrences[1];
        assert_eq!(
            (commit.uri.as_deref(), commit.line, commit.column),
            (None, Some(7), None)
        );
        assert_eq!(commit.field.as_deref(), Some("message"));
        assert_eq!(commit.logical.as_deref(), Some("0123456789abcdef:message"));
        assert_eq!(commit.commit.as_deref(), Some("0123456789abcdef"));
        assert!(commit.verification.is_none());
        let detail = super::format_detail(commit);
        assert!(detail.contains("Location: message:7"), "{detail}");
        assert!(detail.contains("Commit: 0123456789abcdef"), "{detail}");
    }

    #[test]
    fn same_rule_and_location_in_two_commits_stay_separate() {
        if !jq_installed() {
            return;
        }
        let mut first = file_result("aws-key", None);
        let mut second = file_result("aws-key", None);
        second["properties"]["commit"] = json!("fedcba9876543210");
        first["properties"]["archive_entry"] = json!("inner/a.env");
        let projection =
            project(&report(json!([first, second]), Some(json!(true)))).expect("projects");
        assert_eq!(projection.occurrences.len(), 2);
        assert_eq!(projection.occurrences[0].commit.as_deref(), Some("abc123"));
        assert_eq!(
            projection.occurrences[1].commit.as_deref(),
            Some("fedcba9876543210")
        );
        assert_eq!(
            projection.occurrences[0].archive_entry.as_deref(),
            Some("inner/a.env")
        );
        assert_eq!(projection.occurrences[1].archive_entry, None);
        assert_ne!(
            super::format_row(&projection.occurrences[0]),
            super::format_row(&projection.occurrences[1]),
            "occurrence IDs keep similar rows separately selectable"
        );
    }

    #[test]
    fn terminal_rendering_escapes_controls_and_excludes_unapproved_report_fields() {
        if !jq_installed() {
            return;
        }
        const SENTINEL: &str = "BASSET-DO-NOT-RENDER";
        let mut result = file_result("rule\u{001b}[31m\nforged", None);
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] =
            json!("safe\npath.env\u{009b}");
        result["message"]["text"] = json!(SENTINEL);
        result["locations"][0]["physicalLocation"]["region"]["snippet"] = json!(SENTINEL);
        result["partialFingerprints"]["primaryLocationLineHash"] = json!(SENTINEL);
        result["originalUriBaseIds"] = json!({"%SRCROOT%": {"uri": SENTINEL}});

        let projection = project(&report(json!([result]), Some(json!(true)))).expect("projects");
        let row = super::format_row(&projection.occurrences[0]);
        let detail = super::format_detail(&projection.occurrences[0]);
        let rendered = format!("{row}\n{detail}");
        assert!(!rendered.contains(SENTINEL), "{rendered:?}");
        assert!(!rendered.contains('\u{001b}'), "{rendered:?}");
        assert!(!rendered.contains('\u{009b}'), "{rendered:?}");
        assert!(rendered.contains(r"\u{a}"), "{rendered:?}");
        assert!(rendered.contains(r"\u{1b}"), "{rendered:?}");
        assert!(rendered.contains(r"\u{9b}"), "{rendered:?}");
        assert!(!row.contains('\n'), "{row:?}");
    }

    #[test]
    fn invalid_row_rejects_the_whole_projection_without_echoing_it() {
        if !jq_installed() {
            return;
        }
        const SENTINEL: &str = "BASSET-SENTINEL-projection";
        let mut wrong_commit = file_result("aws-key", None);
        wrong_commit["properties"]["commit"] = json!(7);
        let error = format!(
            "{:#}",
            project(&report(
                json!([file_result("github-token", None), wrong_commit]),
                Some(json!(true))
            ))
            .expect_err("a numeric commit is not an occurrence")
        );
        assert!(error.contains("occurrence 2 is invalid"), "{error}");

        let mut sentinel = file_result("aws-key", None);
        sentinel["properties"]["verification"] = json!(SENTINEL);
        let error = format!(
            "{:#}",
            project(&report(json!([sentinel]), Some(json!(true)))).expect_err("rejected")
        );
        assert!(!error.contains(SENTINEL), "{error}");
    }
}
