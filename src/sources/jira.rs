use crate::{
    Audit, Location,
    http::{OriginGuard, loopback_uri, retry_429, validate_base},
    verify::{Http, Response},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;
use std::{collections::HashSet, io::Write};
const BODY_LIMIT: u64 = 1024 * 1024;
pub(crate) const DEFAULT_MAX_ITEMS: usize = 1_000;
fn safe_site(base: &str) -> Result<String> {
    let u = validate_base(base).map_err(anyhow::Error::msg)?;
    let a = u.authority().unwrap();
    ensure!(
        a.port_u16().unwrap_or(443) == 443
            && a.host().ends_with(".atlassian.net")
            && a.host().split('.').count() == 3,
        "Jira requires a standard *.atlassian.net Cloud site on port 443"
    );
    Ok(format!("https://{}", a.host()))
}
pub(crate) fn scan<W: Write>(
    a: &mut Audit<W>,
    base: &str,
    jql: &str,
    email: &str,
    token: &str,
    max: usize,
) -> Result<()> {
    let site = safe_site(base)?;
    let http = Http::new();
    scan_with(a, &http, &site, jql, email, token, max)
}
fn get(http: &Http, url: &str, auth: &str) -> Option<Response> {
    http.get_limited(
        url,
        &[("Authorization", auth), ("Accept", "application/json")],
        BODY_LIMIT,
    )
}
fn adf(body: &Value) -> Option<String> {
    if body["type"].as_str() != Some("doc") || !body["content"].is_array() {
        return None;
    }
    let mut text = String::new();
    flat(body, &mut text);
    Some(text)
}

fn flat(v: &Value, out: &mut String) {
    match v {
        Value::Object(o) => {
            let typ = o.get("type").and_then(Value::as_str);
            if typ == Some("hardBreak") {
                out.push('\n')
            }
            if let Some(t) = o.get("text").and_then(Value::as_str) {
                out.push_str(t)
            }
            for c in o
                .get("content")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                flat(c, out)
            }
            if typ == Some("paragraph") || typ == Some("heading") || typ == Some("codeBlock") {
                out.push('\n')
            }
        }
        Value::Array(a) => {
            for c in a {
                flat(c, out)
            }
        }
        _ => (),
    }
}
fn partial<W: Write>(a: &mut Audit<W>, reason: &'static str) -> Result<()> {
    a.skip(
        &Location {
            source: "jira",
            path: "query results",
            revision: None,
            blob: None,
        },
        reason,
    )
}
fn document<W: Write>(a: &mut Audit<W>, key: &str, field: &str, text: &str) -> Result<()> {
    let path = format!("{key} {field}");
    let loc = Location {
        source: "jira",
        path: &path,
        revision: None,
        blob: None,
    };
    if text.len() as u64 > a.config.limit {
        a.skip(&loc, "Jira document exceeds --max-bytes")
    } else {
        a.document(loc, text.as_bytes())
    }
}
fn scan_with<W: Write>(
    a: &mut Audit<W>,
    http: &Http,
    base: &str,
    jql: &str,
    email: &str,
    token: &str,
    max: usize,
) -> Result<()> {
    ensure!(!jql.trim().is_empty(), "--jql must not be empty");
    ensure!(
        !email.is_empty(),
        "BASSET_ATLASSIAN_EMAIL must not be empty"
    );
    ensure!(
        !token.is_empty(),
        "BASSET_ATLASSIAN_TOKEN must not be empty"
    );
    ensure!(max > 0, "--max-items must be positive");
    let auth = format!("Basic {}", STANDARD.encode(format!("{email}:{token}")));
    let mut guard = if base.starts_with("http://127.0.0.1:") {
        None
    } else {
        Some(OriginGuard::new(base).map_err(anyhow::Error::msg)?)
    };
    let mut next = Some(format!(
        "{base}/rest/api/3/search/jql?jql={}&fields=summary%2Cdescription&maxResults=100",
        encode(jql)
    ));
    let mut seen = HashSet::new();
    let mut items = 0;
    while let Some(url) = next.take() {
        let uri = if let Some(guard) = &mut guard {
            guard
                .resolve(&url)
                .map_err(anyhow::Error::msg)
                .context("invalid Jira search pagination")?
        } else {
            loopback_uri(base, &url)
                .map_err(anyhow::Error::msg)
                .context("invalid Jira search pagination")?
        };
        let url = uri.to_string();
        ensure!(seen.insert(url.clone()), "Jira pagination repeated");
        let r = retry_429(|| get(http, &url, &auth)).context("Jira search request failed")?;
        ensure!(
            r.status == 200 && (r.body.len() as u64) < BODY_LIMIT,
            "Jira search response unavailable or too large"
        );
        let v: Value = serde_json::from_slice(&r.body).context("invalid Jira search response")?;
        let issues = v["issues"]
            .as_array()
            .context("Jira response missing issues")?;
        let count = issues.len();
        for issue in issues {
            if items == max {
                a.skip(
                    &Location {
                        source: "jira",
                        path: "query results",
                        revision: None,
                        blob: None,
                    },
                    "--max-items reached",
                )?;
                return Ok(());
            }
            let key = issue["key"].as_str().context("Jira issue missing key")?;
            ensure!(valid_component(key), "Jira issue has invalid key");
            for field in ["summary", "description"] {
                let value = issue["fields"]
                    .get(field)
                    .context("Jira issue missing content field")?;
                let text = if field == "summary" {
                    value
                        .as_str()
                        .context("Jira issue summary is malformed")?
                        .to_owned()
                } else if value.is_null() {
                    String::new()
                } else {
                    adf(value).context("Jira issue description is not an Atlassian document")?
                };
                document(a, key, field, &text)?;
            }
            let id = issue["id"].as_str().context("Jira issue missing id")?;
            ensure!(valid_component(id), "Jira issue has invalid id");
            let mut start = 0usize;
            let mut first_total = None;
            loop {
                let url = format!(
                    "{base}/rest/api/3/issue/{}/comment?startAt={start}&maxResults=100",
                    encode(id)
                );
                let cr =
                    retry_429(|| get(http, &url, &auth)).context("Jira comments request failed")?;
                ensure!(
                    cr.status == 200 && (cr.body.len() as u64) < BODY_LIMIT,
                    "Jira comments response unavailable or too large"
                );
                let cv: Value =
                    serde_json::from_slice(&cr.body).context("invalid Jira comments response")?;
                let comments = cv["comments"]
                    .as_array()
                    .context("Jira response missing comments")?;
                if cv["startAt"].as_u64() != Some(start as u64) {
                    partial(a, "Jira comments page offset is malformed")?;
                    return Ok(());
                }
                let Some(total) = cv["total"].as_u64().and_then(|n| usize::try_from(n).ok()) else {
                    partial(a, "Jira comments total is malformed")?;
                    return Ok(());
                };
                for c in comments {
                    let cid = c["id"].as_str().context("Jira comment missing id")?;
                    ensure!(valid_component(cid), "Jira comment has invalid id");
                    let Some(text) = adf(&c["body"]) else {
                        partial(a, "Jira comment body is missing or malformed")?;
                        continue;
                    };
                    document(a, key, &format!("comment:{cid}"), &text)?;
                }
                if comments.is_empty() && start < total {
                    partial(a, "Jira comments pagination made no progress")?;
                    return Ok(());
                }
                if total != *first_total.get_or_insert(total) || total < start + comments.len() {
                    partial(a, "Jira comments total changed or is malformed")?;
                    return Ok(());
                }
                start += comments.len();
                if start >= total {
                    break;
                }
            }
            items += 1;
        }
        let Some(is_last) = v["isLast"].as_bool() else {
            partial(a, "Jira response is missing isLast")?;
            return Ok(());
        };
        if !is_last {
            let Some(t) = v["nextPageToken"].as_str().filter(|t| !t.is_empty()) else {
                partial(a, "Jira response is missing nextPageToken")?;
                return Ok(());
            };
            if count == 0 {
                partial(a, "Jira search pagination made no progress")?;
                return Ok(());
            }
            next = Some(format!(
                "{base}/rest/api/3/search/jql?jql={}&fields=summary%2Cdescription&maxResults=100&nextPageToken={}",
                encode(jql),
                encode(t)
            ));
        }
    }
    Ok(())
}
fn valid_component(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tests::test_audit,
        verify::testing::{Reply, Server},
    };
    use std::time::Duration;
    #[test]
    fn finds_secret_in_thirtieth_paginated_comment() {
        // Joined at runtime so no token-shaped literal sits in the source: history scans key findings
        // by line and column, and any edit above would otherwise need new baseline entries.
        let token = ["ghp_", "0123456789abcdefghijklmnopqrstuvwxyz"].concat();
        let mut comments = Vec::new();
        for i in 1..=45 {
            let body = if i == 30 {
                token.as_str()
            } else {
                "ordinary text"
            };
            if i == 45 {
                comments.push(r#"{"id":"45","body":"not an Atlassian document"}"#.to_owned());
            } else {
                comments.push(format!(r#"{{"id":"{i}","body":{{"type":"doc","content":[{{"type":"paragraph","content":[{{"type":"text","text":"{body}"}}]}}]}}}}"#));
            }
        }
        let first = format!(
            r#"{{"comments":[{}],"startAt":0,"maxResults":25,"total":45}}"#,
            comments[..25].join(",")
        );
        let second = format!(
            r#"{{"comments":[{}],"startAt":25,"maxResults":25,"total":45}}"#,
            comments[25..].join(",")
        );
        let issue = r#"{"issues":[{"id":"100","key":"ABC-1","fields":{"summary":"summary","description":{"type":"doc","content":[{"type":"codeBlock","content":[{"type":"text","text":"code"}]}]}}}],"isLast":true}"#;
        let server = Server::start(vec![
            Reply::new(200, issue),
            Reply::new(200, &first),
            Reply::new(200, &second),
        ]);
        let http = Http::with_limits(Duration::from_secs(3), 1000.0, 1000.0);
        let mut audit = test_audit(8192);
        scan_with(
            &mut audit,
            &http,
            &server.base,
            "project=ABC",
            "reader@example.test",
            "synthetic-token",
            1000,
        )
        .unwrap();
        assert!(
            String::from_utf8(audit.state.out)
                .unwrap()
                .contains("ABC-1 comment:30")
        );
        assert_eq!(audit.state.documents, 46);
        assert_eq!(
            audit.state.incomplete, 1,
            "only the malformed comment was unreadable"
        );
        assert_eq!(server.requests().len(), 3);
    }
}
