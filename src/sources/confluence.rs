use crate::{
    Audit, Location,
    http::{OriginGuard, loopback_uri, retry_429, validate_base},
    verify::{Http, Response},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;
use std::io::Write;
const BODY_LIMIT: u64 = 1024 * 1024;
pub(crate) const DEFAULT_MAX_ITEMS: usize = 1_000;
fn site(base: &str) -> Result<String> {
    let u = validate_base(base).map_err(anyhow::Error::msg)?;
    let a = u.authority().unwrap();
    ensure!(
        a.port_u16().unwrap_or(443) == 443
            && a.host().ends_with(".atlassian.net")
            && a.host().split('.').count() == 3,
        "Confluence requires a standard *.atlassian.net Cloud site on port 443"
    );
    Ok(format!("https://{}", a.host()))
}
pub(crate) fn scan<W: Write>(
    a: &mut Audit<W>,
    base: &str,
    cql: &str,
    email: &str,
    token: &str,
    max: usize,
) -> Result<()> {
    let base = site(base)?;
    scan_with(a, &Http::new(), &base, cql, email, token, max)
}
fn get(h: &Http, u: &str, a: &str) -> Option<Response> {
    h.get_limited(
        u,
        &[("Authorization", a), ("Accept", "application/json")],
        BODY_LIMIT,
    )
}
fn scan_with<W: Write>(
    a: &mut Audit<W>,
    h: &Http,
    base: &str,
    cql: &str,
    email: &str,
    token: &str,
    max: usize,
) -> Result<()> {
    ensure!(!cql.trim().is_empty(), "--cql must not be empty");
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
        "{base}/wiki/rest/api/content/search?cql={}&limit=100&expand=body.storage%2Cspace%2Cancestors%2Ccontainer",
        enc(cql)
    ));
    let mut items = 0;
    while let Some(url) = next.take() {
        let uri = if let Some(guard) = &mut guard {
            guard
                .resolve(&url)
                .map_err(anyhow::Error::msg)
                .context("invalid Confluence pagination link")?
        } else {
            loopback_uri(base, &url)
                .map_err(anyhow::Error::msg)
                .context("invalid Confluence pagination link")?
        };
        let u = uri.to_string();
        let r = retry_429(|| get(h, &u, &auth)).context("Confluence search request failed")?;
        ensure!(
            r.status == 200 && (r.body.len() as u64) < BODY_LIMIT,
            "Confluence search response unavailable or too large"
        );
        let v: Value =
            serde_json::from_slice(&r.body).context("invalid Confluence search response")?;
        let results = v["results"]
            .as_array()
            .context("Confluence response missing results")?;
        for x in results {
            let Some(typ) = x["type"].as_str() else {
                a.skip(
                    &Location {
                        source: "confluence",
                        path: "query results",
                        revision: None,
                        blob: None,
                    },
                    "Confluence result missing content type",
                )?;
                continue;
            };
            if typ != "page" && typ != "comment" {
                continue;
            }
            if items == max {
                a.skip(
                    &Location {
                        source: "confluence",
                        path: "query results",
                        revision: None,
                        blob: None,
                    },
                    "--max-items reached",
                )?;
                return Ok(());
            }
            let id = x["id"].as_str().context("Confluence content missing id")?;
            ensure!(valid_component(id), "Confluence content has invalid id");
            let space = x["space"]["key"]
                .as_str()
                .or_else(|| x["space"]["name"].as_str())
                .unwrap_or("unknown space");
            let title = x["title"].as_str().unwrap_or("untitled");
            let parent = x["container"]["title"].as_str().or_else(|| {
                x["ancestors"]
                    .as_array()
                    .and_then(|a| a.last())
                    .and_then(|p| p["title"].as_str())
            });
            let path = if typ == "comment" {
                format!("{space}/{}/comment:{id}", parent.unwrap_or(title))
            } else {
                format!("{space}/{title} ({id})")
            };
            let path = crate::report::escape(&path);
            let loc = Location {
                source: "confluence",
                path: &path,
                revision: None,
                blob: None,
            };
            let Some(body) = x["body"]["storage"]["value"].as_str() else {
                a.skip(&loc, "Confluence content missing storage body")?;
                items += 1;
                continue;
            };
            if body.len() as u64 > a.config.limit {
                a.skip(&loc, "Confluence document exceeds --max-bytes")?;
            } else {
                a.document(loc, body.as_bytes())?;
            }
            items += 1;
        }
        if let Some(link) = v["_links"]["next"].as_str().filter(|s| !s.is_empty()) {
            ensure!(
                !results.is_empty(),
                "Confluence pagination made no progress"
            );
            ensure!(
                !link.starts_with("//"),
                "invalid Confluence pagination link"
            );
            let relative = link
                .strip_prefix("/rest/api/content/search")
                .map(|s| format!("/wiki/rest/api/content/search{s}"))
                .unwrap_or_else(|| link.to_owned());
            next = Some(if relative.starts_with("http") {
                relative
            } else {
                format!("{base}{relative}")
            });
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
fn enc(s: &str) -> String {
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
    fn scans_query_returned_page_and_comment() {
        // Joined at runtime so no token-shaped literal sits in the source: history scans key findings
        // by line and column, and any edit above would otherwise need new baseline entries.
        let token = ["ghp_", "0123456789abcdefghijklmnopqrstuvwxyz"].concat();
        let body = r#"{"results":[{"id":"12","type":"page","title":"parent","space":{"key":"OPS"},"body":{"storage":{"value":"ordinary"}}},{"id":"13","type":"comment","title":"comment","container":{"title":"parent"},"space":{"key":"OPS"},"body":{"storage":{"value":"TOKEN"}}},{"id":"x","type":"attachment"},{"id":"unknown"}],"_links":{"next":"/wiki/rest/api/content/search?start=3"}}"#
            .replace("TOKEN", &token);
        let server = Server::start(vec![
            Reply::new(200, &body),
            Reply::new(200, r#"{"results":[],"_links":{}}"#),
        ]);
        let http = Http::with_limits(Duration::from_secs(3), 1000.0, 1000.0);
        let mut audit = test_audit(8192);
        scan_with(
            &mut audit,
            &http,
            &server.base,
            "type=comment",
            "user@example.test",
            "synthetic-token",
            1000,
        )
        .unwrap();
        let output = String::from_utf8(audit.state.out).unwrap();
        assert!(output.contains("OPS/parent/comment:13"));
        assert_eq!(audit.state.documents, 2);
        assert_eq!(
            audit.state.incomplete, 1,
            "only the item without a content type was unreadable"
        );
        assert_eq!(server.requests().len(), 2);
    }
}
