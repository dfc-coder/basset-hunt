use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::io::Write;

use crate::http::retry_429;
use crate::verify::{Http, Response};
use crate::{Audit, Location};

pub(crate) const DEFAULT_MAX_ITEMS: usize = 1_000;
const BODY_LIMIT: u64 = 1024 * 1024;
const LIVE_ENDPOINT: &str = "https://slack.com/api/search.messages";

#[derive(Deserialize)]
struct SearchResponse {
    ok: bool,
    messages: Option<MessagePage>,
}
#[derive(Deserialize)]
struct MessagePage {
    matches: Vec<Message>,
    paging: Paging,
}
#[derive(Deserialize)]
struct Message {
    text: String,
    permalink: String,
}
#[derive(Deserialize)]
struct Paging {
    page: usize,
    pages: usize,
    total: usize,
}

fn form(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(byte as char);
        } else if byte == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub(crate) fn scan<W: Write>(
    audit: &mut Audit<W>,
    query: &str,
    token: &str,
    max_items: usize,
) -> Result<()> {
    let http = Http::new();
    scan_with(audit, &http, LIVE_ENDPOINT, query, token, max_items)
}

fn scan_with<W: Write>(
    audit: &mut Audit<W>,
    http: &Http,
    endpoint: &str,
    query: &str,
    token: &str,
    max_items: usize,
) -> Result<()> {
    ensure!(!query.trim().is_empty(), "--query must not be empty");
    ensure!(!token.is_empty(), "BASSET_SLACK_TOKEN must not be empty");
    ensure!(max_items > 0, "--max-items must be positive");
    let mut page_number = 1usize;
    let mut consumed = 0usize;
    let mut limit_reached = false;
    loop {
        let url = format!(
            "{endpoint}?count=100&page={page_number}&query={}",
            form(query)
        );
        let response =
            retry_429(|| request(http, &url, token)).context("Slack search request failed")?;
        ensure!(
            response.status == 200 && (response.body.len() as u64) < BODY_LIMIT,
            "Slack search response unavailable or too large"
        );
        let page: SearchResponse =
            serde_json::from_slice(&response.body).context("invalid Slack search response")?;
        ensure!(page.ok, "Slack search failed");
        let page = page
            .messages
            .context("Slack search response missing messages")?;
        ensure!(
            page.paging.page == page_number
                && (page.paging.pages >= page_number
                    || page.paging.pages == 0
                        && page_number == 1
                        && page.paging.total == 0
                        && page.matches.is_empty()),
            "invalid Slack paging response"
        );
        let returned = page.matches.len();
        for message in page.matches {
            if consumed == max_items {
                limit_reached = true;
                break;
            }
            let path = crate::report::escape(&message.permalink);
            let loc = Location {
                source: "slack",
                path: &path,
                revision: None,
                blob: None,
            };
            if message.text.len() as u64 > audit.config.limit {
                audit.skip(&loc, "Slack message exceeds --max-bytes")?;
            } else {
                audit.document(loc, message.text.as_bytes())?;
            }
            consumed += 1;
        }
        if limit_reached {
            break;
        }
        if page_number == 100 && page.paging.pages > 100 {
            audit.skip(
                &Location {
                    source: "slack",
                    path: "query results",
                    revision: None,
                    blob: None,
                },
                "Slack search exceeds 100 pages",
            )?;
            break;
        }
        if page_number >= page.paging.pages {
            if page.paging.total > consumed {
                audit.skip(
                    &Location {
                        source: "slack",
                        path: "query results",
                        revision: None,
                        blob: None,
                    },
                    "Slack search returned fewer messages than reported",
                )?;
            }
            break;
        }
        ensure!(returned > 0, "Slack search pagination made no progress");
        page_number += 1;
    }
    if limit_reached {
        let loc = Location {
            source: "slack",
            path: "query results",
            revision: None,
            blob: None,
        };
        audit.skip(&loc, "--max-items reached")?;
    }
    Ok(())
}

fn request(http: &Http, url: &str, token: &str) -> Option<Response> {
    let authorization = format!("Bearer {token}");
    http.get_limited(
        url,
        &[
            ("Authorization", authorization.as_str()),
            ("Accept", "application/json"),
        ],
        BODY_LIMIT,
    )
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
    fn scans_query_messages_and_reports_permalink() {
        // Joined at runtime so no token-shaped literal sits in the source: history scans key findings
        // by line and column, and any edit above would otherwise need new baseline entries.
        let token = ["ghp_", "0123456789abcdefghijklmnopqrstuvwxyz"].concat();
        let server = Server::start(vec![Reply::new(
            200,
            &r#"{"ok":true,"messages":{"matches":[{"text":"TOKEN","permalink":"https://slack.com/archives/C1/p1"}],"paging":{"page":1,"pages":1,"total":1}}}"#
            .replace("TOKEN", &token),
        )]);
        let http = Http::with_limits(Duration::from_secs(3), 1000.0, 1000.0);
        let mut audit = test_audit(8192);
        scan_with(
            &mut audit,
            &http,
            &server.base,
            "synthetic query",
            "synthetic-token",
            1000,
        )
        .unwrap();
        assert_eq!(audit.state.documents, 1);
        assert!(
            String::from_utf8(audit.state.out)
                .unwrap()
                .contains("https://slack.com/archives/C1/p1")
        );
        assert_eq!(server.requests().len(), 1);

        let empty = Server::start(vec![Reply::new(
            200,
            r#"{"ok":true,"messages":{"matches":[],"paging":{"page":1,"pages":0,"total":0}}}"#,
        )]);
        let mut empty_audit = test_audit(8192);
        scan_with(
            &mut empty_audit,
            &http,
            &empty.base,
            "empty",
            "synthetic-token",
            1000,
        )
        .unwrap();
        assert_eq!(empty_audit.state.documents, 0);
        assert_eq!(empty_audit.state.incomplete, 0);
        assert_eq!(empty.requests().len(), 1);
    }
}
