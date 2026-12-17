//! One verifier per provider, each pinned to that provider's official host.

use std::rc::Rc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::{
    Candidate, Group, GroupState, Http, LISTING_LIMIT, Radius, Status, Verifier, group,
    undetermined,
};

const USER_AGENT: (&str, &str) = ("User-Agent", "basset-hunt");

pub(super) fn github_pat(rule: &str) -> bool {
    matches!(
        rule,
        "github.pat" | "github.fine-grained-pat" | "github.oauth-token"
    )
}

pub(super) fn gitlab_pat(rule: &str) -> bool {
    matches!(rule, "gitlab.access-token")
}

/// Bot, user and legacy tokens work with `auth.test`. App-level, configuration and webhook
/// secrets do not, and a webhook can only be tested by posting a message, so they stay out.
pub(super) fn slack_token(rule: &str) -> bool {
    rule == "slack.bot-user-token"
}

pub(super) fn openai_key(rule: &str) -> bool {
    rule == "openai.api-key"
}

/// Admin keys use other endpoints and are left out.
pub(super) fn anthropic_key(rule: &str) -> bool {
    rule == "anthropic.api-key"
}

pub(super) fn google_key(rule: &str) -> bool {
    rule == "google.api-key"
}

pub(super) fn npm_token(rule: &str) -> bool {
    rule == "npm.access-token"
}

/// Azure DevOps personal access tokens. Other Azure secrets need more than one value
/// (tenant, account, client id) and are not verified.
pub(super) fn azure_devops_pat(rule: &str) -> bool {
    rule == "azure.devops-pat"
}

/// Secret keys only: a publishable key is public by design.
pub(super) fn stripe_key(rule: &str) -> bool {
    rule == "stripe.secret-key"
}

/// A token is sent in a header, so only plain token characters are accepted. Some detectors capture
/// the delimiter that ends the secret, so whitespace, quotes, `;` and an escaped `\n`/`\r` are trimmed
/// from both ends first; anything unusual inside the token still makes it `unsupported`.
fn token(secret: &[u8]) -> Option<&str> {
    let mut text = std::str::from_utf8(secret).ok()?;
    let is_delimiter =
        |character: char| character.is_ascii_whitespace() || "'\"`;,".contains(character);
    loop {
        let trimmed = text.trim_matches(is_delimiter);
        let trimmed = trimmed
            .strip_suffix("\\n")
            .or_else(|| trimmed.strip_suffix("\\r"))
            .unwrap_or(trimmed);
        if trimmed == text {
            break;
        }
        text = trimmed;
    }
    let plain = text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._~+/=-".contains(&byte));
    (plain && (8..=512).contains(&text.len())).then_some(text)
}

pub(super) enum Auth {
    /// `Authorization: Bearer <token>`
    Bearer,
    /// `<name>: <token>`
    Header(&'static str),
    /// `Authorization: Basic base64(":<token>")`, used by personal access tokens.
    BasicToken,
}

/// An authenticated GET: 200 means active, `inactive` statuses mean the provider refused
/// the credential, and anything else is an error rather than a verdict.
pub(super) struct Probe {
    pub(super) http: Rc<Http>,
    pub(super) url: String,
    pub(super) auth: Auth,
    pub(super) headers: &'static [(&'static str, &'static str)],
    pub(super) inactive: &'static [u16],
}

impl Verifier for Probe {
    fn verify(&self, candidate: &Candidate<'_>) -> Status {
        let Some(token) = token(candidate.secret) else {
            return Status::Unsupported;
        };
        let credential = match self.auth {
            Auth::Bearer => ("Authorization".to_owned(), format!("Bearer {token}")),
            Auth::Header(name) => (name.to_owned(), token.to_owned()),
            Auth::BasicToken => (
                "Authorization".to_owned(),
                format!("Basic {}", STANDARD.encode(format!(":{token}"))),
            ),
        };
        let mut headers: Vec<(&str, &str)> = vec![USER_AGENT, (&credential.0, &credential.1)];
        headers.extend_from_slice(self.headers);
        match self
            .http
            .get(&self.url, &headers)
            .map(|response| response.status)
        {
            Some(200) => Status::Active,
            Some(status) if self.inactive.contains(&status) => Status::Inactive,
            _ => Status::Error,
        }
    }
}

/// GitHub: the probe decides whether the token is active; the radius lists what it reaches.
pub(super) struct GitHub {
    probe: Probe,
    http: Rc<Http>,
    base: String,
}

impl Verifier for GitHub {
    fn verify(&self, candidate: &Candidate<'_>) -> Status {
        self.probe.verify(candidate)
    }

    fn radius(&self, candidate: &Candidate<'_>) -> Option<Radius> {
        let token = token(candidate.secret)?;
        let credential = format!("Bearer {token}");
        let headers = [
            USER_AGENT,
            ("Authorization", credential.as_str()),
            ("Accept", "application/vnd.github+json"),
        ];
        let kinds = ["token scopes", "repositories"];
        let Some(user) = self
            .http
            .get(&format!("{}/user", self.base), &headers)
            .filter(|user| user.status == 200)
        else {
            return Some(undetermined(&kinds));
        };
        let Some(login) = serde_json::from_slice::<serde_json::Value>(&user.body)
            .ok()
            .and_then(|account| account.get("login")?.as_str().map(str::to_owned))
        else {
            return Some(undetermined(&kinds));
        };
        // Fine-grained tokens send no scope header, so their scopes are not reported.
        let scopes = match user
            .headers
            .iter()
            .find(|(name, _)| name == "x-oauth-scopes")
        {
            Some((_, value)) => {
                let names = value
                    .split(',')
                    .map(|scope| scope.trim().to_owned())
                    .filter(|scope| !scope.is_empty());
                group("token scopes", names.collect(), false)
            }
            None => Group {
                kind: "token scopes",
                state: GroupState::NotReported,
                names: Vec::new(),
            },
        };
        let repositories = self.repositories(&headers);
        Some(Radius {
            account: Some(login),
            groups: vec![scopes, repositories],
        })
    }
}

/// Repositories the token can reach, five pages at most, each with its highest permission.
const REPO_PAGES: u32 = 5;
const REPO_PAGE_SIZE: usize = 100;
const PERMISSIONS: [&str; 5] = ["admin", "maintain", "push", "triage", "pull"];

impl GitHub {
    fn repositories(&self, headers: &[(&str, &str)]) -> Group {
        let undetermined = Group {
            kind: "repositories",
            state: GroupState::NotDetermined,
            names: Vec::new(),
        };
        let mut names = Vec::new();
        let mut full_last_page = false;
        for page in 1..=REPO_PAGES {
            let url = format!(
                "{}/user/repos?per_page={REPO_PAGE_SIZE}&page={page}",
                self.base
            );
            let Some(response) = self.http.get_limited(&url, headers, LISTING_LIMIT) else {
                return undetermined;
            };
            if response.status != 200 {
                return undetermined;
            }
            let Ok(items) = serde_json::from_slice::<Vec<serde_json::Value>>(&response.body) else {
                return undetermined;
            };
            names.extend(items.iter().filter_map(repository_line));
            full_last_page = items.len() == REPO_PAGE_SIZE;
            if !full_last_page {
                break;
            }
        }
        // A full last page may have more repositories behind it, past the five pages read.
        group("repositories", names, full_last_page)
    }
}

/// `owner/name (permission)` for one listed repository, or `None` when it names no permission.
fn repository_line(item: &serde_json::Value) -> Option<String> {
    let name = item.get("full_name")?.as_str()?;
    let permissions = item.get("permissions")?;
    let level = PERMISSIONS
        .iter()
        .find(|level| permissions.get(**level).and_then(|value| value.as_bool()) == Some(true))?;
    Some(format!("{name} ({level})"))
}

pub(super) fn github(http: &Rc<Http>, base: &str) -> GitHub {
    GitHub {
        probe: Probe {
            http: Rc::clone(http),
            url: format!("{base}/user"),
            auth: Auth::Bearer,
            headers: &[
                ("Accept", "application/vnd.github+json"),
                ("X-GitHub-Api-Version", "2022-11-28"),
            ],
            inactive: &[401],
        },
        http: Rc::clone(http),
        base: base.to_owned(),
    }
}

pub(super) fn gitlab(http: &Rc<Http>, base: &str) -> Probe {
    Probe {
        http: Rc::clone(http),
        url: format!("{base}/api/v4/personal_access_tokens/self"),
        auth: Auth::Header("PRIVATE-TOKEN"),
        headers: &[],
        inactive: &[401],
    }
}

pub(super) fn stripe(http: &Rc<Http>, base: &str) -> Probe {
    Probe {
        http: Rc::clone(http),
        url: format!("{base}/v1/balance"),
        auth: Auth::Bearer,
        headers: &[],
        inactive: &[401],
    }
}

pub(super) fn openai(http: &Rc<Http>, base: &str) -> Probe {
    Probe {
        http: Rc::clone(http),
        url: format!("{base}/v1/models"),
        auth: Auth::Bearer,
        headers: &[],
        inactive: &[401],
    }
}

pub(super) fn anthropic(http: &Rc<Http>, base: &str) -> Probe {
    Probe {
        http: Rc::clone(http),
        url: format!("{base}/v1/models"),
        auth: Auth::Header("x-api-key"),
        headers: &[("anthropic-version", "2023-06-01")],
        inactive: &[401],
    }
}

pub(super) fn npm(http: &Rc<Http>, base: &str) -> Probe {
    Probe {
        http: Rc::clone(http),
        url: format!("{base}/-/whoami"),
        auth: Auth::Bearer,
        headers: &[],
        inactive: &[401],
    }
}

/// A 401 can also mean a token whose scope excludes profiles, so it is an error. Only 203,
/// the sign-in page served to an unauthenticated request, counts as the provider rejecting it.
pub(super) fn azure_devops(http: &Rc<Http>, base: &str) -> Probe {
    Probe {
        http: Rc::clone(http),
        url: format!("{base}/_apis/profile/profiles/me?api-version=7.1"),
        auth: Auth::BasicToken,
        headers: &[],
        inactive: &[203],
    }
}

/// An API key tied to a project: valid but unusable for this API (403) is not a verdict.
pub(super) struct Google {
    http: Rc<Http>,
    url: String,
}

pub(super) fn google(http: &Rc<Http>, base: &str) -> Google {
    Google {
        http: Rc::clone(http),
        url: format!("{base}/v1beta/models"),
    }
}

impl Verifier for Google {
    fn verify(&self, candidate: &Candidate<'_>) -> Status {
        let Some(token) = token(candidate.secret) else {
            return Status::Unsupported;
        };
        let headers = [USER_AGENT, ("x-goog-api-key", token)];
        let Some(response) = self.http.get(&self.url, &headers) else {
            return Status::Error;
        };
        match response.status {
            200 => Status::Active,
            400 if String::from_utf8_lossy(&response.body).contains("API_KEY_INVALID") => {
                Status::Inactive
            }
            _ => Status::Error,
        }
    }
}

/// Slack answers 200 to everything: the verdict is in the JSON body.
pub(super) struct Slack {
    http: Rc<Http>,
    url: String,
}

pub(super) fn slack(http: &Rc<Http>, base: &str) -> Slack {
    Slack {
        http: Rc::clone(http),
        url: format!("{base}/api/auth.test"),
    }
}

impl Verifier for Slack {
    fn verify(&self, candidate: &Candidate<'_>) -> Status {
        let Some(token) = token(candidate.secret) else {
            return Status::Unsupported;
        };
        let bearer = format!("Bearer {token}");
        let headers = [
            USER_AGENT,
            ("Authorization", bearer.as_str()),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ];
        let Some(response) = self.http.post(&self.url, &headers, "") else {
            return Status::Error;
        };
        let Ok(body) = serde_json::from_slice::<serde_json::Value>(&response.body) else {
            return Status::Error;
        };
        match (
            response.status,
            body["ok"].as_bool(),
            body["error"].as_str(),
        ) {
            (200, Some(true), _) => Status::Active,
            (
                200,
                Some(false),
                Some(
                    "invalid_auth" | "token_revoked" | "token_expired" | "account_inactive"
                    | "not_authed",
                ),
            ) => Status::Inactive,
            _ => Status::Error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{Reply, Server};
    use super::{
        github, github_pat, gitlab, gitlab_pat, openai, slack, slack_token, stripe, stripe_key,
    };
    use crate::verify::{Candidate, Http, Status, Verifier};
    use std::rc::Rc;

    const SECRET: &str = "ghp_0123456789abcdefghijklmnopqrstuvwx";

    fn check(verifier: &dyn Verifier, secret: &str) -> Status {
        verifier.verify(&Candidate {
            secret: secret.as_bytes(),
            document: b"",
        })
    }

    /// Several detectors capture the delimiter that follows the secret (a newline, a quote, `;`),
    /// so the verifier must send only the token itself.
    #[test]
    fn a_delimiter_captured_with_the_secret_is_not_sent() {
        let server = Server::start(vec![
            Reply::new(200, "{}"),
            Reply::new(200, "{}"),
            Reply::new(200, "{}"),
        ]);
        let verifier = github(&Rc::new(Http::new()), &server.base);
        for captured in [
            format!("{SECRET}\n"),
            format!("\"{SECRET}\";"),
            format!("{SECRET}\\n"),
        ] {
            assert_eq!(check(&verifier, &captured), Status::Active, "{captured:?}");
        }
        for request in server.requests() {
            assert_eq!(
                request.header("authorization"),
                Some(format!("Bearer {SECRET}").as_str())
            );
        }
        for refused in [
            "ghp_01234 56789abc",
            "ghp_01234\n56789abcdef",
            "\n\n",
            "abc",
        ] {
            assert_eq!(
                check(&verifier, refused),
                Status::Unsupported,
                "{refused:?}"
            );
        }
    }

    /// A live key can get a large answer (a list of models): the status is the verdict, so the
    /// body is read only up to a bound and never makes the call an error.
    #[test]
    fn a_large_success_body_is_still_active() {
        let server = Server::start(vec![Reply::new(200, &"x".repeat(1024 * 1024))]);
        let verifier = openai(&Rc::new(Http::new()), &server.base);
        assert_eq!(check(&verifier, "sk-svcacct-aaaaaaaaaaaa"), Status::Active);
    }

    #[test]
    fn github_radius_lists_account_scopes_and_repositories_or_marks_them_undetermined() {
        let repos = r#"[
            {"full_name":"octo/a","permissions":{"admin":false,"maintain":false,"push":true,"triage":true,"pull":true}},
            {"full_name":"octo/b","permissions":{"admin":true,"maintain":true,"push":true,"triage":true,"pull":true}},
            {"full_name":"org/c","permissions":{"admin":false,"maintain":false,"push":false,"triage":false,"pull":true}}
        ]"#;
        let server = Server::start(vec![
            Reply::new(200, r#"{"login":"octo"}"#).header("X-OAuth-Scopes", "repo, read:org"),
            Reply::new(200, repos),
        ]);
        let candidate = Candidate {
            secret: SECRET.as_bytes(),
            document: b"",
        };
        let radius = github(&Rc::new(Http::new()), &server.base)
            .radius(&candidate)
            .expect("a radius");
        assert_eq!(radius.account.as_deref(), Some("octo"));
        assert_eq!(radius.groups[0].names, ["repo", "read:org"]);
        assert_eq!(
            radius.groups[1].names,
            ["octo/a (push)", "octo/b (admin)", "org/c (pull)"]
        );

        let denied = Server::start(vec![
            Reply::new(200, r#"{"login":"octo"}"#),
            Reply::new(403, "forbidden"),
        ]);
        let radius = github(&Rc::new(Http::new()), &denied.base)
            .radius(&candidate)
            .expect("a radius");
        assert_eq!(
            radius.groups[0].state,
            crate::verify::GroupState::NotReported,
            "no scope header: not reported, not failed"
        );
        assert_eq!(radius.groups[1].kind, "repositories");
        assert_eq!(
            radius.groups[1].state,
            crate::verify::GroupState::NotDetermined
        );
        assert!(radius.groups[1].names.is_empty());

        let refused_user = Server::start(vec![Reply::new(403, "forbidden")]);
        let radius = github(&Rc::new(Http::new()), &refused_user.base)
            .radius(&candidate)
            .expect("a radius");
        assert!(radius.account.is_none());
        assert!(
            radius
                .groups
                .iter()
                .all(|group| group.state == crate::verify::GroupState::NotDetermined)
        );
    }

    #[test]
    fn github_contract_and_outcomes() {
        let server = Server::start(vec![
            Reply::new(200, "{\"login\":\"x\"}"),
            Reply::new(401, "{\"message\":\"Bad credentials\"}"),
            Reply::new(403, "rate limit exceeded"),
            Reply::new(500, ""),
        ]);
        let verifier = github(&Rc::new(Http::new()), &server.base);
        let outcomes: Vec<_> = (0..4).map(|_| check(&verifier, SECRET)).collect();
        assert_eq!(
            outcomes,
            [
                Status::Active,
                Status::Inactive,
                Status::Error,
                Status::Error
            ]
        );
        let first = &server.requests()[0];
        assert_eq!(first.request_line, "GET /user HTTP/1.1");
        assert_eq!(
            first.header("authorization"),
            Some(format!("Bearer {SECRET}").as_str())
        );
        assert_eq!(first.header("accept"), Some("application/vnd.github+json"));
        assert_eq!(first.header("x-github-api-version"), Some("2022-11-28"));
        assert!(first.header("user-agent").is_some());
        assert!(
            !first.request_line.contains(SECRET),
            "the value must travel in a header only"
        );
    }

    #[test]
    fn gitlab_contract_and_outcomes() {
        let server = Server::start(vec![
            Reply::new(200, "{}"),
            Reply::new(401, "{}"),
            Reply::new(429, ""),
        ]);
        let verifier = gitlab(&Rc::new(Http::new()), &server.base);
        let secret = &["glpat", "-0123456789abcdefghij"].concat();
        let outcomes: Vec<_> = (0..3).map(|_| check(&verifier, secret)).collect();
        assert_eq!(outcomes, [Status::Active, Status::Inactive, Status::Error]);
        let first = &server.requests()[0];
        assert_eq!(
            first.request_line,
            "GET /api/v4/personal_access_tokens/self HTTP/1.1"
        );
        assert_eq!(first.header("private-token"), Some(secret.as_str()));
    }

    #[test]
    fn unreachable_providers_and_odd_values_never_become_a_verdict() {
        let server = Server::start(Vec::new());
        let base = server.base.clone();
        drop(server);
        let http = Rc::new(Http::with_timeout(std::time::Duration::from_millis(500)));
        assert_eq!(check(&github(&http, &base), SECRET), Status::Error);
        // Values that cannot be a header token are not sent anywhere.
        let silent = Server::start(vec![Reply::new(200, "")]);
        let verifier = github(&http, &silent.base);
        assert_eq!(
            check(&verifier, "bad value\r\nX-Injected: 1"),
            Status::Unsupported
        );
        assert_eq!(check(&verifier, "short"), Status::Unsupported);
        assert!(silent.seen.lock().unwrap().is_empty());
    }

    #[test]
    fn rules_are_routed_to_the_right_provider() {
        assert!(
            github_pat("github.pat")
                && github_pat("github.fine-grained-pat")
                && github_pat("github.oauth-token")
        );
        assert!(!github_pat("github.app-token") && !github_pat("github.refresh-token"));
        assert!(
            gitlab_pat("gitlab.access-token")
                && !gitlab_pat("gitlab.service-token")
                && !gitlab_pat("github.pat")
        );
    }
    #[test]
    fn stripe_contract_and_outcomes() {
        let server = Server::start(vec![
            Reply::new(200, "{\"object\":\"balance\"}"),
            Reply::new(401, "{\"error\":{\"type\":\"invalid_request_error\"}}"),
            Reply::new(403, "{}"),
            Reply::new(429, ""),
        ]);
        let verifier = stripe(&Rc::new(Http::new()), &server.base);
        let secret = &["sk_", "live_", "0123456789abcdefghijklmn"].concat();
        let outcomes: Vec<_> = (0..4).map(|_| check(&verifier, secret)).collect();
        assert_eq!(
            outcomes,
            [
                Status::Active,
                Status::Inactive,
                Status::Error,
                Status::Error
            ]
        );
        let first = &server.requests()[0];
        assert_eq!(first.request_line, "GET /v1/balance HTTP/1.1");
        assert_eq!(
            first.header("authorization"),
            Some(format!("Bearer {secret}").as_str())
        );
    }

    #[test]
    fn slack_reads_the_verdict_from_the_json_body() {
        let server = Server::start(vec![
            Reply::new(200, "{\"ok\":true,\"team\":\"t\"}"),
            Reply::new(200, "{\"ok\":false,\"error\":\"invalid_auth\"}"),
            Reply::new(200, "{\"ok\":false,\"error\":\"token_revoked\"}"),
            Reply::new(200, "{\"ok\":false,\"error\":\"ratelimited\"}"),
            Reply::new(429, "{\"ok\":false,\"error\":\"ratelimited\"}"),
            Reply::new(200, "<html>proxy login</html>"),
            Reply::new(500, ""),
        ]);
        let verifier = slack(&Rc::new(Http::new()), &server.base);
        let secret = &[
            "xox",
            "b-0123456789-0123456789012-",
            "abcdefghijklmnopqrstuvwx",
        ]
        .concat();
        let outcomes: Vec<_> = (0..7).map(|_| check(&verifier, secret)).collect();
        assert_eq!(
            outcomes,
            [
                Status::Active,
                Status::Inactive,
                Status::Inactive,
                Status::Error,
                Status::Error,
                Status::Error,
                Status::Error,
            ]
        );
        let first = &server.requests()[0];
        assert_eq!(first.request_line, "POST /api/auth.test HTTP/1.1");
        assert_eq!(
            first.header("authorization"),
            Some(format!("Bearer {secret}").as_str())
        );
        assert!(first.body.is_empty() && !first.request_line.contains(secret));
    }

    #[test]
    fn slack_and_stripe_rules_are_routed_narrowly() {
        assert!(slack_token("slack.bot-user-token") && !slack_token("slack.app-token"));
        assert!(stripe_key("stripe.secret-key") && !stripe_key("stripe.restricted-key"));
    }
    fn join(parts: &[&str]) -> String {
        parts.concat()
    }

    #[test]
    fn openai_and_anthropic_contracts() {
        let server = Server::start(vec![
            Reply::new(200, "{}"),
            Reply::new(401, "{}"),
            Reply::new(429, ""),
        ]);
        let verifier = super::openai(&Rc::new(Http::new()), &server.base);
        let key = join(&["sk", "-proj-", "0123456789abcdefghijklmnopqrstuvwxyz"]);
        let outcomes: Vec<_> = (0..3).map(|_| check(&verifier, &key)).collect();
        assert_eq!(outcomes, [Status::Active, Status::Inactive, Status::Error]);
        let first = &server.requests()[0];
        assert_eq!(first.request_line, "GET /v1/models HTTP/1.1");
        assert_eq!(
            first.header("authorization"),
            Some(format!("Bearer {key}").as_str())
        );

        let server = Server::start(vec![
            Reply::new(200, "{}"),
            Reply::new(401, "{}"),
            Reply::new(403, "{}"),
            Reply::new(529, ""),
        ]);
        let verifier = super::anthropic(&Rc::new(Http::new()), &server.base);
        let key = join(&["sk-", "ant-api03-", "0123456789abcdefghijklmnopqrstuvwxyz"]);
        let outcomes: Vec<_> = (0..4).map(|_| check(&verifier, &key)).collect();
        assert_eq!(
            outcomes,
            [
                Status::Active,
                Status::Inactive,
                Status::Error,
                Status::Error
            ]
        );
        let first = &server.requests()[0];
        assert_eq!(first.request_line, "GET /v1/models HTTP/1.1");
        assert_eq!(first.header("x-api-key"), Some(key.as_str()));
        assert_eq!(first.header("anthropic-version"), Some("2023-06-01"));
        assert!(first.header("authorization").is_none());
    }

    #[test]
    fn google_keys_travel_in_a_header_and_unusable_is_not_inactive() {
        let invalid = "{\"error\":{\"status\":\"INVALID_ARGUMENT\",\"details\":[{\"reason\":\"API_KEY_INVALID\"}]}}";
        let server = Server::start(vec![
            Reply::new(200, "{\"models\":[]}"),
            Reply::new(400, invalid),
            Reply::new(400, "{\"error\":{\"status\":\"INVALID_ARGUMENT\"}}"),
            Reply::new(403, "{\"error\":{\"status\":\"PERMISSION_DENIED\"}}"),
        ]);
        let verifier = super::google(&Rc::new(Http::new()), &server.base);
        let key = join(&["AI", "zaSy0123456789abcdefghijklmnopqrstuvwx"]);
        let outcomes: Vec<_> = (0..4).map(|_| check(&verifier, &key)).collect();
        assert_eq!(
            outcomes,
            [
                Status::Active,
                Status::Inactive,
                Status::Error,
                Status::Error
            ]
        );
        let first = &server.requests()[0];
        assert_eq!(first.request_line, "GET /v1beta/models HTTP/1.1");
        assert_eq!(first.header("x-goog-api-key"), Some(key.as_str()));
        assert!(
            !first.request_line.contains(&key),
            "the key must not be in the URL"
        );
    }

    #[test]
    fn ai_and_google_rules_are_routed_narrowly() {
        assert!(super::openai_key("openai.api-key"));
        assert!(
            super::anthropic_key("anthropic.api-key")
                && !super::anthropic_key("anthropic.admin-key")
        );
        assert!(super::google_key("google.api-key"));
    }
    #[test]
    fn npm_contract_and_outcomes() {
        let server = Server::start(vec![
            Reply::new(200, "{\"username\":\"x\"}"),
            Reply::new(401, "{}"),
            Reply::new(502, ""),
        ]);
        let verifier = super::npm(&Rc::new(Http::new()), &server.base);
        let token = join(&["npm_", "0123456789abcdefghijklmnopqrstuvwxyz"]);
        let outcomes: Vec<_> = (0..3).map(|_| check(&verifier, &token)).collect();
        assert_eq!(outcomes, [Status::Active, Status::Inactive, Status::Error]);
        let first = &server.requests()[0];
        assert_eq!(first.request_line, "GET /-/whoami HTTP/1.1");
        assert_eq!(
            first.header("authorization"),
            Some(format!("Bearer {token}").as_str())
        );
    }

    #[test]
    fn azure_devops_uses_basic_auth_and_treats_401_as_ambiguous() {
        let server = Server::start(vec![
            Reply::new(200, "{\"id\":\"x\"}"),
            Reply::new(203, "<html>sign in</html>"),
            Reply::new(401, ""),
            Reply::new(302, "").header("Location", "https://login.example.invalid/"),
        ]);
        let verifier = super::azure_devops(&Rc::new(Http::new()), &server.base);
        let token = join(&["a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6", "q7r8s9t0u1v2w3x4y5z6"]);
        let outcomes: Vec<_> = (0..4).map(|_| check(&verifier, &token)).collect();
        assert_eq!(
            outcomes,
            [
                Status::Active,
                Status::Inactive,
                Status::Error,
                Status::Error
            ]
        );
        let first = &server.requests()[0];
        assert_eq!(
            first.request_line,
            "GET /_apis/profile/profiles/me?api-version=7.1 HTTP/1.1"
        );
        use base64::Engine as _;
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!(":{token}"))
        );
        assert_eq!(first.header("authorization"), Some(expected.as_str()));
    }

    #[test]
    fn npm_and_azure_rules_are_routed_narrowly() {
        assert!(super::npm_token("npm.access-token"));
        assert!(super::azure_devops_pat("azure.devops-pat"));
        assert!(!super::azure_devops_pat("azure.ad-client-secret"));
    }
}
