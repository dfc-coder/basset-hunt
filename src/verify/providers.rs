//! One verifier per provider, each pinned to that provider's official host.

use std::rc::Rc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::{Candidate, Http, Status, Verifier};

const USER_AGENT: (&str, &str) = ("User-Agent", "basset-hunt");

pub(super) fn github_pat(rule: &str) -> bool {
    matches!(rule, "github-pat" | "github-fine-grained-pat" | "github-oauth")
}

pub(super) fn gitlab_pat(rule: &str) -> bool {
    matches!(rule, "gitlab-pat" | "gitlab-pat-routable")
}

/// A token is sent in a header, so only plain token characters are accepted.
fn token(secret: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(secret).ok()?;
    let plain = text.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._~+/=-".contains(&byte));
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
        let Some(token) = token(candidate.secret) else { return Status::Unsupported };
        let credential = match self.auth {
            Auth::Bearer => ("Authorization".to_owned(), format!("Bearer {token}")),
            Auth::Header(name) => (name.to_owned(), token.to_owned()),
            Auth::BasicToken => ("Authorization".to_owned(), format!("Basic {}", STANDARD.encode(format!(":{token}")))),
        };
        let mut headers: Vec<(&str, &str)> = vec![USER_AGENT, (&credential.0, &credential.1)];
        headers.extend_from_slice(self.headers);
        match self.http.get(&self.url, &headers).map(|response| response.status) {
            Some(200) => Status::Active,
            Some(status) if self.inactive.contains(&status) => Status::Inactive,
            _ => Status::Error,
        }
    }
}

pub(super) fn github(http: &Rc<Http>, base: &str) -> Probe {
    Probe {
        http: Rc::clone(http),
        url: format!("{base}/user"),
        auth: Auth::Bearer,
        headers: &[("Accept", "application/vnd.github+json"), ("X-GitHub-Api-Version", "2022-11-28")],
        inactive: &[401],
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

#[cfg(test)]
mod tests {
    use super::super::testing::{Reply, Server};
    use super::{github, gitlab, github_pat, gitlab_pat};
    use crate::verify::{Candidate, Http, Status, Verifier};
    use std::rc::Rc;

    const SECRET: &str = "ghp_0123456789abcdefghijklmnopqrstuvwx";

    fn check(verifier: &dyn Verifier, secret: &str) -> Status {
        verifier.verify(&Candidate { secret: secret.as_bytes(), document: b"" })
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
        assert_eq!(outcomes, [Status::Active, Status::Inactive, Status::Error, Status::Error]);
        let first = &server.requests()[0];
        assert_eq!(first.request_line, "GET /user HTTP/1.1");
        assert_eq!(first.header("authorization"), Some(format!("Bearer {SECRET}").as_str()));
        assert_eq!(first.header("accept"), Some("application/vnd.github+json"));
        assert_eq!(first.header("x-github-api-version"), Some("2022-11-28"));
        assert!(first.header("user-agent").is_some());
        assert!(!first.request_line.contains(SECRET), "the value must travel in a header only");
    }

    #[test]
    fn gitlab_contract_and_outcomes() {
        let server = Server::start(vec![Reply::new(200, "{}"), Reply::new(401, "{}"), Reply::new(429, "")]);
        let verifier = gitlab(&Rc::new(Http::new()), &server.base);
        let secret = "glpat-0123456789abcdefghij";
        let outcomes: Vec<_> = (0..3).map(|_| check(&verifier, secret)).collect();
        assert_eq!(outcomes, [Status::Active, Status::Inactive, Status::Error]);
        let first = &server.requests()[0];
        assert_eq!(first.request_line, "GET /api/v4/personal_access_tokens/self HTTP/1.1");
        assert_eq!(first.header("private-token"), Some(secret));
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
        assert_eq!(check(&verifier, "bad value\r\nX-Injected: 1"), Status::Unsupported);
        assert_eq!(check(&verifier, "short"), Status::Unsupported);
        assert!(silent.seen.lock().unwrap().is_empty());
    }

    #[test]
    fn rules_are_routed_to_the_right_provider() {
        assert!(github_pat("github-pat") && github_pat("github-fine-grained-pat") && github_pat("github-oauth"));
        assert!(!github_pat("github-app-token") && !github_pat("gitlab-pat"));
        assert!(gitlab_pat("gitlab-pat") && gitlab_pat("gitlab-pat-routable"));
        assert!(!gitlab_pat("gitlab-ptt") && !gitlab_pat("github-pat"));
    }
}
