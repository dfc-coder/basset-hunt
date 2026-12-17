//! Opt-in live verification of detected credentials.
//!
//! Nothing here runs unless the user passes `--verify`. A verifier talks to one
//! provider's official host only, never follows redirects, and reports failures
//! as [`Status::Error`] without any detail: error text could echo the credential.

pub(crate) mod aws;
mod providers;

use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::rc::Rc;
use std::time::{Duration, Instant};

use serde::Serialize;
use sha2::{Digest, Sha256};

pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BODY_BYTES: u64 = 8 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Active,
    Inactive,
    Error,
    Unsupported,
}

impl Status {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Inactive => "inactive",
            Self::Error => "error",
            Self::Unsupported => "unsupported",
        }
    }
}

/// A detected value and the document it was found in.
pub(crate) struct Candidate<'a> {
    pub(crate) secret: &'a [u8],
    pub(crate) document: &'a [u8],
}

/// Checks one provider's credentials against that provider's official endpoint.
pub(crate) trait Verifier {
    fn verify(&self, candidate: &Candidate<'_>) -> Status;

    /// Anything besides the secret that decides the answer. It is part of the cache key, so two
    /// documents that would be checked differently never share a cached answer.
    fn cache_context(&self, _candidate: &Candidate<'_>) -> Vec<u8> {
        Vec::new()
    }

    /// Read-only lookups of what an active credential reaches. `None` means no map for this provider.
    fn radius(&self, _candidate: &Candidate<'_>) -> Option<Radius> {
        None
    }

    /// Drops anything `verify` kept for `radius`, when no radius will be asked.
    fn forget(&self) {}
}

/// Most names a group keeps; the rest make the group `Truncated`.
pub(crate) const MAX_GROUP_NAMES: usize = 100;
/// Largest listing read in one response, so a long list is cut at a known size, not silently.
pub(crate) const LISTING_LIMIT: u64 = 1024 * 1024;

/// A group from a provider's names. `more` says the provider had names it did not send.
pub(crate) fn group(kind: &'static str, names: Vec<String>, more: bool) -> Group {
    let state = if more || names.len() > MAX_GROUP_NAMES {
        GroupState::Truncated
    } else {
        GroupState::Listed
    };
    let names = names
        .iter()
        .take(MAX_GROUP_NAMES)
        .map(|name| crate::report::clip(name))
        .collect();
    Group { kind, state, names }
}

/// What the radius says when the provider does not answer: every group not determined.
pub(crate) fn undetermined(kinds: &[&'static str]) -> Radius {
    let groups = kinds
        .iter()
        .map(|&kind| Group {
            kind,
            state: GroupState::NotDetermined,
            names: Vec::new(),
        })
        .collect();
    Radius {
        account: None,
        groups,
    }
}

/// What a verified credential can reach, grouped by kind of resource (`--blast-radius`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Radius {
    pub(crate) account: Option<String>,
    pub(crate) groups: Vec<Group>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Group {
    pub(crate) kind: &'static str,
    pub(crate) state: GroupState,
    pub(crate) names: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum GroupState {
    Listed,
    Truncated,
    /// The provider does not send this fact (no scope header); not a failed lookup.
    NotReported,
    NotDetermined,
}

struct Route {
    provider: &'static str,
    matches: fn(&str) -> bool,
    verifier: Box<dyn Verifier>,
}

type RouteDefinition = (
    &'static str,
    fn(&str) -> bool,
    fn(&Rc<Http>) -> Box<dyn Verifier>,
);

// The matcher used for catalog validation is the same one that controls network routing.
const LIVE_ROUTES: &[RouteDefinition] = &[
    ("github", providers::github_pat, |http| {
        Box::new(providers::github(http, "https://api.github.com"))
    }),
    ("gitlab", providers::gitlab_pat, |http| {
        Box::new(providers::gitlab(http, "https://gitlab.com"))
    }),
    ("slack", providers::slack_token, |http| {
        Box::new(providers::slack(http, "https://slack.com"))
    }),
    ("stripe", providers::stripe_key, |http| {
        Box::new(providers::stripe(http, "https://api.stripe.com"))
    }),
    ("openai", providers::openai_key, |http| {
        Box::new(providers::openai(http, "https://api.openai.com"))
    }),
    ("anthropic", providers::anthropic_key, |http| {
        Box::new(providers::anthropic(http, "https://api.anthropic.com"))
    }),
    ("google", providers::google_key, |http| {
        Box::new(providers::google(
            http,
            "https://generativelanguage.googleapis.com",
        ))
    }),
    ("npm", providers::npm_token, |http| {
        Box::new(providers::npm(http, "https://registry.npmjs.org"))
    }),
    ("azure", providers::azure_devops_pat, |http| {
        Box::new(providers::azure_devops(
            http,
            "https://app.vssps.visualstudio.com",
        ))
    }),
    ("aws", aws::aws_access_token, |http| {
        Box::new(aws::sts(http, "https://sts.amazonaws.com"))
    }),
];

pub(crate) fn provider_for_rule(rule: &str) -> Option<&'static str> {
    LIVE_ROUTES
        .iter()
        .find(|(_, matches, _)| matches(rule))
        .map(|(name, _, _)| *name)
}

/// Routes findings to their provider's verifier and remembers answers for this run.
pub(crate) struct Engine {
    routes: Vec<Route>,
    answers: HashMap<[u8; 32], Status>,
    radii: HashMap<[u8; 32], Option<Radius>>,
    /// False unless `--blast-radius`: verifiers then keep nothing a radius would need.
    keep_radius: bool,
    salt: [u64; 2],
}

impl Engine {
    /// The live verifiers, each pinned to its provider's official HTTPS host.
    pub(crate) fn new(keep_radius: bool) -> Self {
        let http = Rc::new(Http::new());
        let routes = LIVE_ROUTES.iter().map(|&(provider, matches, build)| Route {
            provider,
            matches,
            verifier: build(&http),
        });
        Self {
            keep_radius,
            ..Self::with_routes(routes.collect())
        }
    }

    fn with_routes(routes: Vec<Route>) -> Self {
        let state = RandomState::new();
        Self {
            routes,
            answers: HashMap::new(),
            radii: HashMap::new(),
            keep_radius: true,
            salt: [state.hash_one(0u8), state.hash_one(1u8)],
        }
    }

    /// `Unsupported` families make no request. A value seen again in this run reuses the
    /// answer, so the same secret in many commits costs one request; errors are retried.
    pub(crate) fn check(&mut self, rule_id: &str, candidate: &Candidate<'_>) -> Status {
        let Some(route) = self.routes.iter().find(|route| (route.matches)(rule_id)) else {
            return Status::Unsupported;
        };
        let key = self.key(
            route.provider,
            candidate.secret,
            &route.verifier.cache_context(candidate),
        );
        if let Some(status) = self.answers.get(&key) {
            return *status;
        }
        let status = route.verifier.verify(candidate);
        if !self.keep_radius {
            route.verifier.forget();
        }
        if status != Status::Error {
            self.answers.insert(key, status);
        }
        status
    }

    /// Only for a value `check` has just found `Active`: it reads the answer, never asks again, and
    /// a value seen again reuses the map.
    pub(crate) fn radius(&mut self, rule_id: &str, candidate: &Candidate<'_>) -> Option<Radius> {
        let route = self.routes.iter().find(|route| (route.matches)(rule_id))?;
        let key = self.key(
            route.provider,
            candidate.secret,
            &route.verifier.cache_context(candidate),
        );
        if self.answers.get(&key) != Some(&Status::Active) {
            return None;
        }
        if let Some(radius) = self.radii.get(&key) {
            return radius.clone();
        }
        let radius = route.verifier.radius(candidate);
        self.radii.insert(key, radius.clone());
        radius
    }

    /// Salted so the table is useless outside this process; it is never printed.
    fn key(&self, provider: &str, secret: &[u8], context: &[u8]) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(self.salt[0].to_le_bytes());
        digest.update(self.salt[1].to_le_bytes());
        digest.update(provider.as_bytes());
        digest.update([0]);
        digest.update((secret.len() as u64).to_le_bytes());
        digest.update(secret);
        digest.update(context);
        digest.finalize().into()
    }
}

/// Live activity is evidence of its own: it makes a finding `verified` even when the
/// owner inventory does not know it. Any other outcome leaves the inventory's verdict.
pub(crate) fn effective_status(inventory: &'static str, live: Status) -> &'static str {
    if live == Status::Active {
        "verified"
    } else {
        inventory
    }
}

/// What `--verify` learned about a finding, and where the verdict came from.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Verification {
    pub(crate) status: &'static str,
    pub(crate) source: &'static str,
}

pub(crate) struct Response {
    pub(crate) status: u16,
    /// Names are lowercase, as the HTTP client reports them.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

const REQUESTS_PER_SECOND: f64 = 5.0;
const BURST: f64 = 5.0;

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Blocking HTTPS client with a hard timeout, no redirects and a token bucket per host,
/// so a secret repeated across many findings cannot flood a provider.
pub(crate) struct Http {
    agent: ureq::Agent,
    per_second: f64,
    burst: f64,
    buckets: RefCell<HashMap<String, Bucket>>,
}

impl Http {
    pub(crate) fn new() -> Self {
        Self::with_limits(REQUEST_TIMEOUT, REQUESTS_PER_SECOND, BURST)
    }

    #[cfg(test)]
    pub(crate) fn with_timeout(timeout: Duration) -> Self {
        Self::with_limits(timeout, REQUESTS_PER_SECOND, BURST)
    }

    pub(crate) fn with_limits(timeout: Duration, per_second: f64, burst: f64) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(0)
            .http_status_as_error(false)
            .build();
        Self {
            agent: config.into(),
            per_second,
            burst,
            buckets: RefCell::new(HashMap::new()),
        }
    }

    /// Waits until the host's bucket has a token.
    fn acquire(&self, url: &str) {
        let host = url
            .split_once("://")
            .map_or(url, |(_, rest)| rest)
            .split('/')
            .next()
            .unwrap_or(url);
        let mut buckets = self.buckets.borrow_mut();
        let now = Instant::now();
        let bucket = buckets.entry(host.to_owned()).or_insert(Bucket {
            tokens: self.burst,
            last: now,
        });
        bucket.tokens = (bucket.tokens
            + now.duration_since(bucket.last).as_secs_f64() * self.per_second)
            .min(self.burst);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            return;
        }
        let wait = Duration::from_secs_f64((1.0 - bucket.tokens) / self.per_second);
        bucket.tokens = 0.0;
        bucket.last = now + wait;
        drop(buckets);
        std::thread::sleep(wait);
    }

    pub(crate) fn get(&self, url: &str, headers: &[(&str, &str)]) -> Option<Response> {
        self.get_limited(url, headers, MAX_BODY_BYTES)
    }

    /// Like `get`, but reads at most `limit` body bytes for this call.
    pub(crate) fn get_limited(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        limit: u64,
    ) -> Option<Response> {
        self.acquire(url);
        let mut request = self.agent.get(url);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        Self::finish(request.call(), limit)
    }

    pub(crate) fn post(&self, url: &str, headers: &[(&str, &str)], body: &str) -> Option<Response> {
        self.post_limited(url, headers, body, MAX_BODY_BYTES)
    }

    /// Like `post`, but reads at most `limit` body bytes for this call.
    pub(crate) fn post_limited(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: &str,
        limit: u64,
    ) -> Option<Response> {
        self.acquire(url);
        let mut request = self.agent.post(url);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        Self::finish(request.send(body), limit)
    }

    /// Any transport failure or redirect yields `None`; callers map it to `Error`. The status is the
    /// verdict, so a body larger than `MAX_BODY_BYTES` (a live key's list of models) is truncated, not
    /// refused: callers that parse the body treat a cut-off one as unparseable, which is also `Error`.
    fn finish(
        result: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
        limit: u64,
    ) -> Option<Response> {
        use std::io::Read;
        let response = result.ok()?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            return None;
        }
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        let mut body = Vec::new();
        response
            .into_body()
            .into_reader()
            .take(limit)
            .read_to_end(&mut body)
            .ok()?;
        Some(Response {
            status,
            headers,
            body,
        })
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! A scripted HTTP server on the loopback interface for contract tests.

    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    #[derive(Clone, Debug)]
    pub(crate) struct Recorded {
        pub(crate) request_line: String,
        pub(crate) headers: Vec<(String, String)>,
        pub(crate) body: String,
    }

    impl Recorded {
        pub(crate) fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        }
    }

    pub(crate) struct Reply {
        pub(crate) status: u16,
        pub(crate) headers: Vec<(&'static str, String)>,
        pub(crate) body: String,
        pub(crate) delay: Duration,
    }

    impl Reply {
        pub(crate) fn new(status: u16, body: &str) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: body.to_owned(),
                delay: Duration::ZERO,
            }
        }
        pub(crate) fn header(mut self, name: &'static str, value: &str) -> Self {
            self.headers.push((name, value.to_owned()));
            self
        }
        pub(crate) fn delayed(mut self, delay: Duration) -> Self {
            self.delay = delay;
            self
        }
    }

    pub(crate) struct Server {
        pub(crate) base: String,
        pub(crate) seen: Arc<Mutex<Vec<Recorded>>>,
        thread: Option<JoinHandle<()>>,
    }

    impl Server {
        /// Answers one request per reply, in order, then stops.
        pub(crate) fn start(replies: Vec<Reply>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let base = format!("http://{}", listener.local_addr().expect("local address"));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let log = Arc::clone(&seen);
            let thread = thread::spawn(move || {
                for reply in replies {
                    let Ok((stream, _)) = listener.accept() else {
                        return;
                    };
                    serve(stream, &reply, &log);
                }
            });
            Self {
                base,
                seen,
                thread: Some(thread),
            }
        }

        pub(crate) fn requests(&self) -> Vec<Recorded> {
            if let Some(thread) = self.thread.as_ref() {
                for _ in 0..200 {
                    if thread.is_finished() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
            self.seen.lock().expect("request log").clone()
        }
    }

    fn serve(mut stream: TcpStream, reply: &Reply, log: &Mutex<Vec<Recorded>>) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut data = Vec::new();
        let mut chunk = [0u8; 1024];
        let head_end = loop {
            if let Some(position) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(count) => data.extend_from_slice(&chunk[..count]),
            }
        };
        let head = String::from_utf8_lossy(&data[..head_end]).into_owned();
        let mut lines = head.split("\r\n");
        let request_line = lines.next().unwrap_or_default().to_owned();
        let headers: Vec<(String, String)> = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
            .collect();
        let length = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.parse::<usize>().ok())
            .unwrap_or(0);
        while data.len() < head_end + length {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(count) => data.extend_from_slice(&chunk[..count]),
            }
        }
        let body = String::from_utf8_lossy(&data[head_end..]).into_owned();
        log.lock().expect("request log").push(Recorded {
            request_line,
            headers,
            body,
        });
        thread::sleep(reply.delay);
        let mut response = format!(
            "HTTP/1.1 {} X\r\nConnection: close\r\nContent-Length: {}\r\n",
            reply.status,
            reply.body.len()
        );
        for (name, value) in &reply.headers {
            response.push_str(&format!("{name}: {value}\r\n"));
        }
        response.push_str("\r\n");
        response.push_str(&reply.body);
        let _ = stream.write_all(response.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{Reply, Server};
    use super::{Candidate, Engine, Http, Radius, Route, Status, Verifier, effective_status};
    use std::time::{Duration, Instant};

    #[test]
    fn get_and_post_return_status_and_body_and_send_headers() {
        let server = Server::start(vec![
            Reply::new(200, "{\"ok\":true}"),
            Reply::new(401, "nope"),
        ]);
        let http = Http::new();
        let got = http
            .get(
                &format!("{}/user", server.base),
                &[("Authorization", "Bearer abc")],
            )
            .unwrap();
        assert_eq!(
            (got.status, got.body.as_slice()),
            (200, &b"{\"ok\":true}"[..])
        );
        let posted = http
            .post(&format!("{}/x", server.base), &[("X-Test", "1")], "a=b")
            .unwrap();
        assert_eq!(posted.status, 401);
        let seen = server.requests();
        assert_eq!(seen[0].request_line, "GET /user HTTP/1.1");
        assert_eq!(seen[0].header("authorization"), Some("Bearer abc"));
        assert_eq!(seen[1].request_line, "POST /x HTTP/1.1");
        assert_eq!(seen[1].body, "a=b");
    }

    #[test]
    fn body_limit_is_per_call() {
        let big = "x".repeat(200 * 1024);
        let server = Server::start(vec![Reply::new(200, &big), Reply::new(200, &big)]);
        let http = Http::new();
        let wide = http
            .get_limited(&format!("{}/a", server.base), &[], 1024 * 1024)
            .unwrap();
        assert_eq!(wide.body.len(), big.len());
        let default = http.get(&format!("{}/b", server.base), &[]).unwrap();
        assert_eq!(default.body.len(), 8 * 1024);
    }

    #[test]
    fn redirects_are_never_followed_and_count_as_errors() {
        let target = Server::start(vec![Reply::new(200, "should not be reached")]);
        let origin = Server::start(vec![
            Reply::new(302, "").header("Location", &format!("{}/steal", target.base)),
        ]);
        let result = Http::new().get(
            &format!("{}/start", origin.base),
            &[("Authorization", "Bearer secret")],
        );
        assert!(result.is_none());
        assert!(
            target.seen.lock().unwrap().is_empty(),
            "the redirect target received a request"
        );
    }

    #[test]
    fn slow_servers_time_out_instead_of_hanging() {
        let server = Server::start(vec![
            Reply::new(200, "late").delayed(Duration::from_secs(3)),
        ]);
        let started = Instant::now();
        let result = Http::with_timeout(Duration::from_millis(300)).get(&server.base, &[]);
        assert!(result.is_none());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn each_host_is_rate_limited_on_its_own() {
        let slow = Server::start(vec![
            Reply::new(200, ""),
            Reply::new(200, ""),
            Reply::new(200, ""),
            Reply::new(200, ""),
        ]);
        let http = Http::with_limits(Duration::from_secs(5), 20.0, 1.0);
        let started = Instant::now();
        for _ in 0..4 {
            assert!(http.get(&slow.base, &[]).is_some());
        }
        assert!(
            started.elapsed() >= Duration::from_millis(140),
            "4 requests at 20/s need 150ms: {:?}",
            started.elapsed()
        );

        // Another provider's budget is untouched by the first one.
        let (one, two) = (
            Server::start(vec![Reply::new(200, "")]),
            Server::start(vec![Reply::new(200, "")]),
        );
        let http = Http::with_limits(Duration::from_secs(5), 2.0, 1.0);
        let started = Instant::now();
        assert!(http.get(&one.base, &[]).is_some() && http.get(&two.base, &[]).is_some());
        assert!(
            started.elapsed() < Duration::from_millis(400),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_burst_is_allowed_up_to_the_bucket_size() {
        let server = Server::start((0..3).map(|_| Reply::new(200, "")).collect());
        let http = Http::with_limits(Duration::from_secs(5), 1.0, 3.0);
        let started = Instant::now();
        for _ in 0..3 {
            assert!(http.get(&server.base, &[]).is_some());
        }
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn unreachable_hosts_are_errors() {
        let server = Server::start(Vec::new());
        let base = server.base.clone();
        drop(server);
        assert!(
            Http::with_timeout(Duration::from_millis(500))
                .get(&base, &[])
                .is_none()
        );
    }

    struct Counting(std::rc::Rc<std::cell::Cell<usize>>, Status);

    impl Verifier for Counting {
        fn verify(&self, _: &Candidate<'_>) -> Status {
            self.0.set(self.0.get() + 1);
            self.1
        }
    }

    fn engine(calls: &std::rc::Rc<std::cell::Cell<usize>>, answer: Status) -> Engine {
        Engine::with_routes(vec![Route {
            provider: "mock",
            matches: |rule| rule.starts_with("mock-"),
            verifier: Box::new(Counting(calls.clone(), answer)),
        }])
    }

    fn candidate(secret: &[u8]) -> Candidate<'_> {
        Candidate {
            secret,
            document: b"",
        }
    }

    #[test]
    fn families_without_a_verifier_are_unsupported_and_make_no_call() {
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut engine = engine(&calls, Status::Active);
        assert_eq!(
            engine.check("other-rule", &candidate(b"s")),
            Status::Unsupported
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(
            Engine::new(false).check("slack.app-token", &candidate(b"s")),
            Status::Unsupported
        );
    }

    #[test]
    fn the_same_value_is_verified_once_but_errors_are_retried() {
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut engine = engine(&calls, Status::Active);
        for _ in 0..3 {
            assert_eq!(engine.check("mock-a", &candidate(b"same")), Status::Active);
        }
        assert_eq!(calls.get(), 1);
        assert_eq!(engine.check("mock-a", &candidate(b"other")), Status::Active);
        assert_eq!(calls.get(), 2);

        let errors = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut flaky = self::engine(&errors, Status::Error);
        flaky.check("mock-a", &candidate(b"v"));
        flaky.check("mock-a", &candidate(b"v"));
        assert_eq!(
            errors.get(),
            2,
            "an error is transient and must not be cached"
        );
    }

    struct Mapped(std::rc::Rc<std::cell::Cell<usize>>, Status);

    impl Verifier for Mapped {
        fn verify(&self, _: &Candidate<'_>) -> Status {
            self.1
        }

        fn radius(&self, _: &Candidate<'_>) -> Option<Radius> {
            self.0.set(self.0.get() + 1);
            Some(Radius {
                account: None,
                groups: Vec::new(),
            })
        }
    }

    #[test]
    fn a_radius_is_read_once_per_active_value_and_never_for_an_inactive_one() {
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut engine = Engine::with_routes(vec![Route {
            provider: "mock",
            matches: |rule| rule.starts_with("mock-"),
            verifier: Box::new(Mapped(calls.clone(), Status::Active)),
        }]);
        for _ in 0..3 {
            assert_eq!(engine.check("mock-a", &candidate(b"same")), Status::Active);
            assert!(engine.radius("mock-a", &candidate(b"same")).is_some());
        }
        assert_eq!(calls.get(), 1);

        let inactive = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut dead = Engine::with_routes(vec![Route {
            provider: "mock",
            matches: |rule| rule.starts_with("mock-"),
            verifier: Box::new(Mapped(inactive.clone(), Status::Inactive)),
        }]);
        assert_eq!(dead.check("mock-a", &candidate(b"same")), Status::Inactive);
        assert!(dead.radius("mock-a", &candidate(b"same")).is_none());
        assert_eq!(inactive.get(), 0);

        // A failed check is not cached, but asking for the radius must not verify the value again.
        let errors = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut flaky = self::engine(&errors, Status::Error);
        assert_eq!(flaky.check("mock-a", &candidate(b"v")), Status::Error);
        assert!(flaky.radius("mock-a", &candidate(b"v")).is_none());
        assert_eq!(
            errors.get(),
            1,
            "the radius must not send a second verification"
        );
    }

    /// AWS answers depend on the secret found next to the key ID, not only on the ID, so a result
    /// for one document must not be reused for another document that holds the same ID.
    #[test]
    fn an_aws_answer_is_not_reused_for_a_document_with_a_different_secret() {
        const ID: &str = concat!("AK", "IAIOSFODNN7", "EXAMPLE");
        const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
        let server = super::testing::Server::start(vec![super::testing::Reply::new(
            200,
            "<GetCallerIdentityResponse/>",
        )]);
        let mut engine = Engine::with_routes(vec![Route {
            provider: "aws",
            matches: super::aws::aws_access_token,
            verifier: Box::new(super::aws::sts(
                &std::rc::Rc::new(Http::new()),
                &server.base,
            )),
        }]);
        let only_id = format!("aws_access_key_id = {ID}\n");
        let pair = format!("aws_access_key_id = {ID}\naws_secret_access_key = {SECRET}\n");
        let check = |engine: &mut Engine, document: &str| {
            engine.check(
                "aws.access-key-id",
                &Candidate {
                    secret: ID.as_bytes(),
                    document: document.as_bytes(),
                },
            )
        };
        assert_eq!(check(&mut engine, &only_id), Status::Unsupported);
        assert_eq!(
            check(&mut engine, &pair),
            Status::Active,
            "the first answer was reused"
        );
        assert_eq!(check(&mut engine, &pair), Status::Active);
        assert_eq!(server.requests().len(), 1, "the same pair is verified once");
        assert_eq!(
            check(&mut engine, &only_id),
            Status::Unsupported,
            "and the lone ID is still unsupported"
        );
    }

    #[test]
    fn live_activity_makes_a_finding_verified_and_nothing_else_does() {
        assert_eq!(effective_status("unknown", Status::Active), "verified");
        assert_eq!(effective_status("stale", Status::Active), "verified");
        assert_eq!(effective_status("revoked", Status::Active), "verified");
        for live in [Status::Inactive, Status::Error, Status::Unsupported] {
            assert_eq!(effective_status("unknown", live), "unknown");
            assert_eq!(
                effective_status("verified", live),
                "verified",
                "the owner inventory still counts"
            );
        }
    }

    #[test]
    fn status_names_are_stable() {
        let names: Vec<_> = [
            Status::Active,
            Status::Inactive,
            Status::Error,
            Status::Unsupported,
        ]
        .map(Status::as_str)
        .to_vec();
        assert_eq!(names, ["active", "inactive", "error", "unsupported"]);
    }
}
