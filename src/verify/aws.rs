//! AWS: `sts:GetCallerIdentity` signed with SigV4. The verifier needs the access key ID and
//! its secret key, so the secret is looked for next to the ID in the same document.

use std::cell::RefCell;
use std::rc::Rc;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use super::{
    Candidate, Group, GroupState, Http, LISTING_LIMIT, Radius, Response, Status, Verifier, group,
    undetermined,
};

type HmacSha256 = Hmac<Sha256>;

const REGION: &str = "us-east-1";
const SERVICE: &str = "sts";
const BODY: &str = "Action=GetCallerIdentity&Version=2011-06-15";

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &str) -> String {
    hex::encode(Sha256::digest(data.as_bytes()))
}

pub(super) fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let date_key = hmac(format!("AWS4{secret}").as_bytes(), date);
    let region_key = hmac(&date_key, region);
    let service_key = hmac(&region_key, service);
    hmac(&service_key, "aws4_request")
}

/// Signs a request whose canonical form is already built; returns the Authorization header.
pub(crate) fn authorization(
    access_key: &str,
    secret: &str,
    amz_date: &str,
    region: &str,
    service: &str,
    canonical_request: &str,
    signed_headers: &str,
) -> String {
    let day = &amz_date[..8];
    let scope = format!("{day}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request)
    );
    let signature = hex::encode(hmac(&signing_key(secret, day, region, service), &to_sign));
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

pub(super) fn aws_access_token(rule: &str) -> bool {
    rule == "aws.access-key-id"
}

/// Long-term access key IDs only: temporary `ASIA` keys also need a session token.
fn access_key_id(secret: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(secret).ok()?;
    let start = text.find("AKIA")?;
    let id = text.get(start..start + 20)?;
    id.bytes()
        .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        .then_some(id)
}

const SEARCH_RADIUS: usize = 512;
const MAX_SECRET_CANDIDATES: usize = 3;

/// 40-character base64-like strings near the key ID. Pure hex is skipped: it is a commit hash.
fn secret_candidates<'a>(document: &'a [u8], key_id: &str) -> Vec<&'a str> {
    let mut found: Vec<&str> = Vec::new();
    let positions = document
        .windows(key_id.len())
        .enumerate()
        .filter(|(_, window)| *window == key_id.as_bytes());
    for (position, _) in positions.take(3) {
        let start = position.saturating_sub(SEARCH_RADIUS);
        let end = (position + key_id.len() + SEARCH_RADIUS).min(document.len());
        let window = &document[start..end];
        let is_secret_byte =
            |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'/' || *byte == b'+';
        for run in window.split(|byte| !is_secret_byte(byte)) {
            let Ok(text) = std::str::from_utf8(run) else {
                continue;
            };
            let is_hex = text.bytes().all(|byte| byte.is_ascii_hexdigit());
            if text.len() == 40 && !is_hex && !found.contains(&text) && text != key_id {
                found.push(text);
            }
        }
    }
    found.truncate(MAX_SECRET_CANDIDATES);
    found
}

#[derive(PartialEq)]
enum Attempt {
    Active,
    UnknownKey,
    WrongSecret,
    Error,
}

/// The key ID and secret that last signed as active; `radius` takes them once.
struct Pair {
    key_id: String,
    secret: String,
}

pub(super) struct Sts {
    http: Rc<Http>,
    base: String,
    iam: String,
    s3: String,
    working: RefCell<Option<Pair>>,
}

const IAM_BASE: &str = "https://iam.amazonaws.com";
const S3_BASE: &str = "https://s3.amazonaws.com";

pub(super) fn sts(http: &Rc<Http>, base: &str) -> Sts {
    Sts {
        http: Rc::clone(http),
        base: base.to_owned(),
        iam: IAM_BASE.to_owned(),
        s3: S3_BASE.to_owned(),
        working: RefCell::new(None),
    }
}

#[cfg(test)]
impl Sts {
    fn with_endpoints(mut self, iam: &str, s3: &str) -> Self {
        self.iam = iam.to_owned();
        self.s3 = s3.to_owned();
        self
    }
}

/// Every `<tag>` value in order; enough for the fixed AWS responses read here.
fn xml_values<'a>(body: &'a str, tag: &str) -> Vec<&'a str> {
    let close = format!("</{tag}>");
    body.split(format!("<{tag}>").as_str())
        .skip(1)
        .filter_map(|rest| rest.split_once(close.as_str()).map(|(value, _)| value))
        .collect()
}

fn names(text: &str, tag: &str) -> Vec<String> {
    xml_values(text, tag)
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// A user name that needs no form encoding; anything else stays undetermined.
fn plain_user(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

/// The text of the first `<tag>` element; enough for the fixed AWS responses read here.
fn xml_tag<'a>(body: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&format!("</{tag}>"))? + start;
    Some(&body[start..end])
}

impl Sts {
    /// One signed POST with a form body to `base` for `service`; `None` when the request itself failed.
    fn signed_post(
        &self,
        base: &str,
        service: &str,
        body: &str,
        key_id: &str,
        secret: &str,
        amz_date: &str,
    ) -> Option<Response> {
        let host = base.split_once("://").map_or(base, |(_, rest)| rest);
        let content_type = "application/x-www-form-urlencoded; charset=utf-8";
        let canonical = format!(
            "POST\n/\n\ncontent-type:{content_type}\nhost:{host}\nx-amz-date:{amz_date}\n\ncontent-type;host;x-amz-date\n{}",
            sha256_hex(body)
        );
        let authorization = authorization(
            key_id,
            secret,
            amz_date,
            REGION,
            service,
            &canonical,
            "content-type;host;x-amz-date",
        );
        let headers = [
            ("Content-Type", content_type),
            ("X-Amz-Date", amz_date),
            ("Authorization", authorization.as_str()),
            ("Accept", "text/xml"),
            ("User-Agent", "basset-hunt"),
        ];
        self.http
            .post_limited(&format!("{base}/"), &headers, body, LISTING_LIMIT)
    }

    /// One signed `GetCallerIdentity`; `None` when the request itself failed.
    fn signed_call(&self, key_id: &str, secret: &str, amz_date: &str) -> Option<Response> {
        self.signed_post(&self.base, SERVICE, BODY, key_id, secret, amz_date)
    }

    fn attempt(&self, key_id: &str, secret: &str, amz_date: &str) -> Attempt {
        let Some(response) = self.signed_call(key_id, secret, amz_date) else {
            return Attempt::Error;
        };
        let body = String::from_utf8_lossy(&response.body);
        match response.status {
            200 => Attempt::Active,
            403 if body.contains("<Code>InvalidClientTokenId</Code>") => Attempt::UnknownKey,
            403 if body.contains("<Code>SignatureDoesNotMatch</Code>") => Attempt::WrongSecret,
            _ => Attempt::Error,
        }
    }
}

impl Verifier for Sts {
    fn forget(&self) {
        self.working.take();
    }

    /// The answer depends on which strings near the ID are tried as the secret.
    fn cache_context(&self, candidate: &Candidate<'_>) -> Vec<u8> {
        let Some(key_id) = access_key_id(candidate.secret) else {
            return Vec::new();
        };
        secret_candidates(candidate.document, key_id)
            .join("\n")
            .into_bytes()
    }

    fn verify(&self, candidate: &Candidate<'_>) -> Status {
        let Some(key_id) = access_key_id(candidate.secret) else {
            return Status::Unsupported;
        };
        let secrets = secret_candidates(candidate.document, key_id);
        if secrets.is_empty() {
            return Status::Unsupported;
        }
        let amz_date = amz_date_now();
        let mut wrong = 0;
        for secret in &secrets {
            // AWS may reject a valid secret with SignatureDoesNotMatch when another secret for the same
            // key ID was just submitted, so a mismatch only counts once a resubmission repeats it.
            let mut outcome = self.attempt(key_id, secret, &amz_date);
            if outcome == Attempt::WrongSecret {
                outcome = self.attempt(key_id, secret, &amz_date);
            }
            match outcome {
                Attempt::Active => {
                    *self.working.borrow_mut() = Some(Pair {
                        key_id: key_id.to_owned(),
                        secret: secret.to_string(),
                    });
                    return Status::Active;
                }
                Attempt::UnknownKey => return Status::Inactive,
                Attempt::WrongSecret => wrong += 1,
                Attempt::Error => return Status::Error,
            }
        }
        // The ID exists but no secret next to it signs for it: this pair is not a working credential.
        if wrong == secrets.len() {
            Status::Inactive
        } else {
            Status::Error
        }
    }

    fn radius(&self, candidate: &Candidate<'_>) -> Option<Radius> {
        let pair = self.working.borrow_mut().take()?;
        if access_key_id(candidate.secret) != Some(pair.key_id.as_str()) {
            return None;
        }
        let Some((account, arn)) = self.identity(&pair) else {
            return Some(undetermined(&["principal", "attached policies", "buckets"]));
        };
        let principal = group("principal", vec![arn.clone()], false);
        let policies = self.attached_policies(&pair, &arn);
        let buckets = self.buckets(&pair);
        Some(Radius {
            account: Some(account),
            groups: vec![principal, policies, buckets],
        })
    }
}

impl Sts {
    fn identity(&self, pair: &Pair) -> Option<(String, String)> {
        let response = self.signed_call(&pair.key_id, &pair.secret, &amz_date_now())?;
        if response.status != 200 {
            return None;
        }
        let body = String::from_utf8_lossy(&response.body);
        Some((
            xml_tag(&body, "Account")?.to_owned(),
            xml_tag(&body, "Arn")?.to_owned(),
        ))
    }

    /// Only for an IAM user: a role or a session has no user name to list by.
    fn attached_policies(&self, pair: &Pair, arn: &str) -> Group {
        let undetermined = Group {
            kind: "attached policies",
            state: GroupState::NotDetermined,
            names: Vec::new(),
        };
        let Some((_, path)) = arn.split_once(":user/") else {
            return undetermined;
        };
        let user = path.rsplit('/').next().unwrap_or(path);
        if !plain_user(user) {
            return undetermined;
        }
        let body = format!("Action=ListAttachedUserPolicies&Version=2010-05-08&UserName={user}");
        let Some(response) = self.signed_post(
            &self.iam,
            "iam",
            &body,
            &pair.key_id,
            &pair.secret,
            &amz_date_now(),
        ) else {
            return undetermined;
        };
        if response.status != 200 {
            return undetermined;
        }
        let text = String::from_utf8_lossy(&response.body);
        let more = xml_values(&text, "IsTruncated").contains(&"true")
            || response.body.len() as u64 >= LISTING_LIMIT;
        group("attached policies", names(&text, "PolicyName"), more)
    }

    fn buckets(&self, pair: &Pair) -> Group {
        let undetermined = Group {
            kind: "buckets",
            state: GroupState::NotDetermined,
            names: Vec::new(),
        };
        let host = self
            .s3
            .split_once("://")
            .map_or(self.s3.as_str(), |(_, rest)| rest);
        let amz_date = amz_date_now();
        let payload = sha256_hex("");
        let canonical = format!(
            "GET\n/\n\nhost:{host}\nx-amz-content-sha256:{payload}\nx-amz-date:{amz_date}\n\nhost;x-amz-content-sha256;x-amz-date\n{payload}"
        );
        let authorization = authorization(
            &pair.key_id,
            &pair.secret,
            &amz_date,
            REGION,
            "s3",
            &canonical,
            "host;x-amz-content-sha256;x-amz-date",
        );
        let headers = [
            ("X-Amz-Date", amz_date.as_str()),
            ("X-Amz-Content-Sha256", payload.as_str()),
            ("Authorization", authorization.as_str()),
            ("User-Agent", "basset-hunt"),
        ];
        let Some(response) =
            self.http
                .get_limited(&format!("{}/", self.s3), &headers, LISTING_LIMIT)
        else {
            return undetermined;
        };
        if response.status != 200 {
            return undetermined;
        }
        let text = String::from_utf8_lossy(&response.body);
        group(
            "buckets",
            names(&text, "Name"),
            response.body.len() as u64 >= LISTING_LIMIT,
        )
    }
}

pub(crate) fn amz_date_now() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    amz_date(seconds)
}

/// `20150830T123600Z` for a Unix timestamp (civil-from-days, proleptic Gregorian).
fn amz_date(seconds: u64) -> String {
    let (days, rest) = ((seconds / 86_400) as i64, seconds % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::{authorization, signing_key};

    use super::super::testing::{Reply, Server};
    use super::{access_key_id, amz_date, aws_access_token, secret_candidates, sts};
    use crate::verify::{Candidate, Http, Status, Verifier};
    use std::rc::Rc;

    const KEY_ID: &str = concat!("AK", "IAIOSFODNN7", "EXAMPLE");
    const LONG_SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    const OTHER_SECRET: &str = "abcdEFGHijklMNOPqrstUVWXyz0123456789+/AB";

    fn document() -> String {
        format!("aws_access_key_id = {KEY_ID}\naws_secret_access_key = {LONG_SECRET}\n")
    }

    fn check(verifier: &dyn Verifier, document: &str) -> Status {
        verifier.verify(&Candidate {
            secret: KEY_ID.as_bytes(),
            document: document.as_bytes(),
        })
    }

    const INVALID_ID: &str =
        "<ErrorResponse><Error><Code>InvalidClientTokenId</Code></Error></ErrorResponse>";
    const BAD_SIGNATURE: &str =
        "<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code></Error></ErrorResponse>";

    #[test]
    fn dates_are_formatted_like_amz_date() {
        assert_eq!(amz_date(1_440_938_160), "20150830T123600Z");
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(amz_date(1_709_164_800 + 86_399), "20240229T235959Z");
    }

    #[test]
    fn finds_the_key_id_and_nearby_secrets_but_not_hashes() {
        assert_eq!(
            access_key_id(format!("key={KEY_ID}").as_bytes()),
            Some(KEY_ID)
        );
        assert_eq!(
            access_key_id(b"ASIAIOSFODNN7EXAMPLE"),
            None,
            "temporary keys need a session token"
        );
        let sha = "a".repeat(40);
        let document =
            format!("{KEY_ID}\ncommit {sha}\n{LONG_SECRET}\n{OTHER_SECRET}\n{LONG_SECRET}");
        assert_eq!(
            secret_candidates(document.as_bytes(), KEY_ID),
            [LONG_SECRET, OTHER_SECRET]
        );
        assert!(secret_candidates(format!("{KEY_ID} nothing here").as_bytes(), KEY_ID).is_empty());
        let far = format!("{KEY_ID}\n{}\n{LONG_SECRET}", "x\n".repeat(600));
        assert!(
            secret_candidates(far.as_bytes(), KEY_ID).is_empty(),
            "too far from the ID to be its pair"
        );
    }

    #[test]
    fn routes_only_the_access_key_rule() {
        assert!(
            aws_access_token("aws.access-key-id") && !aws_access_token("aws.secret-access-key")
        );
    }

    #[test]
    fn contract_signs_for_sts_and_never_sends_the_secret() {
        let server = Server::start(vec![Reply::new(200, "<GetCallerIdentityResponse/>")]);
        let verifier = sts(&Rc::new(Http::new()), &server.base);
        assert_eq!(check(&verifier, &document()), Status::Active);
        let request = &server.requests()[0];
        assert_eq!(request.request_line, "POST / HTTP/1.1");
        assert_eq!(request.body, "Action=GetCallerIdentity&Version=2011-06-15");
        let authorization = request.header("authorization").unwrap();
        let date = request.header("x-amz-date").unwrap();
        assert!(authorization.starts_with(&format!(
            "AWS4-HMAC-SHA256 Credential={KEY_ID}/{}/us-east-1/sts/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=",
            &date[..8]
        )), "{authorization}");
        let sent = format!("{request:?}");
        assert!(
            !sent.contains(LONG_SECRET),
            "the secret key must only be used to sign"
        );
    }

    #[test]
    fn outcomes_follow_the_error_code() {
        let unknown = Server::start(vec![Reply::new(403, INVALID_ID)]);
        assert_eq!(
            check(&sts(&Rc::new(Http::new()), &unknown.base), &document()),
            Status::Inactive
        );

        let throttled = Server::start(vec![Reply::new(400, "<Code>Throttling</Code>")]);
        assert_eq!(
            check(&sts(&Rc::new(Http::new()), &throttled.base), &document()),
            Status::Error
        );

        let down = Server::start(vec![Reply::new(500, "")]);
        assert_eq!(
            check(&sts(&Rc::new(Http::new()), &down.base), &document()),
            Status::Error
        );
    }

    #[test]
    fn tries_each_candidate_and_a_pair_that_never_signs_is_inactive() {
        let document = format!("{KEY_ID}\n{OTHER_SECRET}\n{LONG_SECRET}\n");
        let none_work = Server::start((0..4).map(|_| Reply::new(403, BAD_SIGNATURE)).collect());
        assert_eq!(
            check(&sts(&Rc::new(Http::new()), &none_work.base), &document),
            Status::Inactive
        );
        assert_eq!(
            none_work.requests().len(),
            4,
            "each wrong secret is submitted twice before it is discarded"
        );
    }

    /// AWS can answer SignatureDoesNotMatch to the valid secret when another secret for the same key ID
    /// was just submitted; resubmitting gives the real answer. A live key must never be called inactive.
    #[test]
    fn a_valid_secret_rejected_right_after_a_wrong_one_is_resubmitted() {
        let document = format!("{KEY_ID}\n{OTHER_SECRET}\n{LONG_SECRET}\n");
        let race = Server::start(vec![
            Reply::new(403, BAD_SIGNATURE),                  // wrong secret
            Reply::new(403, BAD_SIGNATURE),                  // wrong secret, resubmitted
            Reply::new(403, BAD_SIGNATURE),                  // valid secret, rejected by the race
            Reply::new(200, "<GetCallerIdentityResponse/>"), // valid secret, resubmitted
        ]);
        assert_eq!(
            check(&sts(&Rc::new(Http::new()), &race.base), &document),
            Status::Active
        );
        assert_eq!(race.requests().len(), 4);
    }

    #[test]
    fn the_working_pair_gives_the_identity_once() {
        let document = format!("{KEY_ID}\n{OTHER_SECRET}\n{LONG_SECRET}\n");
        let identity = "<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/alice</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>";
        let server = Server::start(vec![
            Reply::new(403, BAD_SIGNATURE),                  // wrong candidate
            Reply::new(403, BAD_SIGNATURE),                  // wrong candidate, resubmitted
            Reply::new(200, "<GetCallerIdentityResponse/>"), // valid candidate
            Reply::new(200, identity), // GetCallerIdentity with the working pair
        ]);
        let verifier = sts(&Rc::new(Http::new()), &server.base);
        let candidate = Candidate {
            secret: KEY_ID.as_bytes(),
            document: document.as_bytes(),
        };
        assert_eq!(verifier.verify(&candidate), Status::Active);

        let radius = verifier
            .radius(&candidate)
            .expect("the identity of the working pair");
        assert_eq!(radius.account.as_deref(), Some("123456789012"));
        assert_eq!(
            radius.groups[0].names,
            ["arn:aws:iam::123456789012:user/alice"]
        );
        let signed_identity = &server.requests()[3];
        assert!(
            signed_identity
                .header("authorization")
                .unwrap()
                .starts_with(&format!("AWS4-HMAC-SHA256 Credential={KEY_ID}/"))
        );

        assert!(
            verifier.radius(&candidate).is_none(),
            "the working pair is consumed by the first radius"
        );
        assert_eq!(server.requests().len(), 4);
    }

    #[test]
    fn a_user_lists_its_policies_and_buckets_and_a_refused_listing_stays_undetermined() {
        let document = format!("{KEY_ID}\n{LONG_SECRET}\n");
        let identity = "<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/alice</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>";
        let policies = "<ListAttachedUserPoliciesResponse><ListAttachedUserPoliciesResult><AttachedPolicies><member><PolicyName>ReadOnly</PolicyName></member><member><PolicyName>Logs</PolicyName></member></AttachedPolicies><IsTruncated>false</IsTruncated></ListAttachedUserPoliciesResult></ListAttachedUserPoliciesResponse>";
        let buckets = "<ListAllMyBucketsResult><Owner><DisplayName>alice</DisplayName></Owner><Buckets><Bucket><Name>logs</Name></Bucket><Bucket><Name>backups</Name></Bucket><Bucket><Name>site</Name></Bucket></Buckets></ListAllMyBucketsResult>";
        let candidate = Candidate {
            secret: KEY_ID.as_bytes(),
            document: document.as_bytes(),
        };

        let server = Server::start(vec![
            Reply::new(200, "<GetCallerIdentityResponse/>"), // verification
            Reply::new(200, identity),
            Reply::new(200, policies),
            Reply::new(200, buckets),
        ]);
        let verifier =
            sts(&Rc::new(Http::new()), &server.base).with_endpoints(&server.base, &server.base);
        assert_eq!(verifier.verify(&candidate), Status::Active);
        let radius = verifier.radius(&candidate).expect("a radius");
        assert_eq!(radius.groups[1].names, ["ReadOnly", "Logs"]);
        assert_eq!(radius.groups[2].names, ["logs", "backups", "site"]);

        let refused = Server::start(vec![
            Reply::new(200, "<GetCallerIdentityResponse/>"),
            Reply::new(200, identity),
            Reply::new(200, policies),
            Reply::new(403, "<Error><Code>AccessDenied</Code></Error>"),
        ]);
        let verifier =
            sts(&Rc::new(Http::new()), &refused.base).with_endpoints(&refused.base, &refused.base);
        assert_eq!(verifier.verify(&candidate), Status::Active);
        let radius = verifier.radius(&candidate).expect("a radius");
        assert_eq!(
            radius.groups[1].names,
            ["ReadOnly", "Logs"],
            "the other listings are kept"
        );
        assert_eq!(
            radius.groups[2].state,
            crate::verify::GroupState::NotDetermined
        );

        // About 21 KiB: read whole it has 150 names; cut at 8 KiB it would keep fewer than 100 and read as complete.
        let many: String = (0..150)
            .map(|index| {
                format!(
                    "<Bucket><Name>bucket-{index:03}-{}</Name></Bucket>",
                    "x".repeat(110)
                )
            })
            .collect();
        let long =
            format!("<ListAllMyBucketsResult><Buckets>{many}</Buckets></ListAllMyBucketsResult>");
        let server = Server::start(vec![
            Reply::new(200, "<GetCallerIdentityResponse/>"),
            Reply::new(200, identity),
            Reply::new(200, policies),
            Reply::new(200, &long),
        ]);
        let verifier =
            sts(&Rc::new(Http::new()), &server.base).with_endpoints(&server.base, &server.base);
        assert_eq!(verifier.verify(&candidate), Status::Active);
        let radius = verifier.radius(&candidate).expect("a radius");
        assert_eq!(radius.groups[2].state, crate::verify::GroupState::Truncated);
        assert_eq!(radius.groups[2].names.len(), 100);
        assert!(radius.groups[2].names[0].starts_with("bucket-000-"));
    }

    #[test]
    fn without_a_secret_next_to_the_id_nothing_is_sent() {
        let server = Server::start(vec![Reply::new(200, "")]);
        let verifier = sts(&Rc::new(Http::new()), &server.base);
        assert_eq!(check(&verifier, KEY_ID), Status::Unsupported);
        assert!(server.seen.lock().unwrap().is_empty());
    }

    // Published in the AWS Signature Version 4 documentation (IAM ListUsers example).
    const DOC_SIGNING_KEY: &str = concat!("wJalrXUtnFEMI/K7MDENG+", "bPxRfiCYEXAMPLEKEY");

    #[test]
    fn signing_key_matches_the_aws_documentation_vector() {
        let key = signing_key(DOC_SIGNING_KEY, "20150830", "us-east-1", "iam");
        assert_eq!(
            hex::encode(key),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
        );
    }

    #[test]
    fn full_signature_matches_the_aws_documentation_example() {
        let canonical = "GET\n/\nAction=ListUsers&Version=2010-05-08\ncontent-type:application/x-www-form-urlencoded; charset=utf-8\nhost:iam.amazonaws.com\nx-amz-date:20150830T123600Z\n\ncontent-type;host;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let header = authorization(
            "AKIDEXAMPLE",
            DOC_SIGNING_KEY,
            "20150830T123600Z",
            "us-east-1",
            "iam",
            canonical,
            "content-type;host;x-amz-date",
        );
        assert_eq!(
            header,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    #[test]
    fn get_vanilla_from_the_aws_test_suite() {
        let canonical = "GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let header = authorization(
            "AKIDEXAMPLE",
            DOC_SIGNING_KEY,
            "20150830T123600Z",
            "us-east-1",
            "service",
            canonical,
            "host;x-amz-date",
        );
        assert!(
            header.ends_with(
                "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
            ),
            "{header}"
        );
    }
}
