use anyhow::{Context, Result, bail, ensure};
use std::collections::HashSet;
use std::io::Write;
use std::time::Duration;

use crate::{Audit, Location};

use crate::http::retry_429;
use crate::verify::{Http, Response, aws};
use sha2::Digest;

const LIST_LIMIT: u64 = 4 * 1024 * 1024;
pub(crate) const DEFAULT_MAX_OBJECTS: usize = 10_000;
const SERVICE: &str = "s3";

#[derive(Clone, Debug)]
struct Object {
    key: String,
    size: u64,
    storage_class: String,
}

struct Listing {
    objects: Vec<Object>,
    limit_reached: bool,
}

#[derive(Clone)]
pub(crate) struct Credentials<'a> {
    pub(crate) access_key: &'a str,
    pub(crate) secret_key: &'a str,
    pub(crate) session_token: Option<&'a str>,
}

fn list_objects(
    http: &Http,
    endpoint: &str,
    prefix: &str,
    region: &str,
    credentials: &Credentials<'_>,
    max_objects: usize,
) -> Result<Listing> {
    let mut objects = Vec::new();
    let mut keys = HashSet::new();
    let mut tokens = HashSet::new();
    let mut token: Option<String> = None;
    let mut repeated_without_progress = 0;
    let mut limit_reached = false;
    'pages: loop {
        let response = retry_429(|| {
            signed_list(
                http,
                endpoint,
                prefix,
                region,
                credentials,
                token.as_deref(),
            )
        })
        .context("S3 object listing request failed")?;
        ensure!(
            response.status == 200,
            "S3 object listing failed with HTTP {}",
            response.status
        );
        ensure!(
            response.body.len() as u64 <= LIST_LIMIT,
            "S3 object listing exceeds 4 MiB"
        );
        let page = parse_page(&response.body).context("invalid S3 object listing response")?;
        let mut added = 0;
        for object in page.objects {
            ensure!(
                object.key.starts_with(prefix),
                "S3 returned an object outside the requested prefix"
            );
            if keys.insert(object.key.clone()) {
                if objects.len() == max_objects {
                    limit_reached = true;
                    break 'pages;
                }
                objects.push(object);
                added += 1;
            }
        }
        if !page.truncated {
            break;
        }
        if added == 0 {
            repeated_without_progress += 1;
        } else {
            repeated_without_progress = 0;
        }
        ensure!(
            repeated_without_progress <= 1,
            "S3 listing made no progress"
        );
        let next = page
            .next_token
            .context("truncated S3 listing has no continuation token")?;
        ensure!(
            tokens.insert(next.clone()),
            "S3 continuation token repeated"
        );
        token = Some(next);
    }
    Ok(Listing {
        objects,
        limit_reached,
    })
}

fn signed_list(
    http: &Http,
    endpoint: &str,
    prefix: &str,
    region: &str,
    credentials: &Credentials<'_>,
    token: Option<&str>,
) -> Option<Response> {
    let mut params = vec![
        ("encoding-type", "url".to_owned()),
        ("list-type", "2".to_owned()),
        ("prefix", prefix.to_owned()),
    ];
    if let Some(token) = token {
        params.push(("continuation-token", token.to_owned()));
    }
    let query = canonical_query(&params);
    signed_get_url(
        http,
        endpoint,
        "/",
        &query,
        region,
        credentials,
        LIST_LIMIT + 1,
        "application/xml",
    )
}

fn signed_get_url(
    http: &Http,
    endpoint: &str,
    path: &str,
    query: &str,
    region: &str,
    credentials: &Credentials<'_>,
    limit: u64,
    accept: &str,
) -> Option<Response> {
    let host = endpoint
        .split_once("://")
        .map_or(endpoint, |(_, rest)| rest)
        .split('/')
        .next()?;
    let url = if query.is_empty() {
        format!("{endpoint}{path}")
    } else {
        format!("{endpoint}{path}?{query}")
    };
    let amz_date = aws::amz_date_now();
    let payload = hex::encode(sha2::Sha256::digest([]));
    let mut signed_headers = "host;x-amz-content-sha256;x-amz-date".to_owned();
    let mut canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload}\nx-amz-date:{amz_date}\n");
    if credentials.session_token.is_some() {
        signed_headers.push_str(";x-amz-security-token");
        canonical_headers.push_str(&format!(
            "x-amz-security-token:{}\n",
            credentials.session_token?
        ));
    }
    let canonical_request =
        format!("GET\n{path}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload}");
    let authorization = aws::authorization(
        credentials.access_key,
        credentials.secret_key,
        &amz_date,
        region,
        SERVICE,
        &canonical_request,
        &signed_headers,
    );
    let mut headers = vec![
        ("X-Amz-Date", amz_date.as_str()),
        ("X-Amz-Content-Sha256", payload.as_str()),
        ("Authorization", authorization.as_str()),
        ("Accept", accept),
    ];
    if let Some(session_token) = credentials.session_token {
        headers.push(("X-Amz-Security-Token", session_token));
    }
    http.get_limited(&url, &headers, limit)
}

fn signed_get(
    http: &Http,
    endpoint: &str,
    key: &str,
    region: &str,
    credentials: &Credentials<'_>,
    limit: u64,
) -> Option<Response> {
    let path = format!("/{}", aws_encode_path(key));
    signed_get_url(
        http,
        endpoint,
        &path,
        "",
        region,
        credentials,
        limit.saturating_add(1),
        "application/octet-stream",
    )
}

fn aws_encode_path(key: &str) -> String {
    key.split('/').map(aws_encode).collect::<Vec<_>>().join("/")
}

pub(crate) fn scan<W: Write>(
    audit: &mut Audit<W>,
    uri: &str,
    region: Option<&str>,
    max_objects: usize,
) -> Result<()> {
    let (bucket, prefix) = parse_location(uri)?;
    validate_bucket(&bucket)?;
    ensure!(max_objects > 0, "--max-objects must be greater than zero");
    let region = region
        .map(str::to_owned)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            std::env::var("AWS_REGION")
                .ok()
                .filter(|value| !value.is_empty())
        })
        .context("set --region or AWS_REGION")?;
    ensure!(
        region.as_bytes()[0].is_ascii_alphanumeric()
            && region.as_bytes()[region.len() - 1].is_ascii_alphanumeric()
            && region
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
        "invalid AWS region"
    );
    let access_key = std::env::var("AWS_ACCESS_KEY_ID")
        .ok()
        .filter(|value| !value.is_empty())
        .context("set AWS_ACCESS_KEY_ID")?;
    let secret_key = std::env::var("AWS_SECRET_ACCESS_KEY")
        .ok()
        .filter(|value| !value.is_empty())
        .context("set AWS_SECRET_ACCESS_KEY")?;
    let session_token = std::env::var("AWS_SESSION_TOKEN")
        .ok()
        .filter(|value| !value.is_empty());
    let endpoint = format!("https://{bucket}.s3.{region}.amazonaws.com");
    let http = Http::with_limits(Duration::from_secs(30), 15.0, 5.0);
    let credentials = Credentials {
        access_key: &access_key,
        secret_key: &secret_key,
        session_token: session_token.as_deref(),
    };
    scan_from(
        audit,
        &http,
        &endpoint,
        &bucket,
        &prefix,
        &region,
        &credentials,
        max_objects,
    )
}

fn scan_from<W: Write>(
    audit: &mut Audit<W>,
    http: &Http,
    endpoint: &str,
    bucket: &str,
    prefix: &str,
    region: &str,
    credentials: &Credentials<'_>,
    max_objects: usize,
) -> Result<()> {
    let listing = list_objects(http, endpoint, prefix, region, credentials, max_objects)?;
    for object in listing.objects {
        let path = format!("s3://{bucket}/{}", object.key);
        let loc = Location {
            source: "s3",
            path: &path,
            revision: None,
            blob: None,
        };
        if object.storage_class == "GLACIER" || object.storage_class == "DEEP_ARCHIVE" {
            audit.skip(&loc, "S3 object is in an archival storage class")?;
            continue;
        }
        if object.size > audit.limit {
            audit.skip(&loc, "S3 object exceeds --max-bytes")?;
            continue;
        }
        let response = retry_429(|| {
            signed_get(
                http,
                endpoint,
                &object.key,
                region,
                credentials,
                audit.limit,
            )
        });
        let Some(response) = response.filter(|response| response.status == 200) else {
            audit.skip(&loc, "S3 object could not be read")?;
            continue;
        };
        if response.body.len() as u64 > audit.limit {
            audit.skip(&loc, "S3 object exceeds --max-bytes")?;
        } else {
            audit.document(loc, &response.body)?;
        }
    }
    if listing.limit_reached {
        let path = format!("s3://{bucket}/{prefix}");
        let loc = Location {
            source: "s3",
            path: &path,
            revision: None,
            blob: None,
        };
        audit.skip(&loc, "--max-objects reached")?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn scan_with<W: Write>(
    audit: &mut Audit<W>,
    http: &Http,
    endpoint: &str,
    bucket: &str,
    prefix: &str,
    region: &str,
    credentials: &Credentials<'_>,
    max_objects: usize,
) -> Result<()> {
    scan_from(
        audit,
        http,
        endpoint,
        bucket,
        prefix,
        region,
        credentials,
        max_objects,
    )
}

fn parse_location(uri: &str) -> Result<(String, String)> {
    let location = uri
        .strip_prefix("s3://")
        .context("S3 location must use s3://BUCKET[/PREFIX]")?;
    ensure!(
        !location.contains('?') && !location.contains('#'),
        "S3 location must not contain query or fragment"
    );
    let (bucket, prefix) = location.split_once('/').unwrap_or((location, ""));
    ensure!(!bucket.is_empty(), "S3 bucket is required");
    Ok((bucket.to_owned(), prefix.to_owned()))
}

fn validate_bucket(bucket: &str) -> Result<()> {
    ensure!(
        !bucket.contains('.'),
        "S3 bucket names with dots are not supported over virtual-hosted HTTPS"
    );
    ensure!(
        (3..=63).contains(&bucket.len())
            && bucket
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && bucket.as_bytes()[0].is_ascii_alphanumeric()
            && bucket.as_bytes()[bucket.len() - 1].is_ascii_alphanumeric(),
        "invalid S3 bucket name"
    );
    Ok(())
}

fn canonical_query(params: &[(&str, String)]) -> String {
    let mut encoded: Vec<_> = params
        .iter()
        .map(|(name, value)| (aws_encode(name), aws_encode(value)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn aws_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

struct Page {
    objects: Vec<Object>,
    truncated: bool,
    next_token: Option<String>,
}

fn parse_page(body: &[u8]) -> Result<Page> {
    let text = std::str::from_utf8(body).context("listing is not UTF-8")?;
    ensure!(
        text.contains("<ListBucketResult") && text.contains("</ListBucketResult>"),
        "listing envelope is malformed"
    );
    let truncated = xml_tag(text, "IsTruncated")?
        .context("listing has no IsTruncated")?
        .parse::<bool>()
        .context("invalid IsTruncated")?;
    let next_token = xml_tag(text, "NextContinuationToken")?
        .map(xml_unescape)
        .transpose()?;
    let mut objects = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("<Contents>") {
        rest = &rest[start + "<Contents>".len()..];
        let end = rest
            .find("</Contents>")
            .context("truncated Contents element")?;
        let contents = &rest[..end];
        let key = xml_tag(contents, "Key")?.context("Contents has no Key")?;
        let size = xml_tag(contents, "Size")?
            .context("Contents has no Size")?
            .parse()
            .context("invalid object size")?;
        let storage_class = xml_tag(contents, "StorageClass")?
            .unwrap_or("STANDARD")
            .to_owned();
        objects.push(Object {
            key: url_decode(&xml_unescape(key)?)?,
            size,
            storage_class: xml_unescape(&storage_class)?,
        });
        rest = &rest[end + "</Contents>".len()..];
    }
    ensure!(
        !truncated || next_token.as_deref().is_some_and(|value| !value.is_empty()),
        "truncated listing has no continuation token"
    );
    Ok(Page {
        objects,
        truncated,
        next_token,
    })
}

fn xml_tag<'a>(text: &'a str, tag: &str) -> Result<Option<&'a str>> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let Some(start) = text.find(&open) else {
        return Ok(None);
    };
    let value_start = start + open.len();
    let end = text[value_start..]
        .find(&close)
        .context("truncated XML element")?
        + value_start;
    Ok(Some(&text[value_start..end]))
}

fn xml_unescape(value: &str) -> Result<String> {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        rest = &rest[index..];
        let end = rest.find(';').context("malformed XML entity")?;
        let entity = &rest[1..end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            entity if entity.starts_with("#x") => out.push(
                char::from_u32(
                    u32::from_str_radix(&entity[2..], 16).context("malformed XML entity")?,
                )
                .context("invalid XML character")?,
            ),
            entity if entity.starts_with('#') => out.push(
                char::from_u32(entity[1..].parse().context("malformed XML entity")?)
                    .context("invalid XML character")?,
            ),
            _ => bail!("unsupported XML entity"),
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn url_decode(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = std::str::from_utf8(
                bytes
                    .get(index + 1..index + 3)
                    .context("malformed encoded S3 key")?,
            )?;
            out.push(u8::from_str_radix(hex, 16).context("malformed encoded S3 key")?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).context("S3 key is not UTF-8")
}

#[cfg(test)]
mod tests {
    use super::{Credentials, list_objects, scan_from};
    use crate::tests::test_audit;
    use crate::verify::{
        Http,
        testing::{Reply, Server},
    };

    #[test]
    fn s3_lists_unique_decoded_keys() {
        let pages = [1000, 1000, 500, 1000];
        let replies: Vec<_> = pages.iter().enumerate().map(|(page, count)| {
            let start = match page { 0 => 0, 1 => 1000, 2 => 2000, _ => 1000 };
            let keys = (start..start + count).map(|index| {
                let key = match index {
                    0 => "app/a&b.txt",
                    1 => "app/has space.txt",
                    2 => "app/has%percent.txt",
                    _ => return format!("<Contents><Key>app/object-{index:04}.txt</Key><Size>1</Size></Contents>"),
                };
                format!("<Contents><Key>{}</Key><Size>1</Size></Contents>", percent_encode(key))
            }).collect::<String>();
            let truncated = page != 3;
            let token = match page { 0 => "first", 1 => "second", 2 => "third", _ => "" };
            let body = format!("<ListBucketResult><IsTruncated>{truncated}</IsTruncated>{}<NextContinuationToken>{token}</NextContinuationToken></ListBucketResult>", keys);
            Reply::new(200, &body)
        }).collect();
        let server = Server::start(replies);
        let http = Http::with_limits(std::time::Duration::from_secs(3), 1000.0, 1000.0);
        let creds = Credentials {
            access_key: "AKIAEXAMPLEKEYID0000",
            secret_key: "synthetic-secret-never-transmitted",
            session_token: None,
        };
        let objects = list_objects(&http, &server.base, "app/", "us-east-1", &creds, 3000)
            .unwrap()
            .objects;
        assert_eq!(objects.len(), 2500);
        assert_eq!(
            objects
                .iter()
                .map(|object| object.key.as_str())
                .collect::<std::collections::HashSet<_>>()
                .len(),
            2500
        );
        assert!(objects.iter().any(|object| object.key == "app/a&b.txt"));
        assert!(
            objects
                .iter()
                .any(|object| object.key == "app/has space.txt")
        );
        assert!(
            objects
                .iter()
                .any(|object| object.key == "app/has%percent.txt")
        );

        let large = (0..1000)
            .map(|index| {
                format!(
                    "<Contents><Key>app/{}-{index:04}</Key><Size>1</Size></Contents>",
                    "%41".repeat(1000)
                )
            })
            .collect::<String>();
        assert!(large.len() > 1024 * 1024 && large.len() < 4 * 1024 * 1024);
        let large_body =
            format!("<ListBucketResult><IsTruncated>false</IsTruncated>{large}</ListBucketResult>");
        let server = Server::start(vec![Reply::new(200, &large_body)]);
        let listed = list_objects(&http, &server.base, "app/", "us-east-1", &creds, 1000).unwrap();
        assert_eq!(listed.objects.len(), 1000);
    }

    #[test]
    fn s3_scans_only_the_named_prefix() {
        let listing = "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>app/x</Key><Size>50</Size></Contents></ListBucketResult>";
        let secret = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
        let server = Server::start(vec![Reply::new(200, listing), Reply::new(200, secret)]);
        let http = Http::with_limits(std::time::Duration::from_secs(3), 1000.0, 1000.0);
        let secret_key = "synth-secret-key-not-for-request";
        let creds = Credentials {
            access_key: "AKIAEXAMPLEKEYID0000",
            secret_key,
            session_token: None,
        };
        let mut audit = test_audit(1024);
        scan_from(
            &mut audit,
            &http,
            &server.base,
            "bucket",
            "app/",
            "us-east-1",
            &creds,
            100,
        )
        .unwrap();
        assert_eq!(audit.documents, 1);
        assert_eq!(audit.incomplete, 0);
        assert!(
            String::from_utf8(audit.out)
                .unwrap()
                .contains("s3://bucket/app/x")
        );
        let seen = server.requests();
        assert_eq!(seen.len(), 2);
        assert!(
            seen[0].request_line.contains("prefix=app%2F"),
            "{}",
            seen[0].request_line
        );
        assert!(
            seen[0].request_line.contains("encoding-type=url")
                && seen[0].request_line.contains("list-type=2")
        );
        assert_eq!(seen[1].request_line, "GET /app/x HTTP/1.1");
        assert!(seen.iter().all(|request| {
            !request.request_line.contains(secret_key)
                && !request.body.contains(secret_key)
                && request
                    .headers
                    .iter()
                    .all(|(_, value)| !value.contains(secret_key))
        }));
    }

    fn percent_encode(value: &str) -> String {
        value
            .bytes()
            .map(|byte| {
                if byte.is_ascii_alphanumeric() || b"-_.~/".contains(&byte) {
                    (byte as char).to_string()
                } else {
                    format!("%{byte:02X}")
                }
            })
            .collect()
    }
}
