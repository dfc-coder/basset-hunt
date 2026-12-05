use std::collections::HashSet;
use std::thread;
use std::time::Duration;

use ureq::http::Uri;

use crate::verify::Response;

/// Parse a credential-free HTTPS base URL without exposing rejected input.
pub(crate) fn validate_base(value: &str) -> Result<Uri, &'static str> {
    let uri = value.parse::<Uri>().map_err(|_| "invalid HTTPS base URL")?;
    let authority = uri.authority().ok_or("invalid HTTPS base URL")?;
    if uri.scheme_str() != Some("https")
        || authority.host().is_empty()
        || authority.port().is_some() && authority.port_u16().is_none()
        || authority.as_str().contains('@')
        || uri.query().is_some()
        || value.contains('#')
    {
        return Err("invalid HTTPS base URL");
    }
    Ok(uri)
}

/// Accepts one page link per run, pinned to the base URL's HTTPS origin.
pub(crate) struct OriginGuard {
    host: String,
    port: u16,
    authority: String,
    followed: HashSet<String>,
}

impl OriginGuard {
    pub(crate) fn new(base: &str) -> Result<Self, &'static str> {
        let uri = validate_base(base)?;
        let authority = uri.authority().ok_or("invalid HTTPS base URL")?;
        Ok(Self {
            host: authority.host().to_ascii_lowercase(),
            port: authority.port_u16().unwrap_or(443),
            authority: authority.as_str().to_owned(),
            followed: HashSet::new(),
        })
    }

    pub(crate) fn resolve(&mut self, link: &str) -> Result<Uri, &'static str> {
        let candidate = if link.starts_with('/') && !link.starts_with("//") {
            format!("https://{}{}", self.authority, link)
        } else {
            link.to_owned()
        };
        let uri = candidate
            .parse::<Uri>()
            .map_err(|_| "invalid pagination link")?;
        let authority = uri.authority().ok_or("invalid pagination link")?;
        if candidate.contains('#') {
            return Err("invalid pagination link");
        }
        let Some(port) = authority
            .port_u16()
            .or_else(|| authority.port().is_none().then_some(443))
        else {
            return Err("invalid pagination link");
        };
        if uri.scheme_str() != Some("https")
            || authority.as_str().contains('@')
            || !authority.host().eq_ignore_ascii_case(&self.host)
            || port != self.port
        {
            return Err("pagination link is outside the source origin");
        }
        // The origin is already fixed; host case and an explicit :443 are aliases.
        let mut key = uri.path().to_owned();
        if let Some(query) = uri.query() {
            key.push('?');
            key.push_str(query);
        }
        if self.followed.len() >= 10_000 {
            return Err("pagination exceeded 10,000 pages");
        }
        if !self.followed.insert(key) {
            return Err("pagination link repeated");
        }
        Ok(uri)
    }
}

/// Resolve test-only loopback links without accepting a changed authority.
pub(crate) fn loopback_uri(base: &str, link: &str) -> Result<Uri, &'static str> {
    let base_uri = base
        .parse::<Uri>()
        .map_err(|_| "invalid loopback base URL")?;
    let base_authority = base_uri.authority().ok_or("invalid loopback base URL")?;
    let candidate = if link.starts_with('/') && !link.starts_with("//") {
        format!(
            "{}://{}{}",
            base_uri.scheme_str().ok_or("invalid loopback base URL")?,
            base_authority,
            link
        )
    } else {
        link.to_owned()
    };
    let uri = candidate
        .parse::<Uri>()
        .map_err(|_| "invalid loopback pagination link")?;
    if uri.scheme_str() != base_uri.scheme_str()
        || uri.authority().map(|authority| authority.as_str()) != Some(base_authority.as_str())
        || candidate.contains('#')
    {
        return Err("pagination link is outside the source origin");
    }
    Ok(uri)
}

/// Retry rate-limited calls only when a valid Retry-After value gives a safe wait.
pub(crate) fn retry_429<F>(mut request: F) -> Option<Response>
where
    F: FnMut() -> Option<Response>,
{
    for attempt in 0..=3 {
        let response = request()?;
        if response.status != 429 || attempt == 3 {
            return Some(response);
        }
        let wait = response
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
            .and_then(|(_, value)| value.parse::<u64>().ok());
        let Some(wait) = wait else {
            return Some(response);
        };
        thread::sleep(Duration::from_secs(wait.min(60)));
    }
    None
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{OriginGuard, retry_429, validate_base};
    use crate::verify::{
        Http,
        testing::{Reply, Server},
    };

    #[test]
    fn transport_retries_only_on_its_origin() {
        let server = Server::start(vec![
            Reply::new(429, "wait").header("Retry-After", "1"),
            Reply::new(200, "served"),
        ]);
        let http = Http::with_limits(Duration::from_secs(3), 100.0, 100.0);
        let response = retry_429(|| http.get(&format!("{}/item", server.base), &[]));
        assert_eq!(response.unwrap().body, b"served");
        assert_eq!(server.seen.lock().unwrap().len(), 2);

        assert!(validate_base("http://example.test").is_err());
        let secret = "do-not-echo-this-token";
        let error = validate_base(&format!("https://u:{secret}@example.test"))
            .unwrap_err()
            .to_string();
        assert!(!error.contains(secret));

        let mut links = OriginGuard::new("https://API.example.test").unwrap();
        assert!(links.resolve("/next").is_ok());
        assert!(links.resolve("https://api.example.test:443/page").is_ok());
        assert!(links.resolve("https://api.example.test:443/next").is_err());
        assert!(links.resolve("/next").is_err());
        assert!(links.resolve("https://other.example.test/page").is_err());
    }
}
