//! Classifies where a URL credential points, without ever returning the host itself.
//!
//! The result is a hint for the reader, not a verdict: `db` in a Compose file is a
//! single-label name, not proof that the service is local.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostClass {
    Loopback,
    PrivateNetwork,
    SingleLabelName,
    PublicName,
    PublicAddress,
}

impl HostClass {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::PrivateNetwork => "private network",
            Self::SingleLabelName => "single-label name",
            Self::PublicName => "public name",
            Self::PublicAddress => "public address",
        }
    }
}

/// `None` when the credential is not a URL with `user:password@host[:port]` userinfo, or when the host is
/// malformed or ambiguous (for example `127.1`, which some clients read as an address).
pub(crate) fn classify(credential: &[u8]) -> Option<HostClass> {
    let text = str::from_utf8(credential).ok()?;
    let (scheme, rest) = text.split_once("://")?;
    if !is_scheme(scheme) {
        return None;
    }
    let ends = |text: &str| text.find(['/', '?', '#']).unwrap_or(text.len());
    // The last `@` wins: an unescaped `@` can only belong to the password.
    let (userinfo, hostport) = match rest[..ends(rest)].rsplit_once('@') {
        Some(parts) => parts,
        // A password with an unescaped `/`, `?` or `#` cuts the authority short. The detector
        // that matched read it as part of the password, so the last `@` ends the userinfo.
        None => {
            let (userinfo, tail) = rest.rsplit_once('@')?;
            (userinfo, &tail[..ends(tail)])
        }
    };
    let (_, password) = userinfo.split_once(':')?;
    if password.is_empty() {
        return None;
    }
    match hostport.strip_prefix('[') {
        Some(bracketed) => {
            let (address, port) = bracketed.split_once(']')?;
            is_port(port)?;
            address
                .parse::<Ipv6Addr>()
                .ok()
                .map(|ip| class_of(ip.into()))
        }
        None => {
            let (host, port) = hostport.split_at(hostport.find(':').unwrap_or(hostport.len()));
            is_port(port)?;
            classify_name(host)
        }
    }
}

fn is_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Accepts an empty string or `:` followed by digits.
fn is_port(port: &str) -> Option<()> {
    let digits = if port.is_empty() {
        port
    } else {
        port.strip_prefix(':')?
    };
    digits.bytes().all(|b| b.is_ascii_digit()).then_some(())
}

fn classify_name(host: &str) -> Option<HostClass> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(class_of(ip.into()));
    }
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let valid = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && host.split('.').all(|label| !label.is_empty());
    // No real top-level domain starts with a digit, so a numeric last label is an address
    // in a shorthand form (`127.1`, `2130706433`, `0x7f.0.0.1`) that is not worth guessing.
    let numeric_tail = host
        .rsplit('.')
        .next()
        .is_some_and(|tail| tail.starts_with(|c: char| c.is_ascii_digit()));
    if !valid || numeric_tail {
        return None;
    }
    Some(if host == "localhost" || host.ends_with(".localhost") {
        HostClass::Loopback
    } else if host.contains('.') {
        HostClass::PublicName
    } else {
        HostClass::SingleLabelName
    })
}

/// 100.64.0.0/10, the shared address space of carrier-grade NAT and overlay networks.
fn is_shared(ip: std::net::Ipv4Addr) -> bool {
    let [first, second, ..] = ip.octets();
    first == 100 && second & 0xC0 == 64
}

fn class_of(ip: IpAddr) -> HostClass {
    match ip {
        IpAddr::V4(ip) if ip.is_loopback() || ip.is_unspecified() => HostClass::Loopback,
        IpAddr::V4(ip) if ip.is_private() || ip.is_link_local() || is_shared(ip) => {
            HostClass::PrivateNetwork
        }
        IpAddr::V4(_) => HostClass::PublicAddress,
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(mapped) => class_of(mapped.into()),
            None if ip.is_loopback() || ip.is_unspecified() => HostClass::Loopback,
            None if ip.is_unique_local() || ip.is_unicast_link_local() => HostClass::PrivateNetwork,
            None => HostClass::PublicAddress,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use HostClass::*;

    const SEP: &str = concat!(":", "//");

    #[test]
    fn classifies_the_host_and_refuses_to_guess_the_rest() {
        let table: &[(&str, Option<HostClass>)] = &[
            ("u:p@localhost:5432", Some(Loopback)),
            ("u:p@127.0.0.1:5432", Some(Loopback)),
            ("u:p@[::ffff:127.0.0.1]:5432", Some(Loopback)),
            ("u:p@10.1.2.3:5432", Some(PrivateNetwork)),
            ("u:p@169.254.1.1:5432", Some(PrivateNetwork)),
            ("u:p@192.168.1.1:5432", Some(PrivateNetwork)),
            ("u:p@172.16.0.1:5432", Some(PrivateNetwork)),
            ("u:p@172.31.255.255:5432", Some(PrivateNetwork)),
            ("u:p@100.64.0.1:5432", Some(PrivateNetwork)),
            ("u:p@100.127.255.255:5432", Some(PrivateNetwork)),
            ("u:p@100.128.0.1:5432", Some(PublicAddress)),
            ("u:p@[::1]:5432", Some(Loopback)),
            ("u:p@[fd00::1]:5432", Some(PrivateNetwork)),
            ("u:p@172.32.0.1:5432", Some(PublicAddress)),
            ("u:p@8.8.8.8:5432", Some(PublicAddress)),
            ("u:p@db:5432", Some(SingleLabelName)),
            ("u:p@host.example.com.:5432", Some(PublicName)),
            ("u:p@ss:w0rd@db.example.com:5432", Some(PublicName)),
            ("u:p@host.example.com/db?x=@y", Some(PublicName)),
            ("u:pa/ss@db:5432", Some(SingleLabelName)),
            ("u:pa?ss@db:5432", Some(SingleLabelName)),
            ("u:pa#ss@127.0.0.1:5432", Some(Loopback)),
            ("u@localhost:5432", None),
            ("localhost:5432/db", None),
            ("u:p@:5432", None),
            ("u:p@[::1:5432", None),
            ("u:p@a..b:5432", None),
            ("u:p@h1:5432,h2:5432", None),
            ("u:p@127.1:5432", None),
            ("u:p@0x7f.0.0.1:5432", None),
        ];
        // The scheme separator is joined at runtime so no URL with credentials sits in the
        // source: history scans key findings by line and column, and edits here would shift them.
        let url = |rest: &str| format!("postgres{SEP}{rest}");
        for (input, expected) in table {
            assert_eq!(classify(url(input).as_bytes()), *expected, "{input}");
        }
        assert_eq!(classify(b"not a url"), None);
        assert_eq!(
            classify(&[b"postgres".as_slice(), SEP.as_bytes(), b"u:p@\xff\xfe:5432"].concat()),
            None
        );
    }
}
