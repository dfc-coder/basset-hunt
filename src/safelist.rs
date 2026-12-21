//! Placeholder safe-list for rules below `high` confidence (design D3).
//! It sees only the captured candidate value, never the surrounding line.

const MARKER_WORDS: [&str; 11] = [
    "password",
    "passwd",
    "changeme",
    "placeholder",
    "redacted",
    "masked",
    "example",
    "sample",
    "dummy",
    "your",
    "xxxx",
];
const RESERVED_DOMAINS: [&str; 3] = ["example.com", "example.org", "example.net"];
const RESERVED_TLDS: [&str; 3] = ["example", "test", "invalid"];

/// Fails open: a value that is not UTF-8 is never a placeholder.
pub(crate) fn is_placeholder(value: &[u8]) -> bool {
    let Ok(value) = std::str::from_utf8(value) else {
        return false;
    };
    is_interpolation(value)
        || is_env_var_name(value)
        || is_marker_word(value)
        || is_repeated_byte(value)
        || is_reserved_doc_url(value)
}

// `${` and `$(` are covered by the `$` prefix.
fn is_interpolation(value: &str) -> bool {
    value.starts_with('$')
        || value.starts_with("#{")
        || value.starts_with("{{")
        || is_delimited_name(value, '%')
        || is_delimited_name(value, '@')
        || (value.starts_with('<') && value.ends_with('>'))
}

fn is_delimited_name(value: &str, delimiter: char) -> bool {
    value
        .strip_prefix(delimiter)
        .and_then(|rest| rest.strip_suffix(delimiter))
        .is_some_and(|name| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

fn is_env_var_name(value: &str) -> bool {
    value.contains('_') && value.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
}

fn is_marker_word(value: &str) -> bool {
    value.chars().count() <= 32
        && !value.chars().any(char::is_numeric)
        && (value
            .split(|c: char| c.is_alphanumeric())
            .any(|word| word == "****")
            || value.split(|c: char| !c.is_alphanumeric()).any(|word| {
                MARKER_WORDS
                    .iter()
                    .any(|marker| word.eq_ignore_ascii_case(marker))
            }))
}

fn is_repeated_byte(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let Some(second) = chars.next() else {
        return false;
    };
    first == second && chars.all(|character| character == first)
}

fn is_reserved_doc_url(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return false;
    }
    // `\` ends the authority too: WHATWG treats it as `/`, so `evil.com\@api.example.com` has host `evil.com`.
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or_default();
    if authority
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return false;
    }
    // The last `@` separates userinfo from host, as in WHATWG URL parsing: `example.com:x@evil.com` has host `evil.com`.
    let Some((userinfo, host_and_port)) = authority.rsplit_once('@') else {
        return false;
    };
    let Some((_, password)) = userinfo.split_once(':') else {
        return false;
    };
    if password.is_empty() {
        return false;
    }
    let host = host_and_port.split(':').next().unwrap_or_default();
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    // Label boundary: `notexample.com` is not under `example.com`.
    let under = |zone: &str| {
        host.strip_suffix(zone)
            .is_some_and(|prefix| prefix.ends_with('.'))
    };
    RESERVED_DOMAINS
        .iter()
        .any(|domain| host == *domain || under(domain))
        || RESERVED_TLDS.iter().any(|tld| under(tld))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The scheme separator is joined at runtime so no URL with credentials sits in the source:
    // history scans key findings by line and column, and edits here would shift them.
    fn url(host: &str) -> String {
        format!("https{}user:s3cr3t@{host}/", concat!(":", "//"))
    }

    #[test]
    fn interpolation_is_placeholder() {
        for value in [
            "$SECRET",
            "${SECRET}",
            "$(vault read token)",
            "#{token}",
            "{{ token }}",
            "%SMTP_PASSWORD%",
            "@SMTP_PASSWORD@",
            "<token>",
        ] {
            assert!(is_interpolation(value), "{value} should be a placeholder");
        }
        for value in [
            "x7Kp2Qm9Rt4Lw8Zs",
            "<token",
            "token>",
            "%SMTP PASSWORD%",
            "@SMTP_PASSWORD",
        ] {
            assert!(!is_interpolation(value), "{value} should be reported");
        }
    }

    #[test]
    fn env_var_name_is_placeholder() {
        for value in ["SMTP_PASSWORD", "MANDRILL_INGRESS_API_KEY"] {
            assert!(is_env_var_name(value), "{value} should be a placeholder");
        }
        for value in ["Z9_X8Q7R6T5", "SMTPPASSWORD", "smtp_password", "_9"] {
            assert!(!is_env_var_name(value), "{value} should be reported");
        }
    }

    #[test]
    fn marker_word_is_placeholder() {
        let short_unicode = format!("{} sample", "é".repeat(20));
        for value in [
            "my-smtp-password",
            "your_api_key",
            "CHANGEME",
            "****",
            "**password**",
            "dummy",
            short_unicode.as_str(),
        ] {
            assert!(is_marker_word(value), "{value} should be a placeholder");
        }
        for value in [
            "MyPassword",
            "sample-7fK2",
            "sample-٧",
            "my-smtp-password-for-staging-environment",
        ] {
            assert!(!is_marker_word(value), "{value} should be reported");
        }
    }

    #[test]
    fn repeated_byte_is_placeholder() {
        for value in ["aa", "00000000", "****", "éé"] {
            assert!(is_repeated_byte(value), "{value} should be a placeholder");
        }
        for value in ["a", "Q7mZ2xL9pT4vR8kW", "aB3dE5gH7kL9", "éê"] {
            assert!(!is_repeated_byte(value), "{value} should be reported");
        }
    }

    #[test]
    fn reserved_doc_url_is_placeholder() {
        for host in [
            "api.example.com",
            "API.Example.COM",
            "api.example.com.",
            "example.org",
            "db.example.net",
            "deploy.test",
            "x.invalid",
            "a.b.example",
        ] {
            assert!(
                is_reserved_doc_url(&url(host)),
                "{host} should be a placeholder"
            );
        }
        for host in [
            "notexample.com",
            "localhost",
            "127.0.0.1",
            "example.com.evil.net",
            "prod.corp.internal",
        ] {
            assert!(
                !is_reserved_doc_url(&url(host)),
                "{host} should be reported"
            );
        }
        let backslash_host = url("evil.com\\@api.example.com");
        for value in [
            "https://user:@api.example.com/",
            "user:s3cr3t@api.example.com/",
            "https://example.com:x@evil.com/",
            backslash_host.as_str(),
            "https://user:pw@evil.com @api.example.com/",
        ] {
            assert!(!is_reserved_doc_url(value), "{value} should be reported");
        }
    }

    #[test]
    fn is_placeholder_combines_categories_and_fails_open_on_non_utf8() {
        assert!(is_placeholder(b"$SECRET"));
        assert!(is_placeholder(b"SMTP_PASSWORD"));
        assert!(!is_placeholder(b"Z9_X8Q7R6T5"));
        assert!(!is_placeholder(b"\xff\xfe$SECRET"));
    }
}
