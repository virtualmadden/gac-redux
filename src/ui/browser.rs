//! Opening a URL in the user's browser.

use url::{Host, Url};

/// Allows only `https://` URLs with a host, or plain `http://` to loopback (used by tests' mock
/// endpoints). Rejects `file://`, `smb://`, custom OS protocol handlers, and control characters.
pub fn is_safe_url(url: &str) -> bool {
    if url.chars().any(char::is_control) {
        return false;
    }
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    match (parsed.scheme(), parsed.host()) {
        ("https", Some(_)) => true,
        ("http", Some(Host::Domain(host))) => host.eq_ignore_ascii_case("localhost"),
        ("http", Some(Host::Ipv4(ip))) => ip.is_loopback(),
        ("http", Some(Host::Ipv6(ip))) => ip.is_loopback(),
        _ => false,
    }
}

/// Tries to open `url`. Returns whether a browser was launched; the caller has already printed
/// the URL, so a failure only means the user copies it by hand. Refuses unsafe schemes.
pub fn open(url: &str) -> bool {
    if !is_safe_url(url) {
        tracing::warn!("refusing to open an unsafe URL in the browser");
        return false;
    }
    match webbrowser::open(url) {
        Ok(()) => true,
        Err(err) => {
            tracing::debug!(%err, "could not open a browser");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_only_https_or_loopback_http() {
        for ok in [
            "https://device.sso.us-east-1.amazonaws.com/?user_code=ABCD-EFGH",
            "http://127.0.0.1:8080/verify",
            "http://[::1]:8080/verify",
            "http://localhost:8080/verify",
        ] {
            assert!(is_safe_url(ok), "{ok}");
        }
        for bad in [
            "file:///etc/passwd",
            "smb://evil.example/share/payload.exe",
            "ms-msdt:/id PCWDiagnostic",
            "javascript:alert(1)",
            "http://example.com/verify",
            "https://example.com/\nfoo",
            "not a url",
        ] {
            assert!(!is_safe_url(bad), "{bad}");
        }
    }
}
