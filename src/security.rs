//! Defense-in-depth helpers: strict path segment validation and static HTTP
//! security headers.

/// Maximum length of a single URL path segment we accept.
const MAX_SEGMENT_LEN: usize = 400;

/// Validate a decoded path segment.
///
/// Accepted segments are 1..=400 bytes of `[A-Za-z0-9_.+~:-]` and must not
/// start with `.`. That rejects empty segments, `.`, `..`, hidden names
/// (including `.sydia`), `/`, `\`, NUL, percent leftovers, whitespace and all
/// non-ASCII bytes. The set is a superset of every character used by package
/// names, versions, architectures and generated index file names.
pub fn is_valid_path_segment(segment: &str) -> bool {
    let b = segment.as_bytes();
    if b.is_empty() || b.len() > MAX_SEGMENT_LEN {
        return false;
    }
    if b[0] == b'.' {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'+' | b'~' | b':' | b'-'))
}

/// Validate every segment of a decoded relative path.
pub fn are_valid_path_segments<'a, I>(segments: I) -> bool
where
    I: IntoIterator<Item = &'a str>,
{
    let mut count = 0usize;
    for segment in segments {
        count += 1;
        if count > 32 || !is_valid_path_segment(segment) {
            return false;
        }
    }
    count > 0
}

/// Lowercase hex string of exactly 64 characters (a SHA-256 digest).
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Sanitize a request path for logging: keep printable ASCII, replace
/// everything else so no control sequences can reach the log stream.
pub fn sanitize_for_log(value: &str, max_len: usize) -> String {
    value
        .chars()
        .take(max_len)
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .collect()
}

/// Static security headers attached to every response.
pub const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    (
        "content-security-policy",
        "default-src 'none'; frame-ancestors 'none'",
    ),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-resource-policy", "cross-origin"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_generated_names() {
        for s in [
            "main",
            "stable",
            "iphoneos-arm64",
            "iphoneos-arm",
            "all",
            "Packages",
            "Packages.gz",
            "Packages.xz",
            "Release",
            "InRelease",
            "Release.gpg",
            "InRelease",
            "by-hash",
            "SHA256",
            "demo_1.0-1_iphoneos-arm64.deb",
            "demo_1:2.0~beta+1_iphoneos-arm.deb",
            "a",
            "0f3d8a7c",
            &"a".repeat(64),
        ] {
            assert!(is_valid_path_segment(s), "expected valid segment: {s}");
        }
    }

    #[test]
    fn rejects_traversal_and_odd_segments() {
        for s in [
            "",
            ".",
            "..",
            "...",
            ".sydia",
            ".hidden",
            "a/b",
            "a\\b",
            "a\0b",
            "a b",
            "a%2fb",
            "%2e%2e",
            "a\nb",
            "ä",
            "a,b",
            &"a".repeat(401),
        ] {
            assert!(!is_valid_path_segment(s), "{s:?} must be rejected");
        }
    }

    #[test]
    fn segment_lists() {
        assert!(are_valid_path_segments(["main", "stable"]));
        assert!(!are_valid_path_segments(["main", ""]));
        assert!(!are_valid_path_segments(["main", ".."]));
        assert!(!are_valid_path_segments(std::iter::empty()));
        assert!(is_sha256_hex(&"0123456789abcdef".repeat(4)));
        assert!(!is_sha256_hex(&"0123456789ABCDEF".repeat(4)));
        assert!(!is_sha256_hex(&"0123456789abcdef".repeat(3)));
    }

    #[test]
    fn log_sanitizer_strips_control_bytes() {
        assert_eq!(sanitize_for_log("/main/\x1b[31m", 64), "/main/?[31m");
        assert_eq!(sanitize_for_log("/abcdef", 4), "/abc");
    }
}
