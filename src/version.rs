//! Debian version grammar and ordering.
//!
//! Ordering follows `dpkg`'s `verrevcmp` algorithm: versions are split into
//! `[epoch:]upstream[-revision]`, epochs compare numerically, and upstream and
//! revision compare with the usual Debian rules (tilde sorts before everything,
//! including the end of the string; digit runs compare numerically; letters sort
//! before non-letter characters).

use std::cmp::Ordering;

/// Maximum accepted version string length, in bytes.
pub const MAX_VERSION_LEN: usize = 128;

/// A version split into its Debian components. Used for ordering only;
/// validation lives in [`is_valid_version`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitVersion<'a> {
    /// Decimal epoch digits without leading zeros (`""` is equivalent to `"0"`).
    pub epoch: &'a str,
    pub upstream: &'a str,
    pub revision: &'a str,
}

/// Split a version string leniently for comparison purposes.
pub fn split_version(version: &str) -> SplitVersion<'_> {
    let (epoch, rest) = match version.find(':') {
        Some(i) if !version[..i].is_empty() && version[..i].bytes().all(|b| b.is_ascii_digit()) => {
            (&version[..i], &version[i + 1..])
        }
        _ => ("0", version),
    };
    let (upstream, revision) = match rest.rfind('-') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, ""),
    };
    SplitVersion {
        epoch: epoch.trim_start_matches('0'),
        upstream,
        revision,
    }
}

/// Validate a `Version` control field against the grammar accepted by Sydia:
///
/// ```text
/// version  := [epoch ":"] upstream ["-" revision]
/// epoch    := DIGIT{1,9}
/// upstream := ALNUM [ALNUM . + ~ : -]*
/// revision := [ALNUM . + ~]+
/// ```
///
/// Only ASCII characters are accepted, so whitespace and control characters are
/// rejected by construction.
pub fn is_valid_version(version: &str) -> bool {
    if version.is_empty() || version.len() > MAX_VERSION_LEN {
        return false;
    }
    let rest = match version.split_once(':') {
        Some((epoch, rest)) => {
            if epoch.is_empty() || epoch.len() > 9 || !epoch.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            rest
        }
        None => version,
    };
    let (upstream, revision) = match rest.rsplit_once('-') {
        Some((upstream, revision)) => (upstream, Some(revision)),
        None => (rest, None),
    };
    if let Some(revision) = revision {
        if revision.is_empty()
            || !revision
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'~'))
        {
            return false;
        }
    }
    let mut bytes = upstream.bytes();
    match bytes.next() {
        Some(b) if b.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'~' | b':' | b'-'))
}

fn order(c: u8) -> i32 {
    if c.is_ascii_digit() {
        0
    } else if c.is_ascii_alphabetic() {
        i32::from(c)
    } else if c == b'~' {
        -1
    } else if c == 0 {
        0
    } else {
        i32::from(c) + 256
    }
}

/// `dpkg`'s `verrevcmp`: compare two version fragments.
fn verrevcmp(a: &[u8], b: &[u8]) -> Ordering {
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        let mut first_diff: i32 = 0;

        // Compare the non-digit prefix character by character. End of string
        // sorts as 0, which is after '~' (-1) and before digits (handled by
        // the loop condition) and letters.
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = if i < a.len() { order(a[i]) } else { 0 };
            let bc = if j < b.len() { order(b[j]) } else { 0 };
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }

        // Skip leading zeros in both digit runs.
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }

        // Compare digits pairwise; longer (significant) digit run wins.
        while i < a.len() && j < b.len() && a[i].is_ascii_digit() && b[j].is_ascii_digit() {
            if first_diff == 0 {
                first_diff = i32::from(a[i]) - i32::from(b[j]);
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return first_diff.cmp(&0);
        }
    }
    Ordering::Equal
}

fn cmp_epoch(a: &str, b: &str) -> Ordering {
    // `a` and `b` have no leading zeros. Longer means larger; equal length
    // compares lexicographically (ASCII digits).
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Compare two Debian version strings using `dpkg` ordering.
pub fn compare(a: &str, b: &str) -> Ordering {
    let va = split_version(a);
    let vb = split_version(b);
    cmp_epoch(va.epoch, vb.epoch)
        .then_with(|| verrevcmp(va.upstream.as_bytes(), vb.upstream.as_bytes()))
        .then_with(|| verrevcmp(va.revision.as_bytes(), vb.revision.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tilde_sorts_before_everything() {
        assert_eq!(compare("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(compare("1.0~~", "1.0~"), Ordering::Less);
        assert_eq!(compare("1.0~a", "1.0~b"), Ordering::Less);
        assert_eq!(compare("1.0~", "1.0"), Ordering::Less);
        assert_eq!(compare("1.0", "1.0~rc1"), Ordering::Greater);
    }

    #[test]
    fn epoch_compares_numerically() {
        assert_eq!(compare("1:1.0", "2.0"), Ordering::Greater);
        assert_eq!(compare("2:0.1", "1:9.9"), Ordering::Greater);
        assert_eq!(compare("0:1.0", "1.0"), Ordering::Equal);
        assert_eq!(compare("10:1.0", "9:1.0"), Ordering::Greater);
        assert_eq!(compare("01:1.0", "1:1.0"), Ordering::Equal);
    }

    #[test]
    fn revision_rules() {
        assert_eq!(compare("1.0-2", "1.0-10"), Ordering::Less);
        assert_eq!(compare("1.0-10", "1.0-2"), Ordering::Greater);
        assert_eq!(compare("1.0-1", "1.0"), Ordering::Greater);
        assert_eq!(compare("1.0-0", "1.0"), Ordering::Equal);
        // The revision is everything after the *last* hyphen.
        assert_eq!(compare("1.0-1-2", "1.0-1-10"), Ordering::Less);
        assert_eq!(compare("1.0-1~bpo1", "1.0-1"), Ordering::Less);
    }

    #[test]
    fn numeric_runs() {
        assert_eq!(compare("1.10", "1.9"), Ordering::Greater);
        assert_eq!(compare("1.0", "1.00"), Ordering::Equal);
        assert_eq!(compare("1.0a", "1.0"), Ordering::Greater);
        assert_eq!(compare("1.0", "1.0a"), Ordering::Less);
        assert_eq!(compare("1.0.0", "1.0"), Ordering::Greater);
        assert_eq!(compare("1.0-1", "1.0.0-1"), Ordering::Less);
    }

    #[test]
    fn letters_sort_before_non_letters() {
        // '+' is a non-letter and sorts after letters; '~' sorts before all.
        assert_eq!(compare("1.0a", "1.0+"), Ordering::Less);
        assert_eq!(compare("1.0+", "1.0."), Ordering::Less);
        assert_eq!(compare("1.0~", "1.0a"), Ordering::Less);
        // Upstream is compared before the revision: "1.0z" > "1.0".
        assert_eq!(compare("1.0z", "1.0-1"), Ordering::Greater);
    }

    #[test]
    fn total_order_is_consistent() {
        let mut versions = vec![
            "1.0",
            "1.0-1",
            "1.0~rc1",
            "1:0.1",
            "2.0",
            "1.0-1~bpo1",
            "1.0+dfsg",
            "0.9",
            "1.0-10",
            "1.0-2",
        ];
        versions.sort_by(|a, b| compare(a, b));
        assert_eq!(
            versions,
            vec![
                "0.9",
                "1.0~rc1",
                "1.0",
                "1.0-1~bpo1",
                "1.0-1",
                "1.0-2",
                "1.0-10",
                "1.0+dfsg",
                "2.0",
                "1:0.1"
            ]
        );
    }

    #[test]
    fn version_grammar_accepts_valid() {
        for v in [
            "1.0",
            "1.0-1",
            "1:2.3.4-5",
            "0.0.1~beta1",
            "2.0+deb1",
            "1.0-1+ubuntu1",
            "10:2024.01.02-1~bpo12+1",
            "1.0a-1.2.3",
            "abc",
            "1.0-1-2",
            "1.0-rc1",
            "1.0-1~",
            "1..0",
            "1:1:2",
        ] {
            assert!(is_valid_version(v), "expected valid: {v}");
        }
    }

    #[test]
    fn version_grammar_rejects_invalid() {
        for v in [
            "",
            "-1",
            "1.0-",
            "1.0-1-",
            ":1.0",
            "a:1.0",
            "1.0 ",
            " 1.0",
            "1.0\n",
            "1.0;rm -rf /",
            "1.0/2",
            "1.0_1",
            "1.0-1/2",
            "1.0-1:2",
            "v1.0-1:2",
            "~1.0",
            ".1.0",
            "1:",
            "1234567890:1.0",
        ] {
            assert!(!is_valid_version(v), "expected invalid: {v:?}");
        }
        assert!(!is_valid_version(&"1".repeat(MAX_VERSION_LEN + 1)));
    }
}
