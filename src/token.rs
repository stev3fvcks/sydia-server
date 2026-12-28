//! Admin token loading, validation and constant-time verification.
//!
//! Resolution order is environment variable (`SYDIA_ADMIN_TOKEN`) first, then
//! `admin_token_file`. Resolution is fail-closed: a missing, empty, too short
//! or malformed token is an error, and a malformed environment token never
//! falls back to the file. Tokens are never logged and are kept in memory only
//! as a SHA-256 digest.

use sha2::{Digest, Sha256};
use std::fmt;
use std::io::Read;
use std::path::Path;
use subtle::ConstantTimeEq;

/// Environment variable consulted before `admin_token_file`.
pub const TOKEN_ENV_VAR: &str = "SYDIA_ADMIN_TOKEN";
/// Minimum token length in bytes.
pub const MIN_TOKEN_LEN: usize = 32;
/// Maximum token length in bytes.
pub const MAX_TOKEN_LEN: usize = 4096;
const MAX_TOKEN_FILE_BYTES: u64 = 8192;

/// Token loading / validation failure. Messages never include the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    NoToken,
    TooShort,
    TooLong,
    InvalidCharacters,
    FileUnreadable,
    FileTooLarge,
}

impl TokenError {
    pub fn message(self) -> &'static str {
        match self {
            TokenError::NoToken => {
                "no admin token configured: set SYDIA_ADMIN_TOKEN or admin_token_file"
            }
            TokenError::TooShort => "admin token is too short: minimum length is 32 characters",
            TokenError::TooLong => "admin token is too long",
            TokenError::InvalidCharacters => {
                "admin token contains invalid characters: only printable ASCII without whitespace is allowed"
            }
            TokenError::FileUnreadable => "admin token file could not be read",
            TokenError::FileTooLarge => "admin token file is too large",
        }
    }
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for TokenError {}

/// Validate a trimmed token: printable ASCII, no whitespace, 32..=4096 bytes.
pub fn validate_token(token: &str) -> Result<(), TokenError> {
    if token.len() < MIN_TOKEN_LEN {
        return Err(TokenError::TooShort);
    }
    if token.len() > MAX_TOKEN_LEN {
        return Err(TokenError::TooLong);
    }
    if !token.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(TokenError::InvalidCharacters);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSource {
    Env,
    File,
}

/// A resolved admin token. `Debug` is redacted so it cannot leak into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedToken {
    token: String,
    pub source: TokenSource,
}

impl ResolvedToken {
    /// Borrow the token for hashing. Callers must not log the result.
    pub fn expose(&self) -> &str {
        &self.token
    }
}

impl fmt::Debug for ResolvedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedToken")
            .field("token", &"<redacted>")
            .field("source", &self.source)
            .finish()
    }
}

/// Resolve the admin token from an environment value and/or a token file.
///
/// * A non-empty environment value wins; if it is invalid, resolution fails
///   (there is no silent fallback to the file).
/// * An empty/whitespace-only environment value is treated as unset.
/// * The file must exist, be at most 8 KiB, contain UTF-8, and hold a valid
///   token once surrounding whitespace (e.g. a trailing newline) is trimmed.
pub fn resolve_admin_token(
    env_value: Option<&str>,
    token_file: Option<&Path>,
) -> Result<ResolvedToken, TokenError> {
    if let Some(raw) = env_value {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            validate_token(trimmed)?;
            return Ok(ResolvedToken {
                token: trimmed.to_string(),
                source: TokenSource::Env,
            });
        }
    }

    let Some(path) = token_file else {
        return Err(TokenError::NoToken);
    };
    let file = std::fs::File::open(path).map_err(|_| TokenError::FileUnreadable)?;
    let mut buf = Vec::new();
    file.take(MAX_TOKEN_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| TokenError::FileUnreadable)?;
    if buf.len() as u64 > MAX_TOKEN_FILE_BYTES {
        return Err(TokenError::FileTooLarge);
    }
    let text = String::from_utf8(buf).map_err(|_| TokenError::InvalidCharacters)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(TokenError::NoToken);
    }
    validate_token(trimmed)?;
    Ok(ResolvedToken {
        token: trimmed.to_string(),
        source: TokenSource::File,
    })
}

/// SHA-256 digest of the configured admin token. Presented tokens are hashed
/// and compared in constant time, so neither the comparison time nor the
/// stored representation reveals anything about the token or its length.
#[derive(Clone)]
pub struct TokenDigest([u8; 32]);

impl TokenDigest {
    pub fn new(token: &str) -> Self {
        Self(Sha256::digest(token.as_bytes()).into())
    }

    /// Constant-time verification of a presented bearer token.
    pub fn verify(&self, presented: &str) -> bool {
        let candidate: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        bool::from(self.0.ct_eq(&candidate))
    }
}

impl fmt::Debug for TokenDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenDigest(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const GOOD: &str = "0123456789abcdef0123456789abcdef"; // exactly 32 chars
    const OTHER: &str = "0123456789abcdef0123456789abcdeX";

    fn token_file(contents: &[u8]) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(contents).unwrap();
        f.flush().unwrap();
        f
    }

    #[test]
    fn accepts_minimum_length_and_trims_whitespace() {
        assert_eq!(GOOD.len(), 32);
        assert!(validate_token(GOOD).is_ok());
        let r = resolve_admin_token(
            Some("  \t\n"),
            Some(token_file(format!("{GOOD}\n").as_bytes()).path()),
        )
        .unwrap();
        assert_eq!(r.expose(), GOOD);
        assert_eq!(r.source, TokenSource::File);
    }

    #[test]
    fn rejects_short_tokens() {
        let short = &GOOD[..31];
        assert_eq!(validate_token(short), Err(TokenError::TooShort));
        assert_eq!(
            resolve_admin_token(Some(short), None).unwrap_err(),
            TokenError::TooShort
        );
    }

    #[test]
    fn rejects_tokens_with_whitespace_or_non_ascii() {
        let with_space = format!("{GOOD} extra");
        assert_eq!(
            validate_token(&with_space),
            Err(TokenError::InvalidCharacters)
        );
        let non_ascii = format!("{GOOD}é");
        assert_eq!(
            validate_token(&non_ascii),
            Err(TokenError::InvalidCharacters)
        );
        let control = format!("{GOOD}\u{7f}");
        assert_eq!(validate_token(&control), Err(TokenError::InvalidCharacters));
        let long = "a".repeat(MAX_TOKEN_LEN + 1);
        assert_eq!(validate_token(&long), Err(TokenError::TooLong));
    }

    #[test]
    fn env_takes_precedence_over_file() {
        let file = token_file(format!("{OTHER}\n").as_bytes());
        let r = resolve_admin_token(Some(GOOD), Some(file.path())).unwrap();
        assert_eq!(r.expose(), GOOD);
        assert_eq!(r.source, TokenSource::Env);
    }

    #[test]
    fn invalid_env_does_not_fall_back_to_file() {
        let file = token_file(format!("{GOOD}\n").as_bytes());
        let e = resolve_admin_token(Some("too-short"), Some(file.path())).unwrap_err();
        assert_eq!(e, TokenError::TooShort);
    }

    #[test]
    fn missing_or_empty_sources_fail_closed() {
        assert_eq!(
            resolve_admin_token(None, None).unwrap_err(),
            TokenError::NoToken
        );
        assert_eq!(
            resolve_admin_token(Some(""), None).unwrap_err(),
            TokenError::NoToken
        );
        assert_eq!(
            resolve_admin_token(Some("   "), None).unwrap_err(),
            TokenError::NoToken
        );

        let missing = tempfile::tempdir().unwrap().path().join("nope");
        assert_eq!(
            resolve_admin_token(None, Some(&missing)).unwrap_err(),
            TokenError::FileUnreadable
        );

        let empty = token_file(b"");
        assert_eq!(
            resolve_admin_token(None, Some(empty.path())).unwrap_err(),
            TokenError::NoToken
        );

        let whitespace = token_file(b"  \n\t\n");
        assert_eq!(
            resolve_admin_token(None, Some(whitespace.path())).unwrap_err(),
            TokenError::NoToken
        );

        let short = token_file(b"short\n");
        assert_eq!(
            resolve_admin_token(None, Some(short.path())).unwrap_err(),
            TokenError::TooShort
        );
    }

    #[test]
    fn oversized_token_file_rejected() {
        let big = token_file(&vec![b'a'; (MAX_TOKEN_FILE_BYTES + 10) as usize]);
        assert_eq!(
            resolve_admin_token(None, Some(big.path())).unwrap_err(),
            TokenError::FileTooLarge
        );
    }

    #[test]
    fn debug_output_is_redacted() {
        let r = resolve_admin_token(Some(GOOD), None).unwrap();
        let debug = format!("{r:?}");
        assert!(!debug.contains(GOOD));
        let digest = TokenDigest::new(GOOD);
        let debug = format!("{digest:?}");
        assert!(!debug.contains(GOOD));
        assert!(debug.contains("redacted"));
    }

    #[test]
    fn digest_verify_works_for_arbitrary_lengths() {
        let digest = TokenDigest::new(GOOD);
        assert!(digest.verify(GOOD));
        assert!(!digest.verify(OTHER));
        assert!(!digest.verify(""));
        assert!(!digest.verify(&GOOD[..31]));
        assert!(!digest.verify(&format!("{GOOD}x")));
        assert!(!digest.verify("x"));
        assert!(!digest.verify(&"y".repeat(10_000)));

        // Tokens of unusual length (longer than the configured one) verify too.
        let long = "z".repeat(500);
        let digest = TokenDigest::new(&long);
        assert!(digest.verify(&long));
        assert!(!digest.verify(GOOD));

        // A digest of a token with non-ASCII content still compares by bytes.
        let digest = TokenDigest::new("pässwörd-pässwörd-pässwörd-pässwörd");
        assert!(digest.verify("pässwörd-pässwörd-pässwörd-pässwörd"));
        assert!(!digest.verify("password-password-password-password"));
    }
}
