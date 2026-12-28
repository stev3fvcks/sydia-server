//! Signing of `Release` files with the system `gpg` binary.
//!
//! Signing is fail-closed: if `gpg` is missing, misconfigured, locked or exits
//! non-zero, signing returns an error and the caller refuses to publish the
//! indexes. `gpg` is always invoked with an argument array (never a shell) and
//! `--pinentry-mode error`, so it fails immediately instead of prompting when
//! the key is not already unlocked in gpg-agent.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

const MAX_GPG_OUTPUT: u64 = 4 * 1024 * 1024;
const MAX_GPG_STDERR: u64 = 16 * 1024;

const INRELEASE_MARKER: &[u8] = b"-----BEGIN PGP SIGNED MESSAGE-----";
const SIGNATURE_MARKER: &[u8] = b"-----BEGIN PGP SIGNATURE-----";

/// Signing failure. `Display` is a static message safe to log or return;
/// detailed stderr is available through [`SignError::detail`] for server logs
/// only and must never be sent to clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    /// `gpg` could not be started.
    Unavailable(String),
    /// `gpg` ran but exited unsuccessfully.
    Failed { status: String, stderr: String },
    /// `gpg` reported success but the output did not look like a signature.
    InvalidOutput(&'static str),
}

impl SignError {
    pub fn message(&self) -> &'static str {
        match self {
            SignError::Unavailable(_) => "gpg is not available",
            SignError::Failed { .. } => "gpg failed to sign the release file",
            SignError::InvalidOutput(_) => "gpg did not produce a valid signature",
        }
    }

    /// Detailed, log-only description.
    pub fn detail(&self) -> String {
        match self {
            SignError::Unavailable(e) => format!("gpg unavailable: {e}"),
            SignError::Failed { status, stderr } => {
                format!("gpg failed ({status}): {stderr}")
            }
            SignError::InvalidOutput(what) => format!("unexpected gpg output: {what}"),
        }
    }
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for SignError {}

/// Result of signing a `Release` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRelease {
    /// Cleartext-signed `InRelease`.
    pub in_release: Vec<u8>,
    /// ASCII-armored detached signature `Release.gpg`.
    pub release_gpg: Vec<u8>,
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Sign `release` with `gpg`, producing both `InRelease` and `Release.gpg`.
pub fn sign_release(release: &[u8], key_id: &str) -> Result<SignedRelease, SignError> {
    // A single argument (`--local-user=<key>`) keeps the key id from ever
    // being interpreted as a separate option, even if validation is bypassed.
    let local_user = format!("--local-user={key_id}");
    let common: [&str; 8] = [
        "--batch",
        "--yes",
        "--no-tty",
        "--pinentry-mode",
        "error",
        "--digest-algo",
        "SHA256",
        &local_user,
    ];

    let mut clearsign_args: Vec<&str> = common.to_vec();
    clearsign_args.push("--clearsign");
    let in_release = run_gpg(&clearsign_args, release)?;
    if !contains_subslice(&in_release, INRELEASE_MARKER)
        || !contains_subslice(&in_release, SIGNATURE_MARKER)
    {
        return Err(SignError::InvalidOutput("InRelease"));
    }

    let mut detach_args: Vec<&str> = common.to_vec();
    detach_args.push("--armor");
    detach_args.push("--detach-sign");
    let release_gpg = run_gpg(&detach_args, release)?;
    if !contains_subslice(&release_gpg, SIGNATURE_MARKER) {
        return Err(SignError::InvalidOutput("Release.gpg"));
    }

    Ok(SignedRelease {
        in_release,
        release_gpg,
    })
}

/// Export the binary public keyring for `key_id` so clients can fetch it from
/// the repository (`sydia-archive-keyring.gpg`) and verify `InRelease` /
/// `Release.gpg`.
///
/// The key id is passed as a separate positional argument after `--export`;
/// configuration validation already guarantees it is non-empty, short, free of
/// control characters and does not start with `-`.
pub fn export_public_key(key_id: &str) -> Result<Vec<u8>, SignError> {
    let args = ["--batch", "--yes", "--no-tty", "--export", key_id];
    let key = run_gpg(&args, &[])?;
    if key.is_empty() {
        return Err(SignError::InvalidOutput("public key export"));
    }
    // A binary OpenPGP keyring starts with an old-format public-key packet
    // (tag 6: 0x99/0x98) or a new-format packet header with tag 6.
    let looks_like_key = matches!(key.first(), Some(0x99) | Some(0x98)) || (key[0] & 0xc0) == 0xc0;
    if !looks_like_key {
        return Err(SignError::InvalidOutput("public key export"));
    }
    Ok(key)
}

/// Run `gpg` with piped stdin/stdout/stderr. Stdin is fed and both output
/// streams are drained concurrently on scoped threads so large inputs or
/// verbose diagnostics cannot deadlock the pipe buffers.
fn run_gpg(args: &[&str], stdin_data: &[u8]) -> Result<Vec<u8>, SignError> {
    let mut child = Command::new("gpg")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| SignError::Unavailable(e.to_string()))?;

    let child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let (stdout_res, stderr_bytes) = std::thread::scope(|scope| {
        let writer = child_stdin.map(|mut pipe| {
            scope.spawn(move || {
                let _ = pipe.write_all(stdin_data);
                let _ = pipe.flush();
                // Dropping `pipe` here closes gpg's stdin and signals EOF.
            })
        });
        let stdout_reader = child_stdout.map(|out| {
            scope.spawn(move || {
                let mut buf = Vec::new();
                out.take(MAX_GPG_OUTPUT + 1)
                    .read_to_end(&mut buf)
                    .map(|_| buf)
            })
        });
        let stderr_reader = child_stderr.map(|err| {
            scope.spawn(move || {
                let mut buf = Vec::new();
                err.take(MAX_GPG_STDERR).read_to_end(&mut buf).map(|_| buf)
            })
        });
        if let Some(writer) = writer {
            let _ = writer.join();
        }
        let stdout_res = stdout_reader
            .and_then(|h| h.join().ok())
            .and_then(|r| r.ok());
        let stderr_bytes = stderr_reader
            .and_then(|h| h.join().ok())
            .and_then(|r| r.ok())
            .unwrap_or_default();
        (stdout_res, stderr_bytes)
    });

    let status = child
        .wait()
        .map_err(|e| SignError::Unavailable(e.to_string()))?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        return Err(SignError::Failed {
            status: status.to_string(),
            stderr,
        });
    }
    let stdout =
        stdout_res.ok_or_else(|| SignError::Unavailable("gpg stdout unavailable".into()))?;
    if stdout.len() as u64 > MAX_GPG_OUTPUT {
        return Err(SignError::InvalidOutput("output exceeds size limit"));
    }
    Ok(stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_messages_are_static() {
        let e = SignError::Failed {
            status: "exit status: 2".into(),
            stderr: "secret-key-detail /home/user/.gnupg".into(),
        };
        assert_eq!(e.message(), "gpg failed to sign the release file");
        assert_eq!(e.to_string(), "gpg failed to sign the release file");
        assert!(!e.to_string().contains("secret-key-detail"));
        // The detailed form is for logs only.
        assert!(e.detail().contains("secret-key-detail"));

        assert_eq!(
            SignError::Unavailable("No such file".into()).message(),
            "gpg is not available"
        );
        assert_eq!(
            SignError::InvalidOutput("InRelease").message(),
            "gpg did not produce a valid signature"
        );
    }

    #[test]
    fn subslice_detection() {
        assert!(contains_subslice(
            b"abc-----BEGIN PGP SIGNATURE-----xyz",
            SIGNATURE_MARKER
        ));
        assert!(!contains_subslice(b"abc", SIGNATURE_MARKER));
        assert!(!contains_subslice(b"", SIGNATURE_MARKER));
    }
}
