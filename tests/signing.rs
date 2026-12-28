//! End-to-end signing test with a real `gpg` binary.
//!
//! Runs in its own test process because the server's signing code invokes
//! `gpg`, which reads `GNUPGHOME` from the environment. When `gpg` is not
//! installed the test prints a notice and passes (the fail-closed behaviour
//! without gpg is covered by `tests/router.rs`).

mod common;

use axum::body::Body;
use common::*;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use sydia_server::config::{SigningConfig, WebsiteConfig};

fn gpg_available() -> bool {
    Command::new("gpg")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn make_private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn run_gpg(homedir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("gpg")
        .arg("--homedir")
        .arg(homedir)
        .args(["--batch", "--no-tty"])
        .args(args)
        .output()
        .expect("run gpg")
}

fn generate_signing_key(homedir: &Path) -> String {
    let batch = "%no-protection\n\
Key-Type: RSA\n\
Key-Length: 2048\n\
Key-Usage: sign\n\
Name-Real: Sydia Test Signing\n\
Name-Email: signing@example.invalid\n\
Expire-Date: 0\n\
%commit\n";
    let mut child = Command::new("gpg")
        .arg("--homedir")
        .arg(homedir)
        .args(["--batch", "--no-tty", "--generate-key"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gpg --generate-key");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(batch.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "gpg key generation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let listing = run_gpg(homedir, &["--with-colons", "--list-secret-keys"]);
    let text = String::from_utf8_lossy(&listing.stdout);
    text.lines()
        .find_map(|line| line.strip_prefix("fpr:"))
        .and_then(|rest| rest.split(':').nth(8))
        .filter(|fpr| !fpr.is_empty())
        .expect("fingerprint in --list-secret-keys output")
        .to_string()
}

async fn get(app: &axum::Router, uri: &str) -> Res {
    send_read(app, req("GET", uri).body(Body::empty()).unwrap()).await
}

async fn get_html(app: &axum::Router, uri: &str) -> Res {
    send_read(
        app,
        req("GET", uri)
            .header("accept", "text/html,application/xhtml+xml")
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

#[tokio::test]
async fn signed_repository_end_to_end_with_real_gpg() {
    if !gpg_available() {
        eprintln!("skipping signed_repository_end_to_end_with_real_gpg: gpg is not installed");
        return;
    }

    let work = tempfile::tempdir().unwrap();
    let signing_home: PathBuf = work.path().join("signing-gnupg");
    let verify_home: PathBuf = work.path().join("verify-gnupg");
    make_private_dir(&signing_home);
    make_private_dir(&verify_home);
    let fingerprint = generate_signing_key(&signing_home);

    // The server's sign module spawns `gpg`; it inherits GNUPGHOME from this
    // process. This integration test file contains a single test, so the
    // process-wide environment change cannot race another test here.
    std::env::set_var("GNUPGHOME", &signing_home);

    let data_dir = work.path().join("data");
    let mut cfg = test_config(&data_dir, 16 * 1024 * 1024);
    cfg.signing = Some(SigningConfig {
        key_id: fingerprint.clone(),
    });
    // The official layout: the repository is served at the host root.
    cfg.root_repo = Some("main".into());
    cfg.website = WebsiteConfig {
        enabled: true,
        title: "Sydia Repository".into(),
        description: Some("Official Sydia repository".into()),
        base_url: Some("https://repo.example.test".into()),
    };
    let app = test_app_with(cfg, TEST_TOKEN);

    // Publishing triggers index generation + signing.
    let deb = make_deb("com.example.signed", "1.0-1", "iphoneos-arm64");
    let published = send_read(&app, upload_request("/api/v1/repos/main/packages", &deb)).await;
    assert_eq!(published.status, 201, "{}", published.text());

    // 1. Signed index files are served.
    let release = get(&app, "/main/dists/stable/Release").await;
    assert_eq!(release.status, 200);
    assert_eq!(release.content_type(), "text/plain; charset=utf-8");
    let release_text = release.text();
    assert!(release_text.contains("SHA256:"));
    assert!(release_text.contains("main/binary-iphoneos-arm64/Packages"));

    let inrelease = get(&app, "/main/dists/stable/InRelease").await;
    assert_eq!(inrelease.status, 200);
    assert_eq!(inrelease.content_type(), "text/plain; charset=utf-8");
    let inrelease_text = inrelease.text();
    assert!(inrelease_text.starts_with("-----BEGIN PGP SIGNED MESSAGE-----"));
    assert!(inrelease_text.contains("-----BEGIN PGP SIGNATURE-----"));
    assert!(!inrelease_text.contains("Package: com.example.signed"));
    assert!(inrelease_text.contains("SHA256:"));

    let release_gpg = get(&app, "/main/dists/stable/Release.gpg").await;
    assert_eq!(release_gpg.status, 200);
    assert_eq!(release_gpg.content_type(), "application/pgp-signature");
    assert!(release_gpg
        .text()
        .starts_with("-----BEGIN PGP SIGNATURE-----"));

    // 1b. The same signed files are served at the host root (no /main/).
    let root_inrelease = get(&app, "/dists/stable/InRelease").await;
    assert_eq!(root_inrelease.status, 200);
    assert_eq!(root_inrelease.body, inrelease.body);
    let root_gpg = get(&app, "/dists/stable/Release.gpg").await;
    assert_eq!(root_gpg.status, 200);
    assert_eq!(root_gpg.body, release_gpg.body);

    // 2. The archive keyring is generated and served (root and named path).
    let keyring = get(&app, "/sydia-archive-keyring.gpg").await;
    assert_eq!(keyring.status, 200);
    assert_eq!(keyring.content_type(), "application/pgp-keys");
    let named_keyring = get(&app, "/main/sydia-archive-keyring.gpg").await;
    assert_eq!(named_keyring.status, 200);
    assert_eq!(named_keyring.body, keyring.body);
    assert!(!keyring.body.is_empty());
    assert!(
        keyring.headers.get("x-content-type-options").unwrap() == "nosniff",
        "security headers still apply to the keyring"
    );

    // 3. Verify with gpg using a clean home that only knows the fetched key.
    let keyring_file = work.path().join("sydia-archive-keyring.gpg");
    fs::write(&keyring_file, &keyring.body).unwrap();
    let import = run_gpg(&verify_home, &["--import", keyring_file.to_str().unwrap()]);
    assert!(
        import.status.success(),
        "keyring import failed: {}",
        String::from_utf8_lossy(&import.stderr)
    );
    let list = run_gpg(&verify_home, &["--with-colons", "--list-keys"]);
    let listed = String::from_utf8_lossy(&list.stdout);
    assert!(
        listed.contains(&fingerprint),
        "exported keyring must contain the signing key"
    );

    let inrelease_file = work.path().join("InRelease");
    let release_file = work.path().join("Release");
    let release_gpg_file = work.path().join("Release.gpg");
    fs::write(&inrelease_file, &inrelease.body).unwrap();
    fs::write(&release_file, release_text.as_bytes()).unwrap();
    fs::write(&release_gpg_file, &release_gpg.body).unwrap();

    let verify_inrelease = run_gpg(
        &verify_home,
        &["--verify", inrelease_file.to_str().unwrap()],
    );
    assert!(
        verify_inrelease.status.success(),
        "InRelease signature did not verify: {}",
        String::from_utf8_lossy(&verify_inrelease.stderr)
    );
    let verify_detached = run_gpg(
        &verify_home,
        &[
            "--verify",
            release_gpg_file.to_str().unwrap(),
            release_file.to_str().unwrap(),
        ],
    );
    assert!(
        verify_detached.status.success(),
        "Release.gpg did not verify: {}",
        String::from_utf8_lossy(&verify_detached.stderr)
    );

    // 4. The signatures actually cover the content: a tampered Release fails.
    let tampered_file = work.path().join("Release.tampered");
    fs::write(&tampered_file, format!("{release_text}\nX-Tampered: yes\n")).unwrap();
    let tampered = run_gpg(
        &verify_home,
        &[
            "--verify",
            release_gpg_file.to_str().unwrap(),
            tampered_file.to_str().unwrap(),
        ],
    );
    assert!(
        !tampered.status.success(),
        "a modified Release must not verify"
    );

    // 5. The website reflects signed mode and links the keyring.
    let page = get_html(&app, "/").await;
    assert_eq!(page.status, 200);
    let html = page.text();
    assert!(html.contains("signed repository"));
    assert!(html.contains("GPG-signed"));
    assert!(html.contains(
        "curl -fsSL https://repo.example.test/sydia-archive-keyring.gpg -o /etc/apt/keyrings/sydia.gpg"
    ));
    assert!(html.contains(
        "deb [signed-by=/etc/apt/keyrings/sydia.gpg] https://repo.example.test/ stable main"
    ));
    assert!(!html.contains("[trusted=yes]"));
    assert!(html.contains(r#"href="/sydia-archive-keyring.gpg""#));
    assert!(!html.contains("https://repo.example.test/main"));

    // 6. Deleting the last package keeps the repository signed (empty index
    //    is regenerated and signed, keyring stays available).
    let deleted = send_read(
        &app,
        bearer(
            "DELETE",
            "/api/v1/repos/main/packages/com.example.signed/1.0-1/iphoneos-arm64",
        )
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(deleted.status, 200);
    let inrelease_after = get(&app, "/dists/stable/InRelease").await;
    assert_eq!(inrelease_after.status, 200);
    assert!(inrelease_after
        .text()
        .starts_with("-----BEGIN PGP SIGNED MESSAGE-----"));
    let keyring_after = get(&app, "/sydia-archive-keyring.gpg").await;
    assert_eq!(keyring_after.status, 200);

    // 7. Rebuilding through the API keeps everything signed too.
    let rebuilt = send_read(
        &app,
        bearer("POST", "/api/v1/repos/main/rebuild")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(rebuilt.status, 200);
    let indexes = rebuilt.json()["indexes"]
        .as_array()
        .expect("indexes array")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect::<Vec<_>>();
    assert!(indexes.iter().any(|p| p.ends_with("InRelease")));
    assert!(indexes.iter().any(|p| p.ends_with("Release.gpg")));
    assert!(indexes.iter().any(|p| p == "sydia-archive-keyring.gpg"));

    // Stop the gpg-agent spawned for the temporary homes.
    let _ = run_gpg(&signing_home, &["--kill", "gpg-agent"]);
    let _ = run_gpg(&verify_home, &["--kill", "gpg-agent"]);
}
