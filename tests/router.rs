//! Router-level integration tests using `tower::ServiceExt::oneshot` against a
//! temporary data directory. No process environment variables are touched:
//! tokens are injected through `AppState::new(config, token)`.

mod common;

use axum::body::Body;
use axum::Router;
use common::*;
use flate2::read::GzDecoder;
use serde_json::Value;
use std::fs;
use std::io::Read;
use sydia_server::config::{Config, SigningConfig};
use sydia_server::hashes::sha256_hex;
use sydia_server::state::AppState;
use xz2::read::XzDecoder;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

async fn publish(app: &Router, deb: &[u8]) -> Res {
    read(send(app, upload_request("/api/v1/repos/main/packages", deb)).await).await
}

async fn publish_ok(app: &Router, deb: &[u8]) -> Value {
    let res = publish(app, deb).await;
    assert_hardened(&res);
    assert_eq!(res.status, 201, "upload failed: {}", res.text());
    res.json()["package"].clone()
}

async fn get(app: &Router, uri: &str) -> Res {
    read(send(app, req("GET", uri).body(Body::empty()).unwrap()).await).await
}

async fn api_get(app: &Router, uri: &str) -> Res {
    read(send(app, bearer("GET", uri).body(Body::empty()).unwrap()).await).await
}

fn gunzip(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    GzDecoder::new(data).read_to_end(&mut out).unwrap();
    out
}

fn unxz(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    XzDecoder::new(data).read_to_end(&mut out).unwrap();
    out
}

fn decode_text(data: &[u8]) -> String {
    String::from_utf8(data.to_vec()).unwrap()
}

// ---------------------------------------------------------------------------
// Public endpoints and hardening
// ---------------------------------------------------------------------------

#[tokio::test]
async fn healthz_returns_json_with_security_headers() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());
    let res = get(&app, "/healthz").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.content_type(), "application/json");
    assert_eq!(res.headers.get("cache-control").unwrap(), "no-store");
    assert_hardened(&res);
    let body = res.json();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["name"], "sydia-server");
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));

    // HEAD /healthz is handled by axum's automatic HEAD support.
    let head = send_read(&app, req("HEAD", "/healthz").body(Body::empty()).unwrap()).await;
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());
    assert_hardened(&head);
}

#[tokio::test]
async fn unknown_routes_return_json_404() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());
    for uri in [
        "/",
        "/nope",
        "/healthz/extra",
        "/main",
        "/favicon.ico",
        "/api",
        "/api/v1",
        "/api/v1/",
        "/api/v1/unknown",
        "/api/v1/repos/main/unknown",
        "/apiv1/repos",
        "/main/unknown/thing",
    ] {
        let res = api_get(&app, uri).await;
        assert_eq!(res.status, 404, "expected 404 for {uri}");
        assert_eq!(res.content_type(), "application/json", "{uri}");
        assert_eq!(res.error_code(), "not_found", "{uri}");
        assert!(!res.error_message().is_empty());
        assert_eq!(res.headers.get("cache-control").unwrap(), "no-store");
        assert_hardened(&res);
    }
}

#[tokio::test]
async fn method_not_allowed_returns_json_405() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());
    let cases = [
        ("POST", "/healthz", false),
        ("DELETE", "/healthz", false),
        ("POST", "/main/dists/stable/Release", false),
        (
            "PUT",
            "/main/pool/main/d/demo/demo_1.0_iphoneos-arm64.deb",
            false,
        ),
        ("POST", "/api/v1/repos", true),
        ("DELETE", "/api/v1/repos", true),
        ("DELETE", "/api/v1/repos/main", true),
        ("GET", "/api/v1/repos/main/rebuild", true),
        ("POST", "/api/v1/repos/main/packages", true),
        (
            "PUT",
            "/api/v1/repos/main/packages/demo/1.0/iphoneos-arm64",
            true,
        ),
    ];
    for (method, uri, with_auth) in cases {
        let request = if with_auth {
            bearer(method, uri)
        } else {
            req(method, uri)
        }
        .body(Body::empty())
        .unwrap();
        let res = read(send(&app, request).await).await;
        assert_eq!(res.status, 405, "{method} {uri}");
        assert_eq!(res.content_type(), "application/json", "{method} {uri}");
        assert_eq!(res.error_code(), "method_not_allowed", "{method} {uri}");
        assert_hardened(&res);
    }
}

#[tokio::test]
async fn api_requires_valid_bearer_token() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());
    let uri = "/api/v1/repos";

    // Missing Authorization header.
    let res = get(&app, uri).await;
    assert_eq!(res.status, 401);
    assert_eq!(res.content_type(), "application/json");
    assert_eq!(res.headers.get("www-authenticate").unwrap(), "Bearer");
    assert_eq!(res.json()["error"]["code"], "unauthorized");
    assert_eq!(
        res.json()["error"]["message"],
        "Missing or invalid credentials"
    );
    assert_hardened(&res);

    // Wrong credentials of various shapes.
    let wrong_headers = [
        "Bearer wrong-token".to_string(),
        format!("Bearer {}x", TEST_TOKEN),
        format!("Bearer {}", &TEST_TOKEN[..31]),
        "Bearer ".to_string(),
        "Bearer".to_string(),
        format!("Basic {TEST_TOKEN}"),
        format!("Token {TEST_TOKEN}"),
        format!("Bearer  {TEST_TOKEN}"),
        format!("Bearer {TEST_TOKEN} extra"),
        format!("Bearer {TEST_TOKEN}\t"),
    ];
    for value in wrong_headers {
        let request = req("GET", uri)
            .header("authorization", &value)
            .body(Body::empty())
            .unwrap();
        let res = read(send(&app, request).await).await;
        assert_eq!(res.status, 401, "header {value:?} must be rejected");
        assert_eq!(res.error_code(), "unauthorized");
        assert_hardened(&res);
    }

    // Non-ASCII header bytes are rejected as unauthorized, not as a crash.
    let request = req("GET", uri)
        .header(
            "authorization",
            axum::http::HeaderValue::from_bytes(&[b'B', b'e', b'a', b'r', b'e', b'r', b' ', 0xff])
                .unwrap(),
        )
        .body(Body::empty())
        .unwrap();
    let res = read(send(&app, request).await).await;
    assert_eq!(res.status, 401);
    assert_eq!(res.error_code(), "unauthorized");

    // Correct token succeeds.
    let res = api_get(&app, uri).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.json()["repos"][0]["name"], "main");
    assert_hardened(&res);

    // Scheme matching is case-insensitive.
    let request = req("GET", uri)
        .header("authorization", format!("bearer {TEST_TOKEN}"))
        .body(Body::empty())
        .unwrap();
    let res = read(send(&app, request).await).await;
    assert_eq!(res.status, 200);
}

#[tokio::test]
async fn token_compare_works_for_arbitrary_lengths() {
    // A long configured token accepts only the exact value.
    let dir = tempfile::tempdir().unwrap();
    let long_token = format!("{TEST_TOKEN}-{}", "x".repeat(300));
    let app = test_app_with(test_config(dir.path(), 1024 * 1024), &long_token);

    let try_token = |token: String| {
        let app = app.clone();
        async move {
            let request = req("GET", "/api/v1/repos")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            read(send(&app, request).await).await
        }
    };

    assert_eq!(try_token(long_token.clone()).await.status, 200);
    // Correct prefix, truncated, overlong and empty tokens all fail.
    assert_eq!(try_token(TEST_TOKEN.to_string()).await.status, 401);
    assert_eq!(
        try_token(long_token[..long_token.len() - 1].to_string())
            .await
            .status,
        401
    );
    assert_eq!(try_token(format!("{long_token}y")).await.status, 401);
    assert_eq!(try_token(String::new()).await.status, 401);
    assert_eq!(try_token("y".repeat(5000)).await.status, 401);
    assert_eq!(try_token("short".to_string()).await.status, 401);

    // A short (but valid) 32-char token only accepts itself.
    let dir = tempfile::tempdir().unwrap();
    let short_token = "0123456789abcdef0123456789abcdef";
    let app = test_app_with(test_config(dir.path(), 1024 * 1024), short_token);
    for (candidate, expected) in [
        (short_token.to_string(), 200),
        (TEST_TOKEN.to_string(), 401),
        (format!("{short_token}0"), 401),
        (short_token[..31].to_string(), 401),
    ] {
        let request = req("GET", "/api/v1/repos")
            .header("authorization", format!("Bearer {candidate}"))
            .body(Body::empty())
            .unwrap();
        let res = read(send(&app, request).await).await;
        assert_eq!(res.status, expected, "candidate {candidate:?}");
    }
}

#[tokio::test]
async fn invalid_percent_encoding_returns_json_400() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());
    for uri in [
        "/main/%FF",
        "/main/pool/%ZZ",
        "/api/v1/repos/%FF",
        "/api/v1/repos/main/packages/%FF/1.0/iphoneos-arm64",
    ] {
        let res = api_get(&app, uri).await;
        assert_eq!(res.status, 400, "unexpected status for {uri}");
        assert_eq!(res.error_code(), "invalid_path", "{uri}");
        assert_eq!(res.content_type(), "application/json", "{uri}");
        assert_hardened(&res);
    }
    // Public path: 400 invalid_path JSON, never a plain-text rejection.
    let res = get(&app, "/main/%FF").await;
    assert_eq!(res.status, 400);
    assert_eq!(res.error_code(), "invalid_path");
    assert_hardened(&res);
}

// ---------------------------------------------------------------------------
// Repository listing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_and_get_repo() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());

    let res = api_get(&app, "/api/v1/repos").await;
    assert_eq!(res.status, 200);
    assert_hardened(&res);
    let body = res.json();
    let repos = body["repos"].as_array().unwrap();
    assert_eq!(repos.len(), 1);
    assert_eq!(
        repos[0],
        serde_json::json!({
            "name": "main",
            "origin": "Sydia",
            "label": "Sydia",
            "description": "Packages published with Sydia",
            "components": ["main"],
            "suites": ["stable"],
            "architectures": ["iphoneos-arm64", "iphoneos-arm"],
            "packages": 0,
        })
    );

    publish_ok(&app, &make_deb("demo", "1.0", "iphoneos-arm64")).await;

    let res = api_get(&app, "/api/v1/repos/main").await;
    assert_eq!(res.status, 200);
    assert_hardened(&res);
    let repo = res.json()["repo"].clone();
    assert_eq!(repo["name"], "main");
    assert_eq!(repo["packages"], 1);
    assert_eq!(repo["suites"], serde_json::json!(["stable"]));
    assert_eq!(repo["components"], serde_json::json!(["main"]));
    assert_eq!(
        repo["architectures"],
        serde_json::json!(["iphoneos-arm64", "iphoneos-arm"])
    );

    for uri in [
        "/api/v1/repos/unknown",
        "/api/v1/repos/Unknown",
        "/api/v1/repos/main/packages/nope/1.0/iphoneos-arm64",
        "/api/v1/repos/unknown/packages",
        "/api/v1/repos/unknown/packages/nope/1.0/iphoneos-arm64",
    ] {
        let res = api_get(&app, uri).await;
        assert_eq!(res.status, 404, "{uri}");
        assert_eq!(res.error_code(), "not_found", "{uri}");
        assert_hardened(&res);
    }

    // Malformed package identifiers are reported as not found, never echoed.
    for uri in [
        "/api/v1/repos/main/packages/Demo/1.0/iphoneos-arm64",
        "/api/v1/repos/main/packages/demo/1.0%20beta/iphoneos-arm64",
        "/api/v1/repos/main/packages/demo/1.0/..%2f..%2fetc",
        "/api/v1/repos/main/packages/..%2f..%2fetc/1.0/iphoneos-arm64",
    ] {
        let res = api_get(&app, uri).await;
        assert_eq!(res.status, 404, "{uri}");
        assert_eq!(res.content_type(), "application/json", "{uri}");
        assert!(!res.text().contains("etc/passwd"));
        assert_hardened(&res);
    }
}

// ---------------------------------------------------------------------------
// Upload, index serving, download and delete
// ---------------------------------------------------------------------------

#[tokio::test]
async fn upload_flow_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());
    let deb = make_deb("demo", "1.0-1", "iphoneos-arm64");

    // Initial state: indexes do not exist until the first rebuild or publish.
    assert_eq!(get(&app, "/main/dists/stable/Release").await.status, 404);

    // PUT with a correct X-Sydia-SHA256 header.
    let res = read(
        send(
            &app,
            bearer("PUT", "/api/v1/repos/main/packages")
                .header("content-type", "application/vnd.debian.binary-package")
                .header("x-sydia-sha256", sha256_hex(&deb).to_uppercase())
                .body(Body::from(deb.clone()))
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 201, "upload failed: {}", res.text());
    assert_hardened(&res);
    let pkg = res.json()["package"].clone();
    assert_eq!(pkg["name"], "demo");
    assert_eq!(pkg["version"], "1.0-1");
    assert_eq!(pkg["architecture"], "iphoneos-arm64");
    assert_eq!(pkg["section"], "Tweaks");
    assert_eq!(pkg["description"], "Test package demo");
    assert_eq!(pkg["maintainer"], "Sydia Tests <tests@example.invalid>");
    assert_eq!(pkg["sha256"], sha256_hex(&deb));
    assert_eq!(pkg["size"], deb.len());
    assert_eq!(pkg["installed_size"], 42);
    assert_eq!(
        pkg["filename"],
        "pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb"
    );
    assert_eq!(pkg["depends"], "firmware (>= 1.0), mobilesubstrate");

    // On-disk layout.
    let repo_root = dir.path().join("main");
    assert!(repo_root
        .join("pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb")
        .is_file());
    assert!(repo_root
        .join(".sydia/metadata/demo__1.0-1__iphoneos-arm64.json")
        .is_file());
    assert_eq!(
        fs::read(repo_root.join("pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb")).unwrap(),
        deb
    );

    // GET packages list.
    let res = api_get(&app, "/api/v1/repos/main/packages").await;
    assert_eq!(res.status, 200);
    let body = res.json();
    assert_eq!(body["repo"], "main");
    assert_eq!(body["packages"].as_array().unwrap().len(), 1);
    assert_eq!(body["packages"][0], pkg);
    assert_hardened(&res);

    // GET package detail (version with an epoch and URL-special characters).
    let res = api_get(
        &app,
        "/api/v1/repos/main/packages/demo/1.0-1/iphoneos-arm64",
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.json()["package"], pkg);
    assert_hardened(&res);

    // Plain Packages index.
    let packages_uri = "/main/dists/stable/main/binary-iphoneos-arm64/Packages";
    let res = get(&app, packages_uri).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.content_type(), "text/plain; charset=utf-8");
    assert_eq!(res.headers.get("cache-control").unwrap(), "no-cache");
    assert_eq!(
        res.headers
            .get("content-length")
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<usize>()
            .unwrap(),
        res.body.len()
    );
    assert_hardened(&res);
    let packages = decode_text(&res.body);
    assert!(packages.starts_with("Package: demo\nVersion: 1.0-1\nArchitecture: iphoneos-arm64\n"));
    assert!(packages.contains(
        "Description: Test package demo\n A longer description for demo.\n .\n Second paragraph.\n"
    ));
    assert!(packages.contains("Filename: pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb\n"));
    assert!(packages.contains(&format!("Size: {}\n", deb.len())));
    assert!(packages.contains(&format!("MD5sum: {}\n", pkg_md5(&deb))));
    assert!(packages.contains(&format!("SHA1: {}\n", pkg_sha1(&deb))));
    assert!(packages.contains(&format!("SHA256: {}\n", sha256_hex(&deb))));
    assert!(packages.contains(&format!("SHA512: {}\n", pkg_sha512(&deb))));
    // Exactly one stanza, ending with a single newline.
    assert_eq!(packages.matches("Package: demo\n").count(), 1);
    assert!(packages.ends_with('\n') && !packages.ends_with("\n\n"));

    // Packages.gz and Packages.xz round-trip to the same bytes.
    let gz_res = get(
        &app,
        "/main/dists/stable/main/binary-iphoneos-arm64/Packages.gz",
    )
    .await;
    assert_eq!(gz_res.status, 200);
    assert_eq!(gz_res.content_type(), "application/gzip");
    assert_eq!(gunzip(&gz_res.body), packages.as_bytes());
    assert_hardened(&gz_res);

    let xz_res = get(
        &app,
        "/main/dists/stable/main/binary-iphoneos-arm64/Packages.xz",
    )
    .await;
    assert_eq!(xz_res.status, 200);
    assert_eq!(xz_res.content_type(), "application/x-xz");
    assert_eq!(unxz(&xz_res.body), packages.as_bytes());
    assert_hardened(&xz_res);

    // by-hash copy of Packages and Packages.gz.
    let by_hash_uri = format!(
        "/main/dists/stable/main/binary-iphoneos-arm64/by-hash/SHA256/{}",
        sha256_hex(packages.as_bytes())
    );
    let res = get(&app, &by_hash_uri).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.body, packages.as_bytes());
    assert_hardened(&res);
    let by_hash_gz = format!(
        "/main/dists/stable/main/binary-iphoneos-arm64/by-hash/SHA256/{}",
        sha256_hex(&gz_res.body)
    );
    assert_eq!(get(&app, &by_hash_gz).await.body, gz_res.body);
    // Unknown by-hash digest -> 404 JSON.
    let missing = format!(
        "/main/dists/stable/main/binary-iphoneos-arm64/by-hash/SHA256/{}",
        "0".repeat(64)
    );
    let res = get(&app, &missing).await;
    assert_eq!(res.status, 404);
    assert_eq!(res.error_code(), "not_found");
    assert_hardened(&res);

    // Release lists every generated file with correct hashes and sizes.
    let release = get(&app, "/main/dists/stable/Release").await;
    assert_eq!(release.status, 200);
    assert_eq!(release.content_type(), "text/plain; charset=utf-8");
    assert_hardened(&release);
    let release_text = release.text();
    assert!(release_text.contains("Suite: stable\n"));
    assert!(release_text.contains("Architectures: iphoneos-arm64 iphoneos-arm\n"));
    assert!(release_text.contains("Components: main\n"));
    assert!(release_text.contains(&format!(
        " {} {} main/binary-iphoneos-arm64/Packages\n",
        sha256_hex(packages.as_bytes()),
        packages.len()
    )));
    assert!(release_text.contains(&format!(
        " {} {} main/binary-iphoneos-arm64/Packages.gz\n",
        sha256_hex(&gz_res.body),
        gz_res.body.len()
    )));
    assert!(release_text.contains(&format!(
        " {} {} main/binary-iphoneos-arm64/Packages.xz\n",
        sha256_hex(&xz_res.body),
        xz_res.body.len()
    )));
    assert!(!release_text.contains("by-hash"));

    // Other architecture has an empty Packages file.
    let arm_packages = get(&app, "/main/dists/stable/main/binary-iphoneos-arm/Packages").await;
    assert_eq!(arm_packages.status, 200);
    assert!(arm_packages.body.is_empty());
    assert_hardened(&arm_packages);

    // Unsigned mode: no InRelease / Release.gpg are ever served.
    for uri in [
        "/main/dists/stable/InRelease",
        "/main/dists/stable/Release.gpg",
    ] {
        let res = get(&app, uri).await;
        assert_eq!(res.status, 404, "{uri}");
        assert_eq!(res.error_code(), "not_found");
        assert_hardened(&res);
    }
    assert!(!repo_root.join("dists/stable/InRelease").exists());
    assert!(!repo_root.join("dists/stable/Release.gpg").exists());

    // Download the .deb back; bytes must be identical.
    let deb_uri = "/main/pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb";
    let res = get(&app, deb_uri).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.content_type(), "application/vnd.debian.binary-package");
    assert_eq!(res.headers.get("cache-control").unwrap(), "no-cache");
    assert_eq!(res.body, deb);
    assert_hardened(&res);

    // HEAD requests: same headers, empty body.
    let head = send_read(&app, req("HEAD", deb_uri).body(Body::empty()).unwrap()).await;
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());
    assert_eq!(
        head.headers
            .get("content-length")
            .unwrap()
            .to_str()
            .unwrap(),
        deb.len().to_string()
    );
    assert_eq!(head.content_type(), "application/vnd.debian.binary-package");
    assert_hardened(&head);

    let head = send_read(
        &app,
        req("HEAD", "/main/dists/stable/Release")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());
    assert_eq!(
        head.headers
            .get("content-length")
            .unwrap()
            .to_str()
            .unwrap(),
        release.body.len().to_string()
    );
    assert_hardened(&head);

    // Directory-ish and hidden paths never resolve.
    for uri in [
        "/main/dists/stable",
        "/main/dists/stable/main",
        "/main/dists/stable/main/binary-iphoneos-arm64",
        "/main/dists/stable/main/binary-iphoneos-arm64/by-hash",
        "/main/dists/stable/InRelease",
    ] {
        let res = get(&app, uri).await;
        assert!(res.status == 400 || res.status == 404, "{uri}");
        assert_hardened(&res);
    }
}

#[tokio::test]
async fn upload_accepts_octet_stream_and_xz_control() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());
    let control = control_file("xzpkg", "2:1.0~beta1-3", "iphoneos-arm");
    let deb = build_deb_with(&control, "xz", "xz", "control");

    let res = read(
        send(
            &app,
            bearer("PUT", "/api/v1/repos/main/packages")
                .header("content-type", "application/octet-stream; charset=binary")
                .body(Body::from(deb.clone()))
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 201, "upload failed: {}", res.text());
    let pkg = res.json()["package"].clone();
    assert_eq!(pkg["name"], "xzpkg");
    assert_eq!(pkg["version"], "2:1.0~beta1-3");
    assert_eq!(pkg["architecture"], "iphoneos-arm");
    assert_eq!(
        pkg["filename"],
        "pool/main/x/xzpkg/xzpkg_2:1.0~beta1-3_iphoneos-arm.deb"
    );
    assert_eq!(
        pkg["section"], "Tweaks",
        "control fields should be parsed from the xz control archive"
    );

    // Versions containing ':' and '~' round-trip through the API and pool.
    let detail_uri = "/api/v1/repos/main/packages/xzpkg/2:1.0~beta1-3/iphoneos-arm";
    let res = api_get(&app, detail_uri).await;
    assert_eq!(res.status, 200, "detail failed: {}", res.text());
    assert_eq!(res.json()["package"]["name"], "xzpkg");

    let deb_uri = "/main/pool/main/x/xzpkg/xzpkg_2:1.0~beta1-3_iphoneos-arm.deb";
    let res = get(&app, deb_uri).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.body, deb);

    // URL-encoded variant of the same path also resolves.
    let encoded_uri = "/main/pool/main/x/xzpkg/xzpkg_2%3A1.0~beta1-3_iphoneos-arm.deb";
    let res = get(&app, encoded_uri).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.body, deb);

    let packages = get(&app, "/main/dists/stable/main/binary-iphoneos-arm/Packages").await;
    assert!(packages.text().contains("Version: 2:1.0~beta1-3\n"));
    assert_eq!(packages.text().matches("Package: ").count(), 1);
}

fn pkg_md5(data: &[u8]) -> String {
    use md5::Md5;
    use sha2::Digest;
    hex::encode(Md5::digest(data))
}
fn pkg_sha1(data: &[u8]) -> String {
    use sha1::Sha1;
    use sha2::Digest;
    hex::encode(Sha1::digest(data))
}
fn pkg_sha512(data: &[u8]) -> String {
    use sha2::{Digest, Sha512};
    hex::encode(Sha512::digest(data))
}

#[tokio::test]
async fn upload_rejects_invalid_requests_without_storing_anything() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());
    let uri = "/api/v1/repos/main/packages";
    let valid_deb = make_deb("demo", "1.0", "iphoneos-arm64");

    // Wrong Content-Type (or missing) -> 415.
    for content_type in [
        None,
        Some("text/plain"),
        Some("application/json"),
        Some("text/html"),
        Some("multipart/form-data"),
    ] {
        let mut builder = bearer("PUT", uri);
        if let Some(ct) = content_type {
            builder = builder.header("content-type", ct);
        }
        let res =
            read(send(&app, builder.body(Body::from(valid_deb.clone())).unwrap()).await).await;
        assert_eq!(res.status, 415, "content-type {content_type:?}");
        assert_eq!(res.error_code(), "unsupported_media_type");
        assert_hardened(&res);
    }

    // Checksum mismatch (wrong digest and malformed digest) -> 422.
    for bad_digest in [
        "0".repeat(64),
        "not-hex".to_string(),
        String::new(),
        format!("{}0", sha256_hex(&valid_deb)),
    ] {
        let res = read(
            send(
                &app,
                bearer("PUT", uri)
                    .header("content-type", "application/vnd.debian.binary-package")
                    .header("x-sydia-sha256", &bad_digest)
                    .body(Body::from(valid_deb.clone()))
                    .unwrap(),
            )
            .await,
        )
        .await;
        assert_eq!(res.status, 422, "digest {bad_digest:?}");
        assert_eq!(res.error_code(), "checksum_mismatch");
        assert_eq!(
            res.error_message(),
            "Uploaded archive does not match X-Sydia-SHA256"
        );
        assert_hardened(&res);
    }

    // Garbage body -> 400 invalid_package with a static message.
    let garbage = b"this is definitely not a deb archive <script>alert(1)</script>".to_vec();
    let res = read(
        send(
            &app,
            bearer("PUT", uri)
                .header("content-type", "application/octet-stream")
                .body(Body::from(garbage))
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 400);
    assert_eq!(res.error_code(), "invalid_package");
    assert_eq!(res.error_message(), "Archive is malformed or truncated");
    assert!(!res.text().contains("script"));
    assert_hardened(&res);

    // Invalid package name in a deb that is otherwise well-formed: the raw
    // name must not be reflected in the error.
    let bad_control = control_file("EVIL<b>name</b>", "1.0", "iphoneos-arm64");
    let bad_named_deb = build_deb_with(&bad_control, "gz", "gz", "control");
    let res = read(
        send(
            &app,
            bearer("PUT", uri)
                .header("content-type", "application/vnd.debian.binary-package")
                .body(Body::from(bad_named_deb))
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 400);
    assert_eq!(res.error_code(), "invalid_package");
    assert_eq!(res.error_message(), "Invalid package name");
    assert!(!res.text().contains("EVIL"));
    assert_hardened(&res);

    // Unsupported control compression (zstd control archive) -> clean 400.
    let zst_control_deb = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar.zst", vec![0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0]),
        ("data.tar.gz", gzip(&build_tar(&[("./usr/bin/x", b"x")]))),
    ]);
    let res = read(
        send(
            &app,
            bearer("PUT", uri)
                .header("content-type", "application/vnd.debian.binary-package")
                .body(Body::from(zst_control_deb))
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 400);
    assert_eq!(res.error_code(), "invalid_package");

    // Unsupported architecture -> 422 unsupported_architecture.
    let foreign_deb = make_deb("demo", "1.0", "iphoneos-tvos");
    let res = read(
        send(
            &app,
            bearer("PUT", uri)
                .header("content-type", "application/vnd.debian.binary-package")
                .body(Body::from(foreign_deb))
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 422);
    assert_eq!(res.error_code(), "unsupported_architecture");
    assert_hardened(&res);

    // Upload to an unknown repository -> 404.
    let res = read(
        send(
            &app,
            upload_request("/api/v1/repos/unknown/packages", &valid_deb),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 404);
    assert_eq!(res.error_code(), "not_found");

    // Nothing was stored and no indexes were published.
    let list = api_get(&app, "/api/v1/repos/main/packages").await;
    assert_eq!(list.json()["packages"].as_array().unwrap().len(), 0);
    assert_eq!(get(&app, "/main/dists/stable/Release").await.status, 404);
    assert!(!dir.path().join("main/pool/main").exists());
    assert_eq!(
        fs::read_dir(dir.path().join("main/.sydia/metadata"))
            .unwrap()
            .count(),
        0
    );

    // Architecture "all" is always accepted.
    let all_deb = make_deb("compat", "1.0", "all");
    let res = publish(&app, &all_deb).await;
    assert_eq!(res.status, 201, "arch all upload failed: {}", res.text());
    let all_packages = get(&app, "/main/dists/stable/main/binary-all/Packages").await;
    assert_eq!(all_packages.status, 200);
    assert!(all_packages.text().contains("Package: compat\n"));
    // ...and indexed only under binary-all.
    let arm64_packages = get(
        &app,
        "/main/dists/stable/main/binary-iphoneos-arm64/Packages",
    )
    .await;
    assert!(!arm64_packages.text().contains("compat"));
}

#[tokio::test]
async fn duplicate_upload_then_delete_flow() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());
    let deb = make_deb("demo", "1.0-1", "iphoneos-arm64");

    publish_ok(&app, &deb).await;

    // Exact duplicate -> 409.
    let res = publish(&app, &deb).await;
    assert_eq!(res.status, 409);
    assert_eq!(res.error_code(), "already_exists");
    assert_hardened(&res);

    // Same name and version on another architecture is a different package.
    let other_arch = make_deb("demo", "1.0-1", "iphoneos-arm");
    let res = publish(&app, &other_arch).await;
    assert_eq!(res.status, 201, "other arch upload failed: {}", res.text());

    // Same name and architecture with another version is also allowed.
    let newer = make_deb("demo", "1.0-2", "iphoneos-arm64");
    assert_eq!(publish(&app, &newer).await.status, 201);

    let packages = get(
        &app,
        "/main/dists/stable/main/binary-iphoneos-arm64/Packages",
    )
    .await;
    let text = packages.text();
    // Newer version sorts first (Debian ordering, descending).
    let newer_pos = text.find("Version: 1.0-2\n").unwrap();
    let older_pos = text.find("Version: 1.0-1\n").unwrap();
    assert!(newer_pos < older_pos);
    assert_eq!(text.matches("Package: demo\n").count(), 2);

    // DELETE the first package.
    let detail_uri = "/api/v1/repos/main/packages/demo/1.0-1/iphoneos-arm64";
    let res = read(
        send(
            &app,
            bearer("DELETE", detail_uri).body(Body::empty()).unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 200, "delete failed: {}", res.text());
    assert_hardened(&res);
    assert_eq!(
        res.json(),
        serde_json::json!({
            "deleted": {"name": "demo", "version": "1.0-1", "architecture": "iphoneos-arm64"}
        })
    );

    // Metadata, .deb and index entry are gone.
    assert!(!dir
        .path()
        .join("main/pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb")
        .exists());
    assert!(!dir
        .path()
        .join("main/.sydia/metadata/demo__1.0-1__iphoneos-arm64.json")
        .exists());
    let text = get(
        &app,
        "/main/dists/stable/main/binary-iphoneos-arm64/Packages",
    )
    .await
    .text();
    assert!(!text.contains("Version: 1.0-1\n"));
    assert_eq!(text.matches("Package: demo\n").count(), 1);
    assert!(text.contains("Version: 1.0-2\n"));

    // GET .deb -> 404, GET package -> 404, DELETE again -> 404.
    let res = get(&app, "/main/pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb").await;
    assert_eq!(res.status, 404);
    assert_eq!(res.error_code(), "not_found");
    assert_hardened(&res);

    let res = api_get(&app, detail_uri).await;
    assert_eq!(res.status, 404);
    assert_eq!(res.error_code(), "not_found");
    assert_hardened(&res);

    let res = read(
        send(
            &app,
            bearer("DELETE", detail_uri).body(Body::empty()).unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 404);
    assert_eq!(res.error_code(), "not_found");
    assert_hardened(&res);

    // The other architecture's package is untouched.
    let arm = get(&app, "/main/dists/stable/main/binary-iphoneos-arm/Packages").await;
    assert_eq!(arm.text().matches("Package: demo\n").count(), 1);
    assert_eq!(
        get(&app, "/main/pool/main/d/demo/demo_1.0-1_iphoneos-arm.deb")
            .await
            .status,
        200
    );

    // Deleting from an unknown repo is a JSON 404.
    let res = read(
        send(
            &app,
            bearer(
                "DELETE",
                "/api/v1/repos/unknown/packages/demo/1.0-2/iphoneos-arm64",
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 404);
    assert_eq!(res.error_code(), "not_found");
}

#[tokio::test]
async fn oversized_upload_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let limit = 2048u64;
    let app = test_app_with(test_config(dir.path(), limit), TEST_TOKEN);
    let uri = "/api/v1/repos/main/packages";

    // Build a structurally valid deb that is larger than the limit (the data
    // archive is never decompressed, so opaque bytes are fine).
    let control = control_file("big", "1.0", "iphoneos-arm64");
    let control_tar = gzip(&build_tar(&[("control", control.as_bytes())]));
    let big_deb = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar.gz", control_tar),
        ("data.tar.zst", vec![0xAB; 8192]),
    ]);
    assert!(big_deb.len() as u64 > limit);

    // Streamed body over the limit (no Content-Length header).
    let res = read(
        send(
            &app,
            bearer("PUT", uri)
                .header("content-type", "application/vnd.debian.binary-package")
                .body(Body::from(big_deb.clone()))
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 413);
    assert_eq!(res.error_code(), "payload_too_large");
    assert!(!res.text().contains("<!--"));
    assert_hardened(&res);

    // Declared Content-Length over the limit is rejected before reading.
    let res = read(
        send(
            &app,
            bearer("PUT", uri)
                .header("content-type", "application/vnd.debian.binary-package")
                .header("content-length", (limit + 1).to_string())
                .body(Body::from(big_deb.clone()))
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 413);
    assert_eq!(res.error_code(), "payload_too_large");

    // Nothing was stored.
    let list = api_get(&app, "/api/v1/repos/main/packages").await;
    assert_eq!(list.json()["packages"].as_array().unwrap().len(), 0);
    assert!(!dir.path().join("main/pool/main").exists());

    // A package within the limit still uploads fine.
    let small_deb = make_deb("small", "1.0", "iphoneos-arm64");
    assert!(small_deb.len() as u64 <= limit);
    assert_eq!(publish(&app, &small_deb).await.status, 201);
}

// ---------------------------------------------------------------------------
// Path safety
// ---------------------------------------------------------------------------

#[tokio::test]
async fn path_traversal_and_directory_requests_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());

    // Publish a package so that metadata, indexes and pool files all exist and
    // could be targeted.
    publish_ok(&app, &make_deb("demo", "1.0-1", "iphoneos-arm64")).await;

    // Place a canary file outside the repository but inside the temp dir.
    let canary = dir.path().join("canary-secret.txt");
    fs::write(&canary, b"CANARY_SECRET_CONTENT").unwrap();

    let hostile = [
        "/main/../../Cargo.toml",
        "/main/../../../../../etc/passwd",
        "/main/%2e%2e/%2e%2e/etc/passwd",
        "/main/%2e%2e/%2e%2e/canary-secret.txt",
        "/main/pool/../.sydia/metadata/demo__1.0-1__iphoneos-arm64.json",
        "/main/pool/../../canary-secret.txt",
        "/main/.sydia/metadata/demo__1.0-1__iphoneos-arm64.json",
        "/main/.sydia/tmp/",
        "/main/.sydia",
        "/main/%2esydia/metadata/demo__1.0-1__iphoneos-arm64.json",
        "/main/dists/stable/",
        "/main/pool/",
        "/main/",
        "/main/dists/stable//Release",
        "/main/pool/main/d/demo/..%2fdemo/demo_1.0-1_iphoneos-arm64.deb",
        "/main/pool/main/d/demo/%2e%2e%2fdemo%2fdemo_1.0-1_iphoneos-arm64.deb",
        "/main/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        "/main/pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb%00.txt",
        "/main/pool/main/d/demo/demo%5c..%5cdemo.deb",
        "/main/pool/main/d/demo/.hidden.deb",
        "/main/dists/stable/Release%00",
        "/main/dists/stable/./Release",
        "/main//dists/stable/Release",
        "//main/dists/stable/Release",
        "/main/pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb/extra",
        "/main/pool/main/d/demo",
        "/main/Cargo.toml",
        "/main/etc/passwd",
    ];
    for uri in hostile {
        let res = get(&app, uri).await;
        assert!(
            res.status == 400 || res.status == 404,
            "expected 400/404 for {uri}, got {}",
            res.status
        );
        assert_eq!(res.content_type(), "application/json", "{uri}");
        assert_eq!(
            res.error_code(),
            if res.status == 400 {
                "invalid_path"
            } else {
                "not_found"
            },
            "{uri}"
        );
        let text = res.text();
        assert!(
            !text.contains("CANARY_SECRET_CONTENT"),
            "{uri} leaked canary"
        );
        assert!(!text.contains("root:"), "{uri} leaked passwd");
        assert!(!text.contains("Package: demo"), "{uri} leaked metadata");
        assert!(!text.contains("[package]"), "{uri} leaked Cargo.toml");
        assert_hardened(&res);
    }

    // The legitimate files remain reachable.
    assert_eq!(
        get(&app, "/main/pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb")
            .await
            .status,
        200
    );
    assert_eq!(get(&app, "/main/dists/stable/Release").await.status, 200);

    // Symlinks inside the repository that point outside must not be served.
    #[cfg(unix)]
    {
        let link = dir.path().join("main/pool/main/d/demo/escape.deb");
        std::os::unix::fs::symlink(&canary, &link).unwrap();
        let res = get(&app, "/main/pool/main/d/demo/escape.deb").await;
        assert_eq!(res.status, 404);
        assert_eq!(res.error_code(), "not_found");
        assert!(!res.text().contains("CANARY_SECRET_CONTENT"));
        assert_hardened(&res);

        // Also a symlinked index file escaping to an outside directory.
        let releases_dir = dir.path().join("main/dists/stable");
        let outside = dir.path().join("outside-Release");
        fs::write(&outside, b"OUTSIDE_SECRET").unwrap();
        let index_link = releases_dir.join("InRelease");
        std::os::unix::fs::symlink(&outside, &index_link).unwrap();
        let res = get(&app, "/main/dists/stable/InRelease").await;
        assert_eq!(res.status, 404);
        assert!(!res.text().contains("OUTSIDE_SECRET"));
        assert_hardened(&res);
        fs::remove_file(&index_link).unwrap();
        fs::remove_file(&link).unwrap();
    }
}

#[tokio::test]
async fn hostile_input_never_reflected_in_public_responses() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());
    let encoded = "%3Cscript%3Ealert(1)%3C%2Fscript%3E";
    let uris = [
        format!("/{encoded}/{encoded}"),
        format!("/main/dists/{encoded}/Release"),
        format!("/main/pool/{encoded}/{encoded}/{encoded}/{encoded}.deb"),
        format!("/api/v1/repos/{encoded}"),
        format!("/api/v1/repos/main/packages/{encoded}/1.0/iphoneos-arm64"),
        format!("/main/pool/main/d/demo/{encoded}.deb"),
    ];
    for uri in &uris {
        let res = api_get(&app, uri).await;
        assert!(
            res.status == 400 || res.status == 404,
            "{uri} -> {}",
            res.status
        );
        let text = res.text();
        assert!(!text.contains("<script"), "{uri} reflected markup");
        assert!(!text.contains("alert(1)"), "{uri} reflected input");
        assert_eq!(res.content_type(), "application/json", "{uri}");
        assert_hardened(&res);
    }
    // The same holds for authenticated management errors.
    let request = bearer("PUT", &format!("/api/v1/repos/{encoded}/packages"))
        .header("content-type", "application/octet-stream")
        .body(Body::from(make_deb("demo", "1.0", "iphoneos-arm64")))
        .unwrap();
    let res = read(send(&app, request).await).await;
    assert_eq!(res.status, 404);
    assert!(!res.text().contains("alert(1)"));
    assert_hardened(&res);
}

// ---------------------------------------------------------------------------
// Listing: filtering and ordering
// ---------------------------------------------------------------------------

#[tokio::test]
async fn packages_list_filter_ordering_and_rebuild() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());

    for (name, version, arch) in [
        ("zeta", "1.0", "iphoneos-arm64"),
        ("alpha", "1.0", "iphoneos-arm64"),
        ("alpha", "1.0-10", "iphoneos-arm64"),
        ("alpha", "1.0-2", "iphoneos-arm64"),
        ("alpha", "1:0.1", "iphoneos-arm64"),
        ("alpha", "1.0~rc1", "iphoneos-arm64"),
        ("alpha", "9.0", "iphoneos-arm"),
        ("beta", "2.0", "iphoneos-arm64"),
    ] {
        publish_ok(&app, &make_deb(name, version, arch)).await;
    }

    let res = api_get(&app, "/api/v1/repos/main/packages").await;
    assert_eq!(res.status, 200);
    let body = res.json();
    assert_eq!(body["repo"], "main");
    let packages = body["packages"].as_array().unwrap();
    let ids: Vec<(String, String, String)> = packages
        .iter()
        .map(|p| {
            (
                p["name"].as_str().unwrap().to_string(),
                p["version"].as_str().unwrap().to_string(),
                p["architecture"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let expected: Vec<(String, String, String)> = [
        ("alpha", "1:0.1", "iphoneos-arm64"),
        ("alpha", "9.0", "iphoneos-arm"),
        ("alpha", "1.0-10", "iphoneos-arm64"),
        ("alpha", "1.0-2", "iphoneos-arm64"),
        ("alpha", "1.0", "iphoneos-arm64"),
        ("alpha", "1.0~rc1", "iphoneos-arm64"),
        ("beta", "2.0", "iphoneos-arm64"),
        ("zeta", "1.0", "iphoneos-arm64"),
    ]
    .iter()
    .map(|(n, v, a)| (n.to_string(), v.to_string(), a.to_string()))
    .collect();
    assert_eq!(ids, expected);

    // Case-insensitive substring filter on name.
    let res = api_get(&app, "/api/v1/repos/main/packages?q=ALPHA").await;
    assert_eq!(res.status, 200);
    let filtered = res.json()["packages"].as_array().unwrap().clone();
    assert_eq!(filtered.len(), 6);
    assert!(filtered.iter().all(|p| p["name"] == "alpha"));

    // Filter on description text ("Test package beta").
    let res = api_get(&app, "/api/v1/repos/main/packages?q=package%20BETA").await;
    let filtered = res.json()["packages"].as_array().unwrap().clone();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0]["name"], "beta");

    // No match -> empty list, still 200.
    let res = api_get(&app, "/api/v1/repos/main/packages?q=zzz-nothing").await;
    assert_eq!(res.status, 200);
    assert!(res.json()["packages"].as_array().unwrap().is_empty());

    // Unknown query parameters and malformed encodings never cause a
    // non-JSON extractor rejection.
    for query in ["", "?q=", "?other=1", "?q=%ZZ&x=%", "?q=%3Cscript%3E"] {
        let res = api_get(&app, &format!("/api/v1/repos/main/packages{query}")).await;
        assert_eq!(res.status, 200, "query {query:?}");
        assert_eq!(res.content_type(), "application/json");
        assert_hardened(&res);
    }
    let res = api_get(&app, "/api/v1/repos/main/packages?q=%3Cscript%3E").await;
    assert!(res.json()["packages"].as_array().unwrap().is_empty());

    // Package counts on the repo endpoints.
    let res = api_get(&app, "/api/v1/repos/main").await;
    assert_eq!(res.json()["repo"]["packages"], 8);

    // Rebuild reports every regenerated index file.
    let res = read(
        send(
            &app,
            bearer("POST", "/api/v1/repos/main/rebuild")
                .body(Body::empty())
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 200, "rebuild failed: {}", res.text());
    assert_hardened(&res);
    let body = res.json();
    assert_eq!(body["repo"], "main");
    assert_eq!(body["packages"], 8);
    let indexes: Vec<String> = body["indexes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    for expected in [
        "dists/stable/Release",
        "dists/stable/main/binary-iphoneos-arm64/Packages",
        "dists/stable/main/binary-iphoneos-arm64/Packages.gz",
        "dists/stable/main/binary-iphoneos-arm64/Packages.xz",
        "dists/stable/main/binary-iphoneos-arm/Packages",
    ] {
        assert!(
            indexes.contains(&expected.to_string()),
            "missing {expected} in {indexes:?}"
        );
    }
    assert!(indexes.iter().all(|p| p.starts_with("dists/")));
    assert!(indexes
        .iter()
        .all(|p| !p.contains("InRelease") && !p.contains("Release.gpg")));
    let mut sorted = indexes.clone();
    sorted.sort();
    assert_eq!(sorted, indexes);

    // Rebuild is idempotent for Packages bytes.
    let before = get(
        &app,
        "/main/dists/stable/main/binary-iphoneos-arm64/Packages",
    )
    .await
    .body;
    let res = read(
        send(
            &app,
            bearer("POST", "/api/v1/repos/main/rebuild")
                .body(Body::empty())
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 200);
    let after = get(
        &app,
        "/main/dists/stable/main/binary-iphoneos-arm64/Packages",
    )
    .await
    .body;
    assert_eq!(before, after);

    // Rebuild drops metadata whose .deb has gone missing.
    fs::remove_file(
        dir.path()
            .join("main/pool/main/z/zeta/zeta_1.0_iphoneos-arm64.deb"),
    )
    .unwrap();
    let res = read(
        send(
            &app,
            bearer("POST", "/api/v1/repos/main/rebuild")
                .body(Body::empty())
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.json()["packages"], 7);
    assert!(!dir
        .path()
        .join("main/.sydia/metadata/zeta__1.0__iphoneos-arm64.json")
        .exists());
    let packages = get(
        &app,
        "/main/dists/stable/main/binary-iphoneos-arm64/Packages",
    )
    .await;
    assert!(!packages.text().contains("Package: zeta\n"));
}

// ---------------------------------------------------------------------------
// Signing: fail closed, and never emit signatures when unsigned
// ---------------------------------------------------------------------------

#[tokio::test]
async fn signing_failure_aborts_publish_and_rebuild_without_partial_output() {
    // This key id cannot exist in any keyring, so gpg (if installed) fails to
    // sign with it, and if gpg is not installed at all signing is unavailable.
    // Either way the server must fail closed.
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path(), 16 * 1024 * 1024);
    cfg.signing = Some(SigningConfig {
        key_id: "SYDIA-NO-SUCH-KEY-7F3A9C".to_string(),
    });
    let app = test_app_with(cfg, TEST_TOKEN);
    let deb = make_deb("demo", "1.0-1", "iphoneos-arm64");

    // Rebuild fails and publishes nothing.
    let res = read(
        send(
            &app,
            bearer("POST", "/api/v1/repos/main/rebuild")
                .body(Body::empty())
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(
        res.status,
        500,
        "rebuild should fail closed: {}",
        res.text()
    );
    assert_eq!(res.error_code(), "signing_failed");
    assert_hardened(&res);
    assert_eq!(get(&app, "/main/dists/stable/Release").await.status, 404);
    assert!(!dir.path().join("main/dists/stable/Release").exists());
    assert!(!dir.path().join("main/dists/stable/InRelease").exists());
    assert!(!dir.path().join("main/dists/stable/Release.gpg").exists());

    // Publishing fails with signing_failed and leaves no trace on disk.
    let res = publish(&app, &deb).await;
    assert_eq!(
        res.status,
        500,
        "publish should fail closed: {}",
        res.text()
    );
    assert_eq!(res.error_code(), "signing_failed");
    assert!(!res.text().contains("gpg"));
    assert_hardened(&res);

    assert!(!dir.path().join("main/dists/stable/Release").exists());
    assert!(!dir.path().join("main/dists/stable/InRelease").exists());
    assert!(!dir.path().join("main/dists/stable/Release.gpg").exists());
    assert!(!dir
        .path()
        .join("main/pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb")
        .exists());
    assert_eq!(
        fs::read_dir(dir.path().join("main/.sydia/metadata"))
            .unwrap()
            .count(),
        0
    );
    // No staging directories or backups are left behind.
    assert_eq!(
        fs::read_dir(dir.path().join("main/.sydia/tmp"))
            .unwrap()
            .count(),
        0
    );
    let list = api_get(&app, "/api/v1/repos/main/packages").await;
    assert_eq!(list.json()["packages"].as_array().unwrap().len(), 0);

    // The unsigned server still works on its own data directory and never
    // produces InRelease / Release.gpg.
    let dir2 = tempfile::tempdir().unwrap();
    let app2 = test_app(dir2.path());
    let res = publish(&app2, &deb).await;
    assert_eq!(res.status, 201);
    assert!(dir2.path().join("main/dists/stable/Release").is_file());
    assert!(!dir2.path().join("main/dists/stable/InRelease").exists());
    assert!(!dir2.path().join("main/dists/stable/Release.gpg").exists());
}

// ---------------------------------------------------------------------------
// State construction
// ---------------------------------------------------------------------------

#[test]
fn app_state_rejects_invalid_config_and_short_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path(), 1024 * 1024);
    assert!(AppState::new(cfg.clone(), "too-short").is_err());
    assert!(AppState::new(cfg.clone(), &format!("{} ", TEST_TOKEN)).is_err());
    assert!(AppState::new(cfg.clone(), TEST_TOKEN).is_ok());

    // Bad repository name (bypassing TOML parsing by building the struct).
    let mut bad = cfg.clone();
    bad.repos[0].name = "Bad/Name".into();
    assert!(AppState::new(bad, TEST_TOKEN).is_err());

    // Bad suite, component, architecture.
    let mut bad: Config = cfg.clone();
    bad.repos[0].suites = vec!["../stable".into()];
    assert!(AppState::new(bad, TEST_TOKEN).is_err());
    let mut bad = cfg.clone();
    bad.repos[0].components = vec!["main/x".into()];
    assert!(AppState::new(bad, TEST_TOKEN).is_err());
    let mut bad = cfg.clone();
    bad.repos[0].architectures = vec!["iphoneos arm64".into()];
    assert!(AppState::new(bad, TEST_TOKEN).is_err());

    // Duplicate values.
    let mut bad = cfg.clone();
    bad.repos[0].architectures = vec!["iphoneos-arm64".into(), "iphoneos-arm64".into()];
    assert!(AppState::new(bad, TEST_TOKEN).is_err());
    let mut bad = cfg.clone();
    bad.repos.push(bad.repos[0].clone());
    assert!(AppState::new(bad, TEST_TOKEN).is_err());

    // Wrong listen address.
    let mut bad = cfg;
    bad.listen = "not-an-address".into();
    assert!(AppState::new(bad, TEST_TOKEN).is_err());
}

#[tokio::test]
async fn head_and_get_on_unknown_files_are_json_404() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());
    for uri in [
        "/main/dists/stable/Release",
        "/main/dists/stable/InRelease",
        "/main/dists/stable/main/binary-iphoneos-arm64/Packages",
        "/main/pool/main/d/demo/demo_1.0_iphoneos-arm64.deb",
    ] {
        let res = get(&app, uri).await;
        assert_eq!(res.status, 404, "{uri}");
        assert_eq!(res.content_type(), "application/json");
        assert_eq!(res.error_code(), "not_found");
        assert_hardened(&res);

        let res = send_read(&app, req("HEAD", uri).body(Body::empty()).unwrap()).await;
        assert_eq!(res.status, 404, "HEAD {uri}");
        assert_eq!(res.content_type(), "application/json");
        assert_hardened(&res);
    }
}
