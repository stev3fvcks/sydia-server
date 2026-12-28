//! Shared integration-test helpers: `.deb` fixture builders (ar + tar +
//! gzip/xz) and a small router harness around a temporary data directory.

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::Router;
use flate2::write::GzEncoder;
use flate2::Compression;
use http_body_util::BodyExt;
use serde_json::Value;
use std::io::Write;
use std::path::Path;
use sydia_server::config::{Config, RepoConfig, WebsiteConfig};
use sydia_server::server::build_router;
use sydia_server::state::AppState;
use tower::ServiceExt;
use xz2::write::XzEncoder;

/// A valid 32+ character token used by most tests.
pub const TEST_TOKEN: &str = "test-token-0123456789abcdef0123456789abcdef";

// ---------------------------------------------------------------------------
// ar / deb fixture builders
// ---------------------------------------------------------------------------

fn put_field(field: &mut [u8], value: &str) {
    field.fill(b' ');
    field[..value.len()].copy_from_slice(value.as_bytes());
}

/// Build a 60-byte `ar` member header.
pub fn ar_header(name: &str, size: usize) -> [u8; 60] {
    let mut header = [b' '; 60];
    let name_bytes = name.as_bytes();
    assert!(name_bytes.len() <= 16, "ar member name too long: {name}");
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    put_field(&mut header[16..28], "0"); // mtime
    put_field(&mut header[28..34], "0"); // uid
    put_field(&mut header[34..40], "0"); // gid
    put_field(&mut header[40..48], "100644"); // mode
    put_field(&mut header[48..58], &size.to_string());
    header[58] = b'`';
    header[59] = b'\n';
    header
}

/// Assemble an `ar` archive from raw members. Member names are written in
/// GNU style (`name/`) unless they already end with `/`.
pub fn build_ar(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in members {
        let header_name = if name.ends_with('/') {
            (*name).to_string()
        } else {
            format!("{name}/")
        };
        out.extend_from_slice(&ar_header(&header_name, data.len()));
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::new(6));
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

pub fn xz(data: &[u8]) -> Vec<u8> {
    let mut enc = XzEncoder::new(Vec::new(), 6);
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

/// Build a tar archive from `(path, contents)` regular-file entries.
pub fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_entry_type(tar::EntryType::Regular);
        builder.append_data(&mut header, *path, *data).unwrap();
    }
    builder.into_inner().unwrap()
}

/// Build a tar archive without path validation, so tests can forge hostile
/// entries such as `../evil` or absolute paths that `tar::Builder` refuses to
/// write. Headers are plain POSIX ustar, regular files only.
pub fn build_tar_unchecked(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (path, data) in entries {
        let mut header = [0u8; 512];
        let name = path.as_bytes();
        assert!(name.len() <= 100, "tar name too long: {path}");
        header[..name.len()].copy_from_slice(name);
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        "); // checksum placeholder
        header[156] = b'0'; // regular file
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|b| u32::from(*b)).sum();
        let checksum_field = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(checksum_field.as_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.extend(std::iter::repeat(0u8).take(pad));
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

/// Standard control file text for a test package.
pub fn control_file(name: &str, version: &str, arch: &str) -> String {
    format!(
        "Package: {name}\n\
         Version: {version}\n\
         Architecture: {arch}\n\
         Maintainer: Sydia Tests <tests@example.invalid>\n\
         Section: Tweaks\n\
         Installed-Size: 42\n\
         Depends: firmware (>= 1.0), mobilesubstrate\n\
         Description: Test package {name}\n\
         \x20A longer description for {name}.\n\
         \x20.\n\
         \x20Second paragraph.\n"
    )
}

/// Build a `.deb` from explicit control text with the given control archive
/// format (`gz`, `xz`, `plain`) and data archive format (`gz`, `xz`, `plain`,
/// `bz2`, `zst` - the last three carry payload bytes that are never
/// decompressed by the server).
pub fn build_deb_with(
    control: &str,
    control_format: &str,
    data_format: &str,
    control_path: &str,
) -> Vec<u8> {
    let control_tar = build_tar(&[
        (control_path, control.as_bytes()),
        (
            "./md5sums",
            b"00000000000000000000000000000000  usr/bin/hello\n",
        ),
    ]);
    let control_member: (&str, Vec<u8>) = match control_format {
        "gz" => ("control.tar.gz", gzip(&control_tar)),
        "xz" => ("control.tar.xz", xz(&control_tar)),
        "plain" => ("control.tar", control_tar),
        other => panic!("unsupported control format in fixture: {other}"),
    };

    let data_tar = build_tar(&[("./usr/bin/hello", b"#!/bin/sh\necho hello\n")]);
    let data_member: (&str, Vec<u8>) = match data_format {
        "gz" => ("data.tar.gz", gzip(&data_tar)),
        "xz" => ("data.tar.xz", xz(&data_tar)),
        "plain" => ("data.tar", data_tar),
        "bz2" => ("data.tar.bz2", b"BZh91AY&SY-not-really-bzip2".to_vec()),
        "zst" => ("data.tar.zst", vec![0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0]),
        other => panic!("unsupported data format in fixture: {other}"),
    };

    build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        control_member,
        data_member,
    ])
}

/// Valid `.deb` with the given identity and a gzip-compressed control archive.
pub fn make_deb(name: &str, version: &str, arch: &str) -> Vec<u8> {
    build_deb_with(&control_file(name, version, arch), "gz", "gz", "control")
}

/// Like [`make_deb`] but appends extra control fields (each `(name, value)`).
pub fn make_deb_extra(name: &str, version: &str, arch: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut control = control_file(name, version, arch);
    for (key, value) in extra {
        control.push_str(&format!("{key}: {value}\n"));
    }
    build_deb_with(&control, "gz", "gz", "control")
}

// ---------------------------------------------------------------------------
// App harness
// ---------------------------------------------------------------------------

pub fn test_config(dir: &Path, max_upload_bytes: u64) -> Config {
    Config {
        listen: "127.0.0.1:8787".into(),
        data_dir: dir.to_path_buf(),
        max_upload_bytes,
        admin_token_file: None,
        repos: vec![RepoConfig {
            name: "main".into(),
            origin: "Sydia".into(),
            label: "Sydia".into(),
            description: "Packages published with Sydia".into(),
            suites: vec!["stable".into()],
            components: vec!["main".into()],
            architectures: vec!["iphoneos-arm64".into(), "iphoneos-arm".into()],
        }],
        signing: None,
        website: WebsiteConfig::default(),
        root_repo: None,
        commerce: Default::default(),
        plugins: Vec::new(),
    }
}

pub fn test_app_with(config: Config, token: &str) -> Router {
    let state = AppState::new(config, token).expect("test state");
    build_router(state)
}

pub fn test_app(dir: &Path) -> Router {
    test_app_with(test_config(dir, 16 * 1024 * 1024), TEST_TOKEN)
}

// ---------------------------------------------------------------------------
// Request / response helpers
// ---------------------------------------------------------------------------

pub async fn send(app: &Router, request: Request<Body>) -> axum::response::Response {
    app.clone().oneshot(request).await.expect("router response")
}

pub struct Res {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Res {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "response body is not JSON ({e}): {:?}",
                String::from_utf8_lossy(&self.body)
            )
        })
    }
    pub fn text(&self) -> String {
        String::from_utf8(self.body.clone()).expect("utf-8 body")
    }
    pub fn content_type(&self) -> String {
        self.headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    }
    /// Error code from the JSON error envelope.
    pub fn error_code(&self) -> String {
        self.json()["error"]["code"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }
    pub fn error_message(&self) -> String {
        self.json()["error"]["message"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }
}

pub async fn read(res: axum::response::Response) -> Res {
    let status = res.status();
    let (parts, body) = res.into_parts();
    let bytes = body.collect().await.expect("collect body").to_bytes();
    Res {
        status,
        headers: parts.headers,
        body: bytes.to_vec(),
    }
}

pub async fn send_read(app: &Router, request: Request<Body>) -> Res {
    read(send(app, request).await).await
}

pub fn req(method: &str, uri: &str) -> axum::http::request::Builder {
    Request::builder().method(method).uri(uri)
}

pub fn bearer(method: &str, uri: &str) -> axum::http::request::Builder {
    req(method, uri).header("authorization", format!("Bearer {TEST_TOKEN}"))
}

pub fn upload_request(uri: &str, deb: &[u8]) -> Request<Body> {
    bearer("PUT", uri)
        .header("content-type", "application/vnd.debian.binary-package")
        .body(Body::from(deb.to_vec()))
        .unwrap()
}

/// Verify that a response carries all security headers and is not HTML.
pub fn assert_hardened(res: &Res) {
    let header = |name: &str| {
        res.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_else(|| panic!("missing security header {name}"))
            .to_string()
    };
    assert_eq!(header("x-content-type-options"), "nosniff");
    assert_eq!(header("x-frame-options"), "DENY");
    assert_eq!(
        header("content-security-policy"),
        "default-src 'none'; frame-ancestors 'none'"
    );
    assert_eq!(header("referrer-policy"), "no-referrer");
    assert_eq!(header("cross-origin-resource-policy"), "cross-origin");
    let cache = header("cache-control");
    assert!(
        cache == "no-store" || cache == "no-cache",
        "unexpected cache-control: {cache}"
    );
    let content_type = res.content_type().to_ascii_lowercase();
    assert!(
        !content_type.contains("html"),
        "HTML content-type must never be returned: {content_type}"
    );
    let body = String::from_utf8_lossy(&res.body).to_ascii_lowercase();
    assert!(!body.contains("<html"), "HTML body must never be returned");
    assert!(
        !body.contains("<!doctype"),
        "HTML body must never be returned"
    );
    assert!(
        !body.contains("<script"),
        "script markup must never be returned"
    );
}
