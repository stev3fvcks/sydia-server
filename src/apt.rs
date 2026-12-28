//! Public, read-only endpoints: `/healthz` and the APT repository content
//! (`/{repo}/dists/...` and `/{repo}/pool/...`).
//!
//! Only files are served. Every path segment is validated before any
//! filesystem access, and the resolved file is canonicalized and required to
//! stay inside the canonical repository root.

use crate::config::{self, RepoConfig};
use crate::error::ApiError;
use crate::security::{are_valid_path_segments, is_sha256_hex};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Json;
use serde_json::{json, Value};
use tokio_util::io::ReaderStream;

const TEXT_PLAIN: &str = "text/plain; charset=utf-8";
const DEB_TYPE: &str = "application/vnd.debian.binary-package";
const GZIP_TYPE: &str = "application/gzip";
const XZ_TYPE: &str = "application/x-xz";
const PGP_SIGNATURE_TYPE: &str = "application/pgp-signature";
const PGP_KEYS_TYPE: &str = "application/pgp-keys";
const OCTET_STREAM: &str = "application/octet-stream";

/// `GET /healthz`
pub async fn healthz() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "name": "sydia-server",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

/// Map validated, decoded path segments (after `/{repo}/`) to a repo-relative
/// file path and its content type. Returns `None` for anything that is not a
/// known APT file, including directory-shaped paths.
fn resolve_apt_path(cfg: &RepoConfig, segments: &[&str]) -> Option<(String, &'static str)> {
    let suite_ok = |suite: &str| cfg.suites.iter().any(|s| s == suite);
    let comp_ok = |comp: &str| cfg.components.iter().any(|c| c == comp);

    match segments {
        // Public archive keyring, generated when signing is configured.
        [crate::index::KEYRING_FILE_NAME] => {
            Some((crate::index::KEYRING_FILE_NAME.to_string(), PGP_KEYS_TYPE))
        }
        ["dists", suite, file] if suite_ok(suite) => {
            let content_type = match *file {
                "InRelease" | "Release" => TEXT_PLAIN,
                "Release.gpg" => PGP_SIGNATURE_TYPE,
                _ => return None,
            };
            Some((format!("dists/{suite}/{file}"), content_type))
        }
        ["dists", suite, comp, binary, file] if suite_ok(suite) && comp_ok(comp) => {
            let arch = binary.strip_prefix("binary-")?;
            if !config::is_valid_ident(arch) {
                return None;
            }
            let content_type = match *file {
                "Packages" => TEXT_PLAIN,
                "Packages.gz" => GZIP_TYPE,
                "Packages.xz" => XZ_TYPE,
                _ => return None,
            };
            Some((
                format!("dists/{suite}/{comp}/{binary}/{file}"),
                content_type,
            ))
        }
        ["dists", suite, comp, binary, "by-hash", "SHA256", digest]
            if suite_ok(suite) && comp_ok(comp) =>
        {
            let arch = binary.strip_prefix("binary-")?;
            if !config::is_valid_ident(arch) || !is_sha256_hex(digest) {
                return None;
            }
            Some((
                format!("dists/{suite}/{comp}/{binary}/by-hash/SHA256/{digest}"),
                OCTET_STREAM,
            ))
        }
        ["pool", comp, prefix, name, file] if comp_ok(comp) => {
            // Pool path shape: pool/<comp>/<first char>/<name>/<name>_<version>_<arch>.deb
            if prefix.len() != 1 || !name.starts_with(prefix) || !file.ends_with(".deb") {
                return None;
            }
            if !file.starts_with(&format!("{name}_")) {
                return None;
            }
            Some((format!("pool/{comp}/{prefix}/{name}/{file}"), DEB_TYPE))
        }
        _ => None,
    }
}

/// Serve one APT file from `repo_name` for the already-split `wildcard` path.
async fn serve_apt_file(
    state: &AppState,
    repo_name: &str,
    wildcard: &str,
) -> Result<Response, ApiError> {
    // Validate every segment before touching the filesystem. This rejects
    // empty segments, `.`/`..`, hidden names (`.sydia`), slashes, backslashes,
    // NUL, percent leftovers and any non-ASCII or control characters.
    let segments: Vec<&str> = wildcard.split('/').collect();
    if !are_valid_path_segments(segments.iter().copied()) {
        return Err(ApiError::invalid_path());
    }

    // The repo segment is only ever compared against configured names.
    let store = state.store();
    let repo = store.repo(repo_name).ok_or_else(ApiError::not_found)?;
    let (rel, content_type) =
        resolve_apt_path(repo.config(), &segments).ok_or_else(ApiError::not_found)?;
    let root = repo.root().to_path_buf();

    // Paid packages are not part of the public pool: their archives are only
    // served by the authenticated store download endpoint.
    if let ["pool", _component, _prefix, name, _file] = segments.as_slice() {
        if crate::commerce::read_paid_names(&root).contains(*name) {
            return Err(ApiError::not_found());
        }
    }

    // Defense in depth: canonicalize the candidate and require the final
    // target to be a regular file inside the canonical repository root. This
    // blocks symlinks that escape the repository.
    let candidate = root.join(&rel);
    let canonical = match tokio::fs::canonicalize(&candidate).await {
        Ok(p) => p,
        Err(_) => return Err(ApiError::not_found()),
    };
    if canonical == root || !canonical.starts_with(&root) {
        return Err(ApiError::not_found());
    }
    let metadata = match tokio::fs::metadata(&canonical).await {
        Ok(m) if m.is_file() => m,
        _ => return Err(ApiError::not_found()),
    };
    let file = tokio::fs::File::open(&canonical)
        .await
        .map_err(|_| ApiError::not_found())?;

    let body = Body::from_stream(ReaderStream::new(file));
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(metadata.len()));
    // Index and pool files may be cached briefly but must be revalidated.
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    Ok(response)
}

/// Name of the repository configured to be served at the URL root, if any.
fn root_repo_name(state: &AppState) -> Result<String, ApiError> {
    state
        .config()
        .root_repo
        .clone()
        .ok_or_else(ApiError::not_found)
}

/// `GET`/`HEAD /{repo}/{*path}` — serve a generated index file or a `.deb`
/// from the pool. Directory listings are never produced.
pub async fn serve_apt(
    State(state): State<AppState>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path((repo_name, wildcard)) = path.map_err(|_| ApiError::invalid_path())?;

    // `/api/v1/...` requests that did not match a management route fall
    // through to this wildcard route (e.g. `/api/v1/`). They are unknown API
    // routes, so answer 404 rather than treating them as an APT path.
    if repo_name == "api" && (wildcard == "v1" || wildcard.starts_with("v1/")) {
        return Err(ApiError::not_found());
    }

    serve_apt_file(&state, &repo_name, &wildcard).await
}

/// `GET`/`HEAD /dists/{*path}` — root-level APT paths for `root_repo`.
pub async fn serve_root_dists(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path(tail) = path.map_err(|_| ApiError::invalid_path())?;
    let repo = root_repo_name(&state)?;
    serve_apt_file(&state, &repo, &format!("dists/{tail}")).await
}

/// `GET`/`HEAD /pool/{*path}` — root-level pool downloads for `root_repo`.
pub async fn serve_root_pool(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path(tail) = path.map_err(|_| ApiError::invalid_path())?;
    let repo = root_repo_name(&state)?;
    serve_apt_file(&state, &repo, &format!("pool/{tail}")).await
}

/// `GET`/`HEAD /sydia-archive-keyring.gpg` — root-level keyring for `root_repo`.
pub async fn serve_root_keyring(State(state): State<AppState>) -> Result<Response, ApiError> {
    let repo = root_repo_name(&state)?;
    serve_apt_file(&state, &repo, crate::index::KEYRING_FILE_NAME).await
}

/// JSON 404 for unknown top-level paths.
pub async fn root_not_found() -> ApiError {
    ApiError::not_found()
}

/// JSON 404 for unknown `/api/v1` routes (reached without authentication
/// because the auth middleware only wraps matched API routes).
pub async fn api_not_found() -> ApiError {
    ApiError::not_found()
}

/// JSON 405 for known paths with an unsupported method.
pub async fn method_not_allowed() -> ApiError {
    ApiError::method_not_allowed()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> RepoConfig {
        RepoConfig {
            name: "main".into(),
            origin: "Sydia".into(),
            label: "Sydia".into(),
            description: "d".into(),
            suites: vec!["stable".into()],
            components: vec!["main".into()],
            architectures: vec!["iphoneos-arm64".into()],
        }
    }

    #[test]
    fn resolves_known_files() {
        let c = cfg();
        assert_eq!(
            resolve_apt_path(&c, &["dists", "stable", "Release"]),
            Some(("dists/stable/Release".into(), TEXT_PLAIN))
        );
        assert_eq!(
            resolve_apt_path(&c, &["dists", "stable", "InRelease"]),
            Some(("dists/stable/InRelease".into(), TEXT_PLAIN))
        );
        assert_eq!(
            resolve_apt_path(&c, &["dists", "stable", "Release.gpg"]),
            Some(("dists/stable/Release.gpg".into(), PGP_SIGNATURE_TYPE))
        );
        assert_eq!(
            resolve_apt_path(&c, &["sydia-archive-keyring.gpg"]),
            Some(("sydia-archive-keyring.gpg".into(), PGP_KEYS_TYPE))
        );
        assert_eq!(
            resolve_apt_path(
                &c,
                &[
                    "dists",
                    "stable",
                    "main",
                    "binary-iphoneos-arm64",
                    "Packages.gz"
                ]
            ),
            Some((
                "dists/stable/main/binary-iphoneos-arm64/Packages.gz".into(),
                GZIP_TYPE
            ))
        );
        assert_eq!(
            resolve_apt_path(
                &c,
                &[
                    "dists",
                    "stable",
                    "main",
                    "binary-iphoneos-arm64",
                    "Packages.xz"
                ]
            ),
            Some((
                "dists/stable/main/binary-iphoneos-arm64/Packages.xz".into(),
                XZ_TYPE
            ))
        );
        let digest = "a".repeat(64);
        assert_eq!(
            resolve_apt_path(
                &c,
                &[
                    "dists",
                    "stable",
                    "main",
                    "binary-iphoneos-arm64",
                    "by-hash",
                    "SHA256",
                    &digest
                ]
            ),
            Some((
                format!("dists/stable/main/binary-iphoneos-arm64/by-hash/SHA256/{digest}"),
                OCTET_STREAM
            ))
        );
        assert_eq!(
            resolve_apt_path(
                &c,
                &["pool", "main", "d", "demo", "demo_1.0-1_iphoneos-arm64.deb"]
            ),
            Some((
                "pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb".into(),
                DEB_TYPE
            ))
        );
    }

    #[test]
    fn rejects_unknown_or_mismatched_shapes() {
        let c = cfg();
        let digest = "A".repeat(64); // uppercase is not a valid by-hash name
        let md5_digest = "a".repeat(32);
        let cases: Vec<Vec<&str>> = vec![
            vec![],
            vec!["dists"],
            vec!["dists", "stable"],
            vec!["dists", "stable", "Other"],
            vec!["dists", "unstable", "Release"],
            vec![
                "dists",
                "stable",
                "main",
                "binary-iphoneos-arm64",
                "Packages.bz2",
            ],
            vec!["dists", "stable", "main", "binary-", "Packages"],
            vec!["dists", "stable", "main", "binary-../x", "Packages"],
            vec![
                "dists",
                "stable",
                "other",
                "binary-iphoneos-arm64",
                "Packages",
            ],
            vec![
                "dists",
                "stable",
                "main",
                "binary-iphoneos-arm64",
                "by-hash",
                "SHA256",
            ],
            vec![
                "dists",
                "stable",
                "main",
                "binary-iphoneos-arm64",
                "by-hash",
                "SHA256",
                &digest,
            ],
            vec![
                "dists",
                "stable",
                "main",
                "binary-iphoneos-arm64",
                "by-hash",
                "MD5",
                &md5_digest,
            ],
            vec!["pool", "main", "d", "demo", "demo_1.0-1_iphoneos-arm64.txt"],
            vec!["pool", "main", "x", "demo", "demo_1.0-1_iphoneos-arm64.deb"],
            vec![
                "pool",
                "main",
                "d",
                "demo",
                "other_1.0-1_iphoneos-arm64.deb",
            ],
            vec![
                "pool",
                "other",
                "d",
                "demo",
                "demo_1.0-1_iphoneos-arm64.deb",
            ],
            vec![
                "pool",
                "main",
                "de",
                "demo",
                "demo_1.0-1_iphoneos-arm64.deb",
            ],
            vec!["pool"],
            vec![".sydia", "metadata", "x.json"],
            vec!["dists", "stable", "Release", "extra"],
        ];
        for case in cases {
            assert_eq!(resolve_apt_path(&c, &case), None, "{case:?}");
        }
    }
}
