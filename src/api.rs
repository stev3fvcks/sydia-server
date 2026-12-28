//! Management API handlers (`/api/v1/...`). Every handler here is mounted
//! behind the bearer-token middleware in [`crate::server`].

use crate::config::{is_valid_repo_name, RepoConfig};
use crate::deb;
use crate::error::ApiError;
use crate::model::PackageSummary;
use crate::state::AppState;
use crate::store::{DeleteError, PublishError, RebuildError, RepoRuntime, Store};
use crate::version;
use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, RawQuery, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use serde_json::{json, Value};
use tracing::error;

const MAX_QUERY_LEN: usize = 256;

/// Public repository description returned by `GET /api/v1/repos`.
#[derive(Debug, Clone, Serialize)]
pub struct RepoInfo {
    pub name: String,
    pub origin: String,
    pub label: String,
    pub description: String,
    pub components: Vec<String>,
    pub suites: Vec<String>,
    pub architectures: Vec<String>,
    pub packages: usize,
}

fn repo_info(runtime: &RepoRuntime) -> RepoInfo {
    let cfg = runtime.config();
    RepoInfo {
        name: cfg.name.clone(),
        origin: cfg.origin.clone(),
        label: cfg.label.clone(),
        description: cfg.description.clone(),
        components: cfg.components.clone(),
        suites: cfg.suites.clone(),
        architectures: cfg.architectures.clone(),
        packages: runtime.package_count(),
    }
}

/// Run blocking filesystem / signing work off the async runtime.
async fn blocking<T, F>(f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(value) => Ok(value),
        Err(e) => {
            error!(error = %e, "blocking repository task failed");
            Err(ApiError::internal())
        }
    }
}

fn repo_or_not_found(store: &Store, name: &str) -> Result<(), ApiError> {
    if store.repo(name).is_some() {
        Ok(())
    } else {
        Err(ApiError::repo_not_found())
    }
}

fn is_safe_identity(name: &str, version: &str, architecture: &str) -> bool {
    deb::is_valid_package_name(name)
        && version::is_valid_version(version)
        && crate::config::is_valid_ident(architecture)
}

fn map_rebuild_error(store_repo: &RepoConfig, e: RebuildError) -> ApiError {
    match e {
        RebuildError::Sign(sign_err) => {
            error!(repo = %store_repo.name, detail = %sign_err.detail(), "index signing failed");
            ApiError::signing_failed()
        }
        RebuildError::Io(io_err) => {
            error!(repo = %store_repo.name, error = %io_err, "index generation failed");
            ApiError::index_failed()
        }
    }
}

fn map_publish_error(repo: &RepoConfig, e: PublishError) -> ApiError {
    match e {
        PublishError::Invalid(deb_err) => ApiError::invalid_package(deb_err.message()),
        PublishError::UnsupportedArchitecture => ApiError::unsupported_architecture(),
        PublishError::ChecksumMismatch => ApiError::checksum_mismatch(),
        PublishError::AlreadyExists => ApiError::already_exists(),
        PublishError::Rebuild(rebuild_err) => match rebuild_err {
            RebuildError::Sign(sign_err) => {
                error!(repo = %repo.name, detail = %sign_err.detail(), "index signing failed; publish rolled back");
                ApiError::signing_failed()
            }
            RebuildError::Io(io_err) => {
                error!(repo = %repo.name, error = %io_err, "index rebuild failed; publish rolled back");
                ApiError::index_failed()
            }
        },
        PublishError::Io(io_err) => {
            error!(repo = %repo.name, error = %io_err, "publish failed");
            ApiError::internal()
        }
    }
}

fn map_delete_error(repo: &RepoConfig, e: DeleteError) -> ApiError {
    match e {
        DeleteError::NotFound => ApiError::package_not_found(),
        DeleteError::Rebuild(rebuild_err) => match rebuild_err {
            RebuildError::Sign(sign_err) => {
                error!(repo = %repo.name, detail = %sign_err.detail(), "index signing failed; delete rolled back");
                ApiError::signing_failed()
            }
            RebuildError::Io(io_err) => {
                error!(repo = %repo.name, error = %io_err, "index rebuild failed; delete rolled back");
                ApiError::index_failed()
            }
        },
        DeleteError::Io(io_err) => {
            error!(repo = %repo.name, error = %io_err, "delete failed");
            ApiError::internal()
        }
    }
}

/// `GET /api/v1/repos`
pub async fn list_repos(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let store = state.store().clone();
    let repos = blocking(move || store.repos().iter().map(repo_info).collect::<Vec<_>>()).await?;
    Ok(Json(json!({ "repos": repos })))
}

/// `GET /api/v1/repos/{repo}`
pub async fn get_repo(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<Value>, ApiError> {
    let Path(name) = path.map_err(|_| ApiError::invalid_path())?;
    let store = state.store().clone();
    let info = blocking(move || {
        let repo = store.repo(&name).ok_or_else(ApiError::repo_not_found)?;
        Ok::<RepoInfo, ApiError>(repo_info(repo))
    })
    .await??;
    Ok(Json(json!({ "repo": info })))
}

/// `GET /api/v1/repos/{repo}/packages[?q=]`
pub async fn list_packages(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(raw_query): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let Path(repo_name) = path.map_err(|_| ApiError::invalid_path())?;

    // Parse the query manually so malformed input can never trigger a
    // non-JSON extractor rejection. Only `q` is understood.
    let needle: Option<String> = raw_query
        .as_deref()
        .and_then(|raw| {
            form_urlencoded::parse(raw.as_bytes())
                .find(|(k, _)| k == "q")
                .map(|(_, v)| v.into_owned())
        })
        .map(|q| {
            q.chars()
                .take(MAX_QUERY_LEN)
                .collect::<String>()
                .to_lowercase()
        })
        .filter(|q| !q.is_empty());

    let store = state.store().clone();
    let repo_for_task = repo_name.clone();
    let packages = blocking(move || -> Result<Vec<PackageSummary>, ApiError> {
        let repo = store
            .repo(&repo_for_task)
            .ok_or_else(ApiError::repo_not_found)?;
        let packages = repo.list_packages();
        Ok(packages
            .iter()
            .filter(|p| match &needle {
                Some(needle) => {
                    p.name.to_lowercase().contains(needle)
                        || p.description_synopsis.to_lowercase().contains(needle)
                }
                None => true,
            })
            .map(|p| p.summary())
            .collect())
    })
    .await??;

    Ok(Json(json!({ "repo": repo_name, "packages": packages })))
}

/// `GET /api/v1/repos/{repo}/packages/{name}/{version}/{architecture}`
pub async fn get_package(
    State(state): State<AppState>,
    path: Result<Path<(String, String, String, String)>, PathRejection>,
) -> Result<Json<Value>, ApiError> {
    let Path((repo_name, name, version, architecture)) =
        path.map_err(|_| ApiError::invalid_path())?;

    if !is_safe_identity(&name, &version, &architecture) {
        return Err(ApiError::package_not_found());
    }
    let store = state.store().clone();
    let summary = blocking(move || -> Result<PackageSummary, ApiError> {
        let repo = store
            .repo(&repo_name)
            .ok_or_else(ApiError::repo_not_found)?;
        let meta = repo
            .get_package(&name, &version, &architecture)
            .ok_or_else(ApiError::package_not_found)?;
        Ok(meta.summary())
    })
    .await??;

    Ok(Json(json!({ "package": summary })))
}

/// `PUT /api/v1/repos/{repo}/packages` with a raw `.deb` body.
pub async fn upload_package(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    let Path(repo_name) = path.map_err(|_| ApiError::invalid_path())?;
    if !is_valid_repo_name(&repo_name) {
        return Err(ApiError::repo_not_found());
    }
    repo_or_not_found(state.store(), &repo_name)?;

    // Content-Type: only the two raw binary media types are accepted
    // (parameters after ';' are ignored).
    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_ascii_lowercase());
    match media_type.as_deref() {
        Some("application/vnd.debian.binary-package") | Some("application/octet-stream") => {}
        _ => return Err(ApiError::unsupported_media_type()),
    }

    let max_upload = state.config().max_upload_bytes;
    if let Some(declared) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        if declared > max_upload {
            return Err(ApiError::payload_too_large());
        }
    }
    let limit = usize::try_from(max_upload).unwrap_or(usize::MAX);

    // Optional integrity header. A malformed or non-ASCII value can never match
    // a hex digest, so it is reported as a checksum mismatch below.
    let expected_sha256: Option<String> = headers
        .get("x-sydia-sha256")
        .map(|v| v.to_str().unwrap_or("").trim().to_string());

    let bytes = axum::body::to_bytes(body, limit)
        .await
        .map_err(|_| ApiError::payload_too_large())?;

    let store = state.store().clone();
    let summary = blocking(move || -> Result<PackageSummary, ApiError> {
        let repo = store
            .repo(&repo_name)
            .ok_or_else(ApiError::repo_not_found)?;
        let meta = repo
            .publish_bytes(&bytes, expected_sha256.as_deref())
            .map_err(|e| map_publish_error(repo.config(), e))?;
        Ok(meta.summary())
    })
    .await??;

    Ok((StatusCode::CREATED, Json(json!({ "package": summary }))).into_response())
}

/// `DELETE /api/v1/repos/{repo}/packages/{name}/{version}/{architecture}`
pub async fn delete_package(
    State(state): State<AppState>,
    path: Result<Path<(String, String, String, String)>, PathRejection>,
) -> Result<Json<Value>, ApiError> {
    let Path((repo_name, name, version, architecture)) =
        path.map_err(|_| ApiError::invalid_path())?;
    if !is_safe_identity(&name, &version, &architecture) {
        return Err(ApiError::package_not_found());
    }
    let store = state.store().clone();
    let (task_repo, task_name, task_version, task_arch) = (
        repo_name.clone(),
        name.clone(),
        version.clone(),
        architecture.clone(),
    );
    blocking(move || -> Result<(), ApiError> {
        let repo = store
            .repo(&task_repo)
            .ok_or_else(ApiError::repo_not_found)?;
        repo.delete(&task_name, &task_version, &task_arch)
            .map_err(|e| map_delete_error(repo.config(), e))
    })
    .await??;

    Ok(Json(json!({
        "deleted": {
            "name": name,
            "version": version,
            "architecture": architecture,
        }
    })))
}

/// `POST /api/v1/repos/{repo}/rebuild`
pub async fn rebuild_repo(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<Value>, ApiError> {
    let Path(repo_name) = path.map_err(|_| ApiError::invalid_path())?;
    let store = state.store().clone();
    let repo_for_task = repo_name.clone();
    let report = blocking(move || -> Result<crate::store::RebuildReport, ApiError> {
        let repo = store
            .repo(&repo_for_task)
            .ok_or_else(ApiError::repo_not_found)?;
        repo.rebuild()
            .map_err(|e| map_rebuild_error(repo.config(), e))
    })
    .await??;

    Ok(Json(json!({
        "repo": repo_name,
        "packages": report.packages,
        "indexes": report.indexes,
    })))
}
