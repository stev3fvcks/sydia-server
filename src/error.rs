//! JSON error responses. Every error carries a static code and a static
//! human-readable message; raw request data is never reflected.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// An API error that renders as `{"error":{"code":"...","message":"..."}}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiError {
    pub status: StatusCode,
    /// Static snake_case error code.
    pub code: &'static str,
    /// Static human-readable message. Never contains user input.
    pub message: &'static str,
}

impl ApiError {
    pub const fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
        }
    }

    pub const fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Missing or invalid credentials",
        )
    }

    pub const fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "Resource not found")
    }

    pub const fn repo_not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "Repository not found")
    }

    pub const fn package_not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "Package not found")
    }

    pub const fn method_not_allowed() -> Self {
        Self::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "Method not allowed",
        )
    }

    pub const fn invalid_path() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_path",
            "Invalid request path",
        )
    }

    /// A package validation error; `message` must be a static string.
    pub const fn invalid_package(message: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_package", message)
    }

    pub const fn unsupported_architecture() -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_architecture",
            "Architecture is not configured for this repository",
        )
    }

    pub const fn unsupported_media_type() -> Self {
        Self::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Content-Type must be application/vnd.debian.binary-package or application/octet-stream",
        )
    }

    pub const fn payload_too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "Request body exceeds max_upload_bytes",
        )
    }

    pub const fn checksum_mismatch() -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "checksum_mismatch",
            "Uploaded archive does not match X-Sydia-SHA256",
        )
    }

    pub const fn already_exists() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "already_exists",
            "Package already exists",
        )
    }

    pub const fn signing_failed() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "signing_failed",
            "Index signing failed; no changes were published",
        )
    }

    pub const fn index_failed() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "index_failed",
            "Index generation failed",
        )
    }

    pub const fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Internal server error",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({
            "error": {
                "code": self.code,
                "message": self.message,
            }
        })
        .to_string();
        let mut response = (
            self.status,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            body,
        )
            .into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unauthorized_shape_and_challenge() {
        let res = ApiError::unauthorized().into_response();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            res.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(
            res.headers().get(header::WWW_AUTHENTICATE).unwrap(),
            "Bearer"
        );
        assert_eq!(ApiError::unauthorized().code, "unauthorized");
        assert_eq!(
            ApiError::unauthorized().message,
            "Missing or invalid credentials"
        );
    }

    #[test]
    fn codes_and_statuses_match_contract() {
        let cases = [
            (ApiError::not_found(), 404, "not_found"),
            (ApiError::method_not_allowed(), 405, "method_not_allowed"),
            (ApiError::invalid_path(), 400, "invalid_path"),
            (
                ApiError::invalid_package("Invalid package name"),
                400,
                "invalid_package",
            ),
            (
                ApiError::unsupported_architecture(),
                422,
                "unsupported_architecture",
            ),
            (
                ApiError::unsupported_media_type(),
                415,
                "unsupported_media_type",
            ),
            (ApiError::payload_too_large(), 413, "payload_too_large"),
            (ApiError::checksum_mismatch(), 422, "checksum_mismatch"),
            (ApiError::already_exists(), 409, "already_exists"),
            (ApiError::signing_failed(), 500, "signing_failed"),
            (ApiError::index_failed(), 500, "index_failed"),
            (ApiError::internal(), 500, "internal_error"),
        ];
        for (err, status, code) in cases {
            assert_eq!(err.status.as_u16(), status, "{code}");
            assert_eq!(err.code, code);
            assert!(!err.message.is_empty());
            // Messages are static printable ASCII without markup.
            assert!(err.message.bytes().all(|b| (0x20..=0x7e).contains(&b)));
            assert!(!err.message.contains('<'));
        }
        assert_eq!(
            ApiError::checksum_mismatch().message,
            "Uploaded archive does not match X-Sydia-SHA256"
        );
    }
}
