//! Configuration file model, parsing and fail-closed validation.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8787";
pub const DEFAULT_MAX_UPLOAD_BYTES: u64 = 128 * 1024 * 1024;
/// Upper bound for `max_upload_bytes` (uploads are buffered in memory).
pub const MAX_UPLOAD_BYTES_LIMIT: u64 = 16 * 1024 * 1024 * 1024;
/// Maximum config file size we are willing to read.
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

const MAX_RELEASE_TEXT_LEN: usize = 200;
const MAX_LIST_ITEMS: usize = 64;

/// Configuration validation error. Messages never contain secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

fn err(msg: impl Into<String>) -> ConfigError {
    ConfigError(msg.into())
}

/// Repository name: `^[a-z0-9][a-z0-9-]{0,31}$`.
pub fn is_valid_repo_name(name: &str) -> bool {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 32 {
        return false;
    }
    let first_ok = b[0].is_ascii_lowercase() || b[0].is_ascii_digit();
    first_ok
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Suite / component / architecture identifier:
/// `^[A-Za-z0-9][A-Za-z0-9._-]*$` (max 64 chars).
///
/// Leading dots are impossible by construction, so values such as `..` can
/// never be produced.
pub fn is_valid_ident(value: &str) -> bool {
    let b = value.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return false;
    }
    b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// A single-line, printable text field that is copied into `Release`.
fn validate_release_text(what: &str, value: &str) -> Result<(), ConfigError> {
    if value.is_empty() {
        return Err(err(format!("{what} must not be empty")));
    }
    if value.len() > MAX_RELEASE_TEXT_LEN {
        return Err(err(format!(
            "{what} must be at most {MAX_RELEASE_TEXT_LEN} bytes"
        )));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(err(format!(
            "{what} must not contain control characters or line breaks"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RepoConfig {
    pub name: String,
    pub origin: String,
    pub label: String,
    pub description: String,
    pub suites: Vec<String>,
    pub components: Vec<String>,
    pub architectures: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SigningConfig {
    /// GPG key id / fingerprint passed to `gpg --local-user`.
    pub key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Config {
    pub listen: String,
    pub data_dir: PathBuf,
    pub max_upload_bytes: u64,
    pub admin_token_file: Option<PathBuf>,
    pub repos: Vec<RepoConfig>,
    pub signing: Option<SigningConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    #[serde(default = "default_listen")]
    listen: String,
    data_dir: PathBuf,
    #[serde(default = "default_max_upload_bytes")]
    max_upload_bytes: u64,
    #[serde(default)]
    admin_token_file: Option<PathBuf>,
    #[serde(default)]
    repos: Vec<RepoConfigFile>,
    #[serde(default)]
    signing: Option<SigningConfigFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoConfigFile {
    name: String,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    description: Option<String>,
    suites: Vec<String>,
    components: Vec<String>,
    architectures: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SigningConfigFile {
    #[serde(default)]
    key_id: Option<String>,
}

fn default_listen() -> String {
    DEFAULT_LISTEN.to_string()
}

fn default_max_upload_bytes() -> u64 {
    DEFAULT_MAX_UPLOAD_BYTES
}

impl Config {
    /// Read, parse and validate a TOML config file.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let meta = std::fs::metadata(path)
            .map_err(|e| err(format!("cannot read config file {}: {e}", path.display())))?;
        if !meta.is_file() {
            return Err(err(format!(
                "config path {} is not a regular file",
                path.display()
            )));
        }
        if meta.len() > MAX_CONFIG_BYTES {
            return Err(err(format!(
                "config file {} is too large (limit {MAX_CONFIG_BYTES} bytes)",
                path.display()
            )));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| err(format!("cannot read config file {}: {e}", path.display())))?;
        Config::from_toml_str(&text)
    }

    /// Parse and validate a TOML config document.
    pub fn from_toml_str(text: &str) -> Result<Config, ConfigError> {
        let file: ConfigFile =
            toml::from_str(text).map_err(|e| err(format!("invalid config: {e}")))?;
        Config::from_file(file)
    }

    fn from_file(file: ConfigFile) -> Result<Config, ConfigError> {
        let repos = file
            .repos
            .into_iter()
            .map(|r| {
                let origin = r.origin.unwrap_or_else(|| r.name.clone());
                let label = r.label.unwrap_or_else(|| r.name.clone());
                let description = r
                    .description
                    .unwrap_or_else(|| "Packages published with Sydia".to_string());
                RepoConfig {
                    name: r.name,
                    origin,
                    label,
                    description,
                    suites: r.suites,
                    components: r.components,
                    architectures: r.architectures,
                }
            })
            .collect();
        // An empty `[signing]` table (all keys commented out) means unsigned.
        let signing = match file.signing {
            Some(SigningConfigFile {
                key_id: Some(key_id),
            }) => Some(SigningConfig { key_id }),
            Some(SigningConfigFile { key_id: None }) | None => None,
        };
        let config = Config {
            listen: file.listen,
            data_dir: file.data_dir,
            max_upload_bytes: file.max_upload_bytes,
            admin_token_file: file.admin_token_file,
            repos,
            signing,
        };
        config.validate()?;
        Ok(config)
    }

    /// Validate every field. Called for configs loaded from disk as well as
    /// configs built programmatically (e.g. in tests).
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.listen
            .parse::<SocketAddr>()
            .map_err(|_| err("listen must be a socket address such as 127.0.0.1:8787"))?;

        if self.max_upload_bytes == 0 {
            return Err(err("max_upload_bytes must be greater than zero"));
        }
        if self.max_upload_bytes > MAX_UPLOAD_BYTES_LIMIT {
            return Err(err(format!(
                "max_upload_bytes must not exceed {MAX_UPLOAD_BYTES_LIMIT}"
            )));
        }

        let data_dir = self
            .data_dir
            .to_str()
            .ok_or_else(|| err("data_dir must be valid UTF-8"))?;
        if data_dir.is_empty() {
            return Err(err("data_dir must not be empty"));
        }
        if data_dir.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(err("data_dir must not contain control characters"));
        }

        if let Some(token_file) = &self.admin_token_file {
            let s = token_file
                .to_str()
                .ok_or_else(|| err("admin_token_file must be valid UTF-8"))?;
            if s.is_empty() || s.contains('\0') {
                return Err(err("admin_token_file must be a non-empty path"));
            }
        }

        if self.repos.is_empty() {
            return Err(err("at least one [[repos]] entry is required"));
        }
        let mut names = HashSet::new();
        for repo in &self.repos {
            validate_repo(repo)?;
            if !names.insert(repo.name.as_str()) {
                return Err(err(format!("duplicate repository name '{}'", repo.name)));
            }
        }

        if let Some(signing) = &self.signing {
            let key_id = signing.key_id.trim();
            if key_id.is_empty() {
                return Err(err("signing.key_id must not be empty"));
            }
            if key_id.len() > 200 {
                return Err(err("signing.key_id must be at most 200 bytes"));
            }
            if key_id.chars().any(|c| c.is_control()) {
                return Err(err("signing.key_id must not contain control characters"));
            }
            if key_id.starts_with('-') {
                return Err(err("signing.key_id must not start with '-'"));
            }
            if key_id != signing.key_id {
                return Err(err(
                    "signing.key_id must not have leading or trailing whitespace",
                ));
            }
        }

        Ok(())
    }
}

fn validate_repo(repo: &RepoConfig) -> Result<(), ConfigError> {
    if !is_valid_repo_name(&repo.name) {
        return Err(err(format!(
            "invalid repository name '{}': must match ^[a-z0-9][a-z0-9-]{{0,31}}$",
            repo.name
        )));
    }
    let n = &repo.name;
    validate_release_text(&format!("repos[{n}].origin"), &repo.origin)?;
    validate_release_text(&format!("repos[{n}].label"), &repo.label)?;
    validate_release_text(&format!("repos[{n}].description"), &repo.description)?;

    validate_ident_list(n, "suites", &repo.suites)?;
    validate_ident_list(n, "components", &repo.components)?;
    validate_ident_list(n, "architectures", &repo.architectures)?;
    Ok(())
}

fn validate_ident_list(repo: &str, field: &str, values: &[String]) -> Result<(), ConfigError> {
    if values.is_empty() {
        return Err(err(format!(
            "repos[{repo}].{field} must contain at least one entry"
        )));
    }
    if values.len() > MAX_LIST_ITEMS {
        return Err(err(format!(
            "repos[{repo}].{field} must contain at most {MAX_LIST_ITEMS} entries"
        )));
    }
    let mut seen = HashSet::new();
    for value in values {
        if !is_valid_ident(value) {
            return Err(err(format!(
                "repos[{repo}].{field} contains an invalid value: must match ^[A-Za-z0-9][A-Za-z0-9._-]*$"
            )));
        }
        if !seen.insert(value.as_str()) {
            return Err(err(format!(
                "repos[{repo}].{field} contains duplicate value '{value}'"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_toml() -> String {
        r#"
listen = "127.0.0.1:8787"
data_dir = "/tmp/sydia-test-data"
max_upload_bytes = 1048576

[[repos]]
name = "main"
origin = "Sydia"
label = "Sydia"
description = "Packages published with Sydia"
suites = ["stable"]
components = ["main"]
architectures = ["iphoneos-arm64", "iphoneos-arm"]
"#
        .to_string()
    }

    #[test]
    fn parses_valid_config_and_applies_defaults() {
        let cfg = Config::from_toml_str(&base_toml()).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:8787");
        assert_eq!(cfg.max_upload_bytes, 1048576);
        assert_eq!(cfg.repos.len(), 1);
        assert_eq!(cfg.repos[0].name, "main");
        assert_eq!(cfg.repos[0].origin, "Sydia");
        assert_eq!(
            cfg.repos[0].architectures,
            vec!["iphoneos-arm64", "iphoneos-arm"]
        );
        assert!(cfg.signing.is_none());
    }

    #[test]
    fn defaults_for_optional_fields() {
        let toml = r#"
data_dir = "/tmp/data"
[[repos]]
name = "beta"
suites = ["stable"]
components = ["main"]
architectures = ["iphoneos-arm64"]
[signing]
key_id = "ABCDEF0123456789"
"#;
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(cfg.listen, DEFAULT_LISTEN);
        assert_eq!(cfg.max_upload_bytes, DEFAULT_MAX_UPLOAD_BYTES);
        assert_eq!(cfg.repos[0].origin, "beta");
        assert_eq!(cfg.repos[0].label, "beta");
        assert_eq!(cfg.signing.as_ref().unwrap().key_id, "ABCDEF0123456789");
    }

    #[test]
    fn example_config_parses() {
        let example = include_str!("../sydia-server.example.toml");
        let cfg = Config::from_toml_str(example).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:8787");
        assert_eq!(cfg.repos.len(), 1);
        assert_eq!(cfg.repos[0].name, "main");
        // The `[signing]` table in the example has key_id commented out.
        assert!(cfg.signing.is_none());
        // The example must never contain a real token.
        assert!(!example.contains("SYDIA_ADMIN_TOKEN="));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let toml = format!("{}\nunknown_key = true\n", base_toml());
        assert!(Config::from_toml_str(&toml).is_err());
    }

    #[test]
    fn repo_name_rules() {
        for ok in [
            "main",
            "a",
            "0",
            "my-repo-01",
            "a2345678901234567890123456789012",
        ] {
            assert!(is_valid_repo_name(ok), "expected valid repo name: {ok}");
        }
        for bad in [
            "",
            "Main",
            "-main",
            "my_repo",
            "my.repo",
            "a/b",
            "..",
            "main\n",
            "a23456789012345678901234567890123",
            "mäin",
        ] {
            assert!(
                !is_valid_repo_name(bad),
                "expected invalid repo name: {bad:?}"
            );
        }
    }

    #[test]
    fn ident_rules() {
        for ok in ["stable", "iphoneos-arm64", "main", "v1.0_test-2", "A", "0"] {
            assert!(is_valid_ident(ok), "expected valid ident: {ok}");
        }
        for bad in [
            "", ".hidden", "..", "a/b", "a\\b", "a b", "a\0b", "-leading", "_leading", "a..b/",
            "a:b", "süite",
        ] {
            assert!(!is_valid_ident(bad), "expected invalid ident: {bad:?}");
        }
    }

    #[test]
    fn rejects_bad_repo_name_in_config() {
        let toml = base_toml().replace("name = \"main\"", "name = \"Bad_Name\"");
        let e = Config::from_toml_str(&toml).unwrap_err();
        assert!(e.0.contains("invalid repository name"), "{e}");
    }

    #[test]
    fn rejects_bad_suite_component_arch() {
        for (from, to) in [
            ("suites = [\"stable\"]", "suites = [\"../stable\"]"),
            ("components = [\"main\"]", "components = [\"main/sub\"]"),
            ("components = [\"main\"]", "components = [\"..\"]"),
            (
                "architectures = [\"iphoneos-arm64\", \"iphoneos-arm\"]",
                "architectures = [\"bad arch\"]",
            ),
            ("suites = [\"stable\"]", "suites = [\"-stable\"]"),
            ("suites = [\"stable\"]", "suites = [\"stable\\u0000\"]"),
            (
                "architectures = [\"iphoneos-arm64\", \"iphoneos-arm\"]",
                "architectures = []",
            ),
        ] {
            let toml = base_toml().replace(from, to);
            let res = Config::from_toml_str(&toml);
            assert!(res.is_err(), "expected error for replacement {to}");
        }
    }

    #[test]
    fn rejects_duplicates() {
        let toml = base_toml().replace(
            "architectures = [\"iphoneos-arm64\", \"iphoneos-arm\"]",
            "architectures = [\"iphoneos-arm64\", \"iphoneos-arm64\"]",
        );
        let e = Config::from_toml_str(&toml).unwrap_err();
        assert!(e.0.contains("duplicate"), "{e}");

        let toml =
            base_toml().replace("suites = [\"stable\"]", "suites = [\"stable\", \"stable\"]");
        assert!(Config::from_toml_str(&toml).is_err());

        // Two repos with the same name.
        let repo_block = base_toml();
        let second = r#"
[[repos]]
name = "main"
suites = ["stable"]
components = ["main"]
architectures = ["iphoneos-arm64"]
"#;
        let toml = format!("{repo_block}{second}");
        let e = Config::from_toml_str(&toml).unwrap_err();
        assert!(e.0.contains("duplicate repository name"), "{e}");
    }

    #[test]
    fn rejects_control_characters_in_release_text() {
        let toml = base_toml().replace(
            "description = \"Packages published with Sydia\"",
            "description = \"evil\\nSHA256: deadbeef\"",
        );
        assert!(Config::from_toml_str(&toml).is_err());
    }

    #[test]
    fn rejects_bad_listen_and_upload_limit() {
        let toml = base_toml().replace("127.0.0.1:8787", "not-an-address");
        assert!(Config::from_toml_str(&toml).is_err());

        let toml = base_toml().replace("max_upload_bytes = 1048576", "max_upload_bytes = 0");
        assert!(Config::from_toml_str(&toml).is_err());

        let toml = base_toml().replace(
            "max_upload_bytes = 1048576",
            &format!("max_upload_bytes = {}", u64::MAX),
        );
        assert!(Config::from_toml_str(&toml).is_err());
    }

    #[test]
    fn rejects_empty_repo_list_and_bad_key_id() {
        let toml = r#"
data_dir = "/tmp/data"
"#;
        assert!(Config::from_toml_str(toml).is_err());

        let toml = format!("{}\n[signing]\nkey_id = \"--homedir=/tmp\"\n", base_toml());
        assert!(Config::from_toml_str(&toml).is_err());

        let toml = format!("{}\n[signing]\nkey_id = \"\"\n", base_toml());
        assert!(Config::from_toml_str(&toml).is_err());
    }
}
