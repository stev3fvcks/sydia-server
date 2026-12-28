//! On-disk repository storage and mutation logic.
//!
//! Everything in this module is synchronous (std::fs, std::process via
//! [`crate::sign`]); async handlers call it through `tokio::task::spawn_blocking`.
//! Mutations are serialized per repository with a `std::sync::Mutex` and each
//! index rebuild is staged in `.sydia/tmp/` and swapped into `dists/` only
//! after every file (including signatures) has been generated.

use crate::config::{Config, ConfigError, RepoConfig, SigningConfig};
use crate::deb::{self, ArchError, DebError};
use crate::hashes::compute_hashes;
use crate::index::{generate_indexes, IndexError};
use crate::model::{metadata_file_name, PackageMeta};
use crate::sign::SignError;
use crate::version;
use chrono::{DateTime, Utc};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, MutexGuard};
use tracing::warn;

static UNIQUE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_id() -> String {
    let counter = UNIQUE_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}-{counter}", std::process::id())
}

fn io_err(context: &'static str, source: io::Error) -> StoreIoError {
    StoreIoError { context, source }
}

/// I/O failure with a static context label.
#[derive(Debug)]
pub struct StoreIoError {
    pub context: &'static str,
    pub source: io::Error,
}

impl std::fmt::Display for StoreIoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.context, self.source)
    }
}

impl std::error::Error for StoreIoError {}

/// Store construction failure.
#[derive(Debug)]
pub enum StoreError {
    Config(ConfigError),
    Io(StoreIoError),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Config(e) => write!(f, "invalid configuration: {e}"),
            StoreError::Io(e) => write!(f, "storage error: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Failure while regenerating indexes.
#[derive(Debug)]
pub enum RebuildError {
    /// GPG signing was configured but failed. Nothing was swapped into place.
    Sign(SignError),
    /// Filesystem work failed. Previous indexes are left untouched when possible.
    Io(StoreIoError),
}

impl std::fmt::Display for RebuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RebuildError::Sign(e) => write!(f, "signing failed: {}", e.detail()),
            RebuildError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for RebuildError {}

fn map_index_error(e: IndexError) -> RebuildError {
    match e {
        IndexError::Io(e) => RebuildError::Io(StoreIoError {
            context: "write index files",
            source: e,
        }),
        IndexError::Sign(e) => RebuildError::Sign(e),
    }
}

/// Failure while publishing a package.
#[derive(Debug)]
pub enum PublishError {
    Invalid(DebError),
    UnsupportedArchitecture,
    ChecksumMismatch,
    AlreadyExists,
    Rebuild(RebuildError),
    Io(StoreIoError),
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PublishError::Invalid(e) => write!(f, "invalid package: {e}"),
            PublishError::UnsupportedArchitecture => {
                write!(f, "architecture is not configured for this repository")
            }
            PublishError::ChecksumMismatch => write!(f, "checksum mismatch"),
            PublishError::AlreadyExists => write!(f, "package already exists"),
            PublishError::Rebuild(e) => write!(f, "index rebuild failed: {e}"),
            PublishError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for PublishError {}

/// Failure while deleting a package.
#[derive(Debug)]
pub enum DeleteError {
    NotFound,
    Rebuild(RebuildError),
    Io(StoreIoError),
}

impl std::fmt::Display for DeleteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeleteError::NotFound => write!(f, "package not found"),
            DeleteError::Rebuild(e) => write!(f, "index rebuild failed: {e}"),
            DeleteError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DeleteError {}

/// Summary of a successful rebuild.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuildReport {
    pub packages: usize,
    /// Generated index files relative to the repository root, sorted.
    pub indexes: Vec<String>,
}

/// All repositories served by one server instance.
pub struct Store {
    repos: Vec<RepoRuntime>,
}

impl Store {
    /// Create the on-disk layout for every configured repository and return
    /// the store. Missing directories are created; stale scratch files left in
    /// `.sydia/tmp/` by a previous crash are removed.
    pub fn open(config: &Config) -> Result<Arc<Store>, StoreError> {
        config.validate().map_err(StoreError::Config)?;
        fs::create_dir_all(&config.data_dir)
            .map_err(|e| StoreError::Io(io_err("create data_dir", e)))?;
        let mut repos = Vec::with_capacity(config.repos.len());
        for repo in &config.repos {
            let raw_root = config.data_dir.join(&repo.name);
            for sub in ["pool", "dists", ".sydia/metadata", ".sydia/tmp"] {
                fs::create_dir_all(raw_root.join(sub))
                    .map_err(|e| StoreError::Io(io_err("create repository directory", e)))?;
            }
            let root = fs::canonicalize(&raw_root)
                .map_err(|e| StoreError::Io(io_err("canonicalize repository directory", e)))?;
            let tmp = root.join(".sydia").join("tmp");
            if let Ok(entries) = fs::read_dir(&tmp) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let _ = if path.is_dir() {
                        fs::remove_dir_all(&path)
                    } else {
                        fs::remove_file(&path)
                    };
                }
            }
            repos.push(RepoRuntime {
                config: (*repo).clone(),
                root,
                signing: config.signing.clone(),
                lock: Mutex::new(()),
            });
        }
        Ok(Arc::new(Store { repos }))
    }

    pub fn repos(&self) -> &[RepoRuntime] {
        &self.repos
    }

    pub fn repo(&self, name: &str) -> Option<&RepoRuntime> {
        self.repos.iter().find(|r| r.config.name == name)
    }
}

/// One configured repository rooted at its canonical directory.
pub struct RepoRuntime {
    config: RepoConfig,
    root: PathBuf,
    signing: Option<SigningConfig>,
    lock: Mutex<()>,
}

impl RepoRuntime {
    pub fn config(&self) -> &RepoConfig {
        &self.config
    }

    /// Canonical repository root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn lock(&self) -> MutexGuard<'_, ()> {
        self.lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn metadata_dir(&self) -> PathBuf {
        self.root.join(".sydia").join("metadata")
    }

    fn tmp_dir(&self) -> PathBuf {
        self.root.join(".sydia").join("tmp")
    }

    /// All valid packages, sorted by name ascending, version descending
    /// (Debian ordering), architecture ascending.
    pub fn list_packages(&self) -> Vec<PackageMeta> {
        let mut packages = self.scan_metadata();
        packages.sort_by(crate::index::compare_packages);
        packages
    }

    pub fn package_count(&self) -> usize {
        self.scan_metadata().len()
    }

    /// Look up one package by identity. Returns `None` for unknown or
    /// malformed identifiers.
    pub fn get_package(
        &self,
        name: &str,
        version: &str,
        architecture: &str,
    ) -> Option<PackageMeta> {
        if !is_safe_identity(name, version, architecture) {
            return None;
        }
        let path = self
            .metadata_dir()
            .join(metadata_file_name(name, version, architecture));
        load_meta_file(&path)
    }

    fn scan_metadata(&self) -> Vec<PackageMeta> {
        let mut out = Vec::new();
        let Ok(entries) = fs::read_dir(self.metadata_dir()) else {
            return out;
        };
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        paths.sort();
        for path in paths {
            if let Some(meta) = load_meta_file(&path) {
                out.push(meta);
            }
        }
        out
    }

    /// Validate, store and publish a `.deb` upload (raw bytes), then rebuild
    /// the repository indexes. If the rebuild fails (for example because
    /// signing is misconfigured) the stored archive and metadata are removed
    /// again so the previous indexes stay accurate.
    pub fn publish_bytes(
        &self,
        data: &[u8],
        expected_sha256: Option<&str>,
    ) -> Result<PackageMeta, PublishError> {
        let hashes = compute_hashes(data);
        if let Some(expected) = expected_sha256 {
            if !hashes.sha256.eq_ignore_ascii_case(expected.trim()) {
                return Err(PublishError::ChecksumMismatch);
            }
        }

        let parsed = deb::parse_deb(data).map_err(PublishError::Invalid)?;
        deb::validate_architecture(&parsed.architecture, &self.config.architectures).map_err(
            |e| match e {
                ArchError::Unsupported => PublishError::UnsupportedArchitecture,
                ArchError::Invalid => PublishError::Invalid(DebError::InvalidArchitecture),
            },
        )?;
        let Some(component) = self.config.components.first().cloned() else {
            return Err(PublishError::Io(StoreIoError {
                context: "repository has no components",
                source: io::Error::other("no components configured"),
            }));
        };
        let meta = PackageMeta::from_parsed(&parsed, &component, &hashes);

        let _guard = self.lock();

        let meta_path = self.metadata_dir().join(metadata_file_name(
            &meta.name,
            &meta.version,
            &meta.architecture,
        ));
        let deb_path = self.root.join(&meta.filename);
        if meta_path.exists() || deb_path.exists() {
            return Err(PublishError::AlreadyExists);
        }

        let tmp_deb = self.tmp_dir().join(format!("deb-{}.tmp", unique_id()));
        let tmp_meta = self.tmp_dir().join(format!("meta-{}.tmp", unique_id()));

        // 1. Stage and atomically move the archive into the pool.
        if let Err(e) = write_file_synced(&tmp_deb, data) {
            let _ = fs::remove_file(&tmp_deb);
            return Err(PublishError::Io(io_err("write package archive", e)));
        }
        if let Some(parent) = deb_path.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                let _ = fs::remove_file(&tmp_deb);
                return Err(PublishError::Io(io_err("create pool directory", e)));
            }
        }
        if let Err(e) = fs::rename(&tmp_deb, &deb_path) {
            let _ = fs::remove_file(&tmp_deb);
            return Err(PublishError::Io(io_err("store package archive", e)));
        }

        // 2. Stage and atomically move the metadata JSON.
        let meta_json = match serde_json::to_vec_pretty(&meta) {
            Ok(v) => v,
            Err(e) => {
                let _ = fs::remove_file(&deb_path);
                return Err(PublishError::Io(StoreIoError {
                    context: "serialize package metadata",
                    source: io::Error::other(e),
                }));
            }
        };
        if let Err(e) = write_file_synced(&tmp_meta, &meta_json) {
            let _ = fs::remove_file(&tmp_meta);
            let _ = fs::remove_file(&deb_path);
            return Err(PublishError::Io(io_err("write package metadata", e)));
        }
        if let Err(e) = fs::rename(&tmp_meta, &meta_path) {
            let _ = fs::remove_file(&tmp_meta);
            let _ = fs::remove_file(&deb_path);
            return Err(PublishError::Io(io_err("store package metadata", e)));
        }

        // 3. Rebuild indexes. On failure, roll the package back.
        match self.rebuild_locked() {
            Ok(_) => Ok(meta),
            Err(e) => {
                let _ = fs::remove_file(&meta_path);
                let _ = fs::remove_file(&deb_path);
                if let Some(parent) = deb_path.parent() {
                    let _ = fs::remove_dir(parent);
                }
                Err(PublishError::Rebuild(e))
            }
        }
    }

    /// Delete a package (archive + metadata), then rebuild indexes. When the
    /// rebuild fails the files are restored and the error is returned.
    pub fn delete(&self, name: &str, version: &str, architecture: &str) -> Result<(), DeleteError> {
        if !is_safe_identity(name, version, architecture) {
            return Err(DeleteError::NotFound);
        }
        let _guard = self.lock();

        let meta_path = self
            .metadata_dir()
            .join(metadata_file_name(name, version, architecture));
        let meta = load_meta_file(&meta_path).ok_or(DeleteError::NotFound)?;
        let deb_path = self.root.join(meta.expected_filename());

        fs::create_dir_all(self.tmp_dir())
            .map_err(|e| DeleteError::Io(io_err("create temp directory", e)))?;
        let backup_meta = self.tmp_dir().join(format!("del-meta-{}.bak", unique_id()));
        let backup_deb = self.tmp_dir().join(format!("del-deb-{}.bak", unique_id()));

        if !meta_path.is_file() {
            return Err(DeleteError::NotFound);
        }
        fs::rename(&meta_path, &backup_meta)
            .map_err(|e| DeleteError::Io(io_err("remove package metadata", e)))?;
        let had_deb = deb_path.is_file();
        if had_deb {
            if let Err(e) = fs::rename(&deb_path, &backup_deb) {
                let _ = fs::rename(&backup_meta, &meta_path);
                return Err(DeleteError::Io(io_err("remove package archive", e)));
            }
        }

        match self.rebuild_locked() {
            Ok(_) => {
                let _ = fs::remove_file(&backup_meta);
                let _ = fs::remove_file(&backup_deb);
                if had_deb {
                    if let Some(parent) = deb_path.parent() {
                        let _ = fs::remove_dir(parent);
                    }
                }
                Ok(())
            }
            Err(e) => {
                let _ = fs::rename(&backup_meta, &meta_path);
                if had_deb {
                    let _ = fs::rename(&backup_deb, &deb_path);
                }
                Err(DeleteError::Rebuild(e))
            }
        }
    }

    /// Re-scan metadata, drop entries whose `.deb` is missing, and regenerate
    /// all indexes. Serialized with publish/delete by the per-repo lock.
    pub fn rebuild(&self) -> Result<RebuildReport, RebuildError> {
        let _guard = self.lock();
        self.rebuild_locked()
    }

    /// Rebuild without taking the lock (caller already holds it).
    fn rebuild_locked(&self) -> Result<RebuildReport, RebuildError> {
        let mut packages: Vec<PackageMeta> = Vec::new();
        let meta_dir = self.metadata_dir();
        let entries = fs::read_dir(&meta_dir)
            .map_err(|e| RebuildError::Io(io_err("read metadata directory", e)))?;
        let mut paths: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let entry =
                entry.map_err(|e| RebuildError::Io(io_err("read metadata directory", e)))?;
            let path = entry.path();
            if path.is_file() {
                paths.push(path);
            }
        }
        paths.sort();

        for path in paths {
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Some(meta) = load_meta_file(&path) else {
                // Unreadable or inconsistent metadata: leave it alone but do
                // not index it.
                warn!(repo = %self.config.name, "ignoring unreadable or inconsistent metadata file");
                continue;
            };
            let deb_path = self.root.join(meta.expected_filename());
            match fs::metadata(&deb_path) {
                Ok(m) if m.is_file() => packages.push(meta),
                _ => {
                    warn!(
                        repo = %self.config.name,
                        package = %meta.name,
                        version = %meta.version,
                        architecture = %meta.architecture,
                        "dropping metadata whose package archive is missing"
                    );
                    if let Err(e) = fs::remove_file(&path) {
                        warn!(error = %e, "failed to remove orphaned metadata file");
                    }
                }
            }
        }

        let indexes = self.write_indexes(&packages, Utc::now())?;
        Ok(RebuildReport {
            packages: packages.len(),
            indexes,
        })
    }

    /// Generate indexes into a scratch directory, then swap `dists/` into place.
    fn write_indexes(
        &self,
        packages: &[PackageMeta],
        now: DateTime<Utc>,
    ) -> Result<Vec<String>, RebuildError> {
        let tmp = self.tmp_dir();
        fs::create_dir_all(&tmp)
            .map_err(|e| RebuildError::Io(io_err("create temp directory", e)))?;
        let staging = tmp.join(format!("index-{}", unique_id()));
        fs::create_dir_all(&staging)
            .map_err(|e| RebuildError::Io(io_err("create staging directory", e)))?;

        // Paid packages are never listed in the public Packages indexes; they
        // are delivered only through the authenticated store download endpoint.
        let paid = crate::commerce::read_paid_names(&self.root);
        let visible: Vec<PackageMeta> = packages
            .iter()
            .filter(|p| !paid.contains(&p.name))
            .cloned()
            .collect();
        let indexes =
            match generate_indexes(&staging, &self.config, &visible, self.signing.as_ref(), now) {
                Ok(list) => list,
                Err(e) => {
                    let _ = fs::remove_dir_all(&staging);
                    return Err(map_index_error(e));
                }
            };

        let dists = self.root.join("dists");
        let staged_dists = staging.join("dists");
        let backup = tmp.join(format!("dists-old-{}", unique_id()));
        let had_old = dists.exists();
        if had_old {
            if let Err(e) = fs::rename(&dists, &backup) {
                let _ = fs::remove_dir_all(&staging);
                return Err(RebuildError::Io(io_err("swap index directory", e)));
            }
        }
        if let Err(e) = fs::rename(&staged_dists, &dists) {
            if had_old {
                let _ = fs::rename(&backup, &dists);
            }
            let _ = fs::remove_dir_all(&staging);
            return Err(RebuildError::Io(io_err("swap index directory", e)));
        }

        // The public keyring is generated alongside the indexes when signing
        // is configured; otherwise any stale keyring is removed. A failure
        // here rolls the dists swap back so indexes and keyring never disagree.
        let keyring_path = self.root.join(crate::index::KEYRING_FILE_NAME);
        let staged_keyring = staging.join(crate::index::KEYRING_FILE_NAME);
        let keyring_result = match fs::rename(&staged_keyring, &keyring_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match fs::remove_file(&keyring_path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        };
        if let Err(e) = keyring_result {
            let _ = fs::remove_dir_all(&dists);
            if had_old {
                let _ = fs::rename(&backup, &dists);
            }
            let _ = fs::remove_dir_all(&staging);
            return Err(RebuildError::Io(io_err("swap public keyring", e)));
        }

        if had_old {
            let _ = fs::remove_dir_all(&backup);
        }
        let _ = fs::remove_dir_all(&staging);
        Ok(indexes)
    }

    /// Rebuild this repository if none of its suites has a `Release` file yet
    /// (fresh data directory). Used at startup so a new server already serves
    /// empty but valid indexes. Failures are returned for the caller to log;
    /// startup continues either way.
    pub fn ensure_initial_indexes(&self) -> Result<bool, RebuildError> {
        let has_release = self
            .config
            .suites
            .iter()
            .any(|s| self.root.join("dists").join(s).join("Release").is_file());
        if has_release {
            return Ok(false);
        }
        self.rebuild().map(|_| true)
    }
}

fn is_safe_identity(name: &str, version: &str, architecture: &str) -> bool {
    deb::is_valid_package_name(name)
        && version::is_valid_version(version)
        && crate::config::is_valid_ident(architecture)
}

fn load_meta_file(path: &Path) -> Option<PackageMeta> {
    let bytes = fs::read(path).ok()?;
    let meta: PackageMeta = serde_json::from_slice(&bytes).ok()?;
    if !metadata_is_safe(&meta) {
        return None;
    }
    let expected_name = metadata_file_name(&meta.name, &meta.version, &meta.architecture);
    match path.file_name().and_then(|n| n.to_str()) {
        Some(actual) if actual == expected_name => Some(meta),
        _ => None,
    }
}

/// A control field value is safe to serialize into an index when it contains
/// no control characters other than newline (line separator) and tab.
fn is_safe_field_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\n' || b == b'\t' || (0x20..=0x7e).contains(&b) || b >= 0x80)
}

/// Defense in depth for metadata read back from disk: besides path and
/// filename consistency, the stored control fields must be well-formed and
/// agree with the identity used for sorting, lookup and pool paths.
fn metadata_is_safe(meta: &PackageMeta) -> bool {
    use crate::deb822;

    if !meta.is_self_consistent() || meta.fields.len() > deb822::MAX_FIELDS {
        return false;
    }
    let fields_safe = meta.fields.iter().all(|f| {
        deb822::is_valid_field_name(&f.name)
            && f.value.len() <= deb822::MAX_CONTROL_BYTES
            && is_safe_field_value(&f.value)
    });
    if !fields_safe {
        return false;
    }
    let description_ok = deb822::field(&meta.fields, "Description")
        .and_then(|d| d.lines().next())
        .map(|synopsis| !synopsis.trim().is_empty())
        .unwrap_or(false);
    description_ok
        && deb822::field(&meta.fields, "Package") == Some(meta.name.as_str())
        && deb822::field(&meta.fields, "Version") == Some(meta.version.as_str())
        && deb822::field(&meta.fields, "Architecture") == Some(meta.architecture.as_str())
}

fn write_file_synced(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = fs::File::create(path)?;
    file.write_all(data)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RepoConfig, WebsiteConfig};
    use crate::deb822::ControlField;
    use crate::model::pool_rel_path;

    fn test_config(dir: &Path, signing: Option<SigningConfig>, max_upload_bytes: u64) -> Config {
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
            signing,
            website: WebsiteConfig::default(),
            root_repo: None,
            commerce: Default::default(),
            plugins: Vec::new(),
        }
    }

    fn sample_meta(name: &str, version: &str, arch: &str) -> PackageMeta {
        let pkg = deb::ParsedPackage {
            name: name.into(),
            version: version.into(),
            architecture: arch.into(),
            fields: vec![
                ControlField::new("Package", name),
                ControlField::new("Version", version),
                ControlField::new("Architecture", arch),
                ControlField::new("Description", "Sample package"),
            ],
        };
        PackageMeta::from_parsed(&pkg, "main", &compute_hashes(b"fake-deb"))
    }

    /// Place a package directly on disk (no parser involved) for rebuild/delete tests.
    fn place_package(repo: &RepoRuntime, meta: &PackageMeta, with_deb: bool) {
        let meta_path = repo.metadata_dir().join(metadata_file_name(
            &meta.name,
            &meta.version,
            &meta.architecture,
        ));
        fs::write(&meta_path, serde_json::to_vec_pretty(meta).unwrap()).unwrap();
        if with_deb {
            let deb_path = repo.root.join(&meta.filename);
            fs::create_dir_all(deb_path.parent().unwrap()).unwrap();
            fs::write(&deb_path, b"fake-deb").unwrap();
        }
    }

    #[test]
    fn open_creates_layout_and_canonicalizes_root() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let cfg = test_config(&data, None, 1024);
        let store = Store::open(&cfg).unwrap();
        assert_eq!(store.repos().len(), 1);
        let repo = store.repo("main").unwrap();
        assert!(store.repo("missing").is_none());
        assert!(repo.root().is_absolute());
        assert_eq!(repo.root(), fs::canonicalize(data.join("main")).unwrap());
        for sub in ["pool", "dists", ".sydia/metadata", ".sydia/tmp"] {
            assert!(repo.root().join(sub).is_dir(), "missing {sub}");
        }
        // Opening again (with stale tmp files) succeeds and clears tmp.
        fs::write(repo.tmp_dir().join("stale.tmp"), b"x").unwrap();
        fs::create_dir_all(repo.tmp_dir().join("stale-dir")).unwrap();
        let store = Store::open(&cfg).unwrap();
        let repo = store.repo("main").unwrap();
        assert_eq!(fs::read_dir(repo.tmp_dir()).unwrap().count(), 0);
    }

    #[test]
    fn rebuild_drops_metadata_without_deb_and_generates_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path(), None, 1024);
        let store = Store::open(&cfg).unwrap();
        let repo = store.repo("main").unwrap();

        let kept = sample_meta("kept", "1.0", "iphoneos-arm64");
        let orphan = sample_meta("orphan", "1.0", "iphoneos-arm64");
        place_package(repo, &kept, true);
        place_package(repo, &orphan, false);

        let report = repo.rebuild().unwrap();
        assert_eq!(report.packages, 1);
        assert!(report.indexes.contains(&"dists/stable/Release".to_string()));
        assert!(report
            .indexes
            .contains(&"dists/stable/main/binary-iphoneos-arm64/Packages".to_string()));

        // Orphan metadata removed, kept metadata still present.
        assert!(!repo
            .metadata_dir()
            .join(metadata_file_name("orphan", "1.0", "iphoneos-arm64"))
            .exists());
        assert!(repo
            .metadata_dir()
            .join(metadata_file_name("kept", "1.0", "iphoneos-arm64"))
            .exists());

        let packages = fs::read_to_string(
            repo.root()
                .join("dists/stable/main/binary-iphoneos-arm64/Packages"),
        )
        .unwrap_or_default();
        assert!(packages.contains("Package: kept\n"));
        assert!(!packages.contains("Package: orphan\n"));

        // Second rebuild is idempotent for Packages bytes.
        let packages_first = fs::read(
            repo.root()
                .join("dists/stable/main/binary-iphoneos-arm64/Packages"),
        )
        .unwrap();
        let report2 = repo.rebuild().unwrap();
        assert_eq!(report.packages, report2.packages);
        assert_eq!(report.indexes, report2.indexes);
        let packages_second = fs::read(
            repo.root()
                .join("dists/stable/main/binary-iphoneos-arm64/Packages"),
        )
        .unwrap();
        assert_eq!(packages_first, packages_second);

        // list/get helpers agree with what is indexed.
        assert_eq!(repo.package_count(), 1);
        let listed = repo.list_packages();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "kept");
        assert!(repo.get_package("kept", "1.0", "iphoneos-arm64").is_some());
        assert!(repo
            .get_package("orphan", "1.0", "iphoneos-arm64")
            .is_none());
        assert!(repo
            .get_package("../etc", "1.0", "iphoneos-arm64")
            .is_none());
        assert!(repo
            .get_package("kept", "1.0/../x", "iphoneos-arm64")
            .is_none());
    }

    #[test]
    fn delete_removes_files_and_updates_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path(), None, 1024);
        let store = Store::open(&cfg).unwrap();
        let repo = store.repo("main").unwrap();

        let meta = sample_meta("demo", "1.0-1", "iphoneos-arm64");
        place_package(repo, &meta, true);
        repo.rebuild().unwrap();
        assert!(repo.root().join(&meta.filename).is_file());

        assert!(matches!(
            repo.delete("nope", "1.0", "iphoneos-arm64"),
            Err(DeleteError::NotFound)
        ));
        assert!(matches!(
            repo.delete("../x", "1.0", "iphoneos-arm64"),
            Err(DeleteError::NotFound)
        ));

        repo.delete("demo", "1.0-1", "iphoneos-arm64").unwrap();
        assert!(!repo.root().join(&meta.filename).exists());
        assert!(!repo
            .metadata_dir()
            .join(metadata_file_name("demo", "1.0-1", "iphoneos-arm64"))
            .exists());
        let packages = fs::read_to_string(
            repo.root()
                .join("dists/stable/main/binary-iphoneos-arm64/Packages"),
        )
        .unwrap();
        assert!(packages.is_empty());
        assert!(matches!(
            repo.delete("demo", "1.0-1", "iphoneos-arm64"),
            Err(DeleteError::NotFound)
        ));
        // No leftover temp files after successful delete.
        assert_eq!(fs::read_dir(repo.tmp_dir()).unwrap().count(), 0);
    }

    #[test]
    fn metadata_load_rejects_inconsistent_entries() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path(), None, 1024);
        let store = Store::open(&cfg).unwrap();
        let repo = store.repo("main").unwrap();

        let mut meta = sample_meta("demo", "1.0", "iphoneos-arm64");
        meta.filename = "pool/main/d/demo/../../../etc/passwd".into();
        let path = repo
            .metadata_dir()
            .join(metadata_file_name("demo", "1.0", "iphoneos-arm64"));
        fs::write(&path, serde_json::to_vec(&meta).unwrap()).unwrap();
        assert!(repo.get_package("demo", "1.0", "iphoneos-arm64").is_none());
        let report = repo.rebuild().unwrap();
        assert_eq!(report.packages, 0);

        // Valid metadata stored under the wrong file name is also ignored.
        let good = sample_meta("good", "1.0", "iphoneos-arm64");
        place_package(repo, &good, true);
        let wrong_name = repo.metadata_dir().join("other__1.0__iphoneos-arm64.json");
        fs::rename(
            repo.metadata_dir()
                .join(metadata_file_name("good", "1.0", "iphoneos-arm64")),
            &wrong_name,
        )
        .unwrap();
        assert!(repo.get_package("good", "1.0", "iphoneos-arm64").is_none());
        assert_eq!(repo.package_count(), 0);

        // Metadata whose stored control fields disagree with its identity is
        // ignored, so a tampered record cannot inject a stanza for another name.
        let mut meta = sample_meta("tampered", "1.0", "iphoneos-arm64");
        meta.fields[0] = ControlField::new("Package", "other");
        place_package(repo, &meta, true);
        assert!(repo
            .get_package("tampered", "1.0", "iphoneos-arm64")
            .is_none());

        // Control characters in stored field values are rejected as well.
        let mut meta = sample_meta("ctrl", "1.0", "iphoneos-arm64");
        meta.fields
            .push(ControlField::new("X-Evil", "value\rInjected: 1"));
        place_package(repo, &meta, true);
        assert!(repo.get_package("ctrl", "1.0", "iphoneos-arm64").is_none());

        // A record without a usable Description synopsis is ignored.
        let mut meta = sample_meta("nodesc", "1.0", "iphoneos-arm64");
        meta.fields.retain(|f| f.name != "Description");
        place_package(repo, &meta, true);
        assert!(repo
            .get_package("nodesc", "1.0", "iphoneos-arm64")
            .is_none());

        let report = repo.rebuild().unwrap();
        assert_eq!(report.packages, 0);
        let packages = fs::read(
            repo.root()
                .join("dists/stable/main/binary-iphoneos-arm64/Packages"),
        )
        .unwrap();
        assert!(packages.is_empty());
    }

    #[test]
    fn publish_rejects_malformed_archives_and_bad_checksum() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path(), None, 1024);
        let store = Store::open(&cfg).unwrap();
        let repo = store.repo("main").unwrap();

        // Checksum mismatch is detected before parsing.
        let err = repo.publish_bytes(b"not a deb", Some("00")).unwrap_err();
        assert!(matches!(err, PublishError::ChecksumMismatch));
        let err = repo.publish_bytes(b"not a deb", None).unwrap_err();
        assert!(matches!(
            err,
            PublishError::Invalid(DebError::MalformedArchive)
        ));
        // Nothing was stored.
        assert_eq!(fs::read_dir(repo.metadata_dir()).unwrap().count(), 0);
        assert!(!repo.root().join("pool/main").exists());
    }

    #[test]
    fn ensure_initial_indexes_only_runs_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path(), None, 1024);
        let store = Store::open(&cfg).unwrap();
        let repo = store.repo("main").unwrap();
        assert!(repo.ensure_initial_indexes().unwrap());
        assert!(repo.root().join("dists/stable/Release").is_file());
        assert!(!repo.ensure_initial_indexes().unwrap());
    }

    #[test]
    fn pool_path_matches_expected_layout() {
        let meta = sample_meta("demo", "1:2.0~b1-3", "iphoneos-arm");
        assert_eq!(
            meta.filename,
            "pool/main/d/demo/demo_1:2.0~b1-3_iphoneos-arm.deb"
        );
        assert_eq!(
            meta.filename,
            pool_rel_path("main", "demo", "1:2.0~b1-3", "iphoneos-arm")
        );
    }
}
