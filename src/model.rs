//! Persisted package metadata and API summary shapes.

use crate::config;
use crate::deb;
use crate::deb822;
use crate::hashes::FileHashes;
use serde::{Deserialize, Serialize};

/// Default `section` reported by the API when a package has no `Section`.
pub const DEFAULT_SECTION: &str = "Uncategorized";

/// Pool-relative path of a package archive:
/// `pool/<component>/<first-char>/<name>/<name>_<version>_<architecture>.deb`.
pub fn pool_rel_path(component: &str, name: &str, version: &str, architecture: &str) -> String {
    let prefix = name
        .chars()
        .next()
        .map(|c| c.to_string())
        .unwrap_or_default();
    format!("pool/{component}/{prefix}/{name}/{name}_{version}_{architecture}.deb")
}

/// Metadata file name: `<name>__<version>__<architecture>.json`.
/// None of the three identifier grammars allow `_`, so the separator is
/// unambiguous.
pub fn metadata_file_name(name: &str, version: &str, architecture: &str) -> String {
    format!("{name}__{version}__{architecture}.json")
}

/// Everything the server persists about one published package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageMeta {
    pub name: String,
    pub version: String,
    pub architecture: String,
    pub component: String,
    /// `pool/...` path relative to the repository root.
    pub filename: String,
    pub size: u64,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub sha512: String,
    pub installed_size: Option<u64>,
    pub section: Option<String>,
    pub description_synopsis: String,
    pub maintainer: Option<String>,
    pub depends: String,
    /// Control fields in their original order, as parsed from the `.deb`.
    pub fields: Vec<deb822::ControlField>,
}

impl PackageMeta {
    /// Build metadata from a validated package, its component and its hashes.
    pub fn from_parsed(pkg: &deb::ParsedPackage, component: &str, hashes: &FileHashes) -> Self {
        let section = deb822::field_first_line(&pkg.fields, "Section")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let maintainer = deb822::field_first_line(&pkg.fields, "Maintainer")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let depends = deb822::field(&pkg.fields, "Depends")
            .map(|v| v.trim().to_string())
            .unwrap_or_default();
        let installed_size = deb822::field(&pkg.fields, "Installed-Size")
            .map(str::trim)
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u64>().ok());

        PackageMeta {
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            architecture: pkg.architecture.clone(),
            component: component.to_string(),
            filename: pool_rel_path(component, &pkg.name, &pkg.version, &pkg.architecture),
            size: hashes.size,
            md5: hashes.md5.clone(),
            sha1: hashes.sha1.clone(),
            sha256: hashes.sha256.clone(),
            sha512: hashes.sha512.clone(),
            installed_size,
            section,
            description_synopsis: pkg.description_synopsis().to_string(),
            maintainer,
            depends,
            fields: pkg.fields.clone(),
        }
    }

    /// Pool-relative path recomputed from the identity fields.
    pub fn expected_filename(&self) -> String {
        pool_rel_path(
            &self.component,
            &self.name,
            &self.version,
            &self.architecture,
        )
    }

    /// True when every identity field is safe to use in a path and the stored
    /// filename matches the recomputed one.
    pub fn is_self_consistent(&self) -> bool {
        deb::is_valid_package_name(&self.name)
            && crate::version::is_valid_version(&self.version)
            && config::is_valid_ident(&self.architecture)
            && config::is_valid_ident(&self.component)
            && self.filename == self.expected_filename()
    }

    pub fn summary(&self) -> PackageSummary {
        let section = self
            .section
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_SECTION.to_string());
        PackageSummary {
            name: self.name.clone(),
            version: self.version.clone(),
            architecture: self.architecture.clone(),
            section,
            description: self.description_synopsis.clone(),
            maintainer: self.maintainer.clone(),
            sha256: self.sha256.clone(),
            size: self.size,
            installed_size: self.installed_size,
            filename: self.filename.clone(),
            depends: self.depends.clone(),
        }
    }
}

/// Compact package representation returned by the management API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackageSummary {
    pub name: String,
    pub version: String,
    pub architecture: String,
    pub section: String,
    pub description: String,
    pub maintainer: Option<String>,
    pub sha256: String,
    pub size: u64,
    pub installed_size: Option<u64>,
    pub filename: String,
    pub depends: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashes::compute_hashes;

    fn fields(pairs: &[(&str, &str)]) -> Vec<deb822::ControlField> {
        pairs
            .iter()
            .map(|(k, v)| deb822::ControlField::new(*k, *v))
            .collect()
    }

    #[test]
    fn pool_paths_and_metadata_names() {
        assert_eq!(
            pool_rel_path("main", "demo", "1.0-1", "iphoneos-arm64"),
            "pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb"
        );
        assert_eq!(
            metadata_file_name("demo", "1:1.0-1", "iphoneos-arm"),
            "demo__1:1.0-1__iphoneos-arm.json"
        );
    }

    #[test]
    fn from_parsed_extracts_summary_fields() {
        let pkg = deb::ParsedPackage {
            name: "demo".into(),
            version: "1.0-1".into(),
            architecture: "iphoneos-arm64".into(),
            fields: fields(&[
                ("Package", "demo"),
                ("Version", "1.0-1"),
                ("Architecture", "iphoneos-arm64"),
                ("Section", "Tweaks"),
                ("Maintainer", "Jane <jane@example.com>"),
                ("Depends", "firmware (>= 1.0),\nmobilesubstrate"),
                ("Installed-Size", "128"),
                ("Description", "Demo package\nLong description\n.\nMore"),
            ]),
        };
        let hashes = compute_hashes(b"deb-bytes");
        let meta = PackageMeta::from_parsed(&pkg, "main", &hashes);
        assert_eq!(
            meta.filename,
            "pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb"
        );
        assert_eq!(meta.section.as_deref(), Some("Tweaks"));
        assert_eq!(meta.maintainer.as_deref(), Some("Jane <jane@example.com>"));
        assert_eq!(meta.depends, "firmware (>= 1.0),\nmobilesubstrate");
        assert_eq!(meta.installed_size, Some(128));
        assert_eq!(meta.description_synopsis, "Demo package");
        assert!(meta.is_self_consistent());

        let summary = meta.summary();
        assert_eq!(summary.name, "demo");
        assert_eq!(summary.section, "Tweaks");
        assert_eq!(summary.description, "Demo package");
        assert_eq!(
            summary.maintainer.as_deref(),
            Some("Jane <jane@example.com>")
        );
        assert_eq!(summary.sha256, hashes.sha256);
        assert_eq!(summary.size, 9);
        assert_eq!(summary.installed_size, Some(128));
        assert_eq!(summary.filename, meta.filename);
        assert_eq!(summary.depends, "firmware (>= 1.0),\nmobilesubstrate");
    }

    #[test]
    fn defaults_when_optional_fields_absent_or_invalid() {
        let pkg = deb::ParsedPackage {
            name: "demo".into(),
            version: "1.0".into(),
            architecture: "all".into(),
            fields: fields(&[
                ("Package", "demo"),
                ("Version", "1.0"),
                ("Architecture", "all"),
                ("Installed-Size", "not-a-number"),
                ("Description", "Only a synopsis"),
            ]),
        };
        let meta = PackageMeta::from_parsed(&pkg, "main", &compute_hashes(b"x"));
        assert_eq!(meta.section, None);
        assert_eq!(meta.maintainer, None);
        assert_eq!(meta.installed_size, None);
        assert_eq!(meta.depends, "");
        let summary = meta.summary();
        assert_eq!(summary.section, "Uncategorized");
        assert_eq!(summary.description, "Only a synopsis");
    }

    #[test]
    fn consistency_check_rejects_tampered_identity() {
        let pkg = deb::ParsedPackage {
            name: "demo".into(),
            version: "1.0".into(),
            architecture: "iphoneos-arm64".into(),
            fields: fields(&[
                ("Package", "demo"),
                ("Version", "1.0"),
                ("Architecture", "iphoneos-arm64"),
                ("Description", "Demo"),
            ]),
        };
        let mut meta = PackageMeta::from_parsed(&pkg, "main", &compute_hashes(b"x"));
        assert!(meta.is_self_consistent());
        meta.filename = "pool/../../etc/passwd".into();
        assert!(!meta.is_self_consistent());
        meta.filename = "pool/main/d/demo/demo_1.0_iphoneos-arm64.deb".into();
        meta.component = "../x".into();
        assert!(!meta.is_self_consistent());
    }
}
