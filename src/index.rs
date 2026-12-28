//! Generation of APT repository indexes (`Packages`, `Packages.gz`,
//! `Packages.xz`, `by-hash` copies, `Release` and optional `InRelease` /
//! `Release.gpg`).
//!
//! All writers are deterministic: identical inputs and a fixed timestamp yield
//! byte-identical output (gzip mtime is forced to 0, xz carries no timestamp).

use crate::config::{RepoConfig, SigningConfig};
use crate::deb822;
use crate::hashes::{compute_hashes, FileHashes};
use crate::model::PackageMeta;
use crate::sign::{export_public_key, sign_release, SignError};
use crate::version;
use chrono::{DateTime, Utc};
use flate2::GzBuilder;
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

const GZIP_LEVEL: u32 = 6;
const XZ_LEVEL: u32 = 6;

/// Public keyring written to the repository root when signing is configured.
/// Served at `/{repo}/sydia-archive-keyring.gpg`.
pub const KEYRING_FILE_NAME: &str = "sydia-archive-keyring.gpg";

/// Control fields that uploaders may send but the server always computes
/// itself. They are stripped from the stored fields before the server's own
/// values are appended.
const FORCED_FIELDS: [&str; 7] = [
    "filename", "size", "md5sum", "sha1", "sha256", "sha512", "status",
];

/// Index generation failure.
#[derive(Debug)]
pub enum IndexError {
    Io(io::Error),
    Sign(SignError),
}

impl std::fmt::Display for IndexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IndexError::Io(e) => write!(f, "index I/O error: {e}"),
            IndexError::Sign(e) => write!(f, "index signing error: {}", e.detail()),
        }
    }
}

impl std::error::Error for IndexError {}

/// Index ordering: package name ascending (ASCII), then Debian version
/// descending, then architecture ascending as a stable tie-break.
pub fn compare_packages(a: &PackageMeta, b: &PackageMeta) -> Ordering {
    a.name
        .cmp(&b.name)
        .then_with(|| version::compare(&b.version, &a.version))
        .then_with(|| a.architecture.cmp(&b.architecture))
}

/// Render one `Packages` stanza (always ends with a newline).
///
/// Stored control fields are emitted first in their original order, minus any
/// client-supplied location/hash/status fields, followed by the authoritative
/// `Filename`, `Size` and digest fields computed by the server.
pub fn render_stanza(pkg: &PackageMeta) -> String {
    let mut out = String::new();
    for field in &pkg.fields {
        if FORCED_FIELDS
            .iter()
            .any(|f| field.name.eq_ignore_ascii_case(f))
        {
            continue;
        }
        out.push_str(&deb822::format_field(field));
        out.push('\n');
    }
    out.push_str(&format!("Filename: {}\n", pkg.filename));
    out.push_str(&format!("Size: {}\n", pkg.size));
    out.push_str(&format!("MD5sum: {}\n", pkg.md5));
    out.push_str(&format!("SHA1: {}\n", pkg.sha1));
    out.push_str(&format!("SHA256: {}\n", pkg.sha256));
    out.push_str(&format!("SHA512: {}\n", pkg.sha512));
    out
}

/// Render a full `Packages` file: stanzas separated by one blank line, file
/// ending with a newline (or empty when there are no packages).
pub fn render_packages(packages: &[&PackageMeta]) -> String {
    let mut out = String::new();
    for (i, pkg) in packages.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&render_stanza(pkg));
    }
    out
}

/// Render a `Release` file. `entries` are `(path relative to the suite dir,
/// hashes)` pairs and must already be sorted by path.
pub fn render_release(
    repo: &RepoConfig,
    suite: &str,
    architectures: &[String],
    now: DateTime<Utc>,
    entries: &[(String, FileHashes)],
) -> String {
    let mut out = String::new();
    out.push_str(&format!("Origin: {}\n", repo.origin));
    out.push_str(&format!("Label: {}\n", repo.label));
    out.push_str(&format!("Suite: {}\n", suite));
    out.push_str(&format!("Codename: {}\n", suite));
    out.push_str(&format!("Date: {}\n", now.to_rfc2822()));
    out.push_str(&format!("Architectures: {}\n", architectures.join(" ")));
    out.push_str(&format!("Components: {}\n", repo.components.join(" ")));
    out.push_str(&format!("Description: {}\n", repo.description));

    type DigestFn = fn(&FileHashes) -> &str;
    let sections: [(&str, DigestFn); 4] = [
        ("MD5Sum", |h| h.md5.as_str()),
        ("SHA1", |h| h.sha1.as_str()),
        ("SHA256", |h| h.sha256.as_str()),
        ("SHA512", |h| h.sha512.as_str()),
    ];
    for (title, digest) in sections {
        out.push_str(title);
        out.push_str(":\n");
        for (path, hashes) in entries {
            out.push_str(&format!(" {} {} {}\n", digest(hashes), hashes.size, path));
        }
    }
    out
}

/// Gzip compression with a deterministic header (mtime 0, OS byte 255).
pub fn gzip_deterministic(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), flate2::Compression::new(GZIP_LEVEL));
    encoder.write_all(data)?;
    encoder.finish()
}

/// XZ compression (CRC64 integrity check, the xz2 default).
pub fn xz_compress(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoder = xz2::write::XzEncoder::new(Vec::new(), XZ_LEVEL);
    encoder.write_all(data)?;
    encoder.finish()
}

/// Architectures indexed for a repository: the configured architectures in
/// config order, followed by any other architecture found in `packages`
/// (sorted).
pub fn index_architectures(repo: &RepoConfig, packages: &[PackageMeta]) -> Vec<String> {
    let mut archs = repo.architectures.clone();
    let extra: BTreeSet<String> = packages
        .iter()
        .map(|p| p.architecture.clone())
        .filter(|a| !archs.contains(a))
        .collect();
    archs.extend(extra);
    archs
}

/// Generate all index files for `repo` under `out_root/dists/...`.
///
/// `out_root` is a scratch directory; the caller swaps `out_root/dists` into
/// place only after this function succeeds. Returns every generated path
/// relative to the repository root (e.g. `dists/stable/Release`), sorted.
pub fn generate_indexes(
    out_root: &Path,
    repo: &RepoConfig,
    packages: &[PackageMeta],
    signing: Option<&SigningConfig>,
    now: DateTime<Utc>,
) -> Result<Vec<String>, IndexError> {
    let archs = index_architectures(repo, packages);
    let mut all_indexes: Vec<String> = Vec::new();

    for suite in &repo.suites {
        let suite_rel = format!("dists/{suite}");
        let suite_dir = out_root.join("dists").join(suite);
        let mut entries: Vec<(String, FileHashes)> = Vec::new();
        let mut suite_indexes: Vec<String> = Vec::new();

        for component in &repo.components {
            for arch in &archs {
                let mut selected: Vec<&PackageMeta> = packages
                    .iter()
                    .filter(|p| p.component == *component && p.architecture == *arch)
                    .collect();
                selected.sort_by(|a, b| compare_packages(a, b));

                let plain = render_packages(&selected).into_bytes();
                let gz = gzip_deterministic(&plain).map_err(IndexError::Io)?;
                let xz = xz_compress(&plain).map_err(IndexError::Io)?;

                let rel_dir = format!("{component}/binary-{arch}");
                let dir = suite_dir.join(component).join(format!("binary-{arch}"));
                let by_hash_rel_dir = format!("{rel_dir}/by-hash/SHA256");
                fs::create_dir_all(dir.join("by-hash").join("SHA256")).map_err(IndexError::Io)?;

                for (name, bytes) in [
                    ("Packages", plain.as_slice()),
                    ("Packages.gz", gz.as_slice()),
                    ("Packages.xz", xz.as_slice()),
                ] {
                    let hashes = compute_hashes(bytes);
                    fs::write(dir.join(name), bytes).map_err(IndexError::Io)?;
                    // by-hash copy named after the SHA-256 of this file's bytes.
                    let by_hash_rel = format!("{by_hash_rel_dir}/{}", hashes.sha256);
                    fs::write(suite_dir.join(&by_hash_rel), bytes).map_err(IndexError::Io)?;
                    entries.push((format!("{rel_dir}/{name}"), hashes));
                    suite_indexes.push(format!("{suite_rel}/{rel_dir}/{name}"));
                    suite_indexes.push(format!("{suite_rel}/{by_hash_rel}"));
                }
            }
        }

        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let release = render_release(repo, suite, &archs, now, &entries);
        fs::write(suite_dir.join("Release"), release.as_bytes()).map_err(IndexError::Io)?;
        suite_indexes.push(format!("{suite_rel}/Release"));

        if let Some(signing) = signing {
            let signed =
                sign_release(release.as_bytes(), &signing.key_id).map_err(IndexError::Sign)?;
            fs::write(suite_dir.join("InRelease"), &signed.in_release).map_err(IndexError::Io)?;
            fs::write(suite_dir.join("Release.gpg"), &signed.release_gpg)
                .map_err(IndexError::Io)?;
            suite_indexes.push(format!("{suite_rel}/InRelease"));
            suite_indexes.push(format!("{suite_rel}/Release.gpg"));
        }

        all_indexes.extend(suite_indexes);
    }

    // Export the archive keyring once per repository so clients can fetch it
    // from `/{repo}/sydia-archive-keyring.gpg`. Failing to export the public
    // key is a signing failure: the caller discards the staging directory.
    if let Some(signing) = signing {
        let keyring = export_public_key(&signing.key_id).map_err(IndexError::Sign)?;
        fs::write(out_root.join(KEYRING_FILE_NAME), &keyring).map_err(IndexError::Io)?;
        all_indexes.push(KEYRING_FILE_NAME.to_string());
    }

    all_indexes.sort();
    all_indexes.dedup();
    Ok(all_indexes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deb::ParsedPackage;
    use chrono::TimeZone;
    use flate2::read::GzDecoder;
    use std::io::Read;
    use xz2::read::XzDecoder;

    fn repo_config() -> RepoConfig {
        RepoConfig {
            name: "main".into(),
            origin: "Sydia".into(),
            label: "Sydia".into(),
            description: "Packages published with Sydia".into(),
            suites: vec!["stable".into()],
            components: vec!["main".into()],
            architectures: vec!["iphoneos-arm64".into(), "iphoneos-arm".into()],
        }
    }

    fn make_meta(
        name: &str,
        version: &str,
        arch: &str,
        component: &str,
        extra: &[(&str, &str)],
    ) -> PackageMeta {
        let mut fields = vec![
            deb822::ControlField::new("Package", name),
            deb822::ControlField::new("Version", version),
            deb822::ControlField::new("Architecture", arch),
        ];
        fields.push(deb822::ControlField::new(
            "Description",
            "Synopsis line\nLong description line.\n.\nSecond paragraph.",
        ));
        for (k, v) in extra {
            fields.push(deb822::ControlField::new(*k, *v));
        }
        let pkg = ParsedPackage {
            name: name.into(),
            version: version.into(),
            architecture: arch.into(),
            fields,
        };
        let data = format!("deb:{name}:{version}:{arch}");
        PackageMeta::from_parsed(&pkg, component, &compute_hashes(data.as_bytes()))
    }

    fn sample_packages() -> Vec<PackageMeta> {
        vec![
            make_meta("zeta", "1.0", "iphoneos-arm64", "main", &[]),
            make_meta("alpha", "1.0", "iphoneos-arm64", "main", &[]),
            make_meta("alpha", "1.0-2", "iphoneos-arm64", "main", &[]),
            make_meta("alpha", "1.0-10", "iphoneos-arm64", "main", &[]),
            make_meta("alpha", "1.0~rc1", "iphoneos-arm64", "main", &[]),
            make_meta("alpha", "1:0.1", "iphoneos-arm64", "main", &[]),
            make_meta("alpha", "9.9", "iphoneos-arm", "main", &[]),
            make_meta("beta", "2.0", "iphoneos-arm64", "other", &[]),
        ]
    }

    fn fixed_time() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 28, 18, 11, 19).unwrap()
    }

    fn read_gz(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        GzDecoder::new(data).read_to_end(&mut out).unwrap();
        out
    }

    fn read_xz(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        XzDecoder::new(data).read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn package_order_is_name_asc_version_desc_debian() {
        let mut packages = sample_packages();
        packages.retain(|p| p.architecture == "iphoneos-arm64" && p.component == "main");
        let mut refs: Vec<&PackageMeta> = packages.iter().collect();
        refs.sort_by(|a, b| compare_packages(a, b));
        let picked: Vec<(&str, &str)> = refs
            .iter()
            .map(|p| (p.name.as_str(), p.version.as_str()))
            .collect();
        assert_eq!(
            picked,
            vec![
                ("alpha", "1:0.1"),
                ("alpha", "1.0-10"),
                ("alpha", "1.0-2"),
                ("alpha", "1.0"),
                ("alpha", "1.0~rc1"),
                ("zeta", "1.0"),
            ]
        );
    }

    #[test]
    fn stanza_forces_fields_and_strips_incoming_overrides() {
        let meta = make_meta(
            "demo",
            "1.0-1",
            "iphoneos-arm64",
            "main",
            &[
                ("Filename", "pool/main/e/evil/evil.deb"),
                ("Size", "1"),
                ("MD5sum", "deadbeef"),
                ("SHA256", "deadbeef"),
                ("SHA1", "deadbeef"),
                ("SHA512", "deadbeef"),
                ("Status", "install ok installed"),
                ("Section", "Tweaks"),
                ("Maintainer", "Jane <jane@example.com>"),
                ("Depends", "firmware (>= 1.0), mobilesubstrate"),
            ],
        );
        let stanza = render_stanza(&meta);
        assert!(stanza.ends_with('\n'));
        // Incoming overrides never appear.
        assert!(!stanza.contains("evil.deb"));
        assert!(!stanza.contains("deadbeef"));
        assert!(!stanza.contains("Status:"));
        // Server-computed fields come last, in a fixed order.
        let filenames = stanza
            .lines()
            .filter(|l| l.starts_with("Filename: "))
            .count();
        assert_eq!(filenames, 1);
        let lines: Vec<&str> = stanza.lines().collect();
        let tail = &lines[lines.len() - 6..];
        assert_eq!(
            tail,
            [
                format!("Filename: {}", meta.filename).as_str(),
                format!("Size: {}", meta.size).as_str(),
                format!("MD5sum: {}", meta.md5).as_str(),
                format!("SHA1: {}", meta.sha1).as_str(),
                format!("SHA256: {}", meta.sha256).as_str(),
                format!("SHA512: {}", meta.sha512).as_str(),
            ]
        );
        // Original field order is preserved for the rest.
        let order: Vec<&str> = stanza
            .lines()
            .filter(|l| !l.starts_with(' '))
            .map(|l| l.split(':').next().unwrap())
            .collect();
        assert_eq!(
            order,
            vec![
                "Package",
                "Version",
                "Architecture",
                "Description",
                "Section",
                "Maintainer",
                "Depends",
                "Filename",
                "Size",
                "MD5sum",
                "SHA1",
                "SHA256",
                "SHA512"
            ]
        );
        // Multi-line description uses ` .` for blank continuation lines.
        assert!(stanza.contains(
            "Description: Synopsis line\n Long description line.\n .\n Second paragraph.\n"
        ));
        assert!(stanza.contains("Filename: pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb\n"));
    }

    #[test]
    fn packages_file_separates_stanzas_with_one_blank_line() {
        let a = make_meta("alpha", "1.0", "iphoneos-arm64", "main", &[]);
        let b = make_meta("beta", "1.0", "iphoneos-arm64", "main", &[]);
        let text = render_packages(&[&a, &b]);
        assert!(text.ends_with('\n'));
        assert!(!text.ends_with("\n\n"));
        assert_eq!(text.matches("\n\n").count(), 1);
        let idx = text.find("Package: beta\n").unwrap();
        assert!(text[..idx].ends_with("\n\n"));
        assert_eq!(render_packages(&[]), "");
    }

    #[test]
    fn indexes_have_expected_layout_and_contents() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo_config();
        let packages = sample_packages();
        let out = generate_indexes(dir.path(), &repo, &packages, None, fixed_time()).unwrap();

        // 2 suites? no: 1 suite, 2 components, archs = configured (2) + extra none
        let base = dir.path().join("dists/stable/main/binary-iphoneos-arm64");
        let plain = fs::read_to_string(base.join("Packages")).unwrap();
        let gz = fs::read(base.join("Packages.gz")).unwrap();
        let xz = fs::read(base.join("Packages.xz")).unwrap();
        assert_eq!(read_gz(&gz), plain.as_bytes());
        assert_eq!(read_xz(&xz), plain.as_bytes());
        // gzip header: mtime bytes 4..8 are zero and OS byte is 255.
        assert_eq!(&gz[4..8], &[0, 0, 0, 0]);
        assert_eq!(gz[9], 255);
        // Deterministic compression.
        assert_eq!(gz, gzip_deterministic(plain.as_bytes()).unwrap());
        assert_eq!(xz, xz_compress(plain.as_bytes()).unwrap());

        // Arm Packages contains only the arm package.
        let arm = fs::read_to_string(
            dir.path()
                .join("dists/stable/main/binary-iphoneos-arm/Packages"),
        )
        .unwrap();
        assert!(arm.contains("Package: alpha\nVersion: 9.9\nArchitecture: iphoneos-arm\n"));
        assert_eq!(arm.matches("Package: ").count(), 1);

        // "other" component is not configured, so beta is not indexed anywhere.
        assert!(!plain.contains("Package: beta"));
        // Ordering inside Packages.
        let positions: Vec<usize> = [
            "Version: 1:0.1\n",
            "Version: 1.0-10\n",
            "Version: 1.0-2\n",
            "Version: 1.0\n",
            "Version: 1.0~rc1\n",
            "Package: zeta\n",
        ]
        .iter()
        .map(|needle| plain.find(needle).unwrap())
        .collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]));

        // by-hash copies.
        let sha_plain = compute_hashes(plain.as_bytes()).sha256;
        let sha_gz = compute_hashes(&gz).sha256;
        let sha_xz = compute_hashes(&xz).sha256;
        let by_hash = base.join("by-hash/SHA256");
        assert_eq!(
            fs::read(by_hash.join(&sha_plain)).unwrap(),
            plain.as_bytes()
        );
        assert_eq!(fs::read(by_hash.join(&sha_gz)).unwrap(), gz);
        assert_eq!(fs::read(by_hash.join(&sha_xz)).unwrap(), xz);
        for rel in [
            "main/binary-iphoneos-arm64/Packages",
            "main/binary-iphoneos-arm64/Packages.gz",
            "main/binary-iphoneos-arm64/Packages.xz",
        ] {
            let rel = format!("dists/stable/{rel}");
            assert!(out.contains(&rel), "missing {rel} in {out:?}");
        }
        for sha in [&sha_plain, &sha_gz, &sha_xz] {
            let rel = format!("dists/stable/main/binary-iphoneos-arm64/by-hash/SHA256/{sha}");
            assert!(out.contains(&rel), "missing {rel} in {out:?}");
        }

        // Release file.
        let release = fs::read_to_string(dir.path().join("dists/stable/Release")).unwrap();
        assert!(out.contains(&"dists/stable/Release".to_string()));
        assert!(
            release.starts_with("Origin: Sydia\nLabel: Sydia\nSuite: stable\nCodename: stable\n")
        );
        assert!(release.contains("Date: Mon, 28 Dec 2026 18:11:19 +0000\n"));
        assert!(release.contains("Architectures: iphoneos-arm64 iphoneos-arm\n"));
        assert!(release.contains("Components: main\n"));
        assert!(release.contains("Description: Packages published with Sydia\n"));
        assert!(release.contains("MD5Sum:\n"));
        assert!(release.contains("SHA1:\n"));
        assert!(release.contains("SHA256:\n"));
        assert!(release.contains("SHA512:\n"));
        assert!(release.contains(&format!(
            " {} {} main/binary-iphoneos-arm64/Packages\n",
            sha_plain,
            plain.len()
        )));
        assert!(release.contains(&format!(
            " {} {} main/binary-iphoneos-arm64/Packages.gz\n",
            sha_gz,
            gz.len()
        )));
        assert!(release.contains(&format!(
            " {} {} main/binary-iphoneos-arm64/Packages.xz\n",
            sha_xz,
            xz.len()
        )));
        // by-hash files are not listed in Release.
        assert!(!release.contains("by-hash"));
        // No signing configured -> no signature files.
        assert!(!dir.path().join("dists/stable/InRelease").exists());
        assert!(!dir.path().join("dists/stable/Release.gpg").exists());
    }

    #[test]
    fn release_hashes_match_files_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo_config();
        generate_indexes(dir.path(), &repo, &sample_packages(), None, fixed_time()).unwrap();
        let suite_dir = dir.path().join("dists/stable");
        let release = fs::read_to_string(suite_dir.join("Release")).unwrap();
        let mut section = "";
        let mut checked = 0usize;
        for line in release.lines() {
            match line {
                "MD5Sum:" => {
                    section = "md5";
                    continue;
                }
                "SHA1:" => {
                    section = "sha1";
                    continue;
                }
                "SHA256:" => {
                    section = "sha256";
                    continue;
                }
                "SHA512:" => {
                    section = "sha512";
                    continue;
                }
                _ => {}
            }
            if section.is_empty() || !line.starts_with(' ') {
                continue;
            }
            let parts: Vec<&str> = line.trim().split(' ').collect();
            assert_eq!(parts.len(), 3, "bad release line: {line}");
            let (hash, size, path) = (parts[0], parts[1].parse::<u64>().unwrap(), parts[2]);
            let bytes = fs::read(suite_dir.join(path)).unwrap();
            let h = compute_hashes(&bytes);
            let expected = match section {
                "md5" => &h.md5,
                "sha1" => &h.sha1,
                "sha256" => &h.sha256,
                _ => &h.sha512,
            };
            assert_eq!(hash, expected, "hash mismatch for {path} in {section}");
            assert_eq!(size, bytes.len() as u64);
            if section == "md5" {
                checked += 1;
            }
        }
        assert_eq!(checked, 6); // 2 archs x 3 Packages variants
    }

    #[test]
    fn extra_architectures_from_packages_are_indexed() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo_config();
        let mut packages = sample_packages();
        packages.push(make_meta("allpkg", "1.0", "all", "main", &[]));
        packages.push(make_meta("future", "1.0", "iphoneos-arm64e", "main", &[]));
        let out = generate_indexes(dir.path(), &repo, &packages, None, fixed_time()).unwrap();
        let release = fs::read_to_string(dir.path().join("dists/stable/Release")).unwrap();
        assert!(
            release.contains("Architectures: iphoneos-arm64 iphoneos-arm all iphoneos-arm64e\n")
        );
        let all_packages =
            fs::read_to_string(dir.path().join("dists/stable/main/binary-all/Packages")).unwrap();
        assert!(all_packages.contains("Package: allpkg\n"));
        // `all` packages are indexed under binary-all only (exact match).
        let arm64 = fs::read_to_string(
            dir.path()
                .join("dists/stable/main/binary-iphoneos-arm64/Packages"),
        )
        .unwrap();
        assert!(!arm64.contains("Package: allpkg"));
        assert!(out.contains(&"dists/stable/main/binary-all/Packages".to_string()));
    }

    #[test]
    fn empty_repo_still_generates_empty_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo_config();
        let out = generate_indexes(dir.path(), &repo, &[], None, fixed_time()).unwrap();
        let packages = fs::read_to_string(
            dir.path()
                .join("dists/stable/main/binary-iphoneos-arm64/Packages"),
        )
        .unwrap();
        assert_eq!(packages, "");
        let gz = fs::read(
            dir.path()
                .join("dists/stable/main/binary-iphoneos-arm64/Packages.gz"),
        )
        .unwrap();
        assert_eq!(read_gz(&gz), b"");
        assert!(out.contains(&"dists/stable/Release".to_string()));
        let release = fs::read_to_string(dir.path().join("dists/stable/Release")).unwrap();
        assert!(release.contains("Architectures: iphoneos-arm64 iphoneos-arm\n"));
    }

    #[test]
    fn generation_is_deterministic_and_idempotent() {
        let repo = repo_config();
        let packages = sample_packages();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let out_a = generate_indexes(a.path(), &repo, &packages, None, fixed_time()).unwrap();
        let out_b = generate_indexes(b.path(), &repo, &packages, None, fixed_time()).unwrap();
        assert_eq!(out_a, out_b);
        // Re-running into the same directory after cleaning also matches.
        fs::remove_dir_all(a.path().join("dists")).unwrap();
        let out_a2 = generate_indexes(a.path(), &repo, &packages, None, fixed_time()).unwrap();
        assert_eq!(out_a, out_a2);

        // Compare every file byte for byte.
        fn collect(dir: &Path, root: &Path, acc: &mut Vec<(String, Vec<u8>)>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if path.is_dir() {
                    collect(&path, root, acc);
                } else {
                    let rel = path
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .to_string();
                    acc.push((rel, fs::read(&path).unwrap()));
                }
            }
        }
        let mut files_a = Vec::new();
        let mut files_b = Vec::new();
        collect(&a.path().join("dists"), a.path(), &mut files_a);
        collect(&b.path().join("dists"), b.path(), &mut files_b);
        files_a.sort();
        files_b.sort();
        assert_eq!(files_a, files_b);
        assert!(!files_a.is_empty());
    }

    #[test]
    fn multiple_components_and_suites() {
        let dir = tempfile::tempdir().unwrap();
        let mut repo = repo_config();
        repo.suites = vec!["stable".into(), "beta".into()];
        repo.components = vec!["main".into(), "testing".into()];
        let mut packages = sample_packages();
        packages.push(make_meta("gamma", "3.0", "iphoneos-arm64", "testing", &[]));
        let out = generate_indexes(dir.path(), &repo, &packages, None, fixed_time()).unwrap();
        let main_stable = fs::read_to_string(
            dir.path()
                .join("dists/stable/main/binary-iphoneos-arm64/Packages"),
        )
        .unwrap();
        let testing_stable = fs::read_to_string(
            dir.path()
                .join("dists/stable/testing/binary-iphoneos-arm64/Packages"),
        )
        .unwrap();
        assert!(main_stable.contains("Package: alpha\n"));
        assert!(!main_stable.contains("Package: gamma\n"));
        assert_eq!(testing_stable.matches("Package: ").count(), 1);
        assert!(testing_stable.contains("Package: gamma\n"));
        assert!(dir
            .path()
            .join("dists/beta/testing/binary-iphoneos-arm/Packages")
            .exists());
        assert!(out.contains(&"dists/beta/testing/binary-iphoneos-arm/Packages.xz".to_string()));
        let release_beta = fs::read_to_string(dir.path().join("dists/beta/Release")).unwrap();
        assert!(release_beta.contains("Suite: beta\nCodename: beta\n"));
        assert!(release_beta.contains("Components: main testing\n"));
        assert!(release_beta.contains(" testing/binary-iphoneos-arm64/Packages\n"));
        // Release for stable hashes reflect the stable files only.
        assert!(!release_beta.contains("dists/"));
    }
}
