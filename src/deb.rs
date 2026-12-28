//! Strict, pure-Rust parser for Debian `.deb` archives.
//!
//! A `.deb` is an `ar` archive with an allowlisted set of members:
//! `debian-binary`, exactly one control archive (`control.tar`,
//! `control.tar.gz` or `control.tar.xz`) and exactly one data archive
//! (`data.tar`, `.gz`, `.xz`, `.bz2` or `.zst`). The data archive is never
//! decompressed; the control archive is decompressed with a hard 8 MiB cap and
//! parsed with a bounded tar reader.

use crate::config;
use crate::deb822::{self, ControlError, ControlField};
use crate::version;
use flate2::read::GzDecoder;
use std::io::{Cursor, Read};
use xz2::read::XzDecoder;

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const AR_HEADER_LEN: usize = 60;
const AR_NAME_LEN: usize = 16;
const AR_MAX_MEMBERS: usize = 32;

/// Hard cap on the decompressed size of the control archive.
pub const MAX_CONTROL_ARCHIVE_BYTES: usize = 8 * 1024 * 1024;
/// Hard cap on the size of the `control` file itself.
pub const MAX_CONTROL_FILE_BYTES: usize = 1024 * 1024;
const MAX_TAR_ENTRIES: usize = 2048;

const DEBIAN_BINARY: &str = "debian-binary";
const CONTROL_MEMBERS: [&str; 3] = ["control.tar.gz", "control.tar.xz", "control.tar"];
const DATA_MEMBERS: [&str; 5] = [
    "data.tar",
    "data.tar.gz",
    "data.tar.xz",
    "data.tar.bz2",
    "data.tar.zst",
];

/// Validation failure for an uploaded `.deb`. Every message is static text
/// that never contains bytes from the uploaded archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebError {
    /// Not an ar archive, truncated, or a bad member header.
    MalformedArchive,
    /// More members than any sane `.deb` needs.
    TooManyMembers,
    /// A member name outside the allowlist (e.g. `control.tar.zst`, `_gpgorigin`).
    DisallowedMember,
    /// `debian-binary`, a control archive or a data archive is missing.
    MissingMember,
    /// More than one `debian-binary`, control archive or data archive.
    DuplicateMember,
    /// `debian-binary` does not declare format `2.0`.
    UnsupportedFormatVersion,
    /// Control archive decompresses to more than 8 MiB.
    ControlTooLarge,
    /// Control archive could not be decompressed.
    ControlDecompress,
    /// Control archive is not a valid tar, or has unsafe/duplicate entries.
    MalformedControlArchive,
    /// No `control` file inside the control archive.
    MissingControlFile,
    /// `control` file is too large, not UTF-8, or syntactically invalid.
    InvalidControlFile,
    /// A required control field is missing.
    MissingField(&'static str),
    /// `Package` does not match `^[a-z0-9][a-z0-9+.-]+$`.
    InvalidPackageName,
    /// `Version` does not match the accepted Debian version grammar.
    InvalidVersion,
    /// `Architecture` does not match `^[A-Za-z0-9][A-Za-z0-9._-]*$`.
    InvalidArchitecture,
    /// `Description` has no synopsis line.
    InvalidDescription,
}

impl DebError {
    /// Static, client-safe message.
    pub fn message(self) -> &'static str {
        match self {
            DebError::MalformedArchive => "Archive is malformed or truncated",
            DebError::TooManyMembers => "Archive contains too many members",
            DebError::DisallowedMember => "Archive contains a disallowed or unsupported member",
            DebError::MissingMember => "Archive is missing a required member",
            DebError::DuplicateMember => "Archive contains duplicate members",
            DebError::UnsupportedFormatVersion => "Unsupported archive format version",
            DebError::ControlTooLarge => "Control archive exceeds the decompressed size limit",
            DebError::ControlDecompress => "Control archive could not be decompressed",
            DebError::MalformedControlArchive => "Control archive is malformed",
            DebError::MissingControlFile => "Control archive does not contain a control file",
            DebError::InvalidControlFile => "Control file is malformed",
            DebError::MissingField(_) => "Required control field is missing",
            DebError::InvalidPackageName => "Invalid package name",
            DebError::InvalidVersion => "Invalid package version",
            DebError::InvalidArchitecture => "Invalid architecture",
            DebError::InvalidDescription => "Invalid package description",
        }
    }
}

impl std::fmt::Display for DebError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for DebError {}

/// Why an architecture was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchError {
    /// Not a syntactically valid architecture.
    Invalid,
    /// Valid, but not configured for this repository (and not `all`).
    Unsupported,
}

/// Package name: `^[a-z0-9][a-z0-9+.-]+$`, 2..=128 bytes, lowercase only.
pub fn is_valid_package_name(name: &str) -> bool {
    let b = name.as_bytes();
    if b.len() < 2 || b.len() > 128 {
        return false;
    }
    let first = b[0].is_ascii_lowercase() || b[0].is_ascii_digit();
    first
        && b[1..].iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'+' | b'.' | b'-')
        })
}

/// Check an architecture against a repository's configured architectures.
/// `all` is always accepted.
pub fn validate_architecture(arch: &str, allowed: &[String]) -> Result<(), ArchError> {
    if !config::is_valid_ident(arch) {
        return Err(ArchError::Invalid);
    }
    if arch == "all" || allowed.iter().any(|a| a == arch) {
        Ok(())
    } else {
        Err(ArchError::Unsupported)
    }
}

/// Control fields extracted from a validated `.deb`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPackage {
    pub name: String,
    pub version: String,
    pub architecture: String,
    /// All fields of the first control stanza, in their original order.
    pub fields: Vec<ControlField>,
}

impl ParsedPackage {
    pub fn field(&self, name: &str) -> Option<&str> {
        deb822::field(&self.fields, name)
    }

    /// First line of `Description`.
    pub fn description_synopsis(&self) -> &str {
        deb822::field_first_line(&self.fields, "Description")
            .unwrap_or("")
            .trim()
    }
}

/// One member of an `ar` archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArMember<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
}

/// Parse an `ar` archive with strict bounds checks.
///
/// Header layout (60 bytes): name[16], mtime[12], uid[6], gid[6], mode[8],
/// size[10], magic "`\n". Names are trimmed of trailing spaces and slashes.
/// Data is padded to an even byte offset.
pub fn parse_ar(data: &[u8]) -> Result<Vec<ArMember<'_>>, DebError> {
    if data.len() < AR_MAGIC.len() || &data[..AR_MAGIC.len()] != AR_MAGIC {
        return Err(DebError::MalformedArchive);
    }
    let mut pos = AR_MAGIC.len();
    let mut members = Vec::new();
    while pos < data.len() {
        if members.len() >= AR_MAX_MEMBERS {
            return Err(DebError::TooManyMembers);
        }
        if data.len() - pos < AR_HEADER_LEN {
            return Err(DebError::MalformedArchive);
        }
        let header = &data[pos..pos + AR_HEADER_LEN];
        if &header[58..60] != b"`\n" {
            return Err(DebError::MalformedArchive);
        }
        // Header text fields must be printable ASCII (no NUL, no control bytes).
        if header[..58].iter().any(|b| !(0x20..=0x7e).contains(b)) {
            return Err(DebError::MalformedArchive);
        }
        let name_field =
            std::str::from_utf8(&header[..AR_NAME_LEN]).map_err(|_| DebError::MalformedArchive)?;
        let name = name_field.trim_end_matches([' ', '/']);
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
        {
            return Err(DebError::MalformedArchive);
        }
        let size_field = std::str::from_utf8(&header[48..58])
            .map_err(|_| DebError::MalformedArchive)?
            .trim();
        if size_field.is_empty() || !size_field.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DebError::MalformedArchive);
        }
        let size: usize = size_field.parse().map_err(|_| DebError::MalformedArchive)?;
        let data_start = pos + AR_HEADER_LEN;
        let data_end = data_start
            .checked_add(size)
            .ok_or(DebError::MalformedArchive)?;
        if data_end > data.len() {
            return Err(DebError::MalformedArchive);
        }
        members.push(ArMember {
            name,
            data: &data[data_start..data_end],
        });
        let mut next = data_end;
        if size % 2 == 1 {
            // Odd-sized members are followed by one padding byte.
            if next >= data.len() {
                return Err(DebError::MalformedArchive);
            }
            next += 1;
        }
        pos = next;
    }
    if members.is_empty() {
        return Err(DebError::MalformedArchive);
    }
    Ok(members)
}

/// Parse and validate a `.deb` archive.
///
/// Checks performed: ar structure, member allowlist, `debian-binary` content,
/// exactly one control archive and one data archive, control archive
/// decompression limit, tar path safety, control file syntax and the required
/// `Package`, `Version`, `Architecture` and `Description` fields.
pub fn parse_deb(data: &[u8]) -> Result<ParsedPackage, DebError> {
    let members = parse_ar(data)?;

    for member in &members {
        let allowed = member.name == DEBIAN_BINARY
            || CONTROL_MEMBERS.contains(&member.name)
            || DATA_MEMBERS.contains(&member.name);
        if !allowed {
            return Err(DebError::DisallowedMember);
        }
    }
    if members[0].name != DEBIAN_BINARY {
        return Err(DebError::MalformedArchive);
    }

    let mut debian_binary: Option<&[u8]> = None;
    let mut control: Option<(&str, &[u8])> = None;
    let mut has_data = false;
    for member in &members {
        if member.name == DEBIAN_BINARY {
            if debian_binary.replace(member.data).is_some() {
                return Err(DebError::DuplicateMember);
            }
        } else if CONTROL_MEMBERS.contains(&member.name) {
            if control.replace((member.name, member.data)).is_some() {
                return Err(DebError::DuplicateMember);
            }
        } else if DATA_MEMBERS.contains(&member.name) {
            if has_data {
                return Err(DebError::DuplicateMember);
            }
            has_data = true;
        }
    }

    let Some(format_version) = debian_binary else {
        return Err(DebError::MissingMember);
    };
    if format_version.trim_ascii_end() != b"2.0" {
        return Err(DebError::UnsupportedFormatVersion);
    }
    let Some((control_name, control_data)) = control else {
        return Err(DebError::MissingMember);
    };
    if !has_data {
        return Err(DebError::MissingMember);
    }

    let control_tar = decompress_control(control_name, control_data)?;
    let control_bytes = extract_control_file(&control_tar)?;
    let fields = deb822::parse_first_stanza(&control_bytes).map_err(|e| match e {
        ControlError::MissingField(name) => DebError::MissingField(name),
        _ => DebError::InvalidControlFile,
    })?;
    validate_fields(fields)
}

fn decompress_control(name: &str, compressed: &[u8]) -> Result<Vec<u8>, DebError> {
    let limit = (MAX_CONTROL_ARCHIVE_BYTES + 1) as u64;
    let mut out = Vec::new();
    match name {
        "control.tar.gz" => {
            GzDecoder::new(compressed)
                .take(limit)
                .read_to_end(&mut out)
                .map_err(|_| DebError::ControlDecompress)?;
        }
        "control.tar.xz" => {
            XzDecoder::new(compressed)
                .take(limit)
                .read_to_end(&mut out)
                .map_err(|_| DebError::ControlDecompress)?;
        }
        "control.tar" => {
            let take = compressed.len().min(MAX_CONTROL_ARCHIVE_BYTES + 1);
            out.extend_from_slice(&compressed[..take]);
        }
        _ => return Err(DebError::DisallowedMember),
    }
    if out.len() > MAX_CONTROL_ARCHIVE_BYTES {
        return Err(DebError::ControlTooLarge);
    }
    Ok(out)
}

fn check_tar_path(path: &[u8]) -> Result<(), DebError> {
    if path.is_empty() || path.starts_with(b"/") || path.contains(&0) {
        return Err(DebError::MalformedControlArchive);
    }
    if path.split(|b| *b == b'/').any(|c| c == b"..") {
        return Err(DebError::MalformedControlArchive);
    }
    Ok(())
}

/// Walk the (already decompressed and size-limited) control tar and return the
/// contents of its `control` / `./control` regular file.
fn extract_control_file(tar_bytes: &[u8]) -> Result<Vec<u8>, DebError> {
    let mut archive = tar::Archive::new(Cursor::new(tar_bytes));
    let entries = archive
        .entries()
        .map_err(|_| DebError::MalformedControlArchive)?;
    let mut found: Option<Vec<u8>> = None;
    let mut total: u64 = 0;
    let mut count = 0usize;

    for entry in entries {
        let mut entry = entry.map_err(|_| DebError::MalformedControlArchive)?;
        count += 1;
        if count > MAX_TAR_ENTRIES {
            return Err(DebError::MalformedControlArchive);
        }
        let size = entry.size();
        total = total.saturating_add(size);
        if total > MAX_CONTROL_ARCHIVE_BYTES as u64 {
            return Err(DebError::ControlTooLarge);
        }
        let path = entry.path_bytes();
        check_tar_path(&path)?;
        let is_control = path.as_ref() == b"control" || path.as_ref() == b"./control";
        if !is_control {
            continue;
        }
        if found.is_some() {
            return Err(DebError::MalformedControlArchive);
        }
        if !entry.header().entry_type().is_file() {
            return Err(DebError::MalformedControlArchive);
        }
        if size > MAX_CONTROL_FILE_BYTES as u64 {
            return Err(DebError::InvalidControlFile);
        }
        let mut buf = Vec::with_capacity(size as usize);
        entry
            .by_ref()
            .take((MAX_CONTROL_FILE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|_| DebError::MalformedControlArchive)?;
        if buf.len() > MAX_CONTROL_FILE_BYTES || buf.len() as u64 != size {
            return Err(DebError::InvalidControlFile);
        }
        found = Some(buf);
    }

    found.ok_or(DebError::MissingControlFile)
}

fn validate_fields(fields: Vec<ControlField>) -> Result<ParsedPackage, DebError> {
    let get = |name: &str| deb822::field(&fields, name).map(str::to_string);

    let name = get("Package").ok_or(DebError::MissingField("Package"))?;
    let version = get("Version").ok_or(DebError::MissingField("Version"))?;
    let architecture = get("Architecture").ok_or(DebError::MissingField("Architecture"))?;
    let description = get("Description").ok_or(DebError::MissingField("Description"))?;

    if !is_valid_package_name(&name) {
        return Err(DebError::InvalidPackageName);
    }
    if !version::is_valid_version(&version) {
        return Err(DebError::InvalidVersion);
    }
    if !config::is_valid_ident(&architecture) {
        return Err(DebError::InvalidArchitecture);
    }
    if description.lines().next().unwrap_or("").trim().is_empty() {
        return Err(DebError::InvalidDescription);
    }

    Ok(ParsedPackage {
        name,
        version,
        architecture,
        fields,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_name_rules() {
        for ok in [
            "ab", "demo", "0x", "libfoo1", "foo-bar", "foo.bar", "foo+bar", "a0",
        ] {
            assert!(is_valid_package_name(ok), "expected valid: {ok}");
        }
        for bad in [
            "",
            "a",
            "-demo",
            ".demo",
            "Demo",
            "demo_one",
            "demo/x",
            "demo x",
            "demo\n",
            "démo",
            &"a".repeat(129),
        ] {
            assert!(!is_valid_package_name(bad), "expected invalid: {bad:?}");
        }
    }

    #[test]
    fn architecture_validation() {
        let allowed = vec!["iphoneos-arm64".to_string(), "iphoneos-arm".to_string()];
        assert_eq!(validate_architecture("iphoneos-arm64", &allowed), Ok(()));
        assert_eq!(validate_architecture("all", &allowed), Ok(()));
        assert_eq!(validate_architecture("iphoneos-arm", &allowed), Ok(()));
        assert_eq!(
            validate_architecture("amd64", &allowed),
            Err(ArchError::Unsupported)
        );
        assert_eq!(
            validate_architecture("../etc", &allowed),
            Err(ArchError::Invalid)
        );
        assert_eq!(validate_architecture("", &allowed), Err(ArchError::Invalid));
        assert_eq!(
            validate_architecture("all\n", &allowed),
            Err(ArchError::Invalid)
        );
    }

    #[test]
    fn validate_fields_requires_and_checks_each_field() {
        let base = |extra: &str| {
            let mut f = vec![
                ControlField::new("Package", "demo"),
                ControlField::new("Version", "1.0-1"),
                ControlField::new("Architecture", "iphoneos-arm64"),
                ControlField::new("Description", "Demo package"),
            ];
            for line in extra.lines().filter(|l| !l.is_empty()) {
                let (k, v) = line.split_once(':').unwrap();
                f.push(ControlField::new(k.trim(), v.trim()));
            }
            f
        };
        let ok = validate_fields(base("Maintainer: Test <test@example.com>")).unwrap();
        assert_eq!(ok.name, "demo");
        assert_eq!(ok.description_synopsis(), "Demo package");
        assert_eq!(ok.field("maintainer"), Some("Test <test@example.com>"));

        assert_eq!(
            validate_fields(vec![ControlField::new("Version", "1.0")]),
            Err(DebError::MissingField("Package"))
        );
        let mut no_version = base("");
        no_version.retain(|f| f.name != "Version");
        assert_eq!(
            validate_fields(no_version),
            Err(DebError::MissingField("Version"))
        );
        let mut no_desc = base("");
        no_desc.retain(|f| f.name != "Description");
        assert_eq!(
            validate_fields(no_desc),
            Err(DebError::MissingField("Description"))
        );

        let mut bad_name = base("");
        bad_name[0] = ControlField::new("Package", "Demo");
        assert_eq!(validate_fields(bad_name), Err(DebError::InvalidPackageName));

        let mut bad_version = base("");
        bad_version[1] = ControlField::new("Version", "1.0 beta");
        assert_eq!(validate_fields(bad_version), Err(DebError::InvalidVersion));

        let mut bad_arch = base("");
        bad_arch[2] = ControlField::new("Architecture", "../x");
        assert_eq!(
            validate_fields(bad_arch),
            Err(DebError::InvalidArchitecture)
        );

        let mut empty_desc = base("");
        empty_desc[3] = ControlField::new("Description", "\nOnly continuation");
        assert_eq!(
            validate_fields(empty_desc),
            Err(DebError::InvalidDescription)
        );
    }

    #[test]
    fn tar_path_checks() {
        assert_eq!(check_tar_path(b"control"), Ok(()));
        assert_eq!(check_tar_path(b"./control"), Ok(()));
        assert_eq!(check_tar_path(b"./sub/control"), Ok(()));
        assert_eq!(
            check_tar_path(b"../control"),
            Err(DebError::MalformedControlArchive)
        );
        assert_eq!(
            check_tar_path(b"/control"),
            Err(DebError::MalformedControlArchive)
        );
        assert_eq!(
            check_tar_path(b"a/../control"),
            Err(DebError::MalformedControlArchive)
        );
        assert_eq!(
            check_tar_path(b"control\0"),
            Err(DebError::MalformedControlArchive)
        );
        assert_eq!(check_tar_path(b""), Err(DebError::MalformedControlArchive));
    }

    #[test]
    fn ar_rejects_bad_magic_and_truncation() {
        assert_eq!(parse_ar(b"").unwrap_err(), DebError::MalformedArchive);
        assert_eq!(
            parse_ar(b"!<arch>").unwrap_err(),
            DebError::MalformedArchive
        );
        assert_eq!(
            parse_ar(b"not an archive at all").unwrap_err(),
            DebError::MalformedArchive
        );
        assert_eq!(
            parse_ar(b"!<arch>\nshort").unwrap_err(),
            DebError::MalformedArchive
        );
    }
}
