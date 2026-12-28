//! Integration tests for the strict ar / `.deb` parser, driven through the
//! public library API with Rust-built fixtures.

mod common;

use common::*;
use sydia_server::deb::{self, ArchError, DebError, MAX_CONTROL_ARCHIVE_BYTES};

fn allowed() -> Vec<String> {
    vec!["iphoneos-arm64".to_string(), "iphoneos-arm".to_string()]
}

#[test]
fn parses_valid_gzip_control_deb() {
    let bytes = make_deb("demo", "1.0-1", "iphoneos-arm64");
    let pkg = deb::parse_deb(&bytes).expect("valid gz deb");
    assert_eq!(pkg.name, "demo");
    assert_eq!(pkg.version, "1.0-1");
    assert_eq!(pkg.architecture, "iphoneos-arm64");
    assert_eq!(pkg.description_synopsis(), "Test package demo");
    assert_eq!(
        pkg.field("Maintainer"),
        Some("Sydia Tests <tests@example.invalid>")
    );
    assert_eq!(pkg.field("Section"), Some("Tweaks"));
    assert_eq!(pkg.field("Installed-Size"), Some("42"));
    assert_eq!(
        pkg.field("Depends"),
        Some("firmware (>= 1.0), mobilesubstrate")
    );
    let description = pkg.field("Description").unwrap();
    assert_eq!(
        description,
        "Test package demo\nA longer description for demo.\n.\nSecond paragraph."
    );
    // Field order is preserved.
    let names: Vec<&str> = pkg.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "Package",
            "Version",
            "Architecture",
            "Maintainer",
            "Section",
            "Installed-Size",
            "Depends",
            "Description"
        ]
    );
    assert_eq!(
        deb::validate_architecture(&pkg.architecture, &allowed()),
        Ok(())
    );
}

#[test]
fn parses_valid_xz_control_deb() {
    let control = control_file("xzpkg", "2:1.0~beta1-3", "iphoneos-arm");
    let bytes = build_deb_with(&control, "xz", "xz", "control");
    let pkg = deb::parse_deb(&bytes).expect("valid xz deb");
    assert_eq!(pkg.name, "xzpkg");
    assert_eq!(pkg.version, "2:1.0~beta1-3");
    assert_eq!(pkg.architecture, "iphoneos-arm");
}

#[test]
fn parses_plain_control_tar_and_various_data_archives() {
    let control = control_file("plainpkg", "0.1", "all");
    for data_format in ["plain", "gz", "xz", "bz2", "zst"] {
        let bytes = build_deb_with(&control, "plain", data_format, "control");
        let pkg = deb::parse_deb(&bytes)
            .unwrap_or_else(|e| panic!("data format {data_format} should be accepted: {e}"));
        assert_eq!(pkg.name, "plainpkg");
        assert_eq!(pkg.architecture, "all");
    }
    assert_eq!(deb::validate_architecture("all", &allowed()), Ok(()));
}

#[test]
fn accepts_dot_slash_control_path() {
    let control = control_file("dotpkg", "1.0", "iphoneos-arm64");
    let bytes = build_deb_with(&control, "gz", "gz", "./control");
    let pkg = deb::parse_deb(&bytes).expect("./control should be found");
    assert_eq!(pkg.name, "dotpkg");
}

#[test]
fn accepts_odd_sized_members_with_padding() {
    // "Package: odd\nVersion: 1\nArchitecture: all\nDescription: Odd\n" is 60
    // bytes; trim one char from the synopsis to make the control file odd and
    // therefore the tar/gzip lengths arbitrary. More directly: an odd-sized
    // data member (raw data.tar of odd length).
    let control = control_file("odd", "1.0", "all");
    let control_tar = build_tar(&[("control", control.as_bytes())]);
    let data_tar = vec![0u8; 1025]; // odd size, not a valid tar, but never parsed
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar", control_tar),
        ("data.tar", data_tar),
    ]);
    let pkg = deb::parse_deb(&bytes).expect("odd-sized data member should parse");
    assert_eq!(pkg.name, "odd");
}

#[test]
fn rejects_invalid_global_magic() {
    let mut bytes = make_deb("demo", "1.0", "iphoneos-arm64");
    bytes[0] = b'X';
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::MalformedArchive));
    assert_eq!(deb::parse_deb(b""), Err(DebError::MalformedArchive));
    assert_eq!(
        deb::parse_deb(b"not a deb"),
        Err(DebError::MalformedArchive)
    );
    assert_eq!(
        deb::parse_deb(b"!<arch>\n"),
        Err(DebError::MalformedArchive)
    );
}

#[test]
fn rejects_truncated_archives() {
    let bytes = make_deb("demo", "1.0", "iphoneos-arm64");
    // Cut inside the global header, inside the first member header, and at
    // several points through the archive body.
    for cut in [
        4,
        8,
        20,
        60,
        67,
        68,
        69,
        80,
        100,
        bytes.len() / 2,
        bytes.len() - 1,
    ] {
        let truncated = &bytes[..cut];
        let err = deb::parse_deb(truncated).unwrap_err();
        assert!(
            matches!(
                err,
                DebError::MalformedArchive
                    | DebError::ControlDecompress
                    | DebError::MalformedControlArchive
                    | DebError::InvalidControlFile
            ),
            "unexpected error for cut at {cut}: {err:?}"
        );
    }
}

#[test]
fn rejects_bad_member_header_magic() {
    let mut bytes = make_deb("demo", "1.0", "iphoneos-arm64");
    // Global magic is 8 bytes, member header starts at 8; its magic is at +58.
    bytes[8 + 58] = b'X';
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::MalformedArchive));
}

#[test]
fn rejects_bad_member_size_field() {
    let mut bytes = make_deb("demo", "1.0", "iphoneos-arm64");
    // Size field of the first member header: bytes 8+48..8+58.
    bytes[8 + 48..8 + 58].copy_from_slice(b"9999999999");
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::MalformedArchive));

    let mut bytes = make_deb("demo", "1.0", "iphoneos-arm64");
    bytes[8 + 48..8 + 58].copy_from_slice(b"12x       ");
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::MalformedArchive));
}

#[test]
fn rejects_missing_control_archive() {
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("data.tar.gz", b"data".to_vec()),
    ]);
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::MissingMember));
}

#[test]
fn rejects_missing_data_archive() {
    let control = control_file("nodata", "1.0", "iphoneos-arm64");
    let control_tar = gzip(&build_tar(&[("control", control.as_bytes())]));
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar.gz", control_tar),
    ]);
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::MissingMember));
}

#[test]
fn rejects_missing_debian_binary() {
    let control = control_file("nobin", "1.0", "iphoneos-arm64");
    let control_tar = gzip(&build_tar(&[("control", control.as_bytes())]));
    let bytes = build_ar(&[
        ("control.tar.gz", control_tar.clone()),
        ("data.tar", b"data".to_vec()),
    ]);
    // First member is not debian-binary.
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::MalformedArchive));

    // debian-binary present but not first.
    let bytes = build_ar(&[
        ("control.tar.gz", control_tar),
        ("debian-binary", b"2.0\n".to_vec()),
        ("data.tar", b"data".to_vec()),
    ]);
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::MalformedArchive));
}

#[test]
fn rejects_wrong_debian_binary_version() {
    for bad in [
        &b"3.0\n"[..],
        b"2.1\n",
        b"1.0\n",
        b"",
        b"two\n",
        b"2.0extra\n",
    ] {
        let control = control_file("badver", "1.0", "iphoneos-arm64");
        let control_tar = gzip(&build_tar(&[("control", control.as_bytes())]));
        let bytes = build_ar(&[
            ("debian-binary", bad.to_vec()),
            ("control.tar.gz", control_tar),
            ("data.tar.gz", b"data".to_vec()),
        ]);
        assert_eq!(
            deb::parse_deb(&bytes),
            Err(DebError::UnsupportedFormatVersion),
            "debian-binary {bad:?}"
        );
    }
}

#[test]
fn rejects_disallowed_members() {
    let control = control_file("demo", "1.0", "iphoneos-arm64");
    let control_tar = gzip(&build_tar(&[("control", control.as_bytes())]));

    // Extra signature-like member.
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar.gz", control_tar.clone()),
        ("data.tar.gz", b"data".to_vec()),
        ("_gpgorigin", b"whatever".to_vec()),
    ]);
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::DisallowedMember));

    // zstd-compressed control archive is not supported and must be a clean 400.
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar.zst", vec![0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0]),
        ("data.tar.gz", b"data".to_vec()),
    ]);
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::DisallowedMember));
    assert!(DebError::DisallowedMember.message().contains("disallowed"));

    // Arbitrary unknown member.
    for name in [
        "foo",
        "control.tar.bz2",
        "data.tar.lzma",
        "evil.sig",
        "README",
    ] {
        let bytes = build_ar(&[
            ("debian-binary", b"2.0\n".to_vec()),
            ("control.tar.gz", control_tar.clone()),
            ("data.tar.gz", b"data".to_vec()),
            (name, b"x".to_vec()),
        ]);
        assert_eq!(
            deb::parse_deb(&bytes),
            Err(DebError::DisallowedMember),
            "member {name}"
        );
    }
}

#[test]
fn rejects_duplicate_members() {
    let control = control_file("demo", "1.0", "iphoneos-arm64");
    let control_tar = gzip(&build_tar(&[("control", control.as_bytes())]));

    // Two control archives.
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar.gz", control_tar.clone()),
        ("control.tar", build_tar(&[("control", control.as_bytes())])),
        ("data.tar.gz", b"data".to_vec()),
    ]);
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::DuplicateMember));

    // Two data archives.
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar.gz", control_tar.clone()),
        ("data.tar.gz", b"data".to_vec()),
        ("data.tar.xz", b"more".to_vec()),
    ]);
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::DuplicateMember));

    // Two debian-binary members.
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar.gz", control_tar),
        ("data.tar.gz", b"data".to_vec()),
    ]);
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::DuplicateMember));
}

#[test]
fn rejects_excessive_member_count() {
    let mut members: Vec<(String, Vec<u8>)> = Vec::new();
    members.push(("debian-binary".to_string(), b"2.0\n".to_vec()));
    for _ in 0..40 {
        members.push(("debian-binary".to_string(), b"2.0\n".to_vec()));
    }
    let refs: Vec<(&str, Vec<u8>)> = members
        .iter()
        .map(|(n, d)| (n.as_str(), d.clone()))
        .collect();
    let bytes = build_ar(&refs);
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::TooManyMembers));
}

#[test]
fn rejects_control_archive_without_control_file() {
    let control_tar = gzip(&build_tar(&[("./other", b"x"), ("./md5sums", b"y")]));
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar.gz", control_tar),
        ("data.tar.gz", b"data".to_vec()),
    ]);
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::MissingControlFile));

    // A directory entry named "control" is not a regular file.
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(0);
    header.set_mode(0o755);
    header.set_entry_type(tar::EntryType::Directory);
    builder
        .append_data(&mut header, "control", &[][..])
        .unwrap();
    let tar_bytes = builder.into_inner().unwrap();
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar", tar_bytes),
        ("data.tar", b"data".to_vec()),
    ]);
    assert_eq!(
        deb::parse_deb(&bytes),
        Err(DebError::MalformedControlArchive)
    );
}

#[test]
fn rejects_duplicate_control_file_and_tar_traversal() {
    // Two control entries in the tar.
    let control = control_file("demo", "1.0", "iphoneos-arm64");
    let tar_bytes = build_tar(&[
        ("control", control.as_bytes()),
        ("./control", b"Package: x\n"),
    ]);
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar", tar_bytes),
        ("data.tar", b"data".to_vec()),
    ]);
    assert_eq!(
        deb::parse_deb(&bytes),
        Err(DebError::MalformedControlArchive)
    );

    // A tar containing a parent-traversal entry is rejected outright, even if
    // a valid control file is also present.
    let tar_bytes = build_tar_unchecked(&[("../evil", b"x"), ("control", control.as_bytes())]);
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar", tar_bytes),
        ("data.tar", b"data".to_vec()),
    ]);
    assert_eq!(
        deb::parse_deb(&bytes),
        Err(DebError::MalformedControlArchive)
    );

    // Absolute path entry.
    let tar_bytes = build_tar_unchecked(&[("/evil", b"x"), ("control", control.as_bytes())]);
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar", tar_bytes),
        ("data.tar", b"data".to_vec()),
    ]);
    assert_eq!(
        deb::parse_deb(&bytes),
        Err(DebError::MalformedControlArchive)
    );
}

#[test]
fn rejects_corrupt_control_compression() {
    for (member, payload) in [
        ("control.tar.gz", b"not gzip data".to_vec()),
        ("control.tar.xz", b"not xz data".to_vec()),
        ("control.tar.gz", Vec::new()),
        ("control.tar.xz", Vec::new()),
    ] {
        let bytes = build_ar(&[
            ("debian-binary", b"2.0\n".to_vec()),
            (member, payload),
            ("data.tar.gz", b"data".to_vec()),
        ]);
        assert_eq!(
            deb::parse_deb(&bytes),
            Err(DebError::ControlDecompress),
            "{member}"
        );
    }

    // Valid gzip, but the payload is not a tar archive.
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        (
            "control.tar.gz",
            gzip(b"this is definitely not a tar archive"),
        ),
        ("data.tar.gz", b"data".to_vec()),
    ]);
    assert!(matches!(
        deb::parse_deb(&bytes),
        Err(DebError::MalformedControlArchive) | Err(DebError::MissingControlFile)
    ));
}

#[test]
fn rejects_control_decompression_bomb() {
    // 9 MiB of zeros compresses to a few KiB but exceeds the 8 MiB cap.
    let bomb = gzip(&vec![0u8; MAX_CONTROL_ARCHIVE_BYTES + 1024 * 1024]);
    assert!(bomb.len() < 100_000, "bomb fixture should be small");
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar.gz", bomb),
        ("data.tar.gz", b"data".to_vec()),
    ]);
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::ControlTooLarge));

    // Same for raw control.tar that is too large.
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar", vec![0u8; MAX_CONTROL_ARCHIVE_BYTES + 1]),
        ("data.tar.gz", b"data".to_vec()),
    ]);
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::ControlTooLarge));
}

#[test]
fn rejects_invalid_package_identity_fields() {
    let cases: Vec<(&str, &str, &str, DebError)> = vec![
        (
            "Demo",
            "1.0",
            "iphoneos-arm64",
            DebError::InvalidPackageName,
        ),
        ("a", "1.0", "iphoneos-arm64", DebError::InvalidPackageName),
        (
            "bad_name",
            "1.0",
            "iphoneos-arm64",
            DebError::InvalidPackageName,
        ),
        (
            "-bad",
            "1.0",
            "iphoneos-arm64",
            DebError::InvalidPackageName,
        ),
        (
            "demo",
            "1.0 beta",
            "iphoneos-arm64",
            DebError::InvalidVersion,
        ),
        ("demo", "-1.0", "iphoneos-arm64", DebError::InvalidVersion),
        ("demo", "1.0-", "iphoneos-arm64", DebError::InvalidVersion),
        ("demo", "a:1.0", "iphoneos-arm64", DebError::InvalidVersion),
        ("demo", "1.0/2", "iphoneos-arm64", DebError::InvalidVersion),
        ("demo", "1.0", "../etc", DebError::InvalidArchitecture),
        (
            "demo",
            "1.0",
            "iphoneos arm64",
            DebError::InvalidArchitecture,
        ),
        ("demo", "1.0", ".hidden", DebError::InvalidArchitecture),
        ("demo", "1.0", "", DebError::InvalidArchitecture),
    ];
    for (name, version, arch, expected) in cases {
        let bytes = build_deb_with(&control_file(name, version, arch), "gz", "gz", "control");
        let err = deb::parse_deb(&bytes).unwrap_err();
        assert_eq!(
            err, expected,
            "name={name:?} version={version:?} arch={arch:?}"
        );
    }
}

#[test]
fn rejects_missing_required_fields_and_empty_description() {
    let base = "Package: demo\nVersion: 1.0\nArchitecture: iphoneos-arm64\nDescription: Demo\n";
    for (missing, expected) in [
        ("Package", DebError::MissingField("Package")),
        ("Version", DebError::MissingField("Version")),
        ("Architecture", DebError::MissingField("Architecture")),
        ("Description", DebError::MissingField("Description")),
    ] {
        let control: String = base
            .lines()
            .filter(|l| !l.starts_with(&format!("{missing}:")))
            .map(|l| format!("{l}\n"))
            .collect();
        let bytes = build_deb_with(&control, "gz", "gz", "control");
        assert_eq!(deb::parse_deb(&bytes), Err(expected), "missing {missing}");
    }

    // Blank synopsis with only a continuation line.
    let control = "Package: demo\nVersion: 1.0\nArchitecture: iphoneos-arm64\nDescription:\n Long text only\n";
    let bytes = build_deb_with(control, "gz", "gz", "control");
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::InvalidDescription));

    // Field names are case-insensitive.
    let control = "package: demo\nversion: 1.0\narchitecture: iphoneos-arm64\ndescription: Case insensitive\n";
    let bytes = build_deb_with(control, "gz", "gz", "control");
    let pkg = deb::parse_deb(&bytes).expect("case-insensitive field names");
    assert_eq!(pkg.name, "demo");
}

#[test]
fn rejects_malformed_control_files() {
    let cases: &[&str] = &[
        "",
        "\n\n",
        "this is not a control file\n",
        "Package: demo\nVersion: 1.0\nArchitecture: all\nDescription: x\nbad line without colon\n",
        "Package demo\nVersion: 1.0\n",
        "Package: demo\nPackage: other\nVersion: 1.0\nArchitecture: all\nDescription: x\n",
        "Package: demo\nVersion: 1.0\nArchitecture: all\nDescription: x\n\x01bad\n",
        "Package: demo\nVersion: 1.0\nArchitecture: all\nDescription: x\nBad Name: y\n",
    ];
    for control in cases {
        let bytes = build_deb_with(control, "gz", "gz", "control");
        let err = deb::parse_deb(&bytes).unwrap_err();
        assert!(
            matches!(
                err,
                DebError::InvalidControlFile
                    | DebError::MissingField(_)
                    | DebError::InvalidDescription
            ),
            "unexpected error {err:?} for control {control:?}"
        );
    }

    // Invalid UTF-8 in the control file.
    let bad_utf8: &[u8] =
        b"Package: demo\nVersion: 1.0\nArchitecture: all\nDescription: \xff\xfe\n";
    let control_tar = build_tar(&[("control", bad_utf8)]);
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar", control_tar),
        ("data.tar", b"data".to_vec()),
    ]);
    assert_eq!(deb::parse_deb(&bytes), Err(DebError::InvalidControlFile));

    // A control file larger than the 1 MiB cap.
    let mut huge =
        String::from("Package: demo\nVersion: 1.0\nArchitecture: all\nDescription: Demo\n");
    while huge.len() < 1024 * 1024 + 10 {
        huge.push_str(
            "X-Filler: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        );
    }
    let control_tar = build_tar(&[("control", huge.as_bytes())]);
    let bytes = build_ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar", control_tar),
        ("data.tar", b"data".to_vec()),
    ]);
    // Either rejected as too many fields or as an oversized control file.
    assert!(matches!(
        deb::parse_deb(&bytes),
        Err(DebError::InvalidControlFile)
    ));
}

#[test]
fn error_messages_are_static_and_never_echo_input() {
    let bytes = build_deb_with(
        &control_file("Demo-EVIL<script>", "1.0", "iphoneos-arm64"),
        "gz",
        "gz",
        "control",
    );
    let err = deb::parse_deb(&bytes).unwrap_err();
    assert_eq!(err, DebError::InvalidPackageName);
    assert_eq!(err.message(), "Invalid package name");
    assert!(!err.message().contains("EVIL"));
    assert!(!err.to_string().contains('<'));
}

#[test]
fn architecture_allowlist() {
    let allowed = allowed();
    assert_eq!(
        deb::validate_architecture("iphoneos-arm64", &allowed),
        Ok(())
    );
    assert_eq!(deb::validate_architecture("iphoneos-arm", &allowed), Ok(()));
    assert_eq!(deb::validate_architecture("all", &allowed), Ok(()));
    assert_eq!(
        deb::validate_architecture("amd64", &allowed),
        Err(ArchError::Unsupported)
    );
    assert_eq!(
        deb::validate_architecture("iphoneos-arm64e", &allowed),
        Err(ArchError::Unsupported)
    );
    assert_eq!(
        deb::validate_architecture("iphoneos-arm64/../x", &allowed),
        Err(ArchError::Invalid)
    );
}

#[test]
fn ar_names_are_trimmed_of_spaces_and_slashes() {
    let control = control_file("names", "1.0", "all");
    let control_tar = gzip(&build_tar(&[("control", control.as_bytes())]));
    let data = b"data".to_vec();
    let mut bytes = b"!<arch>\n".to_vec();
    // "debian-binary" with no trailing slash (space padded by ar_header).
    bytes.extend_from_slice(&ar_header("debian-binary", 4));
    bytes.extend_from_slice(b"2.0\n");
    // Slash-terminated control member.
    bytes.extend_from_slice(&ar_header("control.tar.gz/", control_tar.len()));
    bytes.extend_from_slice(&control_tar);
    if control_tar.len() % 2 == 1 {
        bytes.push(b'\n');
    }
    // Space-padded data member without a slash.
    bytes.extend_from_slice(&ar_header("data.tar.gz", data.len()));
    bytes.extend_from_slice(&data);
    if data.len() % 2 == 1 {
        bytes.push(b'\n');
    }
    let pkg =
        deb::parse_deb(&bytes).expect("names with and without slash/space padding should parse");
    assert_eq!(pkg.name, "names");
}
