//! Minimal, strict parser and serializer for Debian control (deb822) stanzas.
//!
//! Only the first stanza of a control file is read. Field values keep their
//! original order. Multi-line values are stored with `\n` separators, where
//! blank continuation lines are represented as empty strings (the ` .` form on
//! disk).

use serde::{Deserialize, Serialize};

/// Maximum size of a control file we are willing to parse.
pub const MAX_CONTROL_BYTES: usize = 1024 * 1024;
/// Maximum number of fields in one stanza.
pub const MAX_FIELDS: usize = 128;

/// A single control field, preserving the order in which it appeared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlField {
    pub name: String,
    /// First line, then any continuation lines, joined with `\n`.
    pub value: String,
}

impl ControlField {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// Errors produced while parsing a control file. Messages are static.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlError {
    TooLarge,
    InvalidUtf8,
    ControlCharacters,
    MalformedLine,
    InvalidFieldName,
    ContinuationWithoutField,
    DuplicateField,
    TooManyFields,
    MissingField(&'static str),
    EmptyDescription,
}

impl ControlError {
    pub fn message(self) -> &'static str {
        match self {
            ControlError::TooLarge => "Control file is too large",
            ControlError::InvalidUtf8 => "Control file is not valid UTF-8",
            ControlError::ControlCharacters => {
                "Control file contains disallowed control characters"
            }
            ControlError::MalformedLine => "Control file contains a malformed line",
            ControlError::InvalidFieldName => "Control file contains an invalid field name",
            ControlError::ContinuationWithoutField => {
                "Control file has a continuation line without a field"
            }
            ControlError::DuplicateField => "Control file contains a duplicate field",
            ControlError::TooManyFields => "Control file has too many fields",
            ControlError::MissingField(_) => "Required control field is missing",
            ControlError::EmptyDescription => "Package description is missing a synopsis",
        }
    }
}

impl std::fmt::Display for ControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ControlError {}

/// Validate a field name: `[A-Za-z0-9-]+`, at most 64 characters.
pub fn is_valid_field_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Look up a field value by name, case-insensitively.
pub fn field<'a>(fields: &'a [ControlField], name: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case(name))
        .map(|f| f.value.as_str())
}

/// Look up the first line of a field, case-insensitively.
pub fn field_first_line<'a>(fields: &'a [ControlField], name: &str) -> Option<&'a str> {
    field(fields, name).map(|v| v.lines().next().unwrap_or(""))
}

/// Parse the first stanza of a control file.
///
/// Rules:
/// * lines are `Field: value` (`[A-Za-z0-9-]+` before the first colon);
/// * continuation lines start with a space or tab and are attached to the
///   previous field with their leading whitespace stripped;
/// * a blank line ends the stanza; anything after it is ignored;
/// * leading blank lines before the stanza are tolerated;
/// * field names must be unique (case-insensitively);
/// * NUL and C0/C1 control characters other than tab and newline are rejected.
pub fn parse_first_stanza(input: &[u8]) -> Result<Vec<ControlField>, ControlError> {
    if input.len() > MAX_CONTROL_BYTES {
        return Err(ControlError::TooLarge);
    }
    let text = std::str::from_utf8(input).map_err(|_| ControlError::InvalidUtf8)?;
    if text
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t' && b != b'\n' && b != b'\r') || b == 0x7f)
    {
        return Err(ControlError::ControlCharacters);
    }

    let mut fields: Vec<ControlField> = Vec::new();
    let mut started = false;

    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            if started {
                break;
            }
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            let Some(current) = fields.last_mut() else {
                return Err(ControlError::ContinuationWithoutField);
            };
            let continuation = line
                .trim_start_matches([' ', '\t'])
                .trim_end_matches([' ', '\t']);
            current.value.push('\n');
            current.value.push_str(continuation);
            continue;
        }
        // A new field line.
        let Some(colon) = line.find(':') else {
            return Err(ControlError::MalformedLine);
        };
        let name = &line[..colon];
        if !is_valid_field_name(name) {
            return Err(ControlError::InvalidFieldName);
        }
        if fields.len() >= MAX_FIELDS {
            return Err(ControlError::TooManyFields);
        }
        if fields.iter().any(|f| f.name.eq_ignore_ascii_case(name)) {
            return Err(ControlError::DuplicateField);
        }
        let value = line[colon + 1..].trim_matches([' ', '\t']);
        fields.push(ControlField::new(name, value));
        started = true;
    }

    if fields.is_empty() {
        return Err(ControlError::MalformedLine);
    }
    Ok(fields)
}

/// Serialize one field in deb822 form (without the trailing newline).
///
/// Continuation lines are prefixed with a single space; blank continuation
/// lines become ` .`, the Debian convention for paragraph breaks.
pub fn format_field(field: &ControlField) -> String {
    let mut out = String::with_capacity(field.name.len() + field.value.len() + 8);
    let mut lines = field.value.split('\n');
    let first = lines.next().unwrap_or("").trim_end_matches([' ', '\t']);
    out.push_str(&field.name);
    out.push(':');
    if !first.is_empty() {
        out.push(' ');
        out.push_str(first);
    }
    for line in lines {
        let line = line.trim_end_matches([' ', '\t']);
        out.push('\n');
        if line.is_empty() || line == "." {
            out.push_str(" .");
        } else {
            out.push(' ');
            out.push_str(line);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_stanza_and_ignores_second_stanza() {
        let input = b"Package: demo\nVersion: 1.0-1\nArchitecture: iphoneos-arm64\nDescription: Short summary\n Longer text line\n .\n More text\n\nPackage: other\n";
        let fields = parse_first_stanza(input).unwrap();
        assert_eq!(fields.len(), 4);
        assert_eq!(fields[0], ControlField::new("Package", "demo"));
        assert_eq!(
            fields[3],
            ControlField::new(
                "Description",
                "Short summary\nLonger text line\n.\nMore text"
            )
        );
        assert!(field(&fields, "package") == Some("demo"));
    }

    #[test]
    fn preserves_field_order_and_case() {
        let input = b"X-Custom: one\nPackage: demo\nVersion: 1.0\n";
        let fields = parse_first_stanza(input).unwrap();
        let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["X-Custom", "Package", "Version"]);
        assert!(is_valid_field_name("X-Custom"));
    }

    #[test]
    fn folded_depends_are_joined_with_newlines() {
        let input = b"Depends: firmware (>= 1.0),\n prefs,\n mobilesubstrate\n";
        let fields = parse_first_stanza(input).unwrap();
        assert_eq!(
            fields[0].value,
            "firmware (>= 1.0),\nprefs,\nmobilesubstrate"
        );
    }

    #[test]
    fn format_field_roundtrips_multiline() {
        let original = parse_first_stanza(
            b"Description: Synopsis\n First paragraph line.\n .\n Second paragraph.\n",
        )
        .unwrap();
        let text = format_field(&original[0]);
        assert_eq!(
            text,
            "Description: Synopsis\n First paragraph line.\n .\n Second paragraph."
        );
        let reparsed = parse_first_stanza(format!("{text}\n").as_bytes()).unwrap();
        assert_eq!(reparsed, original);
    }

    #[test]
    fn format_field_handles_empty_value_and_blank_lines() {
        let f = ControlField::new("Description", "Synopsis\n\nAfter blank");
        assert_eq!(format_field(&f), "Description: Synopsis\n .\n After blank");
        let empty = ControlField::new("X-Empty", "");
        assert_eq!(format_field(&empty), "X-Empty:");
    }

    #[test]
    fn rejects_malformed_input() {
        assert_eq!(
            parse_first_stanza(b"Not a field\n"),
            Err(ControlError::MalformedLine)
        );
        assert_eq!(
            parse_first_stanza(b"Bad Name: value\n"),
            Err(ControlError::InvalidFieldName)
        );
        assert_eq!(
            parse_first_stanza(b" continuation first\n"),
            Err(ControlError::ContinuationWithoutField)
        );
        assert_eq!(
            parse_first_stanza(b"Package: a\nPackage: b\n"),
            Err(ControlError::DuplicateField)
        );
        assert_eq!(
            parse_first_stanza(b"Package: a\x00b\n"),
            Err(ControlError::ControlCharacters)
        );
        assert_eq!(
            parse_first_stanza(b"Package: a\x01b\n"),
            Err(ControlError::ControlCharacters)
        );
        assert_eq!(
            parse_first_stanza(b"Package: \xff\n"),
            Err(ControlError::InvalidUtf8)
        );
        assert_eq!(
            parse_first_stanza(b"\n\n"),
            Err(ControlError::MalformedLine)
        );
        assert_eq!(parse_first_stanza(b""), Err(ControlError::MalformedLine));
        assert_eq!(
            parse_first_stanza(b"Package name: x\n"),
            Err(ControlError::InvalidFieldName)
        );
    }

    #[test]
    fn crlf_line_endings_are_accepted() {
        let fields = parse_first_stanza(b"Package: demo\r\nVersion: 1.0\r\n\r\n").unwrap();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[1].value, "1.0");
    }

    #[test]
    fn too_many_fields_rejected() {
        let mut input = String::new();
        for i in 0..(MAX_FIELDS + 1) {
            input.push_str(&format!("X-F{i}: v\n"));
        }
        assert_eq!(
            parse_first_stanza(input.as_bytes()),
            Err(ControlError::TooManyFields)
        );
    }
}
