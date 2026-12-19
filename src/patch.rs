//! Safe patch mode: make small, verified changes to a copy of a file.
//!
//! Two operations are supported:
//! - replace a text string (ASCII and/or UTF-16LE) with a same-length
//!   replacement, optionally padded when shorter;
//! - write raw bytes at a file offset, optionally verifying the bytes
//!   that are currently there (`--expect`).
//!
//! The file size never changes, which keeps offsets, section tables, and
//! most internal references valid. The CLI layer writes to a new file by
//! default and only edits in place (with a backup) when asked.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Ascii,
    Utf16Le,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pad {
    None,
    Spaces,
    Zero,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchOperation {
    Replace {
        old: String,
        new: String,
        encoding: Encoding,
        all: bool,
        occurrence: Option<usize>,
        pad: Pad,
    },
    Bytes {
        offset: usize,
        bytes: Vec<u8>,
        expect: Option<Vec<u8>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchOutcome {
    pub data: Vec<u8>,
    /// File offsets that were changed.
    pub offsets: Vec<usize>,
    pub description: String,
}

fn encode(text: &str, encoding: Encoding) -> Vec<u8> {
    match encoding {
        Encoding::Ascii => text.as_bytes().to_vec(),
        Encoding::Utf16Le => text
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect(),
        Encoding::Both => unreachable!("encode one encoding at a time"),
    }
}

fn find_occurrences(data: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > data.len() {
        return Vec::new();
    }
    let mut offsets = Vec::new();
    let mut index = 0usize;
    while index + needle.len() <= data.len() {
        if &data[index..index + needle.len()] == needle {
            offsets.push(index);
            index += needle.len().max(1);
        } else {
            index += 1;
        }
    }
    offsets
}

fn padded_replacement(
    old: &str,
    new: &str,
    encoding: Encoding,
    pad: Pad,
) -> Result<Vec<u8>, String> {
    let old_bytes = encode(old, encoding);
    let mut new_bytes = encode(new, encoding);
    if new_bytes.len() > old_bytes.len() {
        return Err(format!(
            "Replacement '{new}' is longer than '{old}' ({} > {} bytes). \
             Patch mode keeps the file size unchanged, so the replacement must fit.",
            new_bytes.len(),
            old_bytes.len()
        ));
    }
    if new_bytes.len() < old_bytes.len() {
        match pad {
            Pad::None => {
                return Err(format!(
                    "Replacement '{new}' is shorter than '{old}' ({} < {} bytes). \
                     Use a same-length replacement, or add --pad spaces / --pad zero.",
                    new_bytes.len(),
                    old_bytes.len()
                ));
            }
            Pad::Spaces => {
                while new_bytes.len() < old_bytes.len() {
                    match encoding {
                        Encoding::Utf16Le => new_bytes.extend_from_slice(&[b' ', 0]),
                        _ => new_bytes.push(b' '),
                    }
                }
            }
            Pad::Zero => new_bytes.resize(old_bytes.len(), 0),
        }
    }
    new_bytes.truncate(old_bytes.len());
    Ok(new_bytes)
}

fn apply_replace(
    data: &[u8],
    old: &str,
    new: &str,
    encoding: Encoding,
    all: bool,
    occurrence: Option<usize>,
    pad: Pad,
) -> Result<PatchOutcome, String> {
    if old.is_empty() {
        return Err("--replace text must not be empty.".to_string());
    }
    if old == new {
        return Err("Replacement text is identical to the original text.".to_string());
    }
    let encodings: &[Encoding] = match encoding {
        Encoding::Ascii => &[Encoding::Ascii],
        Encoding::Utf16Le => &[Encoding::Utf16Le],
        Encoding::Both => &[Encoding::Ascii, Encoding::Utf16Le],
    };

    // (offset, replacement bytes, encoding label)
    let mut matches: Vec<(usize, Vec<u8>, &'static str)> = Vec::new();
    for &enc in encodings {
        let needle = encode(old, enc);
        let replacement = padded_replacement(old, new, enc, pad)?;
        let label = match enc {
            Encoding::Utf16Le => "utf16le",
            _ => "ascii",
        };
        for offset in find_occurrences(data, &needle) {
            matches.push((offset, replacement.clone(), label));
        }
    }
    matches.sort_by_key(|(offset, _, _)| *offset);

    if matches.is_empty() {
        return Err(format!(
            "Text '{old}' was not found in the file. Check the spelling, or try --encoding both."
        ));
    }

    let selected: Vec<(usize, Vec<u8>, &'static str)> = if all {
        matches.clone()
    } else if let Some(number) = occurrence {
        if number == 0 || number > matches.len() {
            return Err(format!(
                "--occurrence {number} is out of range: {} match(es) found.",
                matches.len()
            ));
        }
        vec![matches[number - 1].clone()]
    } else if matches.len() == 1 {
        matches.clone()
    } else {
        let offsets: Vec<String> = matches
            .iter()
            .map(|(offset, _, label)| format!("{offset:#x} ({label})"))
            .collect();
        return Err(format!(
            "Text '{old}' occurs {} times at {}. Use --all to change every \
             occurrence, or --occurrence <n> to change just one.",
            matches.len(),
            offsets.join(", ")
        ));
    };

    let mut patched = data.to_vec();
    let mut offsets = Vec::new();
    for (offset, replacement, _) in &selected {
        patched[*offset..*offset + replacement.len()].copy_from_slice(replacement);
        offsets.push(*offset);
    }
    Ok(PatchOutcome {
        data: patched,
        offsets,
        description: format!(
            "Replaced '{old}' with '{new}' at {} location(s)",
            selected.len()
        ),
    })
}

fn apply_bytes(
    data: &[u8],
    offset: usize,
    bytes: &[u8],
    expect: Option<&[u8]>,
) -> Result<PatchOutcome, String> {
    if bytes.is_empty() {
        return Err("--bytes must not be empty.".to_string());
    }
    if offset + bytes.len() > data.len() {
        return Err(format!(
            "Patch at offset {offset:#x} with {} byte(s) goes past the end of the file ({} bytes).",
            bytes.len(),
            data.len()
        ));
    }
    if let Some(expected) = expect {
        let actual = &data[offset..offset + expected.len().min(data.len() - offset)];
        if actual != expected {
            return Err(format!(
                "Bytes at offset {offset:#x} are {} but --expect said {}. Nothing was changed.",
                to_hex(actual),
                to_hex(expected)
            ));
        }
    }
    let mut patched = data.to_vec();
    patched[offset..offset + bytes.len()].copy_from_slice(bytes);
    Ok(PatchOutcome {
        data: patched,
        offsets: vec![offset],
        description: format!(
            "Wrote {} byte(s) at offset {offset:#x}: {}",
            bytes.len(),
            to_hex(bytes)
        ),
    })
}

pub fn apply_patch(data: &[u8], operation: &PatchOperation) -> Result<PatchOutcome, String> {
    match operation {
        PatchOperation::Replace {
            old,
            new,
            encoding,
            all,
            occurrence,
            pad,
        } => apply_replace(data, old, new, *encoding, *all, *occurrence, *pad),
        PatchOperation::Bytes {
            offset,
            bytes,
            expect,
        } => apply_bytes(data, *offset, bytes, expect.as_deref()),
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parse hex like `90 90`, `9090`, `0x90,0x90`, or `90-90`.
#[allow(clippy::manual_is_multiple_of)]
pub fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = text
        .replace("0x", "")
        .replace("0X", "")
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if cleaned.is_empty() || cleaned.len() % 2 != 0 {
        return Err(format!(
            "'{text}' is not valid hex bytes. Example: --bytes \"90 90\""
        ));
    }
    let mut bytes = Vec::new();
    let chars: Vec<char> = cleaned.chars().collect();
    for pair in chars.chunks(2) {
        let value = u8::from_str_radix(&pair.iter().collect::<String>(), 16)
            .map_err(|_| format!("'{text}' is not valid hex bytes."))?;
        bytes.push(value);
    }
    Ok(bytes)
}

/// Parse an offset like `4096`, `0x1000`, or `0X1000`.
pub fn parse_offset(text: &str) -> Result<usize, String> {
    let trimmed = text.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        usize::from_str_radix(hex, 16)
            .map_err(|_| format!("'{text}' is not a valid offset. Example: --offset 0x1000"))
    } else {
        trimmed
            .parse::<usize>()
            .map_err(|_| format!("'{text}' is not a valid offset. Example: --offset 0x1000"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn replace_op(old: &str, new: &str) -> PatchOperation {
        PatchOperation::Replace {
            old: old.into(),
            new: new.into(),
            encoding: Encoding::Both,
            all: false,
            occurrence: None,
            pad: Pad::None,
        }
    }

    #[test]
    fn replaces_ascii_and_utf16_strings() {
        let mut data = b"\x00https://old.example.com\x00".to_vec();
        data.extend(
            "https://old.example.com"
                .encode_utf16()
                .flat_map(|u| u.to_le_bytes()),
        );
        let mut operation = replace_op("old.example.com", "new.example.com");
        if let PatchOperation::Replace { all, .. } = &mut operation {
            *all = true;
        }
        let outcome = apply_patch(&data, &operation).unwrap();
        assert_eq!(outcome.offsets.len(), 2);
        assert_eq!(outcome.data.len(), data.len());
        let text = String::from_utf8_lossy(&outcome.data);
        assert!(text.contains("https://new.example.com"));
        assert!(!text.contains("old.example.com"));
    }

    #[test]
    fn refuses_ambiguous_or_missing_replacements() {
        let data = b"test test test".to_vec();
        let error = apply_patch(&data, &replace_op("test", "best")).unwrap_err();
        assert!(error.contains("occurs 3 times"));
        let error = apply_patch(&data, &replace_op("missing", "present")).unwrap_err();
        assert!(error.contains("not found"));
        // Occurrence selection works.
        let mut operation = replace_op("test", "best");
        if let PatchOperation::Replace { occurrence, .. } = &mut operation {
            *occurrence = Some(2);
        }
        let outcome = apply_patch(&data, &operation).unwrap();
        assert_eq!(outcome.offsets, vec![5]);
        assert_eq!(&outcome.data, b"test best test");
    }

    #[test]
    fn length_rules_and_padding() {
        let data = b"hello world".to_vec();
        assert!(apply_patch(&data, &replace_op("hello", "hi")).is_err());
        assert!(apply_patch(&data, &replace_op("hello", "greetings")).is_err());
        let mut operation = replace_op("hello", "hi");
        if let PatchOperation::Replace { pad, .. } = &mut operation {
            *pad = Pad::Spaces;
        }
        let outcome = apply_patch(&data, &operation).unwrap();
        assert_eq!(&outcome.data, b"hi    world");
    }

    #[test]
    fn byte_patch_with_expect_verification() {
        let data = vec![0x74, 0x05, 0x90, 0x90];
        let operation = PatchOperation::Bytes {
            offset: 0,
            bytes: vec![0x90, 0x90],
            expect: Some(vec![0x74, 0x05]),
        };
        let outcome = apply_patch(&data, &operation).unwrap();
        assert_eq!(outcome.data, vec![0x90, 0x90, 0x90, 0x90]);

        let wrong = PatchOperation::Bytes {
            offset: 0,
            bytes: vec![0x90],
            expect: Some(vec![0x75]),
        };
        assert!(apply_patch(&data, &wrong).is_err());

        let out_of_bounds = PatchOperation::Bytes {
            offset: 3,
            bytes: vec![0x90, 0x90],
            expect: None,
        };
        assert!(apply_patch(&data, &out_of_bounds).is_err());
    }

    #[test]
    fn parses_hex_and_offsets() {
        assert_eq!(parse_hex("90 90").unwrap(), vec![0x90, 0x90]);
        assert_eq!(parse_hex("0x74,0x05").unwrap(), vec![0x74, 0x05]);
        assert!(parse_hex("xyz").is_err());
        assert!(parse_hex("abc").is_err());
        assert_eq!(parse_offset("0x1000").unwrap(), 4096);
        assert_eq!(parse_offset("4096").unwrap(), 4096);
        assert!(parse_offset("nope").is_err());
    }
}
