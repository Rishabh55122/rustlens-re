//! Header and section parsing for ELF, PE (Windows), and Mach-O files,
//! plus magic-byte detection for common containers and documents.
//!
//! Every read is bounds-checked: malformed or truncated files produce a
//! partial report instead of a panic. That matters when the input is an
//! untrusted binary.

use crate::entropy;
use crate::strings::FoundString;

#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub virtual_size: Option<u64>,
    pub entropy: f64,
    pub flags: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FormatInfo {
    pub kind: String,
    pub architecture: String,
    pub details: Vec<(String, String)>,
    pub sections: Vec<Section>,
}

impl FormatInfo {
    fn simple(kind: &str) -> Self {
        Self {
            kind: kind.to_string(),
            architecture: "unknown".to_string(),
            details: Vec::new(),
            sections: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

fn read_u16(data: &[u8], offset: usize, endian: Endian) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    let array = [bytes[0], bytes[1]];
    Some(match endian {
        Endian::Little => u16::from_le_bytes(array),
        Endian::Big => u16::from_be_bytes(array),
    })
}

fn read_u32(data: &[u8], offset: usize, endian: Endian) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    let array = [bytes[0], bytes[1], bytes[2], bytes[3]];
    Some(match endian {
        Endian::Little => u32::from_le_bytes(array),
        Endian::Big => u32::from_be_bytes(array),
    })
}

fn read_u64(data: &[u8], offset: usize, endian: Endian) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    let mut array = [0u8; 8];
    array.copy_from_slice(bytes);
    Some(match endian {
        Endian::Little => u64::from_le_bytes(array),
        Endian::Big => u64::from_be_bytes(array),
    })
}

fn slice_entropy(data: &[u8], offset: u64, size: u64) -> f64 {
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    if start >= data.len() || size == 0 {
        return 0.0;
    }
    let end = start
        .saturating_add(usize::try_from(size).unwrap_or(usize::MAX))
        .min(data.len());
    entropy(&data[start..end])
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

/// Detect the file format. `strings` is used only to refine ZIP-based
/// containers (APK/JAR) whose magic bytes are identical.
pub fn detect_format(data: &[u8], strings: &[FoundString]) -> FormatInfo {
    if data.starts_with(&[0x7f, b'E', b'L', b'F']) {
        return parse_elf(data);
    }
    if data.starts_with(b"MZ") {
        if let Some(info) = parse_pe(data) {
            return info;
        }
        let mut info = FormatInfo::simple("DOS/PE executable (MZ header, PE header not found)");
        info.details
            .push(("note".into(), "truncated or non-PE MZ file".into()));
        return info;
    }
    if let Some(info) = parse_macho(data) {
        return info;
    }
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        let has = |needle: &str| strings.iter().any(|s| s.text.contains(needle));
        if has("AndroidManifest.xml") || has("classes.dex") {
            return FormatInfo::simple("Android APK (ZIP-based)");
        }
        if has("META-INF/MANIFEST.MF") {
            return FormatInfo::simple("Java JAR (ZIP-based)");
        }
        return FormatInfo::simple("ZIP archive");
    }
    if data.starts_with(b"\0asm") {
        let mut info = FormatInfo::simple("WebAssembly module");
        if let Some(version) = read_u32(data, 4, Endian::Little) {
            info.details.push(("version".into(), version.to_string()));
        }
        return info;
    }
    if data.starts_with(b"%PDF-") {
        return FormatInfo::simple("PDF document");
    }
    if data.starts_with(&[0x89, b'P', b'N', b'G']) {
        return FormatInfo::simple("PNG image");
    }
    if data.starts_with(&[0xff, 0xd8, 0xff]) {
        return FormatInfo::simple("JPEG image");
    }
    if data.starts_with(b"GIF8") {
        return FormatInfo::simple("GIF image");
    }
    if data.starts_with(&[0x1f, 0x8b]) {
        return FormatInfo::simple("gzip compressed data");
    }
    if data.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
        return FormatInfo::simple("Java class file or Mach-O fat binary");
    }
    if !data.is_empty()
        && data
            .iter()
            .take(4096)
            .all(|&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b))
    {
        return FormatInfo::simple("Plain text");
    }
    FormatInfo::simple("Unknown binary data")
}

fn elf_machine(machine: u16) -> &'static str {
    match machine {
        3 => "x86",
        8 => "MIPS",
        20 => "PowerPC",
        21 => "PowerPC64",
        40 => "ARM",
        50 => "IA-64",
        62 => "x86_64",
        75 => "VAX",
        88 => "Renesas H8/300",
        164 => "Qualcomm Hexagon",
        165 => "ARC",
        183 => "AArch64",
        188 => "TILEpro",
        191 => "ARCv2",
        224 => "AMD GPU",
        243 => "RISC-V",
        247 => "BPF",
        252 => "LoongArch",
        _ => "unknown",
    }
}

fn parse_elf(data: &[u8]) -> FormatInfo {
    let class = data.get(4).copied().unwrap_or(0);
    let is_64 = class == 2;
    let endian = if data.get(5).copied() == Some(2) {
        Endian::Big
    } else {
        Endian::Little
    };
    let elf_type = read_u16(data, 16, endian).unwrap_or(0);
    let machine = read_u16(data, 18, endian).unwrap_or(0);

    let (entry, phoff, shoff, ehsize, phentsize, phnum, shentsize, shnum, shstrndx);
    if is_64 {
        entry = read_u64(data, 24, endian).unwrap_or(0);
        phoff = read_u64(data, 32, endian).unwrap_or(0);
        shoff = read_u64(data, 40, endian).unwrap_or(0);
        ehsize = read_u16(data, 52, endian).unwrap_or(0);
        phentsize = read_u16(data, 54, endian).unwrap_or(0);
        phnum = read_u16(data, 56, endian).unwrap_or(0);
        shentsize = read_u16(data, 58, endian).unwrap_or(0);
        shnum = read_u16(data, 60, endian).unwrap_or(0);
        shstrndx = read_u16(data, 62, endian).unwrap_or(0);
    } else {
        entry = read_u32(data, 24, endian).unwrap_or(0) as u64;
        phoff = read_u32(data, 28, endian).unwrap_or(0) as u64;
        shoff = read_u32(data, 32, endian).unwrap_or(0) as u64;
        ehsize = read_u16(data, 40, endian).unwrap_or(0);
        phentsize = read_u16(data, 42, endian).unwrap_or(0);
        phnum = read_u16(data, 44, endian).unwrap_or(0);
        shentsize = read_u16(data, 46, endian).unwrap_or(0);
        shnum = read_u16(data, 48, endian).unwrap_or(0);
        shstrndx = read_u16(data, 50, endian).unwrap_or(0);
    }

    let type_name = match elf_type {
        1 => "relocatable object",
        2 => "executable",
        3 => "shared object / PIE executable",
        4 => "core dump",
        _ => "unknown type",
    };

    let mut info = FormatInfo {
        kind: format!("ELF {}-bit {}", if is_64 { 64 } else { 32 }, type_name),
        architecture: elf_machine(machine).to_string(),
        details: vec![
            (
                "endianness".into(),
                if endian == Endian::Big {
                    "big".into()
                } else {
                    "little".into()
                },
            ),
            ("entry point".into(), format!("0x{entry:x}")),
            ("program headers".into(), phnum.to_string()),
            ("section headers".into(), shnum.to_string()),
            ("header size".into(), ehsize.to_string()),
        ],
        sections: Vec::new(),
    };
    let _ = (phoff, phentsize);

    // Parse section headers, then resolve names through the section-name
    // string table (.shstrtab).
    #[derive(Clone)]
    struct RawSection {
        name_offset: u32,
        section_type: u32,
        flags: u64,
        offset: u64,
        size: u64,
    }

    let mut raw_sections = Vec::new();
    if shoff > 0 && shentsize > 0 {
        for index in 0..shnum as usize {
            let base = match usize::try_from(shoff)
                .ok()
                .and_then(|start| start.checked_add(index * shentsize as usize))
            {
                Some(base) => base,
                None => break,
            };
            let parsed = if is_64 {
                match (
                    read_u32(data, base, endian),
                    read_u32(data, base + 4, endian),
                    read_u64(data, base + 8, endian),
                    read_u64(data, base + 24, endian),
                    read_u64(data, base + 32, endian),
                ) {
                    (Some(n), Some(t), Some(f), Some(o), Some(s)) => Some(RawSection {
                        name_offset: n,
                        section_type: t,
                        flags: f,
                        offset: o,
                        size: s,
                    }),
                    _ => None,
                }
            } else {
                match (
                    read_u32(data, base, endian),
                    read_u32(data, base + 4, endian),
                    read_u32(data, base + 8, endian),
                    read_u32(data, base + 16, endian),
                    read_u32(data, base + 20, endian),
                ) {
                    (Some(n), Some(t), Some(f), Some(o), Some(s)) => Some(RawSection {
                        name_offset: n,
                        section_type: t,
                        flags: f as u64,
                        offset: o as u64,
                        size: s as u64,
                    }),
                    _ => None,
                }
            };
            match parsed {
                Some(section) => raw_sections.push(section),
                None => break,
            }
        }
    }

    let string_table = raw_sections
        .get(shstrndx as usize)
        .and_then(|section| {
            let start = usize::try_from(section.offset).ok()?;
            let end = start
                .saturating_add(usize::try_from(section.size).unwrap_or(usize::MAX))
                .min(data.len());
            data.get(start..end)
        })
        .unwrap_or(&[]);

    for (index, section) in raw_sections.iter().enumerate() {
        let name = if (section.name_offset as usize) < string_table.len() {
            c_string(&string_table[section.name_offset as usize..])
        } else {
            String::new()
        };
        let name = if name.is_empty() && index == 0 {
            "(null)".to_string()
        } else if name.is_empty() {
            format!("[section {index}]")
        } else {
            name
        };
        let mut flags = String::new();
        if section.flags & 0x1 != 0 {
            flags.push('W');
        }
        if section.flags & 0x2 != 0 {
            flags.push('A');
        }
        if section.flags & 0x4 != 0 {
            flags.push('X');
        }
        if flags.is_empty() {
            flags.push('-');
        }
        let type_name = match section.section_type {
            0 => "NULL",
            1 => "PROGBITS",
            2 => "SYMTAB",
            3 => "STRTAB",
            4 => "RELA",
            6 => "DYNAMIC",
            7 => "NOTE",
            8 => "NOBITS",
            9 => "REL",
            11 => "DYNSYM",
            _ => "OTHER",
        };
        info.sections.push(Section {
            name,
            offset: section.offset,
            size: section.size,
            virtual_size: None,
            // NOBITS (.bss) occupies no bytes in the file.
            entropy: if section.section_type == 8 {
                0.0
            } else {
                slice_entropy(data, section.offset, section.size)
            },
            flags: format!("{flags} {type_name}"),
        });
    }

    info
}

fn pe_machine(machine: u16) -> &'static str {
    match machine {
        0x014c => "x86",
        0x8664 => "x86_64",
        0x01c0 => "ARM",
        0x01c4 => "ARMv7",
        0xaa64 => "ARM64",
        0x0200 => "IA-64",
        0x01f0 => "PowerPC",
        _ => "unknown",
    }
}

/// Convert Unix seconds to a UTC date string without external crates.
fn unix_to_utc(seconds: u32) -> String {
    if seconds == 0 {
        return "not set".to_string();
    }
    let days = (seconds / 86_400) as i64;
    let secs_of_day = seconds % 86_400;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60
    )
}

fn parse_pe(data: &[u8]) -> Option<FormatInfo> {
    let pe_offset = read_u32(data, 0x3c, Endian::Little)? as usize;
    if data.get(pe_offset..pe_offset + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = pe_offset + 4;
    let machine = read_u16(data, coff, Endian::Little)?;
    let section_count = read_u16(data, coff + 2, Endian::Little)?;
    let timestamp = read_u32(data, coff + 4, Endian::Little).unwrap_or(0);
    let optional_size = read_u16(data, coff + 16, Endian::Little)? as usize;
    let characteristics = read_u16(data, coff + 18, Endian::Little).unwrap_or(0);
    let optional = coff + 20;
    let optional_magic = read_u16(data, optional, Endian::Little).unwrap_or(0);
    let is_64 = optional_magic == 0x20b;
    let entry_rva = read_u32(data, optional + 16, Endian::Little).unwrap_or(0);
    let image_base = if is_64 {
        read_u64(data, optional + 24, Endian::Little).unwrap_or(0)
    } else {
        read_u32(data, optional + 28, Endian::Little).unwrap_or(0) as u64
    };
    let subsystem = read_u16(data, optional + 68, Endian::Little).unwrap_or(0);
    let subsystem_name = match subsystem {
        2 => "Windows GUI",
        3 => "Windows console",
        9 => "Windows CE GUI",
        10 => "EFI application",
        _ => "other/unknown",
    };
    let is_dll = characteristics & 0x2000 != 0;

    let mut info = FormatInfo {
        kind: format!(
            "Windows PE{} {}",
            if is_64 { "32+" } else { "32" },
            if is_dll { "DLL" } else { "executable" }
        ),
        architecture: pe_machine(machine).to_string(),
        details: vec![
            ("entry point RVA".into(), format!("0x{entry_rva:x}")),
            ("image base".into(), format!("0x{image_base:x}")),
            ("subsystem".into(), subsystem_name.into()),
            ("linker timestamp".into(), unix_to_utc(timestamp)),
            ("sections".into(), section_count.to_string()),
        ],
        sections: Vec::new(),
    };

    let sections_start = optional + optional_size;
    for index in 0..section_count as usize {
        let base = sections_start + index * 40;
        let name_bytes = match data.get(base..base + 8) {
            Some(bytes) => bytes,
            None => break,
        };
        let virtual_size = read_u32(data, base + 8, Endian::Little).unwrap_or(0) as u64;
        let raw_size = read_u32(data, base + 16, Endian::Little).unwrap_or(0) as u64;
        let raw_offset = read_u32(data, base + 20, Endian::Little).unwrap_or(0) as u64;
        let section_characteristics = read_u32(data, base + 36, Endian::Little).unwrap_or(0);
        let mut flags = Vec::new();
        if section_characteristics & 0x0000_0020 != 0 {
            flags.push("CODE");
        }
        if section_characteristics & 0x0000_0040 != 0 {
            flags.push("INITIALIZED");
        }
        if section_characteristics & 0x0000_0080 != 0 {
            flags.push("UNINITIALIZED");
        }
        if section_characteristics & 0x2000_0000 != 0 {
            flags.push("EXECUTE");
        }
        if section_characteristics & 0x4000_0000 != 0 {
            flags.push("READ");
        }
        if section_characteristics & 0x8000_0000 != 0 {
            flags.push("WRITE");
        }
        info.sections.push(Section {
            name: {
                let name = c_string(name_bytes);
                if name.is_empty() {
                    format!("[section {index}]")
                } else {
                    name
                }
            },
            offset: raw_offset,
            size: raw_size,
            virtual_size: Some(virtual_size),
            entropy: slice_entropy(data, raw_offset, raw_size),
            flags: if flags.is_empty() {
                "-".into()
            } else {
                flags.join("|")
            },
        });
    }

    Some(info)
}

fn macho_cpu(cpu: u32) -> &'static str {
    match cpu {
        7 => "x86",
        0x0100_0007 => "x86_64",
        12 => "ARM",
        0x0100_000c => "ARM64",
        18 => "PowerPC",
        0x0100_0012 => "PowerPC64",
        _ => "unknown",
    }
}

fn parse_macho(data: &[u8]) -> Option<FormatInfo> {
    if data.len() < 4 {
        return None;
    }
    let magic = &data[..4];

    // Fat (multi-architecture) binary: header fields are big-endian.
    if magic == [0xca, 0xfe, 0xba, 0xbe] || magic == [0xca, 0xfe, 0xba, 0xbf] {
        // Java class files share CAFEBABE; a plausible architecture count
        // and CPU types distinguish a fat Mach-O in practice.
        let count = read_u32(data, 4, Endian::Big)?;
        if count == 0 || count > 32 {
            return None;
        }
        let mut architectures = Vec::new();
        for index in 0..count as usize {
            let cpu = read_u32(data, 8 + index * 20, Endian::Big).unwrap_or(0);
            architectures.push(macho_cpu(cpu));
        }
        if architectures.iter().all(|arch| *arch == "unknown") {
            return None;
        }
        return Some(FormatInfo {
            kind: "Mach-O fat (multi-architecture) binary".into(),
            architecture: architectures.join(", "),
            details: vec![("architectures".into(), count.to_string())],
            sections: Vec::new(),
        });
    }

    let (is_64, endian) = match magic {
        [0xfe, 0xed, 0xfa, 0xce] => (false, Endian::Big),
        [0xce, 0xfa, 0xed, 0xfe] => (false, Endian::Little),
        [0xfe, 0xed, 0xfa, 0xcf] => (true, Endian::Big),
        [0xcf, 0xfa, 0xed, 0xfe] => (true, Endian::Little),
        _ => return None,
    };

    let cpu = read_u32(data, 4, endian)?;
    let file_type = read_u32(data, 12, endian).unwrap_or(0);
    let command_count = read_u32(data, 16, endian).unwrap_or(0);
    let type_name = match file_type {
        1 => "object",
        2 => "executable",
        6 => "dynamic library",
        8 => "bundle",
        10 => "dSYM companion",
        _ => "unknown type",
    };

    let mut info = FormatInfo {
        kind: format!("Mach-O {}-bit {}", if is_64 { 64 } else { 32 }, type_name),
        architecture: macho_cpu(cpu).to_string(),
        details: vec![
            (
                "endianness".into(),
                if endian == Endian::Big {
                    "big".into()
                } else {
                    "little".into()
                },
            ),
            ("load commands".into(), command_count.to_string()),
        ],
        sections: Vec::new(),
    };

    // Walk load commands looking for LC_SEGMENT / LC_SEGMENT_64 sections.
    let mut offset = if is_64 { 32usize } else { 28usize };
    for _ in 0..command_count {
        let command = match read_u32(data, offset, endian) {
            Some(value) => value,
            None => break,
        };
        let command_size = match read_u32(data, offset + 4, endian) {
            Some(value) if value >= 8 => value as usize,
            _ => break,
        };

        if command == 0x19 && is_64 {
            let segment_name = data
                .get(offset + 8..offset + 24)
                .map(c_string)
                .unwrap_or_default();
            let section_count = read_u32(data, offset + 64, endian).unwrap_or(0);
            for index in 0..section_count as usize {
                let base = offset + 72 + index * 80;
                let name = data.get(base..base + 16).map(c_string).unwrap_or_default();
                let size = read_u64(data, base + 40, endian).unwrap_or(0);
                let file_offset = read_u32(data, base + 48, endian).unwrap_or(0) as u64;
                info.sections.push(Section {
                    name: if name.is_empty() {
                        format!("[section {index}]")
                    } else {
                        name
                    },
                    offset: file_offset,
                    size,
                    virtual_size: None,
                    entropy: slice_entropy(data, file_offset, size),
                    flags: segment_name.clone(),
                });
            }
        } else if command == 0x1 && !is_64 {
            let segment_name = data
                .get(offset + 8..offset + 24)
                .map(c_string)
                .unwrap_or_default();
            let section_count = read_u32(data, offset + 48, endian).unwrap_or(0);
            for index in 0..section_count as usize {
                let base = offset + 56 + index * 68;
                let name = data.get(base..base + 16).map(c_string).unwrap_or_default();
                let size = read_u32(data, base + 36, endian).unwrap_or(0) as u64;
                let file_offset = read_u32(data, base + 40, endian).unwrap_or(0) as u64;
                info.sections.push(Section {
                    name: if name.is_empty() {
                        format!("[section {index}]")
                    } else {
                        name
                    },
                    offset: file_offset,
                    size,
                    virtual_size: None,
                    entropy: slice_entropy(data, file_offset, size),
                    flags: segment_name.clone(),
                });
            }
        }

        offset = match offset.checked_add(command_size) {
            Some(next) if next <= data.len() => next,
            _ => break,
        };
    }

    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_minimal_elf64() {
        let mut data = vec![0u8; 64];
        data[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        data[4] = 2; // 64-bit
        data[5] = 1; // little-endian
        data[16..18].copy_from_slice(&2u16.to_le_bytes()); // executable
        data[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        let info = detect_format(&data, &[]);
        assert!(info.kind.contains("ELF 64-bit"));
        assert_eq!(info.architecture, "x86_64");
    }

    #[test]
    fn detects_minimal_pe() {
        let mut data = vec![0u8; 512];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&128u32.to_le_bytes());
        data[128..132].copy_from_slice(b"PE\0\0");
        data[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
        data[134..136].copy_from_slice(&1u16.to_le_bytes()); // one section
        data[148..150].copy_from_slice(&240u16.to_le_bytes()); // optional size
        data[152..154].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        let section = 152 + 240;
        data[section..section + 5].copy_from_slice(b".text");
        data[section + 16..section + 20].copy_from_slice(&16u32.to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&496u32.to_le_bytes());
        let info = detect_format(&data, &[]);
        assert!(info.kind.contains("Windows PE32+"));
        assert_eq!(info.architecture, "x86_64");
        assert_eq!(info.sections[0].name, ".text");
    }

    #[test]
    fn truncated_files_do_not_panic() {
        for data in [&b"\x7fELF"[..], b"MZ", b"\xcf\xfa\xed\xfe", b"PK\x03\x04"] {
            let _ = detect_format(data, &[]);
        }
    }

    #[test]
    fn timestamp_conversion() {
        assert_eq!(unix_to_utc(0), "not set");
        assert_eq!(unix_to_utc(1_700_000_000), "2023-11-14 22:13:20 UTC");
    }
}
