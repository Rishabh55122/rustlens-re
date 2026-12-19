//! Header, section, import, and export parsing for ELF, PE (Windows), and
//! Mach-O files, plus magic-byte detection for common containers.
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

/// A symbol this file expects another library to provide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    /// Library name when the format records it per symbol. ELF records
    /// needed libraries separately, so this may be empty there.
    pub library: String,
    pub name: String,
    pub ordinal: Option<u64>,
    /// IAT slot RVA (PE) or symbol value when meaningful.
    pub address: Option<u64>,
    pub delay_load: bool,
}

/// A symbol this file provides to other code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    pub name: String,
    pub ordinal: Option<u64>,
    pub address: Option<u64>,
    /// PE forwarded export target, e.g. `NTDLL.RtlFoo`.
    pub forwarder: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FormatInfo {
    pub kind: String,
    pub architecture: String,
    pub details: Vec<(String, String)>,
    pub sections: Vec<Section>,
    /// Linked library dependencies (DT_NEEDED, PE import DLLs, Mach-O dylibs).
    pub libraries: Vec<String>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
}

impl FormatInfo {
    fn simple(kind: &str) -> Self {
        Self {
            kind: kind.to_string(),
            architecture: "unknown".to_string(),
            details: Vec::new(),
            sections: Vec::new(),
            libraries: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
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

/// Safety cap so a malformed header cannot make the report unbounded.
const MAX_SYMBOLS: usize = 100_000;

fn c_string_at(data: &[u8], offset: usize) -> Option<String> {
    let bytes = data.get(offset..)?;
    let text = c_string(bytes);
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn string_in_table(table: &[u8], offset: usize) -> Option<String> {
    let bytes = table.get(offset..)?;
    let text = c_string(bytes);
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !value.is_empty() && !list.contains(&value) {
        list.push(value);
    }
}

fn finish_symbols(info: &mut FormatInfo) {
    info.imports.truncate(MAX_SYMBOLS);
    info.exports.truncate(MAX_SYMBOLS);
    info.imports.sort_by(|a, b| {
        a.library
            .to_ascii_lowercase()
            .cmp(&b.library.to_ascii_lowercase())
            .then(a.name.cmp(&b.name))
            .then(a.ordinal.cmp(&b.ordinal))
            .then(a.address.cmp(&b.address))
    });
    info.imports.dedup();
    info.exports.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then(a.ordinal.cmp(&b.ordinal))
            .then(a.address.cmp(&b.address))
    });
    info.exports.dedup();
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

#[derive(Clone)]
struct ElfSection {
    name_offset: u32,
    section_type: u32,
    flags: u64,
    offset: u64,
    size: u64,
    link: u32,
    entry_size: u64,
}

struct ElfSegment {
    kind: u32,
    offset: u64,
    vaddr: u64,
    file_size: u64,
}

fn elf_segments(
    data: &[u8],
    is_64: bool,
    endian: Endian,
    phoff: u64,
    phentsize: u16,
    phnum: u16,
) -> Vec<ElfSegment> {
    let mut segments = Vec::new();
    if phoff == 0 || phentsize == 0 {
        return segments;
    }
    for index in 0..phnum as usize {
        let base = match usize::try_from(phoff)
            .ok()
            .and_then(|start| start.checked_add(index * phentsize as usize))
        {
            Some(base) => base,
            None => break,
        };
        let kind = match read_u32(data, base, endian) {
            Some(kind) => kind,
            None => break,
        };
        let segment = if is_64 {
            ElfSegment {
                kind,
                offset: read_u64(data, base + 8, endian).unwrap_or(0),
                vaddr: read_u64(data, base + 16, endian).unwrap_or(0),
                file_size: read_u64(data, base + 32, endian).unwrap_or(0),
            }
        } else {
            ElfSegment {
                kind,
                offset: read_u32(data, base + 4, endian).unwrap_or(0) as u64,
                vaddr: read_u32(data, base + 8, endian).unwrap_or(0) as u64,
                file_size: read_u32(data, base + 16, endian).unwrap_or(0) as u64,
            }
        };
        segments.push(segment);
    }
    segments
}

fn elf_vaddr_to_offset(segments: &[ElfSegment], vaddr: u64, data_len: usize) -> Option<usize> {
    for segment in segments.iter().filter(|s| s.kind == 1) {
        // PT_LOAD
        if vaddr >= segment.vaddr && vaddr < segment.vaddr.saturating_add(segment.file_size) {
            let offset = segment.offset.checked_add(vaddr - segment.vaddr)?;
            return usize::try_from(offset).ok().filter(|o| *o < data_len);
        }
    }
    // Some simple ELF files use virtual addresses equal to file offsets.
    usize::try_from(vaddr).ok().filter(|o| *o < data_len)
}

fn elf_slice<'a>(data: &'a [u8], offset: u64, size: u64) -> &'a [u8] {
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    if start >= data.len() {
        return &[];
    }
    let end = start
        .saturating_add(usize::try_from(size).unwrap_or(usize::MAX))
        .min(data.len());
    &data[start..end]
}

#[allow(clippy::too_many_arguments)]
fn parse_elf_symbols(
    data: &[u8],
    is_64: bool,
    endian: Endian,
    phoff: u64,
    phentsize: u16,
    phnum: u16,
    sections: &[ElfSection],
    info: &mut FormatInfo,
) {
    let segments = elf_segments(data, is_64, endian, phoff, phentsize, phnum);

    // ---- Dynamic table: needed libraries, string/symbol table locations.
    let dynamic_range = segments
        .iter()
        .find(|s| s.kind == 2) // PT_DYNAMIC
        .map(|s| (s.offset, s.file_size))
        .or_else(|| {
            sections
                .iter()
                .find(|s| s.section_type == 6) // SHT_DYNAMIC
                .map(|s| (s.offset, s.size))
        });

    let mut needed_offsets: Vec<u64> = Vec::new();
    let mut dyn_strtab_vaddr = 0u64;
    let mut dyn_symtab_vaddr = 0u64;
    let mut dyn_strsz = 0u64;
    let mut dyn_syment = 0u64;
    let mut hash_vaddr = 0u64;
    let mut gnu_hash_vaddr = 0u64;

    if let Some((offset, size)) = dynamic_range {
        let entry_size = if is_64 { 16usize } else { 8usize };
        let count = (size as usize / entry_size).min(10_000);
        for index in 0..count {
            let base = match usize::try_from(offset)
                .ok()
                .and_then(|start| start.checked_add(index * entry_size))
            {
                Some(base) => base,
                None => break,
            };
            let (tag, value) = if is_64 {
                match (
                    read_u64(data, base, endian),
                    read_u64(data, base + 8, endian),
                ) {
                    (Some(tag), Some(value)) => (tag as i64, value),
                    _ => break,
                }
            } else {
                match (
                    read_u32(data, base, endian),
                    read_u32(data, base + 4, endian),
                ) {
                    (Some(tag), Some(value)) => (tag as i32 as i64, value as u64),
                    _ => break,
                }
            };
            match tag {
                0 => break,                            // DT_NULL
                1 => needed_offsets.push(value),       // DT_NEEDED
                4 => hash_vaddr = value,               // DT_HASH
                5 => dyn_strtab_vaddr = value,         // DT_STRTAB
                6 => dyn_symtab_vaddr = value,         // DT_SYMTAB
                10 => dyn_strsz = value,               // DT_STRSZ
                11 => dyn_syment = value,              // DT_SYMENT
                0x6fff_fef5 => gnu_hash_vaddr = value, // DT_GNU_HASH
                _ => {}
            }
        }
    }

    // ---- Locate the symbol table and its string table.
    // Prefer .dynsym (present in executables/shared libraries); fall back
    // to .symtab for relocatable objects. If section headers were stripped,
    // use the dynamic table pointers instead.
    let default_entry_size: u64 = if is_64 { 24 } else { 16 };
    let mut symtab: Option<(usize, usize, u64)> = None; // offset, count, entry size
    let mut strtab: &[u8] = &[];

    let symbol_section = sections
        .iter()
        .find(|s| s.section_type == 11) // SHT_DYNSYM
        .or_else(|| sections.iter().find(|s| s.section_type == 2)); // SHT_SYMTAB
    if let Some(section) = symbol_section {
        let entry_size = if section.entry_size > 0 {
            section.entry_size
        } else {
            default_entry_size
        };
        if let Ok(offset) = usize::try_from(section.offset) {
            symtab = Some((
                offset,
                (section.size / entry_size.max(1)) as usize,
                entry_size,
            ));
        }
        if let Some(linked) = sections.get(section.link as usize) {
            strtab = elf_slice(data, linked.offset, linked.size);
        }
    }

    if strtab.is_empty() && dyn_strtab_vaddr != 0 {
        if let Some(offset) = elf_vaddr_to_offset(&segments, dyn_strtab_vaddr, data.len()) {
            let size = if dyn_strsz > 0 {
                dyn_strsz
            } else {
                (data.len() - offset) as u64
            };
            strtab = elf_slice(data, offset as u64, size);
        }
    }

    for needed in &needed_offsets {
        if let Some(name) = string_in_table(strtab, *needed as usize) {
            push_unique(&mut info.libraries, name);
        }
    }

    if symtab.is_none() && dyn_symtab_vaddr != 0 {
        if let Some(offset) = elf_vaddr_to_offset(&segments, dyn_symtab_vaddr, data.len()) {
            let entry_size = if dyn_syment > 0 {
                dyn_syment
            } else {
                default_entry_size
            };
            // Symbol count from DT_HASH nchain, else from the GNU hash table.
            let mut count = 0usize;
            if hash_vaddr != 0 {
                if let Some(hash_offset) = elf_vaddr_to_offset(&segments, hash_vaddr, data.len()) {
                    count = read_u32(data, hash_offset + 4, endian).unwrap_or(0) as usize;
                }
            }
            if count == 0 && gnu_hash_vaddr != 0 {
                if let Some(gnu_offset) = elf_vaddr_to_offset(&segments, gnu_hash_vaddr, data.len())
                {
                    let nbuckets = read_u32(data, gnu_offset, endian).unwrap_or(0) as usize;
                    let symoffset = read_u32(data, gnu_offset + 4, endian).unwrap_or(0) as usize;
                    let bloom_size = read_u32(data, gnu_offset + 8, endian).unwrap_or(0) as usize;
                    let bloom_bytes = bloom_size * if is_64 { 8 } else { 4 };
                    let buckets_at = gnu_offset + 16 + bloom_bytes;
                    let mut max_symbol = 0usize;
                    for bucket in 0..nbuckets.min(1_000_000) {
                        let value =
                            read_u32(data, buckets_at + bucket * 4, endian).unwrap_or(0) as usize;
                        max_symbol = max_symbol.max(value);
                    }
                    if max_symbol >= symoffset && max_symbol > 0 {
                        let chain_at = buckets_at + nbuckets * 4;
                        let mut index = max_symbol;
                        loop {
                            let chain_value =
                                read_u32(data, chain_at + (index - symoffset) * 4, endian)
                                    .unwrap_or(1);
                            index += 1;
                            if chain_value & 1 != 0 || index > MAX_SYMBOLS + symoffset {
                                break;
                            }
                        }
                        count = index;
                    }
                }
            }
            if count > 0 {
                symtab = Some((offset, count, entry_size));
            }
        }
    }

    let (symtab_offset, symbol_count, entry_size) = match symtab {
        Some(values) => values,
        None => return,
    };
    if entry_size == 0 || strtab.is_empty() {
        return;
    }

    for index in 0..symbol_count.min(MAX_SYMBOLS * 2) {
        let base = match symtab_offset.checked_add(index * entry_size as usize) {
            Some(base) if base < data.len() => base,
            _ => break,
        };
        let (name_offset, symbol_info, other, section_index, value) = if is_64 {
            (
                read_u32(data, base, endian).unwrap_or(0),
                data.get(base + 4).copied().unwrap_or(0),
                data.get(base + 5).copied().unwrap_or(0),
                read_u16(data, base + 6, endian).unwrap_or(0),
                read_u64(data, base + 8, endian).unwrap_or(0),
            )
        } else {
            (
                read_u32(data, base, endian).unwrap_or(0),
                data.get(base + 12).copied().unwrap_or(0),
                data.get(base + 13).copied().unwrap_or(0),
                read_u16(data, base + 14, endian).unwrap_or(0),
                read_u32(data, base + 4, endian).unwrap_or(0) as u64,
            )
        };
        if name_offset == 0 {
            continue;
        }
        let name = match string_in_table(strtab, name_offset as usize) {
            Some(name) => name,
            None => continue,
        };
        let bind = symbol_info >> 4;
        let symbol_type = symbol_info & 0x0f;
        let visibility = other & 0x03;
        if section_index == 0 {
            // SHN_UNDEF: provided by a needed library at load time.
            if info.imports.len() < MAX_SYMBOLS {
                info.imports.push(Import {
                    library: String::new(),
                    name,
                    ordinal: None,
                    address: None,
                    delay_load: false,
                });
            }
        } else if matches!(bind, 1 | 2 | 10) // GLOBAL, WEAK, GNU_UNIQUE
            && matches!(visibility, 0 | 3) // DEFAULT, PROTECTED
            && !matches!(symbol_type, 3 | 4) // not SECTION or FILE
            && info.exports.len() < MAX_SYMBOLS
        {
            info.exports.push(Export {
                name,
                ordinal: None,
                address: if value != 0 { Some(value) } else { None },
                forwarder: None,
            });
        }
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
        libraries: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
    };

    // Parse section headers, then resolve names through the section-name
    // string table (.shstrtab).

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
                    (Some(n), Some(t), Some(f), Some(o), Some(sz)) => Some(ElfSection {
                        name_offset: n,
                        section_type: t,
                        flags: f,
                        offset: o,
                        size: sz,
                        link: read_u32(data, base + 40, endian).unwrap_or(0),
                        entry_size: read_u64(data, base + 56, endian).unwrap_or(0),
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
                    (Some(n), Some(t), Some(f), Some(o), Some(sz)) => Some(ElfSection {
                        name_offset: n,
                        section_type: t,
                        flags: f as u64,
                        offset: o as u64,
                        size: sz as u64,
                        link: read_u32(data, base + 24, endian).unwrap_or(0),
                        entry_size: read_u32(data, base + 36, endian).unwrap_or(0) as u64,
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

    parse_elf_symbols(
        data,
        is_64,
        endian,
        phoff,
        phentsize,
        phnum,
        &raw_sections,
        &mut info,
    );
    finish_symbols(&mut info);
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

struct PeSectionRange {
    virtual_address: u64,
    virtual_size: u64,
    raw_offset: u64,
    raw_size: u64,
}

fn pe_rva_to_offset(
    ranges: &[PeSectionRange],
    rva: u64,
    size_of_headers: u64,
    data_len: usize,
) -> Option<usize> {
    if rva < size_of_headers {
        return usize::try_from(rva).ok().filter(|o| *o < data_len);
    }
    for range in ranges {
        let span = range.virtual_size.max(range.raw_size);
        if rva >= range.virtual_address && rva < range.virtual_address.saturating_add(span) {
            let offset = range.raw_offset.checked_add(rva - range.virtual_address)?;
            return usize::try_from(offset).ok().filter(|o| *o < data_len);
        }
    }
    None
}

fn pe_c_string(
    data: &[u8],
    ranges: &[PeSectionRange],
    rva: u64,
    size_of_headers: u64,
) -> Option<String> {
    let offset = pe_rva_to_offset(ranges, rva, size_of_headers, data.len())?;
    c_string_at(data, offset)
}

#[allow(clippy::too_many_arguments)]
fn parse_pe_import_table(
    data: &[u8],
    is_64: bool,
    image_base: u64,
    ranges: &[PeSectionRange],
    size_of_headers: u64,
    table_rva: u64,
    delay_load: bool,
    info: &mut FormatInfo,
) {
    if table_rva == 0 {
        return;
    }
    let descriptor_size = if delay_load { 32usize } else { 20usize };
    let thunk_size = if is_64 { 8u64 } else { 4u64 };
    let ordinal_flag: u64 = if is_64 { 1 << 63 } else { 1 << 31 };

    for descriptor_index in 0..1024u64 {
        let descriptor_rva = table_rva + descriptor_index * descriptor_size as u64;
        let base = match pe_rva_to_offset(ranges, descriptor_rva, size_of_headers, data.len()) {
            Some(base) => base,
            None => break,
        };
        let field = |index: usize| -> u64 {
            read_u32(data, base + index * 4, Endian::Little).unwrap_or(0) as u64
        };

        let (name_rva, lookup_rva, iat_rva) = if delay_load {
            let attributes = field(0);
            let convert = |value: u64| -> u64 {
                if attributes & 1 != 0 {
                    value // already an RVA
                } else {
                    value.saturating_sub(image_base) // virtual address
                }
            };
            (convert(field(1)), convert(field(4)), convert(field(3)))
        } else {
            let original_first_thunk = field(0);
            let first_thunk = field(4);
            (
                field(3),
                if original_first_thunk != 0 {
                    original_first_thunk
                } else {
                    first_thunk
                },
                first_thunk,
            )
        };
        if name_rva == 0 && lookup_rva == 0 {
            break; // null descriptor ends the table
        }
        let library = pe_c_string(data, ranges, name_rva, size_of_headers)
            .unwrap_or_else(|| "(unknown DLL)".to_string());
        push_unique(&mut info.libraries, library.clone());

        for thunk_index in 0..MAX_SYMBOLS as u64 {
            if info.imports.len() >= MAX_SYMBOLS {
                return;
            }
            let thunk_rva = lookup_rva + thunk_index * thunk_size;
            let thunk_offset =
                match pe_rva_to_offset(ranges, thunk_rva, size_of_headers, data.len()) {
                    Some(offset) => offset,
                    None => break,
                };
            let value = if is_64 {
                read_u64(data, thunk_offset, Endian::Little).unwrap_or(0)
            } else {
                read_u32(data, thunk_offset, Endian::Little).unwrap_or(0) as u64
            };
            if value == 0 {
                break;
            }
            let address = iat_rva + thunk_index * thunk_size;
            if value & ordinal_flag != 0 {
                let ordinal = value & 0xffff;
                info.imports.push(Import {
                    library: library.clone(),
                    name: format!("ordinal {ordinal}"),
                    ordinal: Some(ordinal),
                    address: Some(address),
                    delay_load,
                });
            } else {
                // Hint (u16) followed by the null-terminated name.
                let name_rva = value & 0x7fff_ffff;
                if let Some(name_offset) =
                    pe_rva_to_offset(ranges, name_rva, size_of_headers, data.len())
                {
                    if let Some(name) = c_string_at(data, name_offset + 2) {
                        info.imports.push(Import {
                            library: library.clone(),
                            name,
                            ordinal: None,
                            address: Some(address),
                            delay_load,
                        });
                    }
                }
            }
        }
    }
}

fn parse_pe_exports(
    data: &[u8],
    ranges: &[PeSectionRange],
    size_of_headers: u64,
    directory_rva: u64,
    directory_size: u64,
    info: &mut FormatInfo,
) {
    if directory_rva == 0 {
        return;
    }
    let base = match pe_rva_to_offset(ranges, directory_rva, size_of_headers, data.len()) {
        Some(base) => base,
        None => return,
    };
    let field = |index: usize| -> u64 {
        read_u32(data, base + index * 4, Endian::Little).unwrap_or(0) as u64
    };
    let ordinal_base = field(4);
    let function_count = (field(5) as usize).min(MAX_SYMBOLS);
    let name_count = (field(6) as usize).min(MAX_SYMBOLS);
    let functions_rva = field(7);
    let names_rva = field(8);
    let name_ordinals_rva = field(9);

    // Map function index -> exported name.
    let mut names: std::collections::HashMap<usize, String> = std::collections::HashMap::new();
    for index in 0..name_count {
        let name_entry_rva = names_rva + (index as u64) * 4;
        let ordinal_entry_rva = name_ordinals_rva + (index as u64) * 2;
        let (Some(name_entry), Some(ordinal_entry)) = (
            pe_rva_to_offset(ranges, name_entry_rva, size_of_headers, data.len()),
            pe_rva_to_offset(ranges, ordinal_entry_rva, size_of_headers, data.len()),
        ) else {
            break;
        };
        let name_rva = read_u32(data, name_entry, Endian::Little).unwrap_or(0) as u64;
        let function_index = read_u16(data, ordinal_entry, Endian::Little).unwrap_or(0) as usize;
        if let Some(name) = pe_c_string(data, ranges, name_rva, size_of_headers) {
            names.insert(function_index, name);
        }
    }

    for index in 0..function_count {
        let entry_rva = functions_rva + (index as u64) * 4;
        let entry_offset = match pe_rva_to_offset(ranges, entry_rva, size_of_headers, data.len()) {
            Some(offset) => offset,
            None => break,
        };
        let function_rva = read_u32(data, entry_offset, Endian::Little).unwrap_or(0) as u64;
        if function_rva == 0 {
            continue;
        }
        let ordinal = ordinal_base + index as u64;
        let name = names
            .get(&index)
            .cloned()
            .unwrap_or_else(|| format!("ordinal {ordinal}"));
        // A function RVA inside the export directory is a forwarder string.
        let forwarder = if function_rva >= directory_rva
            && function_rva < directory_rva.saturating_add(directory_size)
        {
            pe_c_string(data, ranges, function_rva, size_of_headers)
        } else {
            None
        };
        info.exports.push(Export {
            name,
            ordinal: Some(ordinal),
            address: if forwarder.is_some() {
                None
            } else {
                Some(function_rva)
            },
            forwarder,
        });
    }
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
        libraries: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
    };

    let sections_start = optional + optional_size;
    let mut ranges: Vec<PeSectionRange> = Vec::new();
    for index in 0..section_count as usize {
        let base = sections_start + index * 40;
        let name_bytes = match data.get(base..base + 8) {
            Some(bytes) => bytes,
            None => break,
        };
        let virtual_size = read_u32(data, base + 8, Endian::Little).unwrap_or(0) as u64;
        let virtual_address = read_u32(data, base + 12, Endian::Little).unwrap_or(0) as u64;
        let raw_size = read_u32(data, base + 16, Endian::Little).unwrap_or(0) as u64;
        let raw_offset = read_u32(data, base + 20, Endian::Little).unwrap_or(0) as u64;
        ranges.push(PeSectionRange {
            virtual_address,
            virtual_size,
            raw_offset,
            raw_size,
        });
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

    // Data directories: export (0), import (1), delay-load import (13).
    let size_of_headers = read_u32(data, optional + 60, Endian::Little).unwrap_or(0) as u64;
    let (directory_count_offset, directories_offset) = if is_64 {
        (optional + 108, optional + 112)
    } else {
        (optional + 92, optional + 96)
    };
    let directory_count = read_u32(data, directory_count_offset, Endian::Little).unwrap_or(0);
    let directory = |index: u32| -> (u64, u64) {
        if index >= directory_count {
            return (0, 0);
        }
        let base = directories_offset + (index as usize) * 8;
        if base + 8 > optional + optional_size {
            return (0, 0);
        }
        (
            read_u32(data, base, Endian::Little).unwrap_or(0) as u64,
            read_u32(data, base + 4, Endian::Little).unwrap_or(0) as u64,
        )
    };
    let (export_rva, export_size) = directory(0);
    let (import_rva, _) = directory(1);
    let (delay_import_rva, _) = directory(13);
    parse_pe_exports(
        data,
        &ranges,
        size_of_headers,
        export_rva,
        export_size,
        &mut info,
    );
    parse_pe_import_table(
        data,
        is_64,
        image_base,
        &ranges,
        size_of_headers,
        import_rva,
        false,
        &mut info,
    );
    parse_pe_import_table(
        data,
        is_64,
        image_base,
        &ranges,
        size_of_headers,
        delay_import_rva,
        true,
        &mut info,
    );
    finish_symbols(&mut info);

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

fn read_uleb128(data: &[u8], pos: &mut usize, end: usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    loop {
        if *pos >= end || shift >= 64 {
            return None;
        }
        let byte = *data.get(*pos)?;
        *pos += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
    }
}

/// Parse the dyld export trie (present even in stripped Mach-O binaries).
fn parse_macho_export_trie(data: &[u8], offset: usize, size: usize, info: &mut FormatInfo) {
    let end = offset.saturating_add(size).min(data.len());
    if offset >= end {
        return;
    }
    // Stack of (node offset relative to trie start, name prefix so far).
    let mut stack: Vec<(usize, String)> = vec![(0, String::new())];
    let mut visited = 0usize;
    while let Some((node_rel, prefix)) = stack.pop() {
        visited += 1;
        if visited > MAX_SYMBOLS || prefix.len() > 4096 {
            break;
        }
        let mut pos = offset + node_rel;
        if pos >= end {
            continue;
        }
        let terminal_size = match read_uleb128(data, &mut pos, end) {
            Some(value) => value as usize,
            None => continue,
        };
        if terminal_size > 0 {
            let terminal_end = (pos + terminal_size).min(end);
            let mut cursor = pos;
            if let Some(flags) = read_uleb128(data, &mut cursor, terminal_end) {
                let mut address = None;
                let mut forwarder = None;
                if flags & 0x02 != 0 {
                    // EXPORT_SYMBOL_FLAGS_REEXPORT
                    let ordinal = read_uleb128(data, &mut cursor, terminal_end).unwrap_or(0);
                    let imported = c_string_at(data, cursor).unwrap_or_default();
                    forwarder = Some(if imported.is_empty() {
                        format!("re-export from library ordinal {ordinal}")
                    } else {
                        imported
                    });
                } else {
                    address = read_uleb128(data, &mut cursor, terminal_end);
                }
                if !prefix.is_empty() && info.exports.len() < MAX_SYMBOLS {
                    info.exports.push(Export {
                        name: prefix.clone(),
                        ordinal: None,
                        address,
                        forwarder,
                    });
                }
            }
            pos = terminal_end;
        }
        let child_count = match data.get(pos) {
            Some(count) => *count as usize,
            None => continue,
        };
        pos += 1;
        for _ in 0..child_count {
            let label = match c_string_at(data, pos) {
                Some(label) => label,
                None => break,
            };
            pos += label.len() + 1;
            let child_rel = match read_uleb128(data, &mut pos, end) {
                Some(value) => value as usize,
                None => break,
            };
            if child_rel < size {
                stack.push((child_rel, format!("{prefix}{label}")));
            }
        }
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
            libraries: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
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
        libraries: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
    };

    // Walk load commands: sections, linked dylibs, symbol table, export trie.
    let mut symtab: Option<(usize, usize, usize, usize)> = None;
    let mut export_trie: Option<(usize, usize)> = None;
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

        match command {
            // LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB,
            // LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB, LC_ID_DYLIB
            0x0c | 0x8000_0018 | 0x1f | 0x20 | 0x8000_0023 | 0x0d => {
                let name_offset = read_u32(data, offset + 8, endian).unwrap_or(0) as usize;
                if name_offset > 0 && name_offset < command_size {
                    if let Some(name) = c_string_at(data, offset + name_offset) {
                        if command == 0x0d {
                            info.details.push(("install name".into(), name));
                        } else {
                            push_unique(&mut info.libraries, name);
                        }
                    }
                }
            }
            0x02 => {
                // LC_SYMTAB
                symtab = Some((
                    read_u32(data, offset + 8, endian).unwrap_or(0) as usize,
                    read_u32(data, offset + 12, endian).unwrap_or(0) as usize,
                    read_u32(data, offset + 16, endian).unwrap_or(0) as usize,
                    read_u32(data, offset + 20, endian).unwrap_or(0) as usize,
                ));
            }
            0x22 | 0x8000_0022 => {
                // LC_DYLD_INFO / LC_DYLD_INFO_ONLY: export trie is the
                // last off/size pair.
                let export_off = read_u32(data, offset + 40, endian).unwrap_or(0) as usize;
                let export_size = read_u32(data, offset + 44, endian).unwrap_or(0) as usize;
                if export_off > 0 && export_size > 0 {
                    export_trie = Some((export_off, export_size));
                }
            }
            0x8000_0033 => {
                // LC_DYLD_EXPORTS_TRIE (linkedit_data_command)
                let export_off = read_u32(data, offset + 8, endian).unwrap_or(0) as usize;
                let export_size = read_u32(data, offset + 12, endian).unwrap_or(0) as usize;
                if export_off > 0 && export_size > 0 {
                    export_trie = Some((export_off, export_size));
                }
            }
            _ => {}
        }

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

    if let Some((trie_offset, trie_size)) = export_trie {
        parse_macho_export_trie(data, trie_offset, trie_size, &mut info);
    }

    if let Some((symoff, nsyms, stroff, strsize)) = symtab {
        let strtab = elf_slice(data, stroff as u64, strsize as u64);
        let entry_size = if is_64 { 16usize } else { 12usize };
        for index in 0..nsyms.min(MAX_SYMBOLS * 2) {
            let base = match symoff.checked_add(index * entry_size) {
                Some(base) if base < data.len() => base,
                _ => break,
            };
            let name_offset = read_u32(data, base, endian).unwrap_or(0) as usize;
            let symbol_type = data.get(base + 4).copied().unwrap_or(0);
            let desc = read_u16(data, base + 6, endian).unwrap_or(0);
            let value = if is_64 {
                read_u64(data, base + 8, endian).unwrap_or(0)
            } else {
                read_u32(data, base + 8, endian).unwrap_or(0) as u64
            };
            if name_offset == 0 || symbol_type & 0x01 == 0 {
                continue; // unnamed or not external (N_EXT)
            }
            let name = match string_in_table(strtab, name_offset) {
                Some(name) => name,
                None => continue,
            };
            let kind = symbol_type & 0x0e; // N_TYPE
            if kind == 0x00 {
                // N_UNDF: imported. Library ordinal is the high byte of
                // n_desc (1-based into the dylib load order).
                let ordinal = (desc >> 8) as u8 as i8;
                let library = if ordinal >= 1 {
                    info.libraries
                        .get((ordinal - 1) as usize)
                        .cloned()
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                if info.imports.len() < MAX_SYMBOLS {
                    info.imports.push(Import {
                        library,
                        name,
                        ordinal: None,
                        address: None,
                        delay_load: false,
                    });
                }
            } else if (kind == 0x0e || kind == 0x02) && symbol_type & 0x10 == 0 {
                // N_SECT / N_ABS and not private-external (N_PEXT): exported.
                // Skip names the export trie already provided.
                if !info.exports.iter().any(|e| e.name == name) && info.exports.len() < MAX_SYMBOLS
                {
                    info.exports.push(Export {
                        name,
                        ordinal: None,
                        address: if value != 0 { Some(value) } else { None },
                        forwarder: None,
                    });
                }
            }
        }
    }
    finish_symbols(&mut info);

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
    fn parses_elf_imports_exports_and_needed_libraries() {
        let mut data = vec![0u8; 1024];
        data[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        data[4] = 2; // 64-bit
        data[5] = 1; // little-endian
        data[16..18].copy_from_slice(&3u16.to_le_bytes()); // shared object
        data[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        data[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        data[40..48].copy_from_slice(&512u64.to_le_bytes()); // shoff
        data[52..54].copy_from_slice(&64u16.to_le_bytes());
        data[54..56].copy_from_slice(&56u16.to_le_bytes());
        data[56..58].copy_from_slice(&1u16.to_le_bytes());
        data[58..60].copy_from_slice(&64u16.to_le_bytes());
        data[60..62].copy_from_slice(&4u16.to_le_bytes());
        data[62..64].copy_from_slice(&3u16.to_le_bytes());

        // PT_DYNAMIC segment at file offset 320.
        data[64..68].copy_from_slice(&2u32.to_le_bytes());
        data[72..80].copy_from_slice(&320u64.to_le_bytes());
        data[96..104].copy_from_slice(&64u64.to_le_bytes());
        // Dynamic entries: DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_NULL.
        for (index, (tag, value)) in [(1i64, 18u64), (5, 256), (10, 28), (0, 0)]
            .iter()
            .enumerate()
        {
            let base = 320 + index * 16;
            data[base..base + 8].copy_from_slice(&tag.to_le_bytes());
            data[base + 8..base + 16].copy_from_slice(&value.to_le_bytes());
        }

        // .dynstr at 256: offsets printf=1, my_export=8, libc.so.6=18.
        data[256..284].copy_from_slice(b"\0printf\0my_export\0libc.so.6\0");
        // .dynsym at 128: null, undefined printf, defined my_export.
        data[128 + 24..128 + 28].copy_from_slice(&1u32.to_le_bytes());
        data[128 + 24 + 4] = 0x12; // GLOBAL FUNC, SHN_UNDEF
        data[128 + 48..128 + 52].copy_from_slice(&8u32.to_le_bytes());
        data[128 + 48 + 4] = 0x12;
        data[128 + 48 + 6..128 + 48 + 8].copy_from_slice(&1u16.to_le_bytes());
        data[128 + 48 + 8..128 + 48 + 16].copy_from_slice(&0x401000u64.to_le_bytes());
        // .shstrtab at 384.
        data[384..411].copy_from_slice(b"\0.dynsym\0.dynstr\0.shstrtab\0");

        // Section headers at 512: null, .dynsym, .dynstr, .shstrtab.
        let sections: [(u32, u32, u64, u64, u32, u64); 4] = [
            (0, 0, 0, 0, 0, 0),
            (1, 11, 128, 72, 2, 24),
            (9, 3, 256, 28, 0, 0),
            (17, 3, 384, 27, 0, 0),
        ];
        for (index, (name, kind, offset, size, link, entsize)) in sections.iter().enumerate() {
            let base = 512 + index * 64;
            data[base..base + 4].copy_from_slice(&name.to_le_bytes());
            data[base + 4..base + 8].copy_from_slice(&kind.to_le_bytes());
            data[base + 24..base + 32].copy_from_slice(&offset.to_le_bytes());
            data[base + 32..base + 40].copy_from_slice(&size.to_le_bytes());
            data[base + 40..base + 44].copy_from_slice(&link.to_le_bytes());
            data[base + 56..base + 64].copy_from_slice(&entsize.to_le_bytes());
        }

        let info = detect_format(&data, &[]);
        assert_eq!(info.libraries, vec!["libc.so.6".to_string()]);
        assert!(info.imports.iter().any(|i| i.name == "printf"));
        assert!(info
            .exports
            .iter()
            .any(|e| e.name == "my_export" && e.address == Some(0x401000)));
    }

    #[test]
    fn parses_pe_imports_delay_imports_and_exports() {
        let mut data = vec![0u8; 2048];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&128u32.to_le_bytes());
        data[128..132].copy_from_slice(b"PE\0\0");
        data[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
        data[134..136].copy_from_slice(&1u16.to_le_bytes());
        data[148..150].copy_from_slice(&240u16.to_le_bytes());
        data[152..154].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        data[152 + 60..152 + 64].copy_from_slice(&512u32.to_le_bytes()); // size of headers
        data[152 + 108..152 + 112].copy_from_slice(&16u32.to_le_bytes()); // directory count
                                                                          // Export directory RVA 0x1000 size 0x100; import RVA 0x1100;
                                                                          // delay-load import RVA 0x11c0.
        let dirs = 152 + 112;
        data[dirs..dirs + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        data[dirs + 4..dirs + 8].copy_from_slice(&0x100u32.to_le_bytes());
        data[dirs + 8..dirs + 12].copy_from_slice(&0x1100u32.to_le_bytes());
        data[dirs + 13 * 8..dirs + 13 * 8 + 4].copy_from_slice(&0x11c0u32.to_le_bytes());
        // One .rdata section: RVA 0x1000 -> file offset 512, size 1024.
        let section = 152 + 240;
        data[section..section + 6].copy_from_slice(b".rdata");
        data[section + 8..section + 12].copy_from_slice(&1024u32.to_le_bytes());
        data[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[section + 16..section + 20].copy_from_slice(&1024u32.to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&512u32.to_le_bytes());

        let rva = |value: u32| (512 + (value - 0x1000)) as usize;
        let put32 = |data: &mut [u8], at_rva: u32, value: u32| {
            let offset = rva(at_rva);
            data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        // Export directory at 0x1000.
        put32(&mut data, 0x1010, 1); // ordinal base
        put32(&mut data, 0x1014, 2); // function count
        put32(&mut data, 0x1018, 1); // name count
        put32(&mut data, 0x101c, 0x1040); // functions
        put32(&mut data, 0x1020, 0x1050); // names
        put32(&mut data, 0x1024, 0x1060); // name ordinals
        put32(&mut data, 0x1040, 0x2000); // MyExport address
        put32(&mut data, 0x1044, 0x1070); // forwarder RVA (inside directory)
        put32(&mut data, 0x1050, 0x1090); // "MyExport"
        data[rva(0x1070)..rva(0x1070) + 19].copy_from_slice(b"OTHERDLL.Forwarded\0");
        data[rva(0x1090)..rva(0x1090) + 9].copy_from_slice(b"MyExport\0");

        // Import descriptor at 0x1100 for KERNEL32.dll.
        put32(&mut data, 0x1100, 0x1140); // original first thunk
        put32(&mut data, 0x110c, 0x1180); // DLL name
        put32(&mut data, 0x1110, 0x1160); // first thunk (IAT)
        let thunk = rva(0x1140);
        data[thunk..thunk + 8].copy_from_slice(&0x1190u64.to_le_bytes());
        data[thunk + 8..thunk + 16].copy_from_slice(&((1u64 << 63) | 42).to_le_bytes());
        data[rva(0x1180)..rva(0x1180) + 13].copy_from_slice(b"KERNEL32.dll\0");
        data[rva(0x1192)..rva(0x1192) + 12].copy_from_slice(b"CreateFileW\0");

        // Delay-load descriptor at 0x11c0 for USER32.dll (RVA-based).
        put32(&mut data, 0x11c0, 1); // attributes: RVA based
        put32(&mut data, 0x11c4, 0x1200); // DLL name
        put32(&mut data, 0x11cc, 0x1230); // IAT
        put32(&mut data, 0x11d0, 0x1220); // import name table
        let delay_thunk = rva(0x1220);
        data[delay_thunk..delay_thunk + 8].copy_from_slice(&0x1240u64.to_le_bytes());
        data[rva(0x1200)..rva(0x1200) + 11].copy_from_slice(b"USER32.dll\0");
        data[rva(0x1242)..rva(0x1242) + 12].copy_from_slice(b"MessageBoxW\0");

        let info = detect_format(&data, &[]);
        assert!(info.libraries.contains(&"KERNEL32.dll".to_string()));
        assert!(info.libraries.contains(&"USER32.dll".to_string()));
        assert!(info
            .imports
            .iter()
            .any(|i| i.name == "CreateFileW" && i.library == "KERNEL32.dll" && !i.delay_load));
        assert!(info
            .imports
            .iter()
            .any(|i| i.ordinal == Some(42) && i.library == "KERNEL32.dll"));
        assert!(info
            .imports
            .iter()
            .any(|i| i.name == "MessageBoxW" && i.library == "USER32.dll" && i.delay_load));
        assert!(info.exports.iter().any(|e| {
            e.name == "MyExport" && e.ordinal == Some(1) && e.address == Some(0x2000)
        }));
        assert!(info.exports.iter().any(|e| {
            e.ordinal == Some(2) && e.forwarder.as_deref() == Some("OTHERDLL.Forwarded")
        }));
    }

    #[test]
    fn parses_macho_imports_exports_and_dylibs() {
        let mut data = vec![0u8; 512];
        data[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]); // Mach-O 64 LE
        data[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // ARM64
        data[12..16].copy_from_slice(&6u32.to_le_bytes()); // dylib
        data[16..20].copy_from_slice(&3u32.to_le_bytes()); // load commands
        data[20..24].copy_from_slice(&96u32.to_le_bytes());

        // LC_LOAD_DYLIB at 32, size 56, name at +24.
        data[32..36].copy_from_slice(&0x0cu32.to_le_bytes());
        data[36..40].copy_from_slice(&56u32.to_le_bytes());
        data[40..44].copy_from_slice(&24u32.to_le_bytes());
        data[56..83].copy_from_slice(b"/usr/lib/libSystem.B.dylib\0");
        // LC_SYMTAB at 88: symoff 128, nsyms 2, stroff 160, strsize 20.
        data[88..92].copy_from_slice(&0x02u32.to_le_bytes());
        data[92..96].copy_from_slice(&24u32.to_le_bytes());
        data[96..100].copy_from_slice(&128u32.to_le_bytes());
        data[100..104].copy_from_slice(&2u32.to_le_bytes());
        data[104..108].copy_from_slice(&160u32.to_le_bytes());
        data[108..112].copy_from_slice(&20u32.to_le_bytes());
        // LC_DYLD_EXPORTS_TRIE at 112: trie at 192.
        data[112..116].copy_from_slice(&0x8000_0033u32.to_le_bytes());
        data[116..120].copy_from_slice(&16u32.to_le_bytes());
        data[120..124].copy_from_slice(&192u32.to_le_bytes());

        // Symbol table at 128: undefined _printf (library ordinal 1),
        // defined _my_export.
        data[128..132].copy_from_slice(&1u32.to_le_bytes());
        data[132] = 0x01; // N_EXT | N_UNDF
        data[134..136].copy_from_slice(&0x0100u16.to_le_bytes());
        data[144..148].copy_from_slice(&9u32.to_le_bytes());
        data[148] = 0x0f; // N_EXT | N_SECT
        data[152..160].copy_from_slice(&0x1000u64.to_le_bytes());
        // String table at 160: _printf=1, _my_export=9.
        data[160..180].copy_from_slice(b"\0_printf\0_my_export\0");

        // Export trie at 192: root -> "_trie_export" -> terminal 0x1234.
        let label = b"_trie_export\0";
        let root_len = 2 + label.len() + 1; // terminal size, child count, label, child offset
        let mut trie = vec![0u8, 1u8];
        trie.extend_from_slice(label);
        trie.push(root_len as u8);
        trie.extend_from_slice(&[3, 0, 0xb4, 0x24]); // terminal size 3, flags 0, addr 0x1234
        data[192..192 + trie.len()].copy_from_slice(&trie);
        data[124..128].copy_from_slice(&(trie.len() as u32).to_le_bytes());

        let info = detect_format(&data, &[]);
        assert_eq!(
            info.libraries,
            vec!["/usr/lib/libSystem.B.dylib".to_string()]
        );
        assert!(info
            .imports
            .iter()
            .any(|i| { i.name == "_printf" && i.library == "/usr/lib/libSystem.B.dylib" }));
        assert!(info
            .exports
            .iter()
            .any(|e| e.name == "_my_export" && e.address == Some(0x1000)));
        assert!(info
            .exports
            .iter()
            .any(|e| e.name == "_trie_export" && e.address == Some(0x1234)));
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
