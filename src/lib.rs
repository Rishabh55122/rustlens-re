//! RustLens: first-pass reverse-engineering triage for binaries and app files.
//!
//! The library identifies common executable/container formats, parses ELF,
//! PE, and Mach-O headers, sections, imports, and exports, extracts ASCII/UTF-16LE strings,
//! classifies useful hints (URLs, endpoints, paths, Rust evidence), extracts
//! likely Rust crate names and versions, and
//! reports SHA-256 plus Shannon entropy. It has zero external dependencies.

pub mod ai;
pub mod crates;
pub mod diff;
pub mod formats;
pub mod hash;
pub mod patch;
pub mod report;
pub mod strings;
pub mod ui;

use formats::FormatInfo;
use strings::FoundString;

/// Maximum number of unique strings kept in memory for one file.
pub const MAX_UNIQUE_STRINGS: usize = 200_000;

#[derive(Debug, Clone, PartialEq)]
pub struct Indicators {
    pub rust_score: u32,
    pub likely_rust: bool,
    pub rust_evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Analysis {
    pub size: usize,
    pub sha256: String,
    pub entropy: f64,
    pub format: FormatInfo,
    pub strings: Vec<FoundString>,
    pub total_string_runs: usize,
    pub strings_truncated: bool,
    pub indicators: Indicators,
    pub crates: Vec<crates::CrateInfo>,
}

/// Shannon entropy in bits per byte, from 0.0 (one repeated byte) to
/// 8.0 (uniformly random-looking data).
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Show the part of a string around the matched needle, rather than the
/// start of what may be a very long merged .rodata run.
fn evidence_snippet(text: &str, needle: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let position = lower.find(needle).unwrap_or(0);
    let mut start = position.saturating_sub(50);
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (position + needle.len() + 80).min(text.len());
    while end < text.len() && !text.is_char_boundary(end) {
        end += 1;
    }
    let mut out = String::new();
    if start > 0 {
        out.push_str("...");
    }
    out.push_str(&text[start..end]);
    if end < text.len() {
        out.push_str("...");
    }
    out
}

fn rust_indicators(format: &FormatInfo, strings: &[FoundString]) -> Indicators {
    let mut score = 0u32;
    let mut evidence = Vec::new();

    // (needle, points, label). Each signal counts once, however many
    // strings match it, so a large binary cannot inflate the score.
    let signals: [(&str, u32, &str); 8] = [
        ("panicked at", 3, "Rust panic message"),
        (".cargo/registry", 3, "Cargo registry source path"),
        ("cargo/registry/src", 3, "Cargo registry source path"),
        ("library/core/src", 3, "Rust core library source path"),
        ("library/std/src", 3, "Rust std library source path"),
        ("rustc", 2, "rustc reference"),
        (".rs", 1, "Rust source file path"),
        ("::", 1, "Rust-style module path"),
    ];

    let mut seen_labels = Vec::new();
    for (needle, points, label) in signals {
        if seen_labels.contains(&label) {
            continue;
        }
        // Prefer the shortest matching string: long merged .rodata runs
        // often contain the needle far from the start, which makes poor
        // evidence to show a human.
        if let Some(found) = strings
            .iter()
            .filter(|s| s.text.to_ascii_lowercase().contains(needle))
            .min_by_key(|s| s.text.len())
        {
            score += points;
            seen_labels.push(label);
            evidence.push(format!(
                "{label}: {}",
                evidence_snippet(&found.text, needle)
            ));
        }
    }

    // Mangled Rust symbols, demangled when the legacy scheme allows it.
    let mut demangled_examples = Vec::new();
    let mut has_mangled = false;
    for found in strings {
        if strings::is_rust_mangled(&found.text) {
            has_mangled = true;
            if demangled_examples.len() < 5 {
                if let Some(name) = strings::demangle_legacy(&found.text) {
                    if !demangled_examples.contains(&name) {
                        demangled_examples.push(name);
                    }
                }
            }
        }
    }
    if has_mangled {
        score += 2;
        if demangled_examples.is_empty() {
            evidence.push("Mangled Rust symbol names present".to_string());
        } else {
            evidence.push(format!(
                "Demangled Rust symbols: {}",
                demangled_examples.join(", ")
            ));
        }
    }

    if format
        .sections
        .iter()
        .any(|section| section.name.contains("rustc") || section.name.contains("rust"))
    {
        score += 3;
        evidence.push("Rust-named section present".to_string());
    }

    Indicators {
        rust_score: score,
        likely_rust: score >= 3,
        rust_evidence: evidence,
    }
}

/// Analyze raw file bytes. `min_string_len` is the shortest string run to
/// extract (4 is a good default).
pub fn analyze(data: &[u8], min_string_len: usize) -> Analysis {
    let (strings, total_string_runs, strings_truncated) =
        strings::extract_strings(data, min_string_len, MAX_UNIQUE_STRINGS);
    let format = formats::detect_format(data, &strings);
    let indicators = rust_indicators(&format, &strings);
    let crates = crates::extract_crates(&strings, &format);
    Analysis {
        size: data.len(),
        sha256: hash::sha256_hex(data),
        entropy: entropy(data),
        format,
        strings,
        total_string_runs,
        strings_truncated,
        indicators,
        crates,
    }
}

/// Human-readable byte size, e.g. `1.4 MiB`.
pub fn human_size(bytes: usize) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Escape a string for inclusion in JSON output.
pub fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(b""), 0.0);
        assert_eq!(entropy(b"aaaaaaaa"), 0.0);
        let all_bytes: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all_bytes) - 8.0).abs() < 0.0001);
    }

    #[test]
    fn detects_rust_evidence() {
        let data = b"\x00panicked at src/main.rs:10:5\x00_ZN8my_crate4main17h0123456789abcdefE\x00";
        let analysis = analyze(data, 4);
        assert!(analysis.indicators.likely_rust);
        assert!(analysis
            .indicators
            .rust_evidence
            .iter()
            .any(|e| e.contains("my_crate::main")));
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(2048), "2.0 KiB");
        assert_eq!(human_size(1_572_864), "1.5 MiB");
    }

    #[test]
    fn json_escaping() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
