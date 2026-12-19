//! Text and JSON rendering of an [`Analysis`].

use std::collections::BTreeMap;

use crate::strings::FoundString;
use crate::{human_size, json_escape, Analysis};

#[derive(Debug, Clone, Copy)]
pub struct ReportOptions {
    pub max_strings: usize,
    pub all_strings: bool,
    pub hex_bytes: usize,
    pub max_symbols: usize,
    pub max_crates: usize,
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self {
            max_strings: 80,
            all_strings: false,
            hex_bytes: 256,
            max_symbols: 100,
            max_crates: 50,
        }
    }
}

fn entropy_note(entropy: f64) -> &'static str {
    if entropy >= 7.5 {
        "very high - compressed, encrypted, or packed data is likely"
    } else if entropy >= 7.0 {
        "high - common for compressed resources or packed code"
    } else if entropy >= 5.5 {
        "medium - typical of compiled code and mixed data"
    } else if entropy > 0.0 {
        "low - lots of repetition, padding, or plain data"
    } else {
        "empty or a single repeated byte"
    }
}

fn string_priority(found: &FoundString) -> i64 {
    // Concise strings are the useful ones. Very long runs are usually
    // merged .rodata blobs that happen to contain many keywords.
    let mut score = found.text.len().min(80) as i64;
    if found.text.len() > 240 {
        score -= ((found.text.len() - 240) / 4).min(400) as i64;
    }
    for category in &found.categories {
        score += match *category {
            "url" | "api-endpoint" => 120,
            "rust-hint" => 100,
            "email" | "ipv4" => 90,
            "sensitive-keyword" => 80,
            "path-or-library" => 60,
            "message" => 30,
            _ => 10,
        };
    }
    if found.text.len() > 300 {
        score = score.min(40);
    }
    score
}

/// Choose which strings to show. By default the most informative ones win;
/// `--all-strings` keeps file order instead.
pub fn select_strings<'a>(analysis: &'a Analysis, options: &ReportOptions) -> Vec<&'a FoundString> {
    let mut selected: Vec<&FoundString> = if options.all_strings {
        analysis.strings.iter().collect()
    } else {
        let mut interesting: Vec<&FoundString> = analysis
            .strings
            .iter()
            .filter(|s| !s.categories.is_empty() || s.text.len() >= 24)
            .collect();
        interesting.sort_by(|a, b| {
            string_priority(b)
                .cmp(&string_priority(a))
                .then(a.offset.cmp(&b.offset))
        });
        interesting
    };
    selected.truncate(options.max_strings);
    selected
}

fn truncate(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

fn hex_dump(data: &[u8], max_bytes: usize) -> String {
    let shown = &data[..data.len().min(max_bytes)];
    let mut out = String::new();
    for (row, chunk) in shown.chunks(16).enumerate() {
        let offset = row * 16;
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if (0x20..=0x7e).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        out.push_str(&format!(
            "  {offset:08x}  {:<47}  |{ascii}|\n",
            hex.join(" ")
        ));
    }
    if data.len() > shown.len() {
        out.push_str(&format!(
            "  ... ({} more bytes; raise --hex to see more)\n",
            data.len() - shown.len()
        ));
    }
    out
}

fn next_steps(analysis: &Analysis) -> Vec<&'static str> {
    let kind = analysis.format.kind.as_str();
    if kind.starts_with("ELF") {
        vec![
            "Start from interesting imports above; cross-check with readelf -Ws <file> if needed.",
            "Open it in Ghidra or Binary Ninja and start from the entry point and main.",
            "Trace behaviour safely in a VM with strace/ltrace if you are allowed to run it.",
        ]
    } else if kind.starts_with("Windows PE") {
        vec![
            "Start from interesting imports/exports above; cross-check with PE-bear or dumpbin if needed.",
            "Open it in Ghidra or Binary Ninja and follow calls to the imported APIs.",
            "Run it only in an isolated VM, and watch file/registry/network activity.",
        ]
    } else if kind.starts_with("Mach-O") {
        vec![
            "Start from interesting imports/exports above; cross-check with otool -L <file> if needed.",
            "Open it in Ghidra, Hopper, or Binary Ninja and follow __text from the entry point.",
        ]
    } else if kind.contains("APK") {
        vec![
            "Unzip the APK and inspect AndroidManifest.xml, resources, and native .so libraries.",
            "Decompile classes.dex with JADX to recover readable Java/Kotlin-like code.",
        ]
    } else if kind.contains("ZIP") || kind.contains("JAR") {
        vec![
            "List archive entries first; the interesting code is usually in a few large files.",
            "Run RustLens again on extracted executables or libraries inside the archive.",
        ]
    } else if kind.contains("WebAssembly") {
        vec!["Convert to text format with wasm2wat, then inspect imports and exported functions."]
    } else {
        vec![
            "Check the strings and hex preview above for format clues, then identify the container.",
        ]
    }
}

fn display_symbol_name(name: &str) -> String {
    match crate::strings::demangle_legacy(name) {
        Some(demangled) if demangled != name => format!("{demangled}  ({name})"),
        _ => name.to_string(),
    }
}

fn render_symbols(analysis: &Analysis, options: &ReportOptions) -> String {
    let format = &analysis.format;
    if format.libraries.is_empty() && format.imports.is_empty() && format.exports.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    out.push_str("\nLibraries, imports, and exports\n-------------------------------\n");
    if !format.libraries.is_empty() {
        out.push_str(&format!(
            "Linked libraries ({}): {}\n",
            format.libraries.len(),
            format.libraries.join(", ")
        ));
    }

    out.push_str(&format!("Imports: {}\n", format.imports.len()));
    if format.imports.is_empty() {
        out.push_str("  (none found)\n");
    } else {
        // Group by library, preserving the sorted order from parsing.
        let mut groups: Vec<(&str, Vec<&crate::formats::Import>)> = Vec::new();
        for import in &format.imports {
            match groups.iter_mut().find(|(lib, _)| *lib == import.library) {
                Some((_, items)) => items.push(import),
                None => groups.push((&import.library, vec![import])),
            }
        }
        let mut shown = 0usize;
        for (library, items) in &groups {
            if shown >= options.max_symbols {
                break;
            }
            let label = if library.is_empty() {
                "(library not recorded per symbol)"
            } else {
                library
            };
            out.push_str(&format!("  {label} ({}):\n", items.len()));
            for import in items {
                if shown >= options.max_symbols {
                    break;
                }
                let mut tags = Vec::new();
                if let Some(ordinal) = import.ordinal {
                    tags.push(format!("ordinal {ordinal}"));
                }
                if let Some(address) = import.address {
                    tags.push(format!("IAT 0x{address:x}"));
                }
                if import.delay_load {
                    tags.push("delay-load".to_string());
                }
                let suffix = if tags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", tags.join(", "))
                };
                out.push_str(&format!(
                    "    {}{}\n",
                    truncate(&display_symbol_name(&import.name), 180),
                    suffix
                ));
                shown += 1;
            }
        }
        if format.imports.len() > shown {
            out.push_str(&format!(
                "  ... ({} more imports; raise --max-symbols to see more)\n",
                format.imports.len() - shown
            ));
        }
    }

    out.push_str(&format!("Exports: {}\n", format.exports.len()));
    if format.exports.is_empty() {
        out.push_str("  (none found)\n");
    } else {
        for export in format.exports.iter().take(options.max_symbols) {
            let mut tags = Vec::new();
            if let Some(ordinal) = export.ordinal {
                tags.push(format!("ordinal {ordinal}"));
            }
            if let Some(address) = export.address {
                tags.push(format!("0x{address:x}"));
            }
            if let Some(forwarder) = &export.forwarder {
                tags.push(format!("forwards to {forwarder}"));
            }
            let suffix = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(", "))
            };
            out.push_str(&format!(
                "  {}{}\n",
                truncate(&display_symbol_name(&export.name), 180),
                suffix
            ));
        }
        if format.exports.len() > options.max_symbols {
            out.push_str(&format!(
                "  ... ({} more exports; raise --max-symbols to see more)\n",
                format.exports.len() - options.max_symbols
            ));
        }
    }
    out
}

pub fn render_text(
    path_display: &str,
    data: &[u8],
    analysis: &Analysis,
    options: &ReportOptions,
) -> String {
    let mut out = String::new();
    out.push_str("RustLens RE report\n");
    out.push_str("==================\n\n");
    out.push_str(&format!("File:         {path_display}\n"));
    out.push_str(&format!(
        "Size:         {} ({} bytes)\n",
        human_size(analysis.size),
        analysis.size
    ));
    out.push_str(&format!("SHA-256:      {}\n", analysis.sha256));
    out.push_str(&format!(
        "Entropy:      {:.3} bits/byte ({})\n",
        analysis.entropy,
        entropy_note(analysis.entropy)
    ));
    out.push_str(&format!("Format:       {}\n", analysis.format.kind));
    out.push_str(&format!("Architecture: {}\n", analysis.format.architecture));
    for (key, value) in &analysis.format.details {
        out.push_str(&format!("  {key}: {value}\n"));
    }

    if !analysis.format.sections.is_empty() {
        out.push_str("\nSections\n--------\n");
        out.push_str(&format!(
            "{:<24} {:>10} {:>12} {:>8}  {}\n",
            "name", "offset", "size", "entropy", "flags"
        ));
        for section in analysis.format.sections.iter().take(100) {
            out.push_str(&format!(
                "{:<24} {:>#10x} {:>12} {:>8.3}  {}\n",
                truncate(&section.name, 24),
                section.offset,
                section.size,
                section.entropy,
                section.flags
            ));
        }
        if analysis.format.sections.len() > 100 {
            out.push_str(&format!(
                "... ({} more sections)\n",
                analysis.format.sections.len() - 100
            ));
        }
    }

    out.push_str(&render_symbols(analysis, options));

    out.push_str("\nRust indicators\n---------------\n");
    let verdict = if analysis.indicators.likely_rust {
        "likely a Rust binary"
    } else if analysis.indicators.rust_score > 0 {
        "some Rust hints, not conclusive"
    } else {
        "no Rust evidence found"
    };
    out.push_str(&format!(
        "Score: {} ({verdict})\n",
        analysis.indicators.rust_score
    ));
    for evidence in &analysis.indicators.rust_evidence {
        out.push_str(&format!("  - {}\n", truncate(evidence, 220)));
    }

    if !analysis.crates.is_empty() {
        out.push_str(&format!(
            "\nRust crates detected ({})\n-----------------------\n",
            analysis.crates.len()
        ));
        for krate in analysis.crates.iter().take(options.max_crates) {
            let versions = if krate.versions.is_empty() {
                String::new()
            } else {
                format!(" {}", krate.versions.join(", "))
            };
            out.push_str(&format!(
                "  {}{} [{}] ({} evidence)\n",
                krate.name,
                versions,
                krate.sources.join(", "),
                krate.evidence_count
            ));
        }
        if analysis.crates.len() > options.max_crates {
            out.push_str(&format!(
                "  ... ({} more crates; raise --max-crates to see more)\n",
                analysis.crates.len() - options.max_crates
            ));
        }
    }

    let mut category_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for found in &analysis.strings {
        for category in &found.categories {
            *category_counts.entry(category).or_insert(0) += 1;
        }
    }

    out.push_str("\nStrings\n-------\n");
    out.push_str(&format!(
        "{} unique strings ({} total runs{})\n",
        analysis.strings.len(),
        analysis.total_string_runs,
        if analysis.strings_truncated {
            ", storage limit reached"
        } else {
            ""
        }
    ));
    if !category_counts.is_empty() {
        let summary: Vec<String> = category_counts
            .iter()
            .map(|(name, count)| format!("{name}={count}"))
            .collect();
        out.push_str(&format!("Categories: {}\n", summary.join(", ")));
    }

    let selected = select_strings(analysis, options);
    if selected.is_empty() {
        out.push_str("No strings matched the current settings.\n");
    } else {
        out.push_str(&format!(
            "Showing {} string(s){}:\n",
            selected.len(),
            if options.all_strings {
                " in file order"
            } else {
                ", most informative first"
            }
        ));
        for found in selected {
            let categories = if found.categories.is_empty() {
                String::new()
            } else {
                format!(" [{}]", found.categories.join(", "))
            };
            let repeats = if found.occurrences > 1 {
                format!(" (x{})", found.occurrences)
            } else {
                String::new()
            };
            out.push_str(&format!(
                "  {:#010x} {:<9}{}{} {}\n",
                found.offset,
                found.encoding,
                categories,
                repeats,
                truncate(&found.text, 220)
            ));
        }
    }

    if options.hex_bytes > 0 && !data.is_empty() {
        out.push_str("\nHex preview\n-----------\n");
        out.push_str(&hex_dump(data, options.hex_bytes));
    }

    out.push_str("\nSuggested next steps\n--------------------\n");
    for step in next_steps(analysis) {
        out.push_str(&format!("  - {step}\n"));
    }
    out.push_str(
        "\nNote: strings can contain secrets from the analyzed file. \
         Review this report before sharing it.\n",
    );
    out
}

pub fn render_json(
    path_display: &str,
    data: &[u8],
    analysis: &Analysis,
    options: &ReportOptions,
) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"file\": \"{}\",\n", json_escape(path_display)));
    out.push_str(&format!("  \"size\": {},\n", analysis.size));
    out.push_str(&format!("  \"sha256\": \"{}\",\n", analysis.sha256));
    out.push_str(&format!("  \"entropy\": {:.4},\n", analysis.entropy));
    out.push_str(&format!(
        "  \"format\": \"{}\",\n",
        json_escape(&analysis.format.kind)
    ));
    out.push_str(&format!(
        "  \"architecture\": \"{}\",\n",
        json_escape(&analysis.format.architecture)
    ));

    out.push_str("  \"details\": {");
    let details: Vec<String> = analysis
        .format
        .details
        .iter()
        .map(|(k, v)| format!("\"{}\": \"{}\"", json_escape(k), json_escape(v)))
        .collect();
    out.push_str(&details.join(", "));
    out.push_str("},\n");

    out.push_str("  \"sections\": [");
    let sections: Vec<String> = analysis
        .format
        .sections
        .iter()
        .map(|section| {
            format!(
                "{{\"name\": \"{}\", \"offset\": {}, \"size\": {}, \"virtual_size\": {}, \"entropy\": {:.4}, \"flags\": \"{}\"}}",
                json_escape(&section.name),
                section.offset,
                section.size,
                section
                    .virtual_size
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "null".to_string()),
                section.entropy,
                json_escape(&section.flags)
            )
        })
        .collect();
    out.push_str(&sections.join(", "));
    out.push_str("],\n");

    out.push_str(&format!(
        "  \"libraries\": [{}],\n",
        analysis
            .format
            .libraries
            .iter()
            .map(|lib| format!("\"{}\"", json_escape(lib)))
            .collect::<Vec<_>>()
            .join(", ")
    ));

    let shown_imports: Vec<String> = analysis
        .format
        .imports
        .iter()
        .take(options.max_symbols)
        .map(|import| {
            format!(
                "{{\"library\": \"{}\", \"name\": \"{}\", \"ordinal\": {}, \"address\": {}, \"delay_load\": {}}}",
                json_escape(&import.library),
                json_escape(&import.name),
                import
                    .ordinal
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "null".to_string()),
                import
                    .address
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "null".to_string()),
                import.delay_load
            )
        })
        .collect();
    out.push_str(&format!(
        "  \"imports\": {{\"total\": {}, \"shown\": {}, \"items\": [{}]}},\n",
        analysis.format.imports.len(),
        shown_imports.len(),
        shown_imports.join(", ")
    ));

    let shown_exports: Vec<String> = analysis
        .format
        .exports
        .iter()
        .take(options.max_symbols)
        .map(|export| {
            format!(
                "{{\"name\": \"{}\", \"ordinal\": {}, \"address\": {}, \"forwarder\": {}}}",
                json_escape(&export.name),
                export
                    .ordinal
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "null".to_string()),
                export
                    .address
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "null".to_string()),
                export
                    .forwarder
                    .as_ref()
                    .map(|value| format!("\"{}\"", json_escape(value)))
                    .unwrap_or_else(|| "null".to_string())
            )
        })
        .collect();
    out.push_str(&format!(
        "  \"exports\": {{\"total\": {}, \"shown\": {}, \"items\": [{}]}},\n",
        analysis.format.exports.len(),
        shown_exports.len(),
        shown_exports.join(", ")
    ));

    out.push_str(&format!(
        "  \"rust_indicators\": {{\"score\": {}, \"likely_rust\": {}, \"evidence\": [{}]}},\n",
        analysis.indicators.rust_score,
        analysis.indicators.likely_rust,
        analysis
            .indicators
            .rust_evidence
            .iter()
            .map(|e| format!("\"{}\"", json_escape(e)))
            .collect::<Vec<_>>()
            .join(", ")
    ));

    let shown_crates: Vec<String> = analysis
        .crates
        .iter()
        .take(options.max_crates)
        .map(|krate| {
            format!(
                "{{\"name\": \"{}\", \"versions\": [{}], \"sources\": [{}], \"evidence_count\": {}}}",
                json_escape(&krate.name),
                krate
                    .versions
                    .iter()
                    .map(|v| format!("\"{}\"", json_escape(v)))
                    .collect::<Vec<_>>()
                    .join(", "),
                krate
                    .sources
                    .iter()
                    .map(|source| format!("\"{source}\""))
                    .collect::<Vec<_>>()
                    .join(", "),
                krate.evidence_count
            )
        })
        .collect();
    out.push_str(&format!(
        "  \"crates\": {{\"total\": {}, \"shown\": {}, \"items\": [{}]}},\n",
        analysis.crates.len(),
        shown_crates.len(),
        shown_crates.join(", ")
    ));

    let selected = select_strings(analysis, options);
    out.push_str(&format!(
        "  \"strings\": {{\"unique\": {}, \"total_runs\": {}, \"truncated\": {}, \"shown\": {}, \"items\": [",
        analysis.strings.len(),
        analysis.total_string_runs,
        analysis.strings_truncated,
        selected.len()
    ));
    let items: Vec<String> = selected
        .iter()
        .map(|found| {
            format!(
                "{{\"offset\": {}, \"encoding\": \"{}\", \"occurrences\": {}, \"categories\": [{}], \"text\": \"{}\"}}",
                found.offset,
                found.encoding,
                found.occurrences,
                found
                    .categories
                    .iter()
                    .map(|c| format!("\"{c}\""))
                    .collect::<Vec<_>>()
                    .join(", "),
                json_escape(&found.text)
            )
        })
        .collect();
    out.push_str(&items.join(", "));
    out.push_str("]},\n");

    let hex_preview: String = data
        .iter()
        .take(options.hex_bytes)
        .map(|b| format!("{b:02x}"))
        .collect();
    out.push_str(&format!("  \"hex_preview\": \"{hex_preview}\"\n"));
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze;

    #[test]
    fn renders_text_and_json() {
        let data = b"\x00hello https://example.com\x00";
        let analysis = analyze(data, 4);
        let options = ReportOptions::default();
        let text = render_text("sample.bin", data, &analysis, &options);
        assert!(text.contains("RustLens RE report"));
        assert!(text.contains("https://example.com"));
        let json = render_json("sample.bin", data, &analysis, &options);
        assert!(json.contains("\"sha256\""));
        assert!(json.contains("https://example.com"));
    }
}
