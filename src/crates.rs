//! Rust crate-name extraction from paths and symbols found in a binary.
//!
//! Evidence comes from Cargo registry/cache paths (which include exact
//! versions), Cargo git checkouts, workspace `crates/<name>/src` paths,
//! Rust standard-library source paths, and demangled legacy Rust symbols
//! from the import/export tables and string table.

use std::collections::HashMap;

use crate::formats::FormatInfo;
use crate::strings::{demangle_legacy, FoundString};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateInfo {
    pub name: String,
    pub versions: Vec<String>,
    /// Where the evidence came from: `cargo-registry`, `cargo-git`,
    /// `workspace-path`, `rust-stdlib`, or `symbol`.
    pub sources: Vec<&'static str>,
    pub evidence_count: usize,
}

fn valid_crate_name(name: &str) -> bool {
    (2..=64).contains(&name.len())
        && name
            .chars()
            .next()
            .map(|c| c.is_ascii_alphabetic() || c == '_')
            .unwrap_or(false)
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !matches!(
            name,
            "main"
                | "lib"
                | "src"
                | "test"
                | "tests"
                | "build"
                | "unknown"
                | "example"
                | "examples"
                | "bin"
                | "mod"
                | "crate"
        )
}

fn looks_like_version(text: &str) -> bool {
    // SemVer-ish: starts with a digit, contains a dot, and uses only
    // version characters (including pre-release/build suffixes).
    text.chars()
        .next()
        .map(|c| c.is_ascii_digit())
        .unwrap_or(false)
        && text.contains('.')
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
}

/// Split `serde-json-1.0.140` into (`serde-json`, `1.0.140`).
fn parse_crate_version(segment: &str) -> Option<(String, String)> {
    let segment = segment.strip_suffix(".crate").unwrap_or(segment);
    for (index, _) in segment.match_indices('-') {
        let (name, rest) = segment.split_at(index);
        let version = &rest[1..];
        if valid_crate_name(name) && looks_like_version(version) {
            return Some((name.to_string(), version.to_string()));
        }
    }
    None
}

struct Accumulator {
    crates: HashMap<String, CrateInfo>,
}

impl Accumulator {
    fn new() -> Self {
        Self {
            crates: HashMap::new(),
        }
    }

    fn add(&mut self, name: &str, version: Option<&str>, source: &'static str) {
        if !valid_crate_name(name) {
            return;
        }
        // `serde-json` (registry) and `serde_json` (symbols) are one crate.
        let key = name.to_ascii_lowercase().replace('-', "_");
        let entry = self.crates.entry(key).or_insert_with(|| CrateInfo {
            name: name.to_string(),
            versions: Vec::new(),
            sources: Vec::new(),
            evidence_count: 0,
        });
        // Prefer the registry spelling (with hyphens) for display.
        if source == "cargo-registry" {
            entry.name = name.to_string();
        }
        if let Some(version) = version {
            if !entry.versions.iter().any(|v| v == version) {
                entry.versions.push(version.to_string());
                entry.versions.sort();
            }
        }
        if !entry.sources.contains(&source) {
            entry.sources.push(source);
        }
        entry.evidence_count += 1;
    }

    fn finish(self) -> Vec<CrateInfo> {
        let mut crates: Vec<CrateInfo> = self.crates.into_values().collect();
        crates.sort_by(|a, b| {
            b.evidence_count
                .cmp(&a.evidence_count)
                .then(a.name.cmp(&b.name))
        });
        crates.truncate(1000);
        crates
    }
}

fn positions_of(haystack: &str, needle: &str) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut from = 0usize;
    while let Some(found) = haystack[from..].find(needle) {
        positions.push(from + found);
        from += found + needle.len();
    }
    positions
}

/// Path segments following `needle`, stopping at whitespace or quotes.
fn segments_after<'a>(text: &'a str, needle: &str) -> Vec<Vec<&'a str>> {
    let mut results = Vec::new();
    for position in positions_of(text, needle) {
        let rest = &text[position + needle.len()..];
        let rest = rest
            .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '|' | '`'))
            .next()
            .unwrap_or("");
        if !rest.is_empty() {
            results.push(rest.split('/').collect());
        }
    }
    results
}

fn scan_paths(text: &str, acc: &mut Accumulator) {
    let normalized = text.replace('\\', "/");
    // One count per crate/source/version per string, so a merged .rodata
    // blob repeating a path cannot inflate the evidence count.
    let mut seen: Vec<(String, Option<String>, &'static str)> = Vec::new();
    let record = |name: &str,
                  version: Option<String>,
                  source: &'static str,
                  acc: &mut Accumulator,
                  seen: &mut Vec<(String, Option<String>, &'static str)>| {
        let key = (name.to_ascii_lowercase(), version.clone(), source);
        if !seen.contains(&key) {
            seen.push(key);
            acc.add(name, version.as_deref(), source);
        }
    };

    // ~/.cargo/registry/src/<registry>/<crate>-<version>/src/...
    for segments in segments_after(&normalized, "/registry/src/") {
        if segments.len() >= 2 {
            if let Some((name, version)) = parse_crate_version(segments[1]) {
                record(&name, Some(version), "cargo-registry", acc, &mut seen);
            }
        }
    }
    // ~/.cargo/registry/cache/<registry>/<crate>-<version>.crate
    for segments in segments_after(&normalized, "/registry/cache/") {
        if segments.len() >= 2 {
            if let Some((name, version)) = parse_crate_version(segments[1]) {
                record(&name, Some(version), "cargo-registry", acc, &mut seen);
            }
        }
    }
    // ~/.cargo/git/checkouts/<repo>-<hash>/<commit>/...
    for segments in segments_after(&normalized, "/git/checkouts/") {
        if let Some(repo) = segments.first() {
            let name = match repo.rsplit_once('-') {
                Some((base, hash))
                    if hash.len() >= 7 && hash.chars().all(|c| c.is_ascii_hexdigit()) =>
                {
                    base
                }
                _ => repo,
            };
            record(name, None, "cargo-git", acc, &mut seen);
        }
    }
    // .../library/<crate>/src/... for core/std/alloc and friends.
    for segments in segments_after(&normalized, "/library/") {
        if segments.len() >= 2
            && segments[1] == "src"
            && matches!(
                segments[0],
                "core"
                    | "std"
                    | "alloc"
                    | "proc_macro"
                    | "test"
                    | "panic_unwind"
                    | "panic_abort"
                    | "unwind"
                    | "compiler_builtins"
                    | "rustc_std_workspace_core"
                    | "rustc_std_workspace_alloc"
            )
        {
            record(segments[0], None, "rust-stdlib", acc, &mut seen);
        }
    }
    if let Some(rest) = normalized.strip_prefix("library/") {
        let segments: Vec<&str> = rest.split('/').collect();
        if segments.len() >= 2
            && segments[1] == "src"
            && matches!(
                segments[0],
                "core"
                    | "std"
                    | "alloc"
                    | "proc_macro"
                    | "test"
                    | "panic_unwind"
                    | "panic_abort"
                    | "unwind"
                    | "compiler_builtins"
            )
        {
            record(segments[0], None, "rust-stdlib", acc, &mut seen);
        }
    }
    // Workspace layout: .../crates/<name>/src/...
    for segments in segments_after(&normalized, "/crates/") {
        if segments.len() >= 2 && segments[1] == "src" {
            record(segments[0], None, "workspace-path", acc, &mut seen);
        }
    }
    if let Some(rest) = normalized.strip_prefix("crates/") {
        let segments: Vec<&str> = rest.split('/').collect();
        if segments.len() >= 2 && segments[1] == "src" {
            record(segments[0], None, "workspace-path", acc, &mut seen);
        }
    }
}

fn crate_from_demangled(demangled: &str) -> Option<String> {
    let trimmed = demangled.trim_start_matches('<');
    let first = trimmed.split("::").next()?.trim();
    // Impl symbols look like `<alloc::vec::Vec<T> as core::fmt::Debug>`.
    let first = first
        .split(|c: char| matches!(c, '<' | '>' | ' ' | '(' | ')' | ','))
        .next()?
        .trim();
    if valid_crate_name(first) {
        Some(first.to_string())
    } else {
        None
    }
}

fn scan_symbol_name(name: &str, acc: &mut Accumulator) {
    if let Some(demangled) = demangle_legacy(name) {
        if let Some(crate_name) = crate_from_demangled(&demangled) {
            acc.add(&crate_name, None, "symbol");
        }
    }
}

fn scan_string_symbols(text: &str, acc: &mut Accumulator) {
    // Mangled symbols may be embedded in longer merged string runs.
    let mut seen: Vec<String> = Vec::new();
    for position in positions_of(text, "_ZN") {
        let token: String = text[position..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
            .take(1024)
            .collect();
        if let Some(demangled) = demangle_legacy(&token) {
            if let Some(crate_name) = crate_from_demangled(&demangled) {
                if !seen.contains(&crate_name) {
                    seen.push(crate_name.clone());
                    acc.add(&crate_name, None, "symbol");
                }
            }
        }
    }
}

/// Extract likely Rust crates from strings and import/export symbols.
pub fn extract_crates(strings: &[FoundString], format: &FormatInfo) -> Vec<CrateInfo> {
    let mut acc = Accumulator::new();
    for found in strings {
        scan_paths(&found.text, &mut acc);
        scan_string_symbols(&found.text, &mut acc);
    }
    for import in &format.imports {
        scan_symbol_name(&import.name, &mut acc);
    }
    for export in &format.exports {
        scan_symbol_name(&export.name, &mut acc);
    }
    acc.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::FormatInfo;
    use crate::strings::FoundString;

    fn found(text: &str) -> FoundString {
        FoundString {
            offset: 0,
            encoding: "ascii",
            text: text.to_string(),
            categories: Vec::new(),
            occurrences: 1,
        }
    }

    fn empty_format() -> FormatInfo {
        FormatInfo {
            kind: "test".into(),
            architecture: "x86_64".into(),
            details: Vec::new(),
            sections: Vec::new(),
            libraries: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
        }
    }

    #[test]
    fn extracts_registry_crates_with_versions() {
        let strings = vec![
            found("/home/dev/.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde-json-1.0.140/src/de.rs"),
            found(r"C:\Users\dev\.cargo\registry\src\index.crates.io-6f17d22bba15001f\tokio-1.41.1\src\runtime.rs"),
            found("/home/dev/.cargo/registry/cache/index.crates.io-6f17d22bba15001f/anyhow-1.0.95.crate"),
            found("/home/dev/.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde-json-1.0.141/src/lib.rs"),
        ];
        let crates = extract_crates(&strings, &empty_format());
        let serde_json = crates.iter().find(|c| c.name == "serde-json").unwrap();
        assert_eq!(serde_json.versions, vec!["1.0.140", "1.0.141"]);
        assert!(serde_json.sources.contains(&"cargo-registry"));
        assert!(crates
            .iter()
            .any(|c| c.name == "tokio" && c.versions == vec!["1.41.1"]));
        assert!(crates
            .iter()
            .any(|c| c.name == "anyhow" && c.versions == vec!["1.0.95"]));
    }

    #[test]
    fn extracts_git_workspace_and_stdlib_crates() {
        let strings = vec![
            found("/home/dev/.cargo/git/checkouts/my-lib-9f8e7d6c5b4a3210/abc1234/src/lib.rs"),
            found("/home/dev/project/crates/parser-core/src/lib.rs"),
            found("library/core/src/option.rs"),
            found("/rustc/abc/library/std/src/io/stdio.rs"),
            found("/rustc/abc/library/alloc/src/vec/mod.rs"),
        ];
        let crates = extract_crates(&strings, &empty_format());
        assert!(crates
            .iter()
            .any(|c| c.name == "my-lib" && c.sources.contains(&"cargo-git")));
        assert!(crates
            .iter()
            .any(|c| c.name == "parser-core" && c.sources.contains(&"workspace-path")));
        for name in ["core", "std", "alloc"] {
            assert!(
                crates
                    .iter()
                    .any(|c| c.name == name && c.sources.contains(&"rust-stdlib")),
                "missing {name}"
            );
        }
    }

    #[test]
    fn merges_symbol_and_registry_spellings() {
        let strings = vec![
            found("/home/dev/.cargo/registry/src/index.crates.io-x/serde-json-1.0.140/src/de.rs"),
            found("_ZN10serde_json2de8from_str17h0123456789abcdefE"),
            found("noise_ZN5tokio7runtime17h0123456789abcdefE_more"),
        ];
        let crates = extract_crates(&strings, &empty_format());
        let serde_json: Vec<_> = crates
            .iter()
            .filter(|c| c.name.replace('-', "_") == "serde_json")
            .collect();
        assert_eq!(serde_json.len(), 1);
        assert_eq!(serde_json[0].name, "serde-json");
        assert!(serde_json[0].sources.contains(&"symbol"));
        assert!(crates.iter().any(|c| c.name == "tokio"));
    }

    #[test]
    fn bare_needles_do_not_create_crates() {
        // RustLens's own binary contains these needle strings; they must
        // not be mistaken for real crate paths.
        let strings = vec![
            found("cargo/registry.cargo/registry/src"),
            found("src/main.rs panicked at"),
            found("https://example.com/crates/serde"),
        ];
        let crates = extract_crates(&strings, &empty_format());
        assert!(crates.is_empty(), "unexpected crates: {crates:?}");
    }

    #[test]
    fn parses_crate_version_segments() {
        assert_eq!(
            parse_crate_version("serde-1.0.219"),
            Some(("serde".into(), "1.0.219".into()))
        );
        assert_eq!(
            parse_crate_version("my-crate-0.1.0-alpha.1"),
            Some(("my-crate".into(), "0.1.0-alpha.1".into()))
        );
        assert_eq!(parse_crate_version("no-version-here"), None);
    }
}
