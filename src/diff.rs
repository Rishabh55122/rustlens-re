//! Diff mode: compare two analyzed files (for example two versions of an
//! app) and report what changed in sections, libraries, imports, exports,
//! Rust crates, and strings.

use std::collections::{BTreeMap, BTreeSet};

use crate::formats::{Export, Import, Section};
use crate::report::ReportOptions;
use crate::{human_size, json_escape, Analysis};

#[derive(Debug, Clone, PartialEq)]
pub struct SectionChange {
    pub name: String,
    pub old_size: u64,
    pub new_size: u64,
    pub old_entropy: f64,
    pub new_entropy: f64,
    pub old_flags: String,
    pub new_flags: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CrateChange {
    pub name: String,
    pub old_versions: Vec<String>,
    pub new_versions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Diff {
    pub identical: bool,
    /// Heuristic 0.0..=1.0 similarity from strings/imports/exports/
    /// sections/crates overlap (Jaccard, weighted).
    pub similarity: f64,
    pub sections_added: Vec<String>,
    pub sections_removed: Vec<String>,
    pub sections_changed: Vec<SectionChange>,
    pub libraries_added: Vec<String>,
    pub libraries_removed: Vec<String>,
    pub imports_added: Vec<Import>,
    pub imports_removed: Vec<Import>,
    pub exports_added: Vec<Export>,
    pub exports_removed: Vec<Export>,
    pub exports_changed: Vec<(Export, Export)>,
    pub crates_added: Vec<String>,
    pub crates_removed: Vec<String>,
    pub crates_changed: Vec<CrateChange>,
    pub strings_added: Vec<String>,
    pub strings_removed: Vec<String>,
    pub strings_common: usize,
}

impl Diff {
    pub fn has_differences(&self) -> bool {
        !self.identical
    }
}

fn jaccard<T: Ord>(old: &BTreeSet<T>, new: &BTreeSet<T>) -> f64 {
    if old.is_empty() && new.is_empty() {
        return 1.0;
    }
    let intersection = old.intersection(new).count() as f64;
    let union = old.union(new).count() as f64;
    if union == 0.0 {
        1.0
    } else {
        intersection / union
    }
}

fn section_map(sections: &[Section]) -> BTreeMap<(String, usize), &Section> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut map = BTreeMap::new();
    for section in sections {
        let occurrence = counts.entry(section.name.clone()).or_insert(0);
        map.insert((section.name.clone(), *occurrence), section);
        *occurrence += 1;
    }
    map
}

fn import_key(import: &Import) -> (String, String, Option<u64>, bool) {
    (
        import.library.clone(),
        import.name.clone(),
        import.ordinal,
        import.delay_load,
    )
}

fn export_key(export: &Export) -> (String, Option<u64>) {
    (export.name.clone(), export.ordinal)
}

fn crate_key(name: &str) -> String {
    name.to_ascii_lowercase().replace('-', "_")
}

pub fn diff_analyses(old: &Analysis, new: &Analysis) -> Diff {
    let identical = old.sha256 == new.sha256 && old.size == new.size;

    // Sections, paired by name and occurrence for duplicate names.
    let old_sections = section_map(&old.format.sections);
    let new_sections = section_map(&new.format.sections);
    let mut sections_added = Vec::new();
    let mut sections_removed = Vec::new();
    let mut sections_changed = Vec::new();
    for (key, section) in &new_sections {
        match old_sections.get(key) {
            None => sections_added.push(section.name.clone()),
            Some(previous) => {
                if previous.size != section.size
                    || previous.flags != section.flags
                    || (previous.entropy - section.entropy).abs() > 0.05
                {
                    sections_changed.push(SectionChange {
                        name: section.name.clone(),
                        old_size: previous.size,
                        new_size: section.size,
                        old_entropy: previous.entropy,
                        new_entropy: section.entropy,
                        old_flags: previous.flags.clone(),
                        new_flags: section.flags.clone(),
                    });
                }
            }
        }
    }
    for (key, section) in &old_sections {
        if !new_sections.contains_key(key) {
            sections_removed.push(section.name.clone());
        }
    }

    let old_libraries: BTreeSet<&String> = old.format.libraries.iter().collect();
    let new_libraries: BTreeSet<&String> = new.format.libraries.iter().collect();
    let libraries_added: Vec<String> = new_libraries
        .difference(&old_libraries)
        .map(|s| (*s).clone())
        .collect();
    let libraries_removed: Vec<String> = old_libraries
        .difference(&new_libraries)
        .map(|s| (*s).clone())
        .collect();

    let old_imports: BTreeMap<_, &Import> = old
        .format
        .imports
        .iter()
        .map(|i| (import_key(i), i))
        .collect();
    let new_imports: BTreeMap<_, &Import> = new
        .format
        .imports
        .iter()
        .map(|i| (import_key(i), i))
        .collect();
    let imports_added: Vec<Import> = new_imports
        .iter()
        .filter(|(key, _)| !old_imports.contains_key(*key))
        .map(|(_, import)| (*import).clone())
        .collect();
    let imports_removed: Vec<Import> = old_imports
        .iter()
        .filter(|(key, _)| !new_imports.contains_key(*key))
        .map(|(_, import)| (*import).clone())
        .collect();

    let old_exports: BTreeMap<_, &Export> = old
        .format
        .exports
        .iter()
        .map(|e| (export_key(e), e))
        .collect();
    let new_exports: BTreeMap<_, &Export> = new
        .format
        .exports
        .iter()
        .map(|e| (export_key(e), e))
        .collect();
    let mut exports_added = Vec::new();
    let mut exports_removed = Vec::new();
    let mut exports_changed = Vec::new();
    for (key, export) in &new_exports {
        match old_exports.get(key) {
            None => exports_added.push((*export).clone()),
            Some(previous) => {
                if previous.address != export.address || previous.forwarder != export.forwarder {
                    exports_changed.push(((*previous).clone(), (*export).clone()));
                }
            }
        }
    }
    for (key, export) in &old_exports {
        if !new_exports.contains_key(key) {
            exports_removed.push((*export).clone());
        }
    }

    let old_crates: BTreeMap<String, &crate::crates::CrateInfo> =
        old.crates.iter().map(|c| (crate_key(&c.name), c)).collect();
    let new_crates: BTreeMap<String, &crate::crates::CrateInfo> =
        new.crates.iter().map(|c| (crate_key(&c.name), c)).collect();
    let mut crates_added = Vec::new();
    let mut crates_removed = Vec::new();
    let mut crates_changed = Vec::new();
    for (key, krate) in &new_crates {
        match old_crates.get(key) {
            None => crates_added.push(describe_crate(krate)),
            Some(previous) => {
                if previous.versions != krate.versions {
                    crates_changed.push(CrateChange {
                        name: krate.name.clone(),
                        old_versions: previous.versions.clone(),
                        new_versions: krate.versions.clone(),
                    });
                }
            }
        }
    }
    for (key, krate) in &old_crates {
        if !new_crates.contains_key(key) {
            crates_removed.push(describe_crate(krate));
        }
    }

    let old_strings: BTreeSet<&str> = old.strings.iter().map(|s| s.text.as_str()).collect();
    let new_strings: BTreeSet<&str> = new.strings.iter().map(|s| s.text.as_str()).collect();
    let strings_common = old_strings.intersection(&new_strings).count();
    let mut strings_added: Vec<String> = new_strings
        .difference(&old_strings)
        .map(|s| (*s).to_string())
        .collect();
    let mut strings_removed: Vec<String> = old_strings
        .difference(&new_strings)
        .map(|s| (*s).to_string())
        .collect();
    // Longest first: long strings are usually the informative ones.
    let by_length = |a: &String, b: &String| b.len().cmp(&a.len()).then(a.cmp(b));
    strings_added.sort_by(by_length);
    strings_removed.sort_by(by_length);

    let similarity = if identical {
        1.0
    } else {
        let old_section_names: BTreeSet<&str> = old
            .format
            .sections
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        let new_section_names: BTreeSet<&str> = new
            .format
            .sections
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        let old_import_keys: BTreeSet<_> = old_imports.keys().cloned().collect();
        let new_import_keys: BTreeSet<_> = new_imports.keys().cloned().collect();
        let old_export_keys: BTreeSet<_> = old_exports.keys().cloned().collect();
        let new_export_keys: BTreeSet<_> = new_exports.keys().cloned().collect();
        let old_crate_keys: BTreeSet<&String> = old_crates.keys().collect();
        let new_crate_keys: BTreeSet<&String> = new_crates.keys().collect();
        0.50 * jaccard(&old_strings, &new_strings)
            + 0.20 * jaccard(&old_import_keys, &new_import_keys)
            + 0.10 * jaccard(&old_export_keys, &new_export_keys)
            + 0.10 * jaccard(&old_section_names, &new_section_names)
            + 0.10 * jaccard(&old_crate_keys, &new_crate_keys)
    };

    Diff {
        identical,
        similarity,
        sections_added,
        sections_removed,
        sections_changed,
        libraries_added,
        libraries_removed,
        imports_added,
        imports_removed,
        exports_added,
        exports_removed,
        exports_changed,
        crates_added,
        crates_removed,
        crates_changed,
        strings_added,
        strings_removed,
        strings_common,
    }
}

fn describe_crate(krate: &crate::crates::CrateInfo) -> String {
    if krate.versions.is_empty() {
        krate.name.clone()
    } else {
        format!("{} {}", krate.name, krate.versions.join(", "))
    }
}

fn describe_import(import: &Import) -> String {
    let mut text = if import.library.is_empty() {
        import.name.clone()
    } else {
        format!("{}!{}", import.library, import.name)
    };
    if let Some(ordinal) = import.ordinal {
        text.push_str(&format!(" (ordinal {ordinal})"));
    }
    if import.delay_load {
        text.push_str(" [delay-load]");
    }
    text
}

fn describe_export(export: &Export) -> String {
    let mut text = export.name.clone();
    if let Some(ordinal) = export.ordinal {
        text.push_str(&format!(" (ordinal {ordinal})"));
    }
    if let Some(forwarder) = &export.forwarder {
        text.push_str(&format!(" -> {forwarder}"));
    } else if let Some(address) = export.address {
        text.push_str(&format!(" [{address:#x}]"));
    }
    text
}

fn signed_delta(old: usize, new: usize) -> String {
    let delta = new as i128 - old as i128;
    if delta > 0 {
        format!("+{delta}")
    } else {
        format!("{delta}")
    }
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

fn render_list<T>(
    out: &mut String,
    title: &str,
    items: &[T],
    cap: usize,
    flag: &str,
    describe: impl Fn(&T) -> String,
) {
    if items.is_empty() {
        return;
    }
    out.push_str(&format!("{title} ({}):\n", items.len()));
    for item in items.iter().take(cap) {
        out.push_str(&format!("  {}\n", truncate(&describe(item), 220)));
    }
    if items.len() > cap {
        out.push_str(&format!(
            "  ... ({} more; raise {flag} to see more)\n",
            items.len() - cap
        ));
    }
}

pub fn render_diff_text(
    old_label: &str,
    new_label: &str,
    old: &Analysis,
    new: &Analysis,
    diff: &Diff,
    options: &ReportOptions,
) -> String {
    let mut out = String::new();
    out.push_str("RustLens diff report\n====================\n\n");
    out.push_str(&format!(
        "Old: {old_label}\n     {} ({} bytes)\n     SHA-256: {}\n",
        human_size(old.size),
        old.size,
        old.sha256
    ));
    out.push_str(&format!(
        "New: {new_label}\n     {} ({} bytes)\n     SHA-256: {}\n\n",
        human_size(new.size),
        new.size,
        new.sha256
    ));

    if diff.identical {
        out.push_str("Verdict: identical files (same SHA-256). Similarity: 100.0%\n");
        return out;
    }

    let size_percent = if old.size > 0 {
        (new.size as f64 - old.size as f64) / old.size as f64 * 100.0
    } else {
        0.0
    };
    out.push_str(&format!(
        "Verdict: files differ. Similarity: {:.1}% (heuristic: strings/imports/exports/sections/crates overlap)\n",
        diff.similarity * 100.0
    ));
    out.push_str(&format!(
        "Size: {} -> {} bytes ({} bytes, {:+.1}%)\n",
        old.size,
        new.size,
        signed_delta(old.size, new.size),
        size_percent
    ));
    out.push_str(&format!(
        "Entropy: {:.3} -> {:.3} bits/byte ({:+.3})\n",
        old.entropy,
        new.entropy,
        new.entropy - old.entropy
    ));
    if old.format.kind != new.format.kind || old.format.architecture != new.format.architecture {
        out.push_str(&format!(
            "Format: {} ({}) -> {} ({})\n",
            old.format.kind, old.format.architecture, new.format.kind, new.format.architecture
        ));
    } else {
        out.push_str(&format!(
            "Format: {} ({}) in both\n",
            new.format.kind, new.format.architecture
        ));
    }
    out.push_str(&format!(
        "Rust score: {} -> {}\n",
        old.indicators.rust_score, new.indicators.rust_score
    ));
    out.push_str(&format!(
        "Strings: {} common, {} added, {} removed\n",
        diff.strings_common,
        diff.strings_added.len(),
        diff.strings_removed.len()
    ));

    out.push_str("\nSections\n--------\n");
    if diff.sections_added.is_empty()
        && diff.sections_removed.is_empty()
        && diff.sections_changed.is_empty()
    {
        out.push_str("  (no section changes)\n");
    }
    render_list(
        &mut out,
        "Added",
        &diff.sections_added,
        options.max_symbols,
        "--max-symbols",
        |s| s.clone(),
    );
    render_list(
        &mut out,
        "Removed",
        &diff.sections_removed,
        options.max_symbols,
        "--max-symbols",
        |s| s.clone(),
    );
    render_list(
        &mut out,
        "Changed",
        &diff.sections_changed,
        options.max_symbols,
        "--max-symbols",
        |change| {
            let flags = if change.old_flags != change.new_flags {
                format!(", flags {} -> {}", change.old_flags, change.new_flags)
            } else {
                String::new()
            };
            format!(
                "{}: {} -> {} bytes ({}), entropy {:.3} -> {:.3}{}",
                change.name,
                change.old_size,
                change.new_size,
                signed_delta(change.old_size as usize, change.new_size as usize),
                change.old_entropy,
                change.new_entropy,
                flags
            )
        },
    );

    out.push_str("\nLibraries, imports, and exports\n-------------------------------\n");
    if diff.libraries_added.is_empty()
        && diff.libraries_removed.is_empty()
        && diff.imports_added.is_empty()
        && diff.imports_removed.is_empty()
        && diff.exports_added.is_empty()
        && diff.exports_removed.is_empty()
        && diff.exports_changed.is_empty()
    {
        out.push_str("  (no library/import/export changes)\n");
    }
    render_list(
        &mut out,
        "Libraries added",
        &diff.libraries_added,
        options.max_symbols,
        "--max-symbols",
        |s| s.clone(),
    );
    render_list(
        &mut out,
        "Libraries removed",
        &diff.libraries_removed,
        options.max_symbols,
        "--max-symbols",
        |s| s.clone(),
    );
    render_list(
        &mut out,
        "Imports added",
        &diff.imports_added,
        options.max_symbols,
        "--max-symbols",
        describe_import,
    );
    render_list(
        &mut out,
        "Imports removed",
        &diff.imports_removed,
        options.max_symbols,
        "--max-symbols",
        describe_import,
    );
    render_list(
        &mut out,
        "Exports added",
        &diff.exports_added,
        options.max_symbols,
        "--max-symbols",
        describe_export,
    );
    render_list(
        &mut out,
        "Exports removed",
        &diff.exports_removed,
        options.max_symbols,
        "--max-symbols",
        describe_export,
    );
    render_list(
        &mut out,
        "Exports changed",
        &diff.exports_changed,
        options.max_symbols,
        "--max-symbols",
        |(previous, current)| {
            format!(
                "{} -> {}",
                describe_export(previous),
                describe_export(current)
            )
        },
    );

    out.push_str("\nRust crates\n-----------\n");
    if diff.crates_added.is_empty()
        && diff.crates_removed.is_empty()
        && diff.crates_changed.is_empty()
    {
        out.push_str("  (no crate changes detected)\n");
    }
    render_list(
        &mut out,
        "Crates added",
        &diff.crates_added,
        options.max_crates,
        "--max-crates",
        |s| s.clone(),
    );
    render_list(
        &mut out,
        "Crates removed",
        &diff.crates_removed,
        options.max_crates,
        "--max-crates",
        |s| s.clone(),
    );
    render_list(
        &mut out,
        "Crates version-changed",
        &diff.crates_changed,
        options.max_crates,
        "--max-crates",
        |change| {
            let old_versions = if change.old_versions.is_empty() {
                "(unknown)".to_string()
            } else {
                change.old_versions.join(", ")
            };
            let new_versions = if change.new_versions.is_empty() {
                "(unknown)".to_string()
            } else {
                change.new_versions.join(", ")
            };
            format!("{}: {} -> {}", change.name, old_versions, new_versions)
        },
    );

    out.push_str("\nStrings\n-------\n");
    if diff.strings_added.is_empty() && diff.strings_removed.is_empty() {
        out.push_str("  (no string changes)\n");
    }
    render_list(
        &mut out,
        "Strings added",
        &diff.strings_added,
        options.max_strings,
        "--max-strings",
        |s| s.clone(),
    );
    render_list(
        &mut out,
        "Strings removed",
        &diff.strings_removed,
        options.max_strings,
        "--max-strings",
        |s| s.clone(),
    );
    out
}

fn json_string_list(items: &[String], cap: usize) -> String {
    items
        .iter()
        .take(cap)
        .map(|item| format!("\"{}\"", json_escape(item)))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn render_diff_json(
    old_label: &str,
    new_label: &str,
    old: &Analysis,
    new: &Analysis,
    diff: &Diff,
    options: &ReportOptions,
) -> String {
    let imports_added: Vec<String> = diff.imports_added.iter().map(describe_import).collect();
    let imports_removed: Vec<String> = diff.imports_removed.iter().map(describe_import).collect();
    let exports_added: Vec<String> = diff.exports_added.iter().map(describe_export).collect();
    let exports_removed: Vec<String> = diff.exports_removed.iter().map(describe_export).collect();
    let exports_changed: Vec<String> = diff
        .exports_changed
        .iter()
        .map(|(previous, current)| {
            format!(
                "{} -> {}",
                describe_export(previous),
                describe_export(current)
            )
        })
        .collect();
    let sections_changed: Vec<String> = diff
        .sections_changed
        .iter()
        .map(|change| {
            format!(
                "{}: {} -> {} bytes, entropy {:.3} -> {:.3}",
                change.name,
                change.old_size,
                change.new_size,
                change.old_entropy,
                change.new_entropy
            )
        })
        .collect();
    let crates_changed: Vec<String> = diff
        .crates_changed
        .iter()
        .map(|change| {
            format!(
                "{}: {} -> {}",
                change.name,
                change.old_versions.join(", "),
                change.new_versions.join(", ")
            )
        })
        .collect();

    format!(
        "{{\n  \"old\": {{\"file\": \"{}\", \"size\": {}, \"sha256\": \"{}\", \"entropy\": {:.6}, \"format\": \"{}\", \"architecture\": \"{}\", \"rust_score\": {}}},\n  \"new\": {{\"file\": \"{}\", \"size\": {}, \"sha256\": \"{}\", \"entropy\": {:.6}, \"format\": \"{}\", \"architecture\": \"{}\", \"rust_score\": {}}},\n  \"identical\": {},\n  \"similarity\": {:.6},\n  \"sections\": {{\"added\": [{}], \"removed\": [{}], \"changed\": [{}]}},\n  \"libraries\": {{\"added\": [{}], \"removed\": [{}]}},\n  \"imports\": {{\"added_total\": {}, \"added\": [{}], \"removed_total\": {}, \"removed\": [{}]}},\n  \"exports\": {{\"added\": [{}], \"removed\": [{}], \"changed\": [{}]}},\n  \"crates\": {{\"added\": [{}], \"removed\": [{}], \"version_changed\": [{}]}},\n  \"strings\": {{\"common\": {}, \"added_total\": {}, \"added\": [{}], \"removed_total\": {}, \"removed\": [{}]}}\n}}\n",
        json_escape(old_label),
        old.size,
        old.sha256,
        old.entropy,
        json_escape(&old.format.kind),
        json_escape(&old.format.architecture),
        old.indicators.rust_score,
        json_escape(new_label),
        new.size,
        new.sha256,
        new.entropy,
        json_escape(&new.format.kind),
        json_escape(&new.format.architecture),
        new.indicators.rust_score,
        diff.identical,
        diff.similarity,
        json_string_list(&diff.sections_added, options.max_symbols),
        json_string_list(&diff.sections_removed, options.max_symbols),
        json_string_list(&sections_changed, options.max_symbols),
        json_string_list(&diff.libraries_added, options.max_symbols),
        json_string_list(&diff.libraries_removed, options.max_symbols),
        diff.imports_added.len(),
        json_string_list(&imports_added, options.max_symbols),
        diff.imports_removed.len(),
        json_string_list(&imports_removed, options.max_symbols),
        json_string_list(&exports_added, options.max_symbols),
        json_string_list(&exports_removed, options.max_symbols),
        json_string_list(&exports_changed, options.max_symbols),
        json_string_list(&diff.crates_added, options.max_crates),
        json_string_list(&diff.crates_removed, options.max_crates),
        json_string_list(&crates_changed, options.max_crates),
        diff.strings_common,
        diff.strings_added.len(),
        json_string_list(&diff.strings_added, options.max_strings),
        diff.strings_removed.len(),
        json_string_list(&diff.strings_removed, options.max_strings),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze;
    use crate::crates::CrateInfo;

    #[test]
    fn identical_files_have_full_similarity() {
        let data = b"\x00hello world, this is a test binary\x00";
        let old = analyze(data, 4);
        let new = analyze(data, 4);
        let diff = diff_analyses(&old, &new);
        assert!(diff.identical);
        assert_eq!(diff.similarity, 1.0);
        assert!(diff.strings_added.is_empty());
        assert!(diff.strings_removed.is_empty());
    }

    #[test]
    fn detects_added_and_removed_strings() {
        let old = analyze(
            b"\x00shared string here\x00old feature endpoint /api/v1\x00",
            4,
        );
        let new = analyze(
            b"\x00shared string here\x00new feature endpoint /api/v2\x00",
            4,
        );
        let diff = diff_analyses(&old, &new);
        assert!(!diff.identical);
        assert!(diff.strings_added.iter().any(|s| s.contains("new feature")));
        assert!(diff
            .strings_removed
            .iter()
            .any(|s| s.contains("old feature")));
        assert!(diff.similarity > 0.0 && diff.similarity < 1.0);
    }

    #[test]
    fn detects_crate_version_and_import_changes() {
        let mut old = analyze(b"\x00hello world test\x00", 4);
        let mut new = analyze(b"\x00hello world test changed\x00", 4);
        old.crates = vec![CrateInfo {
            name: "serde-json".into(),
            versions: vec!["1.0.140".into()],
            sources: vec!["cargo-registry"],
            evidence_count: 3,
        }];
        new.crates = vec![
            CrateInfo {
                name: "serde_json".into(),
                versions: vec!["1.0.141".into()],
                sources: vec!["cargo-registry"],
                evidence_count: 3,
            },
            CrateInfo {
                name: "tokio".into(),
                versions: vec!["1.41.1".into()],
                sources: vec!["cargo-registry"],
                evidence_count: 2,
            },
        ];
        new.format.imports.push(Import {
            library: "KERNEL32.dll".into(),
            name: "CreateFileW".into(),
            ordinal: None,
            address: Some(0x2000),
            delay_load: false,
        });
        new.format.libraries.push("KERNEL32.dll".into());

        let diff = diff_analyses(&old, &new);
        assert_eq!(diff.crates_changed.len(), 1);
        assert_eq!(diff.crates_changed[0].old_versions, vec!["1.0.140"]);
        assert_eq!(diff.crates_changed[0].new_versions, vec!["1.0.141"]);
        assert!(diff.crates_added.iter().any(|c| c.contains("tokio")));
        assert!(diff.imports_added.iter().any(|i| i.name == "CreateFileW"));
        assert!(diff.libraries_added.contains(&"KERNEL32.dll".to_string()));

        let text = render_diff_text(
            "old.bin",
            "new.bin",
            &old,
            &new,
            &diff,
            &ReportOptions::default(),
        );
        assert!(text.contains("serde_json: 1.0.140 -> 1.0.141"));
        assert!(text.contains("KERNEL32.dll!CreateFileW"));
        let json = render_diff_json(
            "old.bin",
            "new.bin",
            &old,
            &new,
            &diff,
            &ReportOptions::default(),
        );
        assert!(json.contains("\"similarity\""));
        assert!(json.contains("\"version_changed\""));
    }
}
