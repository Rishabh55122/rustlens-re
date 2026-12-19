//! String extraction, lightweight classification, and Rust symbol hints.

use std::collections::HashMap;

/// One extracted string. Repeated strings are collapsed into the first
/// occurrence, with `occurrences` recording how many times it was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundString {
    pub offset: usize,
    pub encoding: &'static str,
    pub text: String,
    pub categories: Vec<&'static str>,
    pub occurrences: usize,
}

fn is_printable(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

/// Extract ASCII and UTF-16LE strings of at least `min_len` characters.
///
/// At most `max_unique` unique strings are stored. The returned tuple is
/// `(strings, total_runs_seen, was_truncated)`.
pub fn extract_strings(
    data: &[u8],
    min_len: usize,
    max_unique: usize,
) -> (Vec<FoundString>, usize, bool) {
    let min_len = min_len.max(1);
    let mut found: Vec<FoundString> = Vec::new();
    let mut index_by_key: HashMap<(bool, String), usize> = HashMap::new();
    let mut total_runs = 0usize;
    let mut truncated = false;

    let record = |offset: usize,
                  utf16: bool,
                  text: String,
                  found: &mut Vec<FoundString>,
                  index_by_key: &mut HashMap<(bool, String), usize>,
                  total_runs: &mut usize,
                  truncated: &mut bool| {
        *total_runs += 1;
        let key = (utf16, text.clone());
        if let Some(&idx) = index_by_key.get(&key) {
            found[idx].occurrences += 1;
            return;
        }
        if found.len() >= max_unique {
            *truncated = true;
            return;
        }
        let categories = classify(&text);
        index_by_key.insert(key, found.len());
        found.push(FoundString {
            offset,
            encoding: if utf16 { "utf-16le" } else { "ascii" },
            text,
            categories,
            occurrences: 1,
        });
    };

    // ASCII runs.
    let mut i = 0usize;
    while i < data.len() {
        if is_printable(data[i]) {
            let start = i;
            while i < data.len() && is_printable(data[i]) {
                i += 1;
            }
            if i - start >= min_len {
                let text = String::from_utf8_lossy(&data[start..i]).into_owned();
                record(
                    start,
                    false,
                    text,
                    &mut found,
                    &mut index_by_key,
                    &mut total_runs,
                    &mut truncated,
                );
            }
        } else {
            i += 1;
        }
    }

    // UTF-16LE runs (printable byte followed by a zero byte). This is the
    // encoding Windows PE files commonly use for UI text and paths.
    let mut i = 0usize;
    while i + 1 < data.len() {
        if is_printable(data[i]) && data[i + 1] == 0 {
            let start = i;
            let mut chars = Vec::new();
            while i + 1 < data.len() && is_printable(data[i]) && data[i + 1] == 0 {
                chars.push(data[i]);
                i += 2;
            }
            if chars.len() >= min_len {
                let text = String::from_utf8_lossy(&chars).into_owned();
                record(
                    start,
                    true,
                    text,
                    &mut found,
                    &mut index_by_key,
                    &mut total_runs,
                    &mut truncated,
                );
            }
        } else {
            i += 1;
        }
    }

    found.sort_by_key(|s| s.offset);
    (found, total_runs, truncated)
}

fn contains_ipv4(text: &str) -> bool {
    for token in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() == 4
            && parts.iter().all(|p| {
                !p.is_empty()
                    && p.len() <= 3
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && p.parse::<u16>().map(|n| n <= 255).unwrap_or(false)
            })
        {
            return true;
        }
    }
    false
}

fn looks_like_email(text: &str) -> bool {
    text.split_whitespace().any(|token| {
        let token = token.trim_matches(|c| matches!(c, '<' | '>' | '"' | '\'' | ',' | ';'));
        if let Some((local, domain)) = token.split_once('@') {
            // Require an alphabetic TLD. This rejects symbol-version
            // strings such as `free@GLIBC_2.2.5`, which are not emails.
            let tld = domain.rsplit('.').next().unwrap_or("");
            !local.is_empty()
                && domain.contains('.')
                && tld.len() >= 2
                && tld.chars().all(|c| c.is_ascii_alphabetic())
                && domain
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        } else {
            false
        }
    })
}

fn contains_url(lower: &str) -> bool {
    // A scheme or www. prefix must be followed by a host character, so
    // bare needle strings inside a tool's own binary do not count.
    for needle in ["http://", "https://", "www."] {
        let mut search_from = 0usize;
        while let Some(found) = lower[search_from..].find(needle) {
            let after = search_from + found + needle.len();
            if lower[after..]
                .chars()
                .next()
                .map(|c| c.is_ascii_alphanumeric())
                .unwrap_or(false)
            {
                return true;
            }
            search_from = after;
        }
    }
    false
}

fn contains_api_endpoint(lower: &str) -> bool {
    for needle in ["/api/", "/v1/", "/v2/"] {
        let mut search_from = 0usize;
        while let Some(found) = lower[search_from..].find(needle) {
            let after = search_from + found + needle.len();
            if lower[after..]
                .chars()
                .next()
                .map(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                .unwrap_or(false)
            {
                return true;
            }
            search_from = after;
        }
    }
    lower.starts_with("get /") || lower.starts_with("post /")
}

/// Assign simple, explainable categories. These are hints for triage, not
/// proof that a string is used in a particular way at runtime.
pub fn classify(text: &str) -> Vec<&'static str> {
    let lower = text.to_ascii_lowercase();
    let mut categories = Vec::new();

    if contains_url(&lower) {
        categories.push("url");
    }
    if looks_like_email(text) {
        categories.push("email");
    }
    if contains_ipv4(text) {
        categories.push("ipv4");
    }
    if contains_api_endpoint(&lower) {
        categories.push("api-endpoint");
    }
    if lower.contains(".rs")
        || lower.contains("panicked at")
        || lower.contains("cargo/registry")
        || lower.contains(".cargo")
        || lower.contains("library/core/src")
        || lower.contains("library/std/src")
        || lower.contains("rustc")
        || text.contains("::")
        || is_rust_mangled(text)
    {
        categories.push("rust-hint");
    }
    if lower.contains("/home/")
        || lower.contains("/users/")
        || lower.contains("c:\\")
        || lower.contains("\\users\\")
        || lower.ends_with(".dll")
        || lower.ends_with(".so")
        || lower.ends_with(".dylib")
    {
        categories.push("path-or-library");
    }
    if [
        "password",
        "api_key",
        "api-key",
        "authorization",
        "bearer ",
        "access_token",
        "secret",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        categories.push("sensitive-keyword");
    }
    if [
        "error",
        "failed",
        "exception",
        "usage:",
        "version",
        "copyright",
        "license",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        categories.push("message");
    }

    categories
}

/// True for legacy (`_ZN...E`) and v0 (`_R...`) Rust symbol mangling.
pub fn is_rust_mangled(text: &str) -> bool {
    let trimmed = text.trim().trim_start_matches('_');
    (trimmed.starts_with("ZN") && trimmed.ends_with('E') && trimmed.len() > 4)
        || (trimmed.starts_with('R') && trimmed.len() > 8 && trimmed[1..].starts_with('N'))
}

/// Best-effort demangling for legacy Rust symbols.
///
/// Example: `_ZN8my_crate4main17h0123456789abcdefE` becomes
/// `my_crate::main`. The trailing compiler hash component is dropped.
pub fn demangle_legacy(symbol: &str) -> Option<String> {
    let mut rest = symbol.trim();
    rest = rest.strip_prefix("__").unwrap_or(rest);
    rest = rest.strip_prefix('_').unwrap_or(rest);
    rest = rest.strip_prefix("ZN")?;

    let bytes = rest.as_bytes();
    let mut pos = 0usize;
    let mut parts: Vec<String> = Vec::new();

    while pos < bytes.len() {
        if bytes[pos] == b'E' {
            break;
        }
        if !bytes[pos].is_ascii_digit() {
            return None;
        }
        let digit_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        let len: usize = rest[digit_start..pos].parse().ok()?;
        if len == 0 || pos + len > bytes.len() {
            return None;
        }
        let component = &rest[pos..pos + len];
        pos += len;

        // The final 17-character component starting with `h` is normally
        // the compiler hash, not part of the human-readable path.
        let is_hash = component.len() == 17
            && component.starts_with('h')
            && component[1..].chars().all(|c| c.is_ascii_hexdigit());
        if !is_hash {
            parts.push(unescape_component(component));
        }
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join("::"))
    }
}

fn unescape_component(component: &str) -> String {
    // Decode $uXX$ unicode escapes first (e.g. $u20$ is a space).
    let mut decoded = String::with_capacity(component.len());
    let mut rest = component;
    while let Some(start) = rest.find("$u") {
        decoded.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find('$') {
            if let Ok(code) = u32::from_str_radix(&after[..end], 16) {
                if let Some(ch) = char::from_u32(code) {
                    decoded.push(ch);
                    rest = &after[end + 1..];
                    continue;
                }
            }
        }
        decoded.push_str("$u");
        rest = after;
    }
    decoded.push_str(rest);

    decoded
        .replace("$LT$", "<")
        .replace("$GT$", ">")
        .replace("$LP$", "(")
        .replace("$RP$", ")")
        .replace("$BP$", "*")
        .replace("$RF$", "&")
        .replace("$SP$", "@")
        .replace("$C$", ",")
        .replace("..", "::")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ascii_and_utf16() {
        let mut data = b"\x00hello https://example.com\x00\x00".to_vec();
        for b in b"WidePath" {
            data.push(*b);
            data.push(0);
        }
        let (strings, total, truncated) = extract_strings(&data, 4, 100);
        assert_eq!(total, 2);
        assert!(!truncated);
        assert!(strings
            .iter()
            .any(|s| s.text.contains("https://example.com") && s.categories.contains(&"url")));
        assert!(strings
            .iter()
            .any(|s| s.text == "WidePath" && s.encoding == "utf-16le"));
    }

    #[test]
    fn classifies_common_hints() {
        assert!(classify("contact dev@example.com").contains(&"email"));
        assert!(classify("server 192.168.1.10").contains(&"ipv4"));
        assert!(classify("GET /api/v1/users").contains(&"api-endpoint"));
        assert!(classify("src/main.rs panicked at").contains(&"rust-hint"));
        // Symbol versions and bare needles are not emails/URLs/endpoints.
        assert!(!classify("free@GLIBC_2.2.5").contains(&"email"));
        assert!(!classify("http:///api/.rs").contains(&"url"));
        assert!(!classify("http:///api/.rs").contains(&"api-endpoint"));
    }

    #[test]
    fn demangles_legacy_rust_symbol() {
        assert_eq!(
            demangle_legacy("_ZN8my_crate4main17h0123456789abcdefE").as_deref(),
            Some("my_crate::main")
        );
        assert_eq!(demangle_legacy("not_a_symbol"), None);
    }
}
