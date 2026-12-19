//! AI patch assistant: ask an OpenRouter model (free models by default)
//! to turn a plain-language idea into a concrete patch proposal.
//!
//! Safety model: the model only *proposes*. RustLens validates the
//! proposal against the real file (text must exist, lengths must fit,
//! expected bytes must match) and shows a dry-run first. Nothing is
//! written unless the user passes `--apply`.
//!
//! Privacy: only an analysis summary is sent (format, sections,
//! libraries, imports/exports, crates, and a capped list of strings),
//! never the file itself. Use `--ai-no-strings` to leave strings out.
//!
//! The HTTPS call uses the system `curl` (included with Windows 10+,
//! macOS, and most Linux distributions), so RustLens keeps zero crate
//! dependencies. The API key comes from `OPENROUTER_API_KEY` and is
//! never stored.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::patch::{parse_hex, parse_offset, Encoding, Pad, PatchOperation};
use crate::{json_escape, Analysis};

pub const DEFAULT_MODEL: &str = "openrouter/free";

#[derive(Debug, Clone, PartialEq)]
pub struct AiProposal {
    pub explanation: String,
    pub confidence: f64,
    pub risks: Vec<String>,
    pub alternatives: Vec<String>,
    pub operation: Option<PatchOperation>,
    pub impossible_reason: Option<String>,
    pub model: String,
}

// ---------- Minimal JSON parser (enough for API responses) ----------

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(map) => map.get(key),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(text) => Some(text),
            _ => None,
        }
    }
    fn as_f64(&self) -> Option<f64> {
        match self {
            Json::Number(value) => Some(*value),
            Json::String(text) => text.parse().ok(),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(value) => Some(*value),
            Json::String(text) => text.parse().ok(),
            _ => None,
        }
    }
    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn parse(text: &'a str) -> Result<Json, String> {
        let mut parser = Parser {
            bytes: text.as_bytes(),
            pos: 0,
        };
        let value = parser.value()?;
        parser.skip_ws();
        Ok(value)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Result<u8, String> {
        self.skip_ws();
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "Unexpected end of JSON".to_string())
    }

    fn value(&mut self) -> Result<Json, String> {
        match self.peek()? {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Ok(Json::String(self.string()?)),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            _ => self.number(),
        }
    }

    fn literal(&mut self, text: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(text.as_bytes()) {
            self.pos += text.len();
            Ok(value)
        } else {
            Err(format!("Invalid JSON literal at {}", self.pos))
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && matches!(
                self.bytes[self.pos],
                b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
            )
        {
            self.pos += 1;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "Invalid JSON number".to_string())?;
        text.parse::<f64>()
            .map(Json::Number)
            .map_err(|_| format!("Invalid JSON number '{text}'"))
    }

    fn string(&mut self) -> Result<String, String> {
        if self.peek()? != b'"' {
            return Err("Expected JSON string".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let byte = self.bytes[self.pos];
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let escaped = *self.bytes.get(self.pos).ok_or("Unterminated JSON escape")?;
                    self.pos += 1;
                    match escaped {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or("Bad unicode escape")?;
                            let hex = std::str::from_utf8(hex).map_err(|_| "Bad unicode escape")?;
                            let mut code =
                                u32::from_str_radix(hex, 16).map_err(|_| "Bad unicode escape")?;
                            self.pos += 4;
                            // Surrogate pair.
                            if (0xD800..0xDC00).contains(&code)
                                && self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u")
                            {
                                let low_hex = self
                                    .bytes
                                    .get(self.pos + 2..self.pos + 6)
                                    .ok_or("Bad unicode escape")?;
                                let low = u32::from_str_radix(
                                    std::str::from_utf8(low_hex).map_err(|_| "Bad unicode")?,
                                    16,
                                )
                                .map_err(|_| "Bad unicode escape")?;
                                if (0xDC00..0xE000).contains(&low) {
                                    code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                    self.pos += 6;
                                }
                            }
                            out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                        }
                        _ => return Err("Invalid JSON escape".to_string()),
                    }
                }
                _ => {
                    // Copy the full UTF-8 character.
                    let start = self.pos - 1;
                    let mut end = self.pos;
                    while end < self.bytes.len() && (self.bytes[end] & 0xC0) == 0x80 {
                        end += 1;
                    }
                    out.push_str(
                        std::str::from_utf8(&self.bytes[start..end])
                            .map_err(|_| "Invalid UTF-8 in JSON string")?,
                    );
                    self.pos = end;
                }
            }
        }
        Err("Unterminated JSON string".to_string())
    }

    fn array(&mut self) -> Result<Json, String> {
        self.pos += 1; // [
        let mut items = Vec::new();
        if self.peek()? == b']' {
            self.pos += 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.value()?);
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Ok(Json::Array(items));
                }
                other => return Err(format!("Unexpected '{}' in JSON array", other as char)),
            }
        }
    }

    fn object(&mut self) -> Result<Json, String> {
        self.pos += 1; // {
        let mut map = BTreeMap::new();
        if self.peek()? == b'}' {
            self.pos += 1;
            return Ok(Json::Object(map));
        }
        loop {
            let key = self.string()?;
            if self.peek()? != b':' {
                return Err("Expected ':' in JSON object".to_string());
            }
            self.pos += 1;
            let value = self.value()?;
            map.insert(key, value);
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Ok(Json::Object(map));
                }
                other => return Err(format!("Unexpected '{}' in JSON object", other as char)),
            }
        }
    }
}

// ---------- Prompt building ----------

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect::<String>() + "..."
    }
}

pub fn build_context(analysis: &Analysis, include_strings: bool) -> String {
    let mut context = String::new();
    context.push_str(&format!(
        "Format: {} ({})\nSize: {} bytes\nEntropy: {:.3}\nRust score: {}\n",
        analysis.format.kind,
        analysis.format.architecture,
        analysis.size,
        analysis.entropy,
        analysis.indicators.rust_score
    ));
    if !analysis.format.sections.is_empty() {
        context.push_str("Sections:\n");
        for section in analysis.format.sections.iter().take(40) {
            context.push_str(&format!(
                "  {} offset={:#x} size={} flags={}\n",
                section.name, section.offset, section.size, section.flags
            ));
        }
    }
    if !analysis.format.libraries.is_empty() {
        context.push_str(&format!(
            "Libraries: {}\n",
            analysis.format.libraries.join(", ")
        ));
    }
    if !analysis.format.imports.is_empty() {
        context.push_str(&format!(
            "Imports ({} total, first 60):\n",
            analysis.format.imports.len()
        ));
        for import in analysis.format.imports.iter().take(60) {
            if import.library.is_empty() {
                context.push_str(&format!("  {}\n", import.name));
            } else {
                context.push_str(&format!("  {}!{}\n", import.library, import.name));
            }
        }
    }
    if !analysis.format.exports.is_empty() {
        context.push_str(&format!(
            "Exports ({} total, first 30):\n",
            analysis.format.exports.len()
        ));
        for export in analysis.format.exports.iter().take(30) {
            context.push_str(&format!("  {}\n", export.name));
        }
    }
    if !analysis.crates.is_empty() {
        context.push_str("Rust crates:\n");
        for krate in analysis.crates.iter().take(30) {
            if krate.versions.is_empty() {
                context.push_str(&format!("  {}\n", krate.name));
            } else {
                context.push_str(&format!("  {} {}\n", krate.name, krate.versions.join(", ")));
            }
        }
    }
    if include_strings {
        // Most informative categories first.
        let priority = [
            "url",
            "api-endpoint",
            "email",
            "sensitive-keyword",
            "path-or-library",
            "message",
        ];
        let mut selected: Vec<&crate::strings::FoundString> = Vec::new();
        for category in priority {
            for found in &analysis.strings {
                if selected.len() >= 120 {
                    break;
                }
                if found.categories.contains(&category) && !selected.contains(&found) {
                    selected.push(found);
                }
            }
        }
        if !selected.is_empty() {
            context.push_str(&format!(
                "Strings ({} unique total, showing {} with file offsets):\n",
                analysis.strings.len(),
                selected.len()
            ));
            for found in selected {
                context.push_str(&format!(
                    "  [{:#x} {}] {}\n",
                    found.offset,
                    found.encoding,
                    truncate(&found.text.replace('\n', " "), 160)
                ));
            }
        }
    }
    context
}

pub fn build_prompt(idea: &str, context: &str) -> (String, String) {
    let system = "You are the patch assistant inside RustLens, a binary triage tool. \
The user describes a change they want in plain language. You propose ONE small, safe patch \
based only on the analysis summary provided. Rules: \
(1) Prefer replacing a text string that actually appears in the summary. \
(2) The replacement must be the same length as the original, or shorter with pad=\"spaces\". Never longer. \
(3) Only propose a byte patch if the summary gives a real offset and you can state the expected current bytes; otherwise do not invent offsets or bytes. \
(4) If the idea cannot be done with a same-size string/byte patch, or the evidence is missing, set patch to null and explain why, with alternatives. \
(5) Do not help bypass licensing, DRM, paywalls, or access controls. \
(6) Explain in simple language what will change, why this is the right change, and the risks. \
Reply with ONLY a JSON object, no markdown, in exactly this shape: \
{\"explanation\": \"...\", \"confidence\": 0.0, \"risks\": [\"...\"], \"alternatives\": [\"...\"], \
\"patch\": {\"type\": \"replace\", \"old\": \"...\", \"new\": \"...\", \"encoding\": \"both\", \"all\": false, \"pad\": \"none\"} \
or {\"type\": \"bytes\", \"offset\": \"0x1234\", \"bytes\": \"90 90\", \"expect\": \"74 05\"} or null, \
\"impossible_reason\": null or \"...\"}"
        .to_string();
    let user = format!("User's idea: {idea}\n\nAnalysis summary of the file:\n{context}");
    (system, user)
}

// ---------- Proposal parsing ----------

fn string_list(value: Option<&Json>) -> Vec<String> {
    value
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_proposal(content: &str, model: &str) -> Result<AiProposal, String> {
    // Strip markdown fences and find the JSON object.
    let start = content
        .find('{')
        .ok_or("AI reply did not contain a JSON proposal.")?;
    let end = content
        .rfind('}')
        .ok_or("AI reply did not contain a JSON proposal.")?;
    let json = Parser::parse(&content[start..=end])
        .map_err(|error| format!("Could not parse AI proposal JSON: {error}"))?;

    let explanation = json
        .get("explanation")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let confidence = json
        .get("confidence")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0)
        .clamp(0.0, 1.0);
    let risks = string_list(json.get("risks"));
    let alternatives = string_list(json.get("alternatives"));
    let impossible_reason = json
        .get("impossible_reason")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let operation = match json.get("patch") {
        None | Some(Json::Null) => None,
        Some(patch) => {
            let kind = patch.get("type").and_then(|v| v.as_str()).unwrap_or("");
            match kind {
                "replace" => {
                    let old = patch
                        .get("old")
                        .and_then(|v| v.as_str())
                        .ok_or("AI replace patch is missing \"old\".")?
                        .to_string();
                    let new = patch
                        .get("new")
                        .and_then(|v| v.as_str())
                        .ok_or("AI replace patch is missing \"new\".")?
                        .to_string();
                    let encoding = match patch.get("encoding").and_then(|v| v.as_str()) {
                        Some("ascii") => Encoding::Ascii,
                        Some("utf16le") => Encoding::Utf16Le,
                        _ => Encoding::Both,
                    };
                    let pad = match patch.get("pad").and_then(|v| v.as_str()) {
                        Some("spaces") => Pad::Spaces,
                        Some("zero") => Pad::Zero,
                        _ => Pad::None,
                    };
                    Some(PatchOperation::Replace {
                        old,
                        new,
                        encoding,
                        all: patch.get("all").and_then(|v| v.as_bool()).unwrap_or(false),
                        occurrence: patch
                            .get("occurrence")
                            .and_then(|v| v.as_f64())
                            .map(|n| n as usize),
                        pad,
                    })
                }
                "bytes" => {
                    let offset_text = patch
                        .get("offset")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                        .or_else(|| {
                            patch
                                .get("offset")
                                .and_then(|v| v.as_f64())
                                .map(|n| (n as usize).to_string())
                        })
                        .ok_or("AI byte patch is missing \"offset\".")?;
                    let bytes_text = patch
                        .get("bytes")
                        .and_then(|v| v.as_str())
                        .ok_or("AI byte patch is missing \"bytes\".")?;
                    Some(PatchOperation::Bytes {
                        offset: parse_offset(&offset_text)?,
                        bytes: parse_hex(bytes_text)?,
                        expect: match patch.get("expect").and_then(|v| v.as_str()) {
                            Some(text) if !text.trim().is_empty() => Some(parse_hex(text)?),
                            _ => None,
                        },
                    })
                }
                other => return Err(format!("AI proposed an unknown patch type '{other}'.")),
            }
        }
    };

    Ok(AiProposal {
        explanation,
        confidence,
        risks,
        alternatives,
        operation,
        impossible_reason,
        model: model.to_string(),
    })
}

// ---------- OpenRouter call via system curl ----------

fn temp_path(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    env::temp_dir().join(format!(
        "rustlens-ai-{}-{nanos}-{label}",
        std::process::id()
    ))
}

pub fn ask_openrouter(
    model: &str,
    idea: &str,
    analysis: &Analysis,
    include_strings: bool,
) -> Result<AiProposal, String> {
    ask_openrouter_with_key(model, idea, analysis, include_strings, None)
}

/// Like [`ask_openrouter`], but a key supplied by the caller (e.g. typed
/// into the local web UI) takes precedence over `OPENROUTER_API_KEY`.
/// The key is used for this request only and never stored.
pub fn ask_openrouter_with_key(
    model: &str,
    idea: &str,
    analysis: &Analysis,
    include_strings: bool,
    key_override: Option<&str>,
) -> Result<AiProposal, String> {
    // Offline test hook: read a canned OpenRouter-style response.
    if let Ok(response_file) = env::var("RUSTLENS_AI_RESPONSE_FILE") {
        let response = fs::read_to_string(&response_file)
            .map_err(|error| format!("Cannot read AI response file: {error}"))?;
        return proposal_from_response(&response, model);
    }

    let api_key = match key_override.map(str::trim).filter(|key| !key.is_empty()) {
        Some(key) => key.to_string(),
        None => env::var("OPENROUTER_API_KEY").map_err(|_| {
            "No OpenRouter API key. Add one in the UI Settings page, or set \
             OPENROUTER_API_KEY. Create a free key at https://openrouter.ai/keys"
                .to_string()
        })?,
    };
    if api_key.trim().is_empty() {
        return Err("The OpenRouter API key is empty.".to_string());
    }

    let context = build_context(analysis, include_strings);
    let (system, user) = build_prompt(idea, &context);
    let body = format!(
        "{{\"model\": \"{}\", \"messages\": [{{\"role\": \"system\", \"content\": \"{}\"}}, {{\"role\": \"user\", \"content\": \"{}\"}}], \"temperature\": 0.2, \"max_tokens\": 1500}}",
        json_escape(model),
        json_escape(&system),
        json_escape(&user)
    );

    let body_path = temp_path("body.json");
    let config_path = temp_path("curl.conf");
    let cleanup = |body_path: &std::path::Path, config_path: &std::path::Path| {
        let _ = fs::remove_file(body_path);
        let _ = fs::remove_file(config_path);
    };
    fs::write(&body_path, &body)
        .map_err(|error| format!("Cannot write temporary request file: {error}"))?;
    // Key goes in the curl config file, not the process argument list.
    let config = build_curl_config(api_key.trim(), &body_path);
    if let Err(error) = fs::write(&config_path, &config) {
        cleanup(&body_path, &config_path);
        return Err(format!("Cannot write temporary curl config: {error}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600));
    }

    let output = Command::new("curl").arg("-K").arg(&config_path).output();
    cleanup(&body_path, &config_path);
    let output = output.map_err(|error| {
        format!(
            "Could not run curl ({error}). The AI assistant needs curl, which is included \
             with Windows 10+, macOS, and most Linux distributions."
        )
    })?;
    let response = String::from_utf8_lossy(&output.stdout).to_string();
    if response.trim().is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "OpenRouter request failed. {}",
            truncate(stderr.trim(), 300)
        ));
    }
    proposal_from_response(&response, model)
}

/// Escape a value for a quoted curl config entry. curl treats backslash
/// as an escape character inside quotes, so Windows paths like
/// `C:\Users\...` must be escaped or curl mangles them.
fn curl_config_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn build_curl_config(api_key: &str, body_path: &std::path::Path) -> String {
    // Forward slashes work in Windows paths too and avoid escape issues.
    let body = body_path.display().to_string().replace('\\', "/");
    format!(
        "url = \"https://openrouter.ai/api/v1/chat/completions\"\n\
         request = \"POST\"\n\
         header = \"Authorization: Bearer {}\"\n\
         header = \"Content-Type: application/json\"\n\
         header = \"HTTP-Referer: https://github.com/Rishabh55122/rustlens-re\"\n\
         header = \"X-Title: RustLens\"\n\
         data-binary = \"@{}\"\n\
         silent\nshow-error\nmax-time = 120\n",
        curl_config_escape(api_key),
        curl_config_escape(&body)
    )
}

fn proposal_from_response(response: &str, model: &str) -> Result<AiProposal, String> {
    let json = Parser::parse(response)
        .map_err(|error| format!("Could not parse OpenRouter response: {error}"))?;
    if let Some(error) = json.get("error") {
        let message = error
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error");
        return Err(format!("OpenRouter error: {message}"));
    }
    let content = json
        .get("choices")
        .and_then(|v| v.as_array())
        .and_then(|choices| choices.first())
        .and_then(|choice| choice.get("message"))
        .and_then(|message| message.get("content"))
        .and_then(|content| content.as_str())
        .ok_or("OpenRouter response had no message content.")?;
    let actual_model = json.get("model").and_then(|v| v.as_str()).unwrap_or(model);
    parse_proposal(content, actual_model)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze;

    #[test]
    fn parses_replace_proposal_with_fences() {
        let content = "```json\n{\"explanation\": \"Change the server.\", \"confidence\": 0.9, \
            \"risks\": [\"signature\"], \"alternatives\": [], \
            \"patch\": {\"type\": \"replace\", \"old\": \"old.example.com\", \"new\": \"new.example.com\", \
            \"encoding\": \"both\", \"all\": false, \"pad\": \"none\"}, \"impossible_reason\": null}\n```";
        let proposal = parse_proposal(content, "openrouter/free").unwrap();
        assert_eq!(proposal.confidence, 0.9);
        match proposal.operation.unwrap() {
            PatchOperation::Replace { old, new, .. } => {
                assert_eq!(old, "old.example.com");
                assert_eq!(new, "new.example.com");
            }
            _ => panic!("expected replace"),
        }
    }

    #[test]
    fn parses_bytes_and_impossible_proposals() {
        let bytes = parse_proposal(
            "{\"explanation\": \"NOP it.\", \"confidence\": 0.5, \"patch\": \
             {\"type\": \"bytes\", \"offset\": \"0x1234\", \"bytes\": \"90 90\", \"expect\": \"74 05\"}}",
            "m",
        )
        .unwrap();
        match bytes.operation.unwrap() {
            PatchOperation::Bytes {
                offset,
                bytes,
                expect,
            } => {
                assert_eq!(offset, 0x1234);
                assert_eq!(bytes, vec![0x90, 0x90]);
                assert_eq!(expect, Some(vec![0x74, 0x05]));
            }
            _ => panic!("expected bytes"),
        }

        let impossible = parse_proposal(
            "{\"explanation\": \"Too big.\", \"confidence\": 0.8, \"patch\": null, \
             \"impossible_reason\": \"Needs new code, not a same-size patch.\", \
             \"alternatives\": [\"Rebuild from source\"]}",
            "m",
        )
        .unwrap();
        assert!(impossible.operation.is_none());
        assert!(impossible.impossible_reason.is_some());
        assert_eq!(impossible.alternatives.len(), 1);
    }

    #[test]
    fn context_contains_evidence_not_file_bytes() {
        let analysis = analyze(
            b"\x00https://old.example.com/api\x00panicked at src/main.rs\x00",
            4,
        );
        let context = build_context(&analysis, true);
        assert!(context.contains("old.example.com"));
        assert!(context.contains("Format:"));
        let (system, user) = build_prompt("change the server", &context);
        assert!(system.contains("ONLY a JSON object"));
        assert!(user.contains("change the server"));
        // No-strings mode leaves string contents out.
        let bare = build_context(&analysis, false);
        assert!(!bare.contains("old.example.com"));
    }

    #[test]
    fn parses_openrouter_response_envelope() {
        let response = "{\"model\": \"some/free-model\", \"choices\": [{\"message\": \
            {\"content\": \"{\\\"explanation\\\": \\\"ok\\\", \\\"confidence\\\": 1, \\\"patch\\\": null}\"}}]}";
        let proposal = proposal_from_response(response, "openrouter/free").unwrap();
        assert_eq!(proposal.model, "some/free-model");
        assert_eq!(proposal.explanation, "ok");

        let error = proposal_from_response(
            "{\"error\": {\"message\": \"Rate limit exceeded\"}}",
            "openrouter/free",
        )
        .unwrap_err();
        assert!(error.contains("Rate limit"));
    }

    #[test]
    fn curl_config_escapes_windows_paths() {
        let config = build_curl_config(
            "sk-or-test",
            std::path::Path::new(r"C:\Users\Asus\AppData\Local\Temp\rustlens-ai-body.json"),
        );
        assert!(config
            .contains("data-binary = \"@C:/Users/Asus/AppData/Local/Temp/rustlens-ai-body.json\""));
        assert!(!config.contains(r"C:\Users"));
        assert!(config.contains("Authorization: Bearer sk-or-test"));
    }
}
