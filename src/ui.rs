//! Local web UI: `rustlens ui` serves a single-page app on 127.0.0.1.
//!
//! Safety: binds to localhost only, every request needs a random session
//! token, uploaded files live in memory only and are never executed.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ai::{ask_openrouter_with_key, DEFAULT_MODEL};
use crate::diff::diff_analyses;
use crate::hash::sha256_hex;
use crate::patch::{apply_patch, Encoding, Pad, PatchOperation};
use crate::{analyze, human_size, json_escape, Analysis};

const PAGE: &str = include_str!("ui.html");
const MAX_UI_BYTES: usize = 256 * 1024 * 1024;

type Slots = Arc<Mutex<HashMap<String, (String, Vec<u8>)>>>;
/// API key typed into the UI Settings page. Kept in server memory only:
/// never written to disk, never returned to the browser.
type UiKey = Arc<Mutex<Option<String>>>;

pub fn serve(port: u16, open_browser: bool) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|error| {
        format!("Cannot start UI on port {port}: {error}. Try: rustlens ui --port 0")
    })?;
    let actual_port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    let token = make_token();
    let url = format!("http://127.0.0.1:{actual_port}/?token={token}");
    println!("RustLens UI is running at:\n  {url}\n");
    println!("Files stay on this computer. Press Ctrl+C to stop.");
    if open_browser {
        open_url(&url);
    }
    let slots: Slots = Arc::new(Mutex::new(HashMap::new()));
    let ui_key: UiKey = Arc::new(Mutex::new(None));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let slots = Arc::clone(&slots);
                let ui_key = Arc::clone(&ui_key);
                let token = token.clone();
                std::thread::spawn(move || {
                    let _ = handle(stream, &slots, &ui_key, &token);
                });
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

fn make_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!("{}-{}-rustlens", nanos, std::process::id());
    sha256_hex(seed.as_bytes())[..24].to_string()
}

fn open_url(url: &str) {
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(pos) = find(&buffer, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buffer.len() > 64 * 1024 {
            return None;
        }
    }
    let header = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let mut lines = header.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    if content_length > MAX_UI_BYTES {
        return None;
    }
    let mut body = buffer[header_end..].to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    let (path, query) = match target.split_once('?') {
        Some((path, raw)) => (path.to_string(), parse_query(raw)),
        None => (target, HashMap::new()),
    };
    Some(Request {
        method,
        path,
        query,
        body,
    })
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub fn parse_query(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(url_decode(key), url_decode(value));
    }
    map
}

pub fn url_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        i += 2;
                    }
                    Err(_) => out.push(bytes[i]),
                }
            }
            byte => out.push(byte),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
}

fn json_error(stream: &mut TcpStream, message: &str) {
    let body = format!("{{\"error\": \"{}\"}}", json_escape(message));
    respond(
        stream,
        "400 Bad Request",
        "application/json",
        body.as_bytes(),
    );
}

fn handle(
    mut stream: TcpStream,
    slots: &Slots,
    ui_key: &UiKey,
    token: &str,
) -> std::io::Result<()> {
    let Some(request) = read_request(&mut stream) else {
        respond(&mut stream, "400 Bad Request", "text/plain", b"Bad request");
        return Ok(());
    };
    if request.query.get("token").map(String::as_str) != Some(token) {
        respond(
            &mut stream,
            "403 Forbidden",
            "text/plain",
            b"Missing or wrong session token. Open the URL printed by rustlens ui.",
        );
        return Ok(());
    }
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/") => respond(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            PAGE.as_bytes(),
        ),
        ("POST", "/api/upload") => upload(&mut stream, slots, &request),
        ("GET", "/api/diff") => diff(&mut stream, slots),
        ("POST", "/api/patch") => patch(&mut stream, slots, &request),
        ("POST", "/api/ai") => ai(&mut stream, slots, ui_key, &request),
        ("POST", "/api/key") => save_key(&mut stream, ui_key, &request),
        ("POST", "/api/key/clear") => clear_key(&mut stream, ui_key),
        ("GET", "/api/key/status") => key_status(&mut stream, ui_key),
        _ => respond(&mut stream, "404 Not Found", "text/plain", b"Not found"),
    }
    Ok(())
}

fn upload(stream: &mut TcpStream, slots: &Slots, request: &Request) {
    let slot = request
        .query
        .get("slot")
        .cloned()
        .unwrap_or_else(|| "a".into());
    let name = request
        .query
        .get("name")
        .cloned()
        .unwrap_or_else(|| "file".into());
    if request.body.is_empty() {
        json_error(stream, "The file is empty.");
        return;
    }
    let analysis = analyze(&request.body, 4);
    let json = analysis_json(&name, &analysis);
    slots
        .lock()
        .unwrap()
        .insert(slot, (name, request.body.clone()));
    respond(stream, "200 OK", "application/json", json.as_bytes());
}

fn slot_file(slots: &Slots, slot: &str) -> Option<(String, Vec<u8>)> {
    slots.lock().unwrap().get(slot).cloned()
}

fn diff(stream: &mut TcpStream, slots: &Slots) {
    let (Some((old_name, old)), Some((new_name, new))) =
        (slot_file(slots, "a"), slot_file(slots, "b"))
    else {
        json_error(stream, "Drop both files first (old and new).");
        return;
    };
    let old_analysis = analyze(&old, 4);
    let new_analysis = analyze(&new, 4);
    let result = diff_analyses(&old_analysis, &new_analysis);
    let cap = |items: &[String]| -> String {
        items
            .iter()
            .take(200)
            .map(|item| format!("\"{}\"", json_escape(item)))
            .collect::<Vec<_>>()
            .join(",")
    };
    let imports = |items: &[crate::formats::Import]| -> Vec<String> {
        items
            .iter()
            .map(|item| {
                if item.library.is_empty() {
                    item.name.clone()
                } else {
                    format!("{}!{}", item.library, item.name)
                }
            })
            .collect()
    };
    let exports = |items: &[crate::formats::Export]| -> Vec<String> {
        items.iter().map(|item| item.name.clone()).collect()
    };
    let json = format!(
        "{{\"old_name\":\"{}\",\"new_name\":\"{}\",\"identical\":{},\"similarity\":{:.4},\
         \"old_size\":{},\"new_size\":{},\"old_sha\":\"{}\",\"new_sha\":\"{}\",\
         \"sections_added\":[{}],\"sections_removed\":[{}],\
         \"libraries_added\":[{}],\"libraries_removed\":[{}],\
         \"imports_added\":[{}],\"imports_removed\":[{}],\
         \"exports_added\":[{}],\"exports_removed\":[{}],\
         \"crates_added\":[{}],\"crates_removed\":[{}],\
         \"crates_changed\":[{}],\
         \"strings_added\":[{}],\"strings_removed\":[{}],\
         \"strings_added_total\":{},\"strings_removed_total\":{},\"common_strings\":{}}}",
        json_escape(&old_name),
        json_escape(&new_name),
        result.identical,
        result.similarity,
        old_analysis.size,
        new_analysis.size,
        old_analysis.sha256,
        new_analysis.sha256,
        cap(&result.sections_added),
        cap(&result.sections_removed),
        cap(&result.libraries_added),
        cap(&result.libraries_removed),
        cap(&imports(&result.imports_added)),
        cap(&imports(&result.imports_removed)),
        cap(&exports(&result.exports_added)),
        cap(&exports(&result.exports_removed)),
        cap(&result.crates_added),
        cap(&result.crates_removed),
        result
            .crates_changed
            .iter()
            .map(|change| format!(
                "\"{}: {} -> {}\"",
                json_escape(&change.name),
                json_escape(&change.old_versions.join(", ")),
                json_escape(&change.new_versions.join(", "))
            ))
            .collect::<Vec<_>>()
            .join(","),
        cap(&result.strings_added),
        cap(&result.strings_removed),
        result.strings_added.len(),
        result.strings_removed.len(),
        result.strings_common,
    );
    respond(stream, "200 OK", "application/json", json.as_bytes());
}

fn patch(stream: &mut TcpStream, slots: &Slots, request: &Request) {
    let Some((name, data)) = slot_file(slots, "a") else {
        json_error(stream, "Drop a file in the Analyze tab first.");
        return;
    };
    let old = request.query.get("old").cloned().unwrap_or_default();
    let new = request.query.get("new").cloned().unwrap_or_default();
    if old.is_empty() {
        json_error(stream, "Type the old text to replace.");
        return;
    }
    let encoding = match request.query.get("encoding").map(String::as_str) {
        Some("ascii") => Encoding::Ascii,
        Some("utf16le") => Encoding::Utf16Le,
        _ => Encoding::Both,
    };
    let pad = match request.query.get("pad").map(String::as_str) {
        Some("spaces") => Pad::Spaces,
        Some("zero") => Pad::Zero,
        _ => Pad::None,
    };
    let operation = PatchOperation::Replace {
        old,
        new,
        encoding,
        all: request.query.get("all").map(String::as_str) == Some("1"),
        occurrence: None,
        pad,
    };
    match apply_patch(&data, &operation) {
        Ok(outcome) => {
            if request.query.get("mode").map(String::as_str) == Some("download") {
                let download_name = patched_name(&name);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                     Content-Disposition: attachment; filename=\"{}\"\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    download_name.replace('"', ""),
                    outcome.data.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&outcome.data);
            } else {
                let offsets = outcome
                    .offsets
                    .iter()
                    .map(|offset| format!("\"0x{offset:x}\""))
                    .collect::<Vec<_>>()
                    .join(",");
                let json = format!(
                    "{{\"description\":\"{}\",\"offsets\":[{}],\"size\":{},\
                     \"sha_before\":\"{}\",\"sha_after\":\"{}\"}}",
                    json_escape(&outcome.description),
                    offsets,
                    outcome.data.len(),
                    sha256_hex(&data),
                    sha256_hex(&outcome.data),
                );
                respond(stream, "200 OK", "application/json", json.as_bytes());
            }
        }
        Err(message) => json_error(stream, &message),
    }
}

fn save_key(stream: &mut TcpStream, ui_key: &UiKey, request: &Request) {
    let key = String::from_utf8_lossy(&request.body).trim().to_string();
    if key.is_empty() {
        json_error(stream, "Paste your OpenRouter API key first.");
        return;
    }
    if key.len() > 512 || key.chars().any(char::is_whitespace) {
        json_error(
            stream,
            "That does not look like an API key (no spaces allowed).",
        );
        return;
    }
    *ui_key.lock().unwrap() = Some(key);
    respond(
        stream,
        "200 OK",
        "application/json",
        br#"{"saved":true,"source":"ui"}"#,
    );
}

fn clear_key(stream: &mut TcpStream, ui_key: &UiKey) {
    *ui_key.lock().unwrap() = None;
    respond(stream, "200 OK", "application/json", br#"{"saved":false}"#);
}

fn key_status(stream: &mut TcpStream, ui_key: &UiKey) {
    let from_ui = ui_key.lock().unwrap().is_some();
    let from_env = std::env::var("OPENROUTER_API_KEY")
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false);
    let source = if from_ui {
        "ui"
    } else if from_env {
        "env"
    } else {
        "none"
    };
    let json = format!(
        "{{\"set\":{},\"source\":\"{}\"}}",
        from_ui || from_env,
        source
    );
    respond(stream, "200 OK", "application/json", json.as_bytes());
}

fn patched_name(name: &str) -> String {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem}.patched.{ext}"),
        _ => format!("{name}.patched"),
    }
}

fn ai(stream: &mut TcpStream, slots: &Slots, ui_key: &UiKey, request: &Request) {
    let Some((_name, data)) = slot_file(slots, "a") else {
        json_error(stream, "Drop a file in the Analyze tab first.");
        return;
    };
    let idea = request.query.get("idea").cloned().unwrap_or_default();
    if idea.trim().is_empty() {
        json_error(stream, "Describe your idea first.");
        return;
    }
    let model = request
        .query
        .get("model")
        .filter(|value| !value.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| DEFAULT_MODEL.to_string());
    let include_strings = request.query.get("no_strings").map(String::as_str) != Some("1");
    let analysis = analyze(&data, 4);
    let stored_key = ui_key.lock().unwrap().clone();
    match ask_openrouter_with_key(
        &model,
        &idea,
        &analysis,
        include_strings,
        stored_key.as_deref(),
    ) {
        Ok(proposal) => {
            let list = |items: &[String]| {
                items
                    .iter()
                    .map(|item| format!("\"{}\"", json_escape(item)))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let (patch_json, validation) = match &proposal.operation {
                Some(operation) => {
                    let validation = match apply_patch(&data, operation) {
                        Ok(outcome) => format!(
                            "{{\"ok\":true,\"description\":\"{}\",\"offsets\":[{}]}}",
                            json_escape(&outcome.description),
                            outcome
                                .offsets
                                .iter()
                                .map(|offset| format!("\"0x{offset:x}\""))
                                .collect::<Vec<_>>()
                                .join(",")
                        ),
                        Err(message) => {
                            format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&message))
                        }
                    };
                    let patch_json = match operation {
                        PatchOperation::Replace {
                            old,
                            new,
                            encoding,
                            all,
                            pad,
                            ..
                        } => format!(
                            "{{\"type\":\"replace\",\"old\":\"{}\",\"new\":\"{}\",\
                             \"encoding\":\"{}\",\"all\":{},\"pad\":\"{}\"}}",
                            json_escape(old),
                            json_escape(new),
                            match encoding {
                                Encoding::Ascii => "ascii",
                                Encoding::Utf16Le => "utf16le",
                                Encoding::Both => "both",
                            },
                            all,
                            match pad {
                                Pad::None => "none",
                                Pad::Spaces => "spaces",
                                Pad::Zero => "zero",
                            }
                        ),
                        PatchOperation::Bytes { offset, bytes, .. } => format!(
                            "{{\"type\":\"bytes\",\"offset\":{},\"bytes\":\"{}\"}}",
                            offset,
                            bytes
                                .iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect::<Vec<_>>()
                                .join(" ")
                        ),
                    };
                    (patch_json, validation)
                }
                None => ("null".to_string(), "null".to_string()),
            };
            let json = format!(
                "{{\"model\":\"{}\",\"explanation\":\"{}\",\"confidence\":{:.3},\
                 \"risks\":[{}],\"alternatives\":[{}],\"impossible_reason\":{},\
                 \"patch\":{},\"validation\":{}}}",
                json_escape(&proposal.model),
                json_escape(&proposal.explanation),
                proposal.confidence,
                list(&proposal.risks),
                list(&proposal.alternatives),
                match &proposal.impossible_reason {
                    Some(reason) => format!("\"{}\"", json_escape(reason)),
                    None => "null".to_string(),
                },
                patch_json,
                validation,
            );
            respond(stream, "200 OK", "application/json", json.as_bytes());
        }
        Err(message) => json_error(stream, &message),
    }
}

pub fn analysis_json(name: &str, analysis: &Analysis) -> String {
    let format = &analysis.format;
    let details = format
        .details
        .iter()
        .map(|(key, value)| {
            format!(
                "{{\"key\":\"{}\",\"value\":\"{}\"}}",
                json_escape(key),
                json_escape(value)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let sections = format
        .sections
        .iter()
        .map(|section| {
            format!(
                "{{\"name\":\"{}\",\"offset\":{},\"size\":{},\"entropy\":{:.3},\"flags\":\"{}\"}}",
                json_escape(&section.name),
                section.offset,
                section.size,
                section.entropy,
                json_escape(&section.flags)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let libraries = format
        .libraries
        .iter()
        .map(|library| format!("\"{}\"", json_escape(library)))
        .collect::<Vec<_>>()
        .join(",");
    let imports = format
        .imports
        .iter()
        .take(500)
        .map(|import| {
            format!(
                "{{\"library\":\"{}\",\"name\":\"{}\",\"delay_load\":{}}}",
                json_escape(&import.library),
                json_escape(&import.name),
                import.delay_load
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let exports = format
        .exports
        .iter()
        .take(500)
        .map(|export| {
            format!(
                "{{\"name\":\"{}\",\"forwarder\":{}}}",
                json_escape(&export.name),
                match &export.forwarder {
                    Some(forwarder) => format!("\"{}\"", json_escape(forwarder)),
                    None => "null".to_string(),
                }
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let crates = analysis
        .crates
        .iter()
        .map(|krate| {
            format!(
                "{{\"name\":\"{}\",\"versions\":[{}],\"sources\":[{}]}}",
                json_escape(&krate.name),
                krate
                    .versions
                    .iter()
                    .map(|version| format!("\"{}\"", json_escape(version)))
                    .collect::<Vec<_>>()
                    .join(","),
                krate
                    .sources
                    .iter()
                    .map(|source| format!("\"{source}\""))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let strings = analysis
        .strings
        .iter()
        .take(1000)
        .map(|found| {
            format!(
                "{{\"offset\":{},\"encoding\":\"{}\",\"text\":\"{}\",\
                 \"categories\":[{}],\"occurrences\":{}}}",
                found.offset,
                found.encoding,
                json_escape(&found.text),
                found
                    .categories
                    .iter()
                    .map(|category| format!("\"{category}\""))
                    .collect::<Vec<_>>()
                    .join(","),
                found.occurrences
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let evidence = analysis
        .indicators
        .rust_evidence
        .iter()
        .map(|item| format!("\"{}\"", json_escape(item)))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"name\":\"{}\",\"size\":{},\"size_human\":\"{}\",\"sha256\":\"{}\",\
         \"entropy\":{:.3},\"format\":\"{}\",\"architecture\":\"{}\",\"details\":[{}],\
         \"rust_score\":{},\"likely_rust\":{},\"rust_evidence\":[{}],\
         \"sections\":[{}],\"libraries\":[{}],\"imports\":[{}],\"imports_total\":{},\
         \"exports\":[{}],\"exports_total\":{},\"crates\":[{}],\
         \"strings\":[{}],\"strings_total\":{},\"total_string_runs\":{}}}",
        json_escape(name),
        analysis.size,
        human_size(analysis.size),
        analysis.sha256,
        analysis.entropy,
        json_escape(&format.kind),
        json_escape(&format.architecture),
        details,
        analysis.indicators.rust_score,
        analysis.indicators.likely_rust,
        evidence,
        sections,
        libraries,
        imports,
        format.imports.len(),
        exports,
        format.exports.len(),
        crates,
        strings,
        analysis.strings.len(),
        analysis.total_string_runs,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_and_url_decoding() {
        let query = parse_query("token=abc&idea=change+the%20server%21&empty=");
        assert_eq!(query["token"], "abc");
        assert_eq!(query["idea"], "change the server!");
        assert_eq!(query["empty"], "");
    }

    #[test]
    fn analysis_json_has_core_fields() {
        let data = b"\x00https://old.example.com/api\x00hello world\x00";
        let json = analysis_json("demo.bin", &analyze(data, 4));
        assert!(json.contains("\"name\":\"demo.bin\""));
        assert!(json.contains("old.example.com"));
        assert!(json.contains("\"sha256\""));
    }

    #[test]
    fn patched_names() {
        assert_eq!(patched_name("app.exe"), "app.patched.exe");
        assert_eq!(patched_name("program"), "program.patched");
    }
}
