use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn sample_file(name: &str, bytes: &[u8]) -> PathBuf {
    let path = std::env::temp_dir().join(format!("rustlens-test-{}-{name}", std::process::id()));
    fs::write(&path, bytes).expect("write sample file");
    path
}

#[test]
fn analyzes_a_file_and_prints_a_text_report() {
    let path = sample_file(
        "sample.bin",
        b"\x00\x01hello https://example.com/api/v1/users\x00panicked at src/main.rs:1:1\x00",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_rustlens"))
        .arg(&path)
        .output()
        .expect("run rustlens");
    let _ = fs::remove_file(&path);

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("RustLens RE report"));
    assert!(stdout.contains("SHA-256:"));
    assert!(stdout.contains("https://example.com/api/v1/users"));
    assert!(stdout.contains("likely a Rust binary"));
}

#[test]
fn prints_json_when_asked() {
    let path = sample_file("json.bin", b"\x00hello world\x00");
    let output = Command::new(env!("CARGO_BIN_EXE_rustlens"))
        .arg(&path)
        .arg("--json")
        .output()
        .expect("run rustlens");
    let _ = fs::remove_file(&path);

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.trim_start().starts_with('{'));
    assert!(stdout.contains("\"format\""));
    assert!(stdout.contains("\"strings\""));
}

#[test]
fn help_and_missing_file_behaviour() {
    let help = Command::new(env!("CARGO_BIN_EXE_rustlens"))
        .arg("--help")
        .output()
        .expect("run rustlens --help");
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("USAGE:"));

    let missing = Command::new(env!("CARGO_BIN_EXE_rustlens"))
        .arg("definitely-not-a-real-file-12345.bin")
        .output()
        .expect("run rustlens on missing file");
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("Cannot access"));
}

#[test]
fn diff_mode_reports_changes_and_exit_codes() {
    let old = sample_file(
        "old.bin",
        b"\x00shared string here\x00old endpoint /api/v1\x00",
    );
    let new = sample_file(
        "new.bin",
        b"\x00shared string here\x00new endpoint /api/v2\x00",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_rustlens"))
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run rustlens diff");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("RustLens diff report"));
    assert!(stdout.contains("Similarity:"));
    assert!(stdout.contains("new endpoint"));

    let same = Command::new(env!("CARGO_BIN_EXE_rustlens"))
        .arg("diff")
        .arg(&old)
        .arg(&old)
        .output()
        .expect("run rustlens diff identical");
    assert_eq!(same.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&same.stdout).contains("identical"));

    let json = Command::new(env!("CARGO_BIN_EXE_rustlens"))
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .arg("--json")
        .output()
        .expect("run rustlens diff --json");
    assert_eq!(json.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&json.stdout);
    assert!(stdout.contains("\"similarity\""));
    assert!(stdout.contains("\"strings\""));

    let _ = fs::remove_file(&old);
    let _ = fs::remove_file(&new);
}

#[test]
fn patch_mode_writes_copy_and_preserves_original() {
    let path = sample_file("patch.bin", b"\x00https://old.example.com/api\x00");
    let output_path =
        std::env::temp_dir().join(format!("rustlens-test-{}-patched.bin", std::process::id()));
    let _ = fs::remove_file(&output_path);

    // Dry run writes nothing.
    let dry = Command::new(env!("CARGO_BIN_EXE_rustlens"))
        .arg("patch")
        .arg(&path)
        .args([
            "--replace",
            "old.example.com",
            "--with",
            "new.example.com",
            "--dry-run",
        ])
        .output()
        .expect("run rustlens patch --dry-run");
    assert!(dry.status.success());
    assert!(String::from_utf8_lossy(&dry.stdout).contains("Dry run"));

    let output = Command::new(env!("CARGO_BIN_EXE_rustlens"))
        .arg("patch")
        .arg(&path)
        .args([
            "--replace",
            "old.example.com",
            "--with",
            "new.example.com",
            "--output",
        ])
        .arg(&output_path)
        .output()
        .expect("run rustlens patch");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Patched file written and verified"));

    let original = fs::read(&path).unwrap();
    let patched = fs::read(&output_path).unwrap();
    assert!(String::from_utf8_lossy(&original).contains("old.example.com"));
    assert!(String::from_utf8_lossy(&patched).contains("new.example.com"));
    assert_eq!(original.len(), patched.len());

    // Byte patch with expect verification.
    let bytes_out =
        std::env::temp_dir().join(format!("rustlens-test-{}-bytes.bin", std::process::id()));
    let _ = fs::remove_file(&bytes_out);
    let output = Command::new(env!("CARGO_BIN_EXE_rustlens"))
        .arg("patch")
        .arg(&path)
        .args([
            "--offset", "0x1", "--bytes", "48 54", "--expect", "68 74", "--output",
        ])
        .arg(&bytes_out)
        .output()
        .expect("run rustlens patch bytes");
    assert!(output.status.success());
    assert_eq!(&fs::read(&bytes_out).unwrap()[1..3], b"HT");

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&output_path);
    let _ = fs::remove_file(&bytes_out);
}

#[test]
fn ai_patch_previews_then_applies_validated_proposal() {
    let path = sample_file("ai-patch.bin", b"\x00https://old.example.com/api\x00");
    let response = sample_file(
        "ai-response.json",
        br#"{"model": "test/free-model", "choices": [{"message": {"content": "{\"explanation\": \"The server address string should be replaced.\", \"confidence\": 0.9, \"risks\": [\"signature may break\"], \"alternatives\": [], \"patch\": {\"type\": \"replace\", \"old\": \"old.example.com\", \"new\": \"new.example.com\", \"encoding\": \"both\", \"all\": false, \"pad\": \"none\"}, \"impossible_reason\": null}"}}]}"#,
    );
    let output_path = std::env::temp_dir().join(format!(
        "rustlens-test-{}-ai-patched.bin",
        std::process::id()
    ));
    let _ = fs::remove_file(&output_path);

    // Preview: AI proposes, RustLens validates, nothing is written.
    let preview = Command::new(env!("CARGO_BIN_EXE_rustlens"))
        .arg("patch")
        .arg(&path)
        .args(["--ai", "change the server to new.example.com"])
        .env("RUSTLENS_AI_RESPONSE_FILE", &response)
        .output()
        .expect("run rustlens patch --ai");
    assert!(preview.status.success());
    let stdout = String::from_utf8_lossy(&preview.stdout);
    assert!(stdout.contains("AI patch assistant"));
    assert!(stdout.contains("validated against the real file"));
    assert!(stdout.contains("Preview only"));
    assert!(!output_path.exists());

    // Apply: patched copy is written and verified.
    let applied = Command::new(env!("CARGO_BIN_EXE_rustlens"))
        .arg("patch")
        .arg(&path)
        .args([
            "--ai",
            "change the server to new.example.com",
            "--apply",
            "--output",
        ])
        .arg(&output_path)
        .env("RUSTLENS_AI_RESPONSE_FILE", &response)
        .output()
        .expect("run rustlens patch --ai --apply");
    assert!(applied.status.success());
    assert!(String::from_utf8_lossy(&fs::read(&output_path).unwrap()).contains("new.example.com"));
    assert!(String::from_utf8_lossy(&fs::read(&path).unwrap()).contains("old.example.com"));

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&response);
    let _ = fs::remove_file(&output_path);
}
