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
