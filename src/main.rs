//! RustLens command-line interface.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use rustlens_re::ai::{ask_openrouter, DEFAULT_MODEL};
use rustlens_re::analyze;
use rustlens_re::diff::{diff_analyses, render_diff_json, render_diff_text};
use rustlens_re::patch::{apply_patch, parse_hex, parse_offset, Encoding, Pad, PatchOperation};
use rustlens_re::report::{render_json, render_text, ReportOptions};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB safety limit

const HELP: &str = "\
RustLens - first-pass reverse-engineering triage for binaries and app files

USAGE:
    rustlens [analyze] <file> [options]
    rustlens diff <old-file> <new-file> [options]
    rustlens patch <file> --replace <old-text> --with <new-text> [patch options]
    rustlens patch <file> --offset <n> --bytes <hex> [patch options]
    rustlens patch <file> --ai \"<your idea in plain words>\" [--apply]
    rustlens ui [--port <n>] [--no-open]   Open the local web UI in your browser

OPTIONS:
    --json              Print a JSON report instead of text
    --min-string <n>    Minimum string length to extract (default: 4)
    --max-strings <n>   Maximum strings to show (default: 80)
    --max-symbols <n>   Maximum imports/exports to show (default: 100)
    --max-crates <n>    Maximum Rust crates to show (default: 50)
    --all-strings       Show strings in file order, not most-informative first
    --hex <n>           Bytes of hex preview to show (default: 256, 0 hides it)
PATCH OPTIONS:
    --replace <text>    Text to replace (same length, or shorter with --pad)
    --with <text>       Replacement text
    --encoding <kind>   ascii, utf16le, or both (default: both)
    --all               Replace every occurrence (default: require exactly one)
    --occurrence <n>    Replace only the n-th occurrence
    --pad <kind>        Pad a shorter replacement: spaces or zero
    --offset <n>        Byte offset to patch (decimal or 0x...)
    --bytes <hex>       Bytes to write, e.g. --bytes \"90 90\"
    --expect <hex>      Only patch if these bytes are currently at the offset
    --output <file>     Write patched copy here (default: <name>.patched.<ext>)
    --in-place          Edit the original file (creates a .bak backup first)
    --dry-run           Show what would change, write nothing
    --force             Allow overwriting the output/backup file
    --ai <idea>         Ask an OpenRouter AI model to propose the patch
    --model <name>      OpenRouter model (default: openrouter/free)
    --apply             Actually write the AI-proposed patch (default: preview)
    --ai-no-strings     Do not send extracted strings to the AI model
    -h, --help          Show this help
    -V, --version       Show version

EXAMPLES:
    rustlens app.exe
    rustlens ./target/release/my-app --max-strings 200
    rustlens sample.apk --json > report.json
    rustlens firmware.bin --min-string 6 --hex 512
    rustlens diff app-v1.exe app-v2.exe
    rustlens diff old.apk new.apk --json > diff.json
    rustlens patch app.exe --replace \"old.example.com\" --with \"new.example.com\"
    rustlens patch app.exe --offset 0x1234 --bytes \"90 90\" --expect \"74 05\" --dry-run
    rustlens patch app.exe --ai \"change the server address to new.example.com\"
    rustlens patch app.exe --ai \"rename the app title to MyApp\" --apply
    rustlens ui

Diff mode exits 0 when files are identical, 1 when they differ, 2 on errors.
Analyze and diff never modify files. Patch mode writes a copy by default,
keeps the file size unchanged, and never executes the analyzed program.
Patching can break code signatures and checksums. Only patch software you
own or are authorized to modify, and keep the backup.
AI mode needs OPENROUTER_API_KEY and curl; it sends an analysis summary
(not the file) to OpenRouter. The AI only proposes: RustLens validates
the proposal and previews it. Nothing is written without --apply.
";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Analyze,
    Diff,
    Patch,
    Ui,
}

#[derive(Default)]
struct PatchArgs {
    replace: Option<String>,
    with: Option<String>,
    offset: Option<String>,
    bytes: Option<String>,
    expect: Option<String>,
    output: Option<PathBuf>,
    in_place: bool,
    dry_run: bool,
    all: bool,
    occurrence: Option<usize>,
    encoding: Option<String>,
    pad: Option<String>,
    force: bool,
    ai: Option<String>,
    model: Option<String>,
    apply: bool,
    ai_no_strings: bool,
}

struct Cli {
    paths: Vec<PathBuf>,
    mode: Mode,
    json: bool,
    min_string: usize,
    report: ReportOptions,
    patch: PatchArgs,
    ui_port: u16,
    ui_no_open: bool,
}

enum ParseResult {
    Run(Box<Cli>),
    Exit(String, u8),
}

fn parse_usize(flag: &str, value: Option<String>, min: usize, max: usize) -> Result<usize, String> {
    let raw = value.ok_or_else(|| format!("{flag} needs a value"))?;
    let parsed: usize = raw
        .parse()
        .map_err(|_| format!("{flag} value '{raw}' is not a whole number"))?;
    if parsed < min || parsed > max {
        return Err(format!("{flag} must be between {min} and {max}"));
    }
    Ok(parsed)
}

fn parse_args(args: Vec<String>) -> ParseResult {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut mode = Mode::Analyze;
    let mut patch = PatchArgs::default();
    let mut json = false;
    let mut min_string = 4usize;
    let mut report = ReportOptions::default();
    let mut ui_port = 7878u16;
    let mut ui_no_open = false;
    let mut iter = args.into_iter().peekable();
    let mut only_path = false;

    while let Some(arg) = iter.next() {
        if only_path {
            paths.push(PathBuf::from(arg));
            continue;
        }
        match arg.as_str() {
            "analyze" if paths.is_empty() && mode == Mode::Analyze => {}
            "diff" if paths.is_empty() && mode == Mode::Analyze => mode = Mode::Diff,
            "patch" if paths.is_empty() && mode == Mode::Analyze => mode = Mode::Patch,
            "ui" if paths.is_empty() && mode == Mode::Analyze => mode = Mode::Ui,
            "-h" | "--help" => return ParseResult::Exit(HELP.to_string(), 0),
            "-V" | "--version" => {
                return ParseResult::Exit(format!("rustlens {VERSION}\n"), 0);
            }
            "--json" => json = true,
            "--all-strings" => report.all_strings = true,
            "--min-string" => match parse_usize("--min-string", iter.next(), 1, 1024) {
                Ok(value) => min_string = value,
                Err(message) => return ParseResult::Exit(message, 2),
            },
            "--max-strings" => match parse_usize("--max-strings", iter.next(), 0, 100_000) {
                Ok(value) => report.max_strings = value,
                Err(message) => return ParseResult::Exit(message, 2),
            },
            "--max-symbols" => match parse_usize("--max-symbols", iter.next(), 0, 100_000) {
                Ok(value) => report.max_symbols = value,
                Err(message) => return ParseResult::Exit(message, 2),
            },
            "--max-crates" => match parse_usize("--max-crates", iter.next(), 0, 100_000) {
                Ok(value) => report.max_crates = value,
                Err(message) => return ParseResult::Exit(message, 2),
            },
            "--hex" => match parse_usize("--hex", iter.next(), 0, 65_536) {
                Ok(value) => report.hex_bytes = value,
                Err(message) => return ParseResult::Exit(message, 2),
            },
            "--replace" => match iter.next() {
                Some(value) => patch.replace = Some(value),
                None => return ParseResult::Exit("--replace needs a value".into(), 2),
            },
            "--with" => match iter.next() {
                Some(value) => patch.with = Some(value),
                None => return ParseResult::Exit("--with needs a value".into(), 2),
            },
            "--offset" => match iter.next() {
                Some(value) => patch.offset = Some(value),
                None => return ParseResult::Exit("--offset needs a value".into(), 2),
            },
            "--bytes" => match iter.next() {
                Some(value) => patch.bytes = Some(value),
                None => return ParseResult::Exit("--bytes needs a value".into(), 2),
            },
            "--expect" => match iter.next() {
                Some(value) => patch.expect = Some(value),
                None => return ParseResult::Exit("--expect needs a value".into(), 2),
            },
            "--output" => match iter.next() {
                Some(value) => patch.output = Some(PathBuf::from(value)),
                None => return ParseResult::Exit("--output needs a value".into(), 2),
            },
            "--encoding" => match iter.next() {
                Some(value) => patch.encoding = Some(value),
                None => return ParseResult::Exit("--encoding needs a value".into(), 2),
            },
            "--pad" => match iter.next() {
                Some(value) => patch.pad = Some(value),
                None => return ParseResult::Exit("--pad needs a value".into(), 2),
            },
            "--occurrence" => match parse_usize("--occurrence", iter.next(), 1, 1_000_000) {
                Ok(value) => patch.occurrence = Some(value),
                Err(message) => return ParseResult::Exit(message, 2),
            },
            "--ai" => match iter.next() {
                Some(value) => patch.ai = Some(value),
                None => return ParseResult::Exit("--ai needs your idea in quotes".into(), 2),
            },
            "--model" => match iter.next() {
                Some(value) => patch.model = Some(value),
                None => return ParseResult::Exit("--model needs a value".into(), 2),
            },
            "--apply" => patch.apply = true,
            "--ai-no-strings" => patch.ai_no_strings = true,
            "--in-place" => patch.in_place = true,
            "--dry-run" => patch.dry_run = true,
            "--all" => patch.all = true,
            "--force" => patch.force = true,
            "--no-open" => ui_no_open = true,
            "--port" => match parse_usize("--port", iter.next(), 0, 65_535) {
                Ok(value) => ui_port = value as u16,
                Err(message) => return ParseResult::Exit(message, 2),
            },
            "--" => only_path = true,
            _ if arg.starts_with("--min-string=") => {
                let value = arg["--min-string=".len()..].to_string();
                match parse_usize("--min-string", Some(value), 1, 1024) {
                    Ok(parsed) => min_string = parsed,
                    Err(message) => return ParseResult::Exit(message, 2),
                }
            }
            _ if arg.starts_with("--max-strings=") => {
                let value = arg["--max-strings=".len()..].to_string();
                match parse_usize("--max-strings", Some(value), 0, 100_000) {
                    Ok(parsed) => report.max_strings = parsed,
                    Err(message) => return ParseResult::Exit(message, 2),
                }
            }
            _ if arg.starts_with("--max-symbols=") => {
                let value = arg["--max-symbols=".len()..].to_string();
                match parse_usize("--max-symbols", Some(value), 0, 100_000) {
                    Ok(parsed) => report.max_symbols = parsed,
                    Err(message) => return ParseResult::Exit(message, 2),
                }
            }
            _ if arg.starts_with("--max-crates=") => {
                let value = arg["--max-crates=".len()..].to_string();
                match parse_usize("--max-crates", Some(value), 0, 100_000) {
                    Ok(parsed) => report.max_crates = parsed,
                    Err(message) => return ParseResult::Exit(message, 2),
                }
            }
            _ if arg.starts_with("--hex=") => {
                let value = arg["--hex=".len()..].to_string();
                match parse_usize("--hex", Some(value), 0, 65_536) {
                    Ok(parsed) => report.hex_bytes = parsed,
                    Err(message) => return ParseResult::Exit(message, 2),
                }
            }
            _ if arg.starts_with('-') && arg != "-" => {
                return ParseResult::Exit(
                    format!("Unknown option '{arg}'. Run rustlens --help for usage."),
                    2,
                );
            }
            _ => paths.push(PathBuf::from(arg)),
        }
    }

    let expected = match mode {
        Mode::Diff => 2,
        Mode::Ui => 0,
        _ => 1,
    };
    if paths.len() != expected {
        let message = if mode == Mode::Diff {
            "Diff mode needs exactly two files: rustlens diff <old> <new>.".to_string()
        } else if mode == Mode::Ui {
            "UI mode takes no file: rustlens ui [--port <n>] [--no-open].".to_string()
        } else if paths.is_empty() {
            "No file given. Run rustlens --help for usage.".to_string()
        } else {
            "Only one file can be analyzed at a time. Use 'rustlens diff <old> <new>' to compare two files.".to_string()
        };
        return ParseResult::Exit(message, 2);
    }
    ParseResult::Run(Box::new(Cli {
        paths,
        mode,
        json,
        min_string,
        report,
        patch,
        ui_port,
        ui_no_open,
    }))
}

fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    let metadata = fs::metadata(path)
        .map_err(|error| format!("Cannot access '{}': {error}", path.display()))?;
    if metadata.is_dir() {
        return Err(format!(
            "'{}' is a directory. Give RustLens a file inside it.",
            path.display()
        ));
    }
    if metadata.len() > MAX_FILE_BYTES {
        return Err(format!(
            "'{}' is larger than the 1 GiB safety limit for this version.",
            path.display()
        ));
    }
    fs::read(path).map_err(|error| format!("Cannot read '{}': {error}", path.display()))
}

fn default_patched_path(path: &Path) -> PathBuf {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "patched".to_string());
    let name = match path.extension() {
        Some(extension) => format!("{stem}.patched.{}", extension.to_string_lossy()),
        None => format!("{stem}.patched"),
    };
    path.with_file_name(name)
}

fn run_ai_patch(cli: &Cli) -> Result<(String, u8), String> {
    let path = &cli.paths[0];
    let args = &cli.patch;
    let idea = args.ai.clone().unwrap_or_default();
    if args.replace.is_some() || args.offset.is_some() {
        return Err("Use either --ai or --replace/--offset, not both.".into());
    }
    let model = args
        .model
        .clone()
        .unwrap_or_else(|| DEFAULT_MODEL.to_string());
    let data = read_file(path)?;
    let analysis = analyze(&data, cli.min_string);
    let proposal = ask_openrouter(&model, &idea, &analysis, !args.ai_no_strings)?;

    let mut header = String::new();
    header.push_str("RustLens AI patch assistant\n===========================\n\n");
    header.push_str(&format!("Model: {}\n", proposal.model));
    header.push_str(&format!("Your idea: {idea}\n\n"));
    if !proposal.explanation.is_empty() {
        header.push_str(&format!("AI explanation: {}\n", proposal.explanation));
    }
    header.push_str(&format!(
        "AI confidence: {:.0}%\n",
        proposal.confidence * 100.0
    ));
    if !proposal.risks.is_empty() {
        header.push_str("Risks:\n");
        for risk in &proposal.risks {
            header.push_str(&format!("  - {risk}\n"));
        }
    }
    if !proposal.alternatives.is_empty() {
        header.push_str("Alternatives:\n");
        for alternative in &proposal.alternatives {
            header.push_str(&format!("  - {alternative}\n"));
        }
    }

    let ai_json = format!(
        "{{\"model\": \"{}\", \"idea\": \"{}\", \"explanation\": \"{}\", \"confidence\": {:.3}, \"risks\": [{}], \"alternatives\": [{}], \"impossible_reason\": {}}}",
        rustlens_re::json_escape(&proposal.model),
        rustlens_re::json_escape(&idea),
        rustlens_re::json_escape(&proposal.explanation),
        proposal.confidence,
        proposal
            .risks
            .iter()
            .map(|risk| format!("\"{}\"", rustlens_re::json_escape(risk)))
            .collect::<Vec<_>>()
            .join(", "),
        proposal
            .alternatives
            .iter()
            .map(|alt| format!("\"{}\"", rustlens_re::json_escape(alt)))
            .collect::<Vec<_>>()
            .join(", "),
        match &proposal.impossible_reason {
            Some(reason) => format!("\"{}\"", rustlens_re::json_escape(reason)),
            None => "null".to_string(),
        }
    );

    let operation = match proposal.operation {
        Some(operation) => operation,
        None => {
            if cli.json {
                return Ok((format!("{{\"ai\": {ai_json}, \"patch\": null}}\n"), 0));
            }
            if let Some(reason) = &proposal.impossible_reason {
                header.push_str(&format!(
                    "\nThe AI says this cannot be done as a small patch: {reason}\n"
                ));
            } else {
                header.push_str("\nThe AI did not propose a patch.\n");
            }
            header.push_str("Nothing was changed. Try describing the idea differently, or use --replace manually.\n");
            return Ok((header, 0));
        }
    };

    // Validate the AI proposal against the real file before anything else.
    if let Err(error) = apply_patch(&data, &operation) {
        if cli.json {
            return Ok((
                format!(
                    "{{\"ai\": {ai_json}, \"patch\": null, \"validation_error\": \"{}\"}}\n",
                    rustlens_re::json_escape(&error)
                ),
                2,
            ));
        }
        header.push_str(&format!(
            "\nAI proposal failed validation against the real file: {error}\n"
        ));
        header.push_str(
            "Nothing was changed. Try rephrasing your idea, or use a different --model.\n",
        );
        return Ok((header, 2));
    }

    header.push_str("\nAI proposal validated against the real file.\n");
    if !args.apply {
        header.push_str(
            "Preview only: nothing will be written. Run the same command with --apply to write the patched copy.\n",
        );
    }
    execute_patch(
        cli,
        operation,
        !args.apply || args.dry_run,
        Some(header),
        Some(ai_json),
    )
}

fn run_patch(cli: &Cli) -> Result<(String, u8), String> {
    if cli.patch.ai.is_some() {
        return run_ai_patch(cli);
    }
    let args = &cli.patch;

    let operation = match (&args.replace, &args.offset) {
        (Some(old), None) => {
            let new = args
                .with
                .clone()
                .ok_or("--replace also needs --with <new-text>.")?;
            let encoding = match args.encoding.as_deref() {
                None | Some("both") => Encoding::Both,
                Some("ascii") => Encoding::Ascii,
                Some("utf16le") => Encoding::Utf16Le,
                Some(other) => {
                    return Err(format!(
                        "Unknown --encoding '{other}'. Use ascii, utf16le, or both."
                    ))
                }
            };
            let pad = match args.pad.as_deref() {
                None => Pad::None,
                Some("spaces") => Pad::Spaces,
                Some("zero") => Pad::Zero,
                Some(other) => return Err(format!("Unknown --pad '{other}'. Use spaces or zero.")),
            };
            PatchOperation::Replace {
                old: old.clone(),
                new,
                encoding,
                all: args.all,
                occurrence: args.occurrence,
                pad,
            }
        }
        (None, Some(offset)) => {
            let bytes_text = args
                .bytes
                .clone()
                .ok_or("--offset also needs --bytes <hex>.")?;
            PatchOperation::Bytes {
                offset: parse_offset(offset)?,
                bytes: parse_hex(&bytes_text)?,
                expect: match &args.expect {
                    Some(text) => Some(parse_hex(text)?),
                    None => None,
                },
            }
        }
        (Some(_), Some(_)) => {
            return Err("Use either --replace/--with or --offset/--bytes, not both.".into())
        }
        (None, None) => {
            return Err(
                "Patch mode needs --replace <old> --with <new>, or --offset <n> --bytes <hex>."
                    .into(),
            )
        }
    };

    execute_patch(cli, operation, args.dry_run, None, None)
}

fn execute_patch(
    cli: &Cli,
    operation: PatchOperation,
    dry_run: bool,
    header: Option<String>,
    ai_json: Option<String>,
) -> Result<(String, u8), String> {
    let path = &cli.paths[0];
    let args = &cli.patch;

    if args.in_place && args.output.is_some() {
        return Err("Use either --in-place or --output, not both.".into());
    }

    let data = read_file(path)?;
    let outcome = apply_patch(&data, &operation)?;
    let before = analyze(&data, cli.min_string);
    let after = analyze(&outcome.data, cli.min_string);
    let offsets: Vec<String> = outcome
        .offsets
        .iter()
        .map(|offset| format!("{offset:#x}"))
        .collect();

    let (destination, backup) = if args.in_place {
        let mut backup = path.clone().into_os_string();
        backup.push(".bak");
        (path.clone(), Some(PathBuf::from(backup)))
    } else {
        (
            args.output
                .clone()
                .unwrap_or_else(|| default_patched_path(path)),
            None,
        )
    };

    let mut written_to: Option<String> = None;
    let mut backup_to: Option<String> = None;
    if !dry_run {
        if let Some(backup_path) = &backup {
            if backup_path.exists() && !args.force {
                return Err(format!(
                    "Backup '{}' already exists. Move it away or add --force.",
                    backup_path.display()
                ));
            }
            fs::copy(path, backup_path).map_err(|error| {
                format!("Cannot create backup '{}': {error}", backup_path.display())
            })?;
            backup_to = Some(backup_path.display().to_string());
        } else if destination.exists() && !args.force {
            return Err(format!(
                "Output '{}' already exists. Choose another --output or add --force.",
                destination.display()
            ));
        }
        fs::write(&destination, &outcome.data)
            .map_err(|error| format!("Cannot write '{}': {error}", destination.display()))?;
        // Verify what landed on disk matches the intended patch.
        let written = fs::read(&destination)
            .map_err(|error| format!("Cannot re-read '{}': {error}", destination.display()))?;
        if written != outcome.data {
            return Err(format!(
                "Verification failed: '{}' does not match the intended patch.",
                destination.display()
            ));
        }
        written_to = Some(destination.display().to_string());
    }

    if cli.json {
        let offsets_json = outcome
            .offsets
            .iter()
            .map(|offset| offset.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let json_string = |value: &Option<String>| match value {
            Some(text) => format!("\"{}\"", rustlens_re::json_escape(text)),
            None => "null".to_string(),
        };
        return Ok((
            format!(
                "{{{}\n  \"file\": \"{}\",\n  \"description\": \"{}\",\n  \"offsets\": [{}],\n  \"dry_run\": {},\n  \"output\": {},\n  \"backup\": {},\n  \"size\": {},\n  \"sha256_before\": \"{}\",\n  \"sha256_after\": \"{}\",\n  \"format_before\": \"{}\",\n  \"format_after\": \"{}\"\n}}\n",
                ai_json
                    .as_ref()
                    .map(|ai| format!("\n  \"ai\": {ai},"))
                    .unwrap_or_default(),
                rustlens_re::json_escape(&path.display().to_string()),
                rustlens_re::json_escape(&outcome.description),
                offsets_json,
                dry_run,
                json_string(&written_to),
                json_string(&backup_to),
                outcome.data.len(),
                before.sha256,
                after.sha256,
                rustlens_re::json_escape(&before.format.kind),
                rustlens_re::json_escape(&after.format.kind),
            ),
            0,
        ));
    }

    let mut report = String::new();
    if let Some(header) = &header {
        report.push_str(header);
        report.push('\n');
    }
    report.push_str("RustLens patch report\n=====================\n\n");
    report.push_str(&format!("File: {}\n", path.display()));
    report.push_str(&format!("{}\n", outcome.description));
    report.push_str(&format!("Offsets changed: {}\n", offsets.join(", ")));
    report.push_str(&format!("Size: {} bytes (unchanged)\n", outcome.data.len()));
    report.push_str(&format!("SHA-256 before: {}\n", before.sha256));
    report.push_str(&format!("SHA-256 after:  {}\n", after.sha256));
    report.push_str(&format!(
        "Format: {} -> {}\n",
        before.format.kind, after.format.kind
    ));
    if dry_run {
        report.push_str("\nDry run: nothing was written.\n");
    } else {
        if let Some(backup_path) = &backup_to {
            report.push_str(&format!("\nBackup saved: {backup_path}\n"));
        }
        if let Some(output) = &written_to {
            report.push_str(&format!("Patched file written and verified: {output}\n"));
        }
    }
    report.push_str(
        "Note: patching can break code signatures and checksums. Test the patched copy before using it.\n",
    );
    Ok((report, 0))
}

fn run(cli: Cli) -> Result<(String, u8), String> {
    if cli.mode == Mode::Ui {
        rustlens_re::ui::serve(cli.ui_port, !cli.ui_no_open)?;
        return Ok((String::new(), 0));
    }
    if cli.mode == Mode::Patch {
        return run_patch(&cli);
    }
    if cli.mode == Mode::Diff {
        let old_data = read_file(&cli.paths[0])?;
        let new_data = read_file(&cli.paths[1])?;
        let old = analyze(&old_data, cli.min_string);
        let new = analyze(&new_data, cli.min_string);
        let diff = diff_analyses(&old, &new);
        let old_label = cli.paths[0].display().to_string();
        let new_label = cli.paths[1].display().to_string();
        let report = if cli.json {
            render_diff_json(&old_label, &new_label, &old, &new, &diff, &cli.report)
        } else {
            render_diff_text(&old_label, &new_label, &old, &new, &diff, &cli.report)
        };
        let code = if diff.has_differences() { 1 } else { 0 };
        return Ok((report, code));
    }

    let data = read_file(&cli.paths[0])?;
    let analysis = analyze(&data, cli.min_string);
    let path_display = cli.paths[0].display().to_string();
    Ok((
        if cli.json {
            render_json(&path_display, &data, &analysis, &cli.report)
        } else {
            render_text(&path_display, &data, &analysis, &cli.report)
        },
        0,
    ))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match parse_args(args) {
        ParseResult::Exit(message, 0) => {
            print!("{message}");
            if !message.ends_with('\n') {
                println!();
            }
            ExitCode::from(0)
        }
        ParseResult::Exit(message, code) => {
            eprintln!("Error: {message}");
            ExitCode::from(code)
        }
        ParseResult::Run(cli) => match run(*cli) {
            Ok((report, code)) => {
                print!("{report}");
                ExitCode::from(code)
            }
            Err(message) => {
                eprintln!("Error: {message}");
                ExitCode::from(2)
            }
        },
    }
}
