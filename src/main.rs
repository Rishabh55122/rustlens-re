//! RustLens command-line interface.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use rustlens_re::analyze;
use rustlens_re::diff::{diff_analyses, render_diff_json, render_diff_text};
use rustlens_re::report::{render_json, render_text, ReportOptions};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB safety limit

const HELP: &str = "\
RustLens - first-pass reverse-engineering triage for binaries and app files

USAGE:
    rustlens [analyze] <file> [options]
    rustlens diff <old-file> <new-file> [options]

OPTIONS:
    --json              Print a JSON report instead of text
    --min-string <n>    Minimum string length to extract (default: 4)
    --max-strings <n>   Maximum strings to show (default: 80)
    --max-symbols <n>   Maximum imports/exports to show (default: 100)
    --max-crates <n>    Maximum Rust crates to show (default: 50)
    --all-strings       Show strings in file order, not most-informative first
    --hex <n>           Bytes of hex preview to show (default: 256, 0 hides it)
    -h, --help          Show this help
    -V, --version       Show version

EXAMPLES:
    rustlens app.exe
    rustlens ./target/release/my-app --max-strings 200
    rustlens sample.apk --json > report.json
    rustlens firmware.bin --min-string 6 --hex 512
    rustlens diff app-v1.exe app-v2.exe
    rustlens diff old.apk new.apk --json > diff.json

Diff mode exits 0 when files are identical, 1 when they differ, 2 on errors.
RustLens only reads files. It never executes the analyzed program.
Use it on software you own or are authorized to analyze.
";

struct Cli {
    paths: Vec<PathBuf>,
    diff: bool,
    json: bool,
    min_string: usize,
    report: ReportOptions,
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
    let mut diff = false;
    let mut json = false;
    let mut min_string = 4usize;
    let mut report = ReportOptions::default();
    let mut iter = args.into_iter().peekable();
    let mut only_path = false;

    while let Some(arg) = iter.next() {
        if only_path {
            paths.push(PathBuf::from(arg));
            continue;
        }
        match arg.as_str() {
            "analyze" if paths.is_empty() && !diff => {}
            "diff" if paths.is_empty() && !diff => diff = true,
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

    let expected = if diff { 2 } else { 1 };
    if paths.len() != expected {
        let message = if diff {
            "Diff mode needs exactly two files: rustlens diff <old> <new>.".to_string()
        } else if paths.is_empty() {
            "No file given. Run rustlens --help for usage.".to_string()
        } else {
            "Only one file can be analyzed at a time. Use 'rustlens diff <old> <new>' to compare two files.".to_string()
        };
        return ParseResult::Exit(message, 2);
    }
    ParseResult::Run(Box::new(Cli {
        paths,
        diff,
        json,
        min_string,
        report,
    }))
}

fn read_file(path: &PathBuf) -> Result<Vec<u8>, String> {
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

fn run(cli: Cli) -> Result<(String, u8), String> {
    if cli.diff {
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
