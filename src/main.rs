//! RustLens command-line interface.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use rustlens_re::analyze;
use rustlens_re::report::{render_json, render_text, ReportOptions};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB safety limit

const HELP: &str = "\
RustLens - first-pass reverse-engineering triage for binaries and app files

USAGE:
    rustlens [analyze] <file> [options]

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

RustLens only reads the file. It never executes the analyzed program.
Use it on software you own or are authorized to analyze.
";

struct Cli {
    path: PathBuf,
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
    let mut path: Option<PathBuf> = None;
    let mut json = false;
    let mut min_string = 4usize;
    let mut report = ReportOptions::default();
    let mut iter = args.into_iter().peekable();
    let mut only_path = false;

    while let Some(arg) = iter.next() {
        if only_path {
            if path.is_some() {
                return ParseResult::Exit("Only one file can be analyzed at a time.".into(), 2);
            }
            path = Some(PathBuf::from(arg));
            continue;
        }
        match arg.as_str() {
            "analyze" if path.is_none() => {}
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
            _ => {
                if path.is_some() {
                    return ParseResult::Exit("Only one file can be analyzed at a time.".into(), 2);
                }
                path = Some(PathBuf::from(arg));
            }
        }
    }

    match path {
        Some(path) => ParseResult::Run(Box::new(Cli {
            path,
            json,
            min_string,
            report,
        })),
        None => ParseResult::Exit("No file given. Run rustlens --help for usage.".into(), 2),
    }
}

fn run(cli: Cli) -> Result<String, String> {
    let metadata = fs::metadata(&cli.path)
        .map_err(|error| format!("Cannot access '{}': {error}", cli.path.display()))?;
    if metadata.is_dir() {
        return Err(format!(
            "'{}' is a directory. Give RustLens a file inside it.",
            cli.path.display()
        ));
    }
    if metadata.len() > MAX_FILE_BYTES {
        return Err(format!(
            "'{}' is larger than the 1 GiB safety limit for this version.",
            cli.path.display()
        ));
    }

    let data = fs::read(&cli.path)
        .map_err(|error| format!("Cannot read '{}': {error}", cli.path.display()))?;
    let analysis = analyze(&data, cli.min_string);
    let path_display = cli.path.display().to_string();
    Ok(if cli.json {
        render_json(&path_display, &data, &analysis, &cli.report)
    } else {
        render_text(&path_display, &data, &analysis, &cli.report)
    })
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
            Ok(report) => {
                print!("{report}");
                ExitCode::from(0)
            }
            Err(message) => {
                eprintln!("Error: {message}");
                ExitCode::from(2)
            }
        },
    }
}
