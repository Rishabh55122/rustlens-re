# RustLens 🔍

A zero-dependency Rust CLI for **first-pass reverse-engineering triage** of
binaries and app files.

Give RustLens an `.exe`, ELF binary, Mach-O app, APK, or unknown file and it
answers the first questions you ask before opening a disassembler:

- What format and architecture is this?
- What sections does it have, and which look packed or encrypted?
- What strings, URLs, API endpoints, paths, and messages are inside?
- Was it probably written in Rust, and what is the evidence?
- What is its SHA-256 fingerprint?

RustLens only **reads** the file. It never executes the analyzed program.

## Features

- **ELF, Windows PE, and Mach-O parsing** — header details, entry point,
  architecture, sections, flags, and per-section entropy. Malformed or
  truncated files produce a partial report instead of crashing.
- **Container detection** — APK, JAR, ZIP, WebAssembly, PDF, PNG/JPEG/GIF,
  and gzip by magic bytes.
- **String extraction** — ASCII and UTF-16LE, deduplicated with occurrence
  counts, classified into hints: `url`, `api-endpoint`, `email`, `ipv4`,
  `path-or-library`, `sensitive-keyword`, `message`, `rust-hint`.
- **Rust detection** — panic messages, Cargo/core/std source paths, and
  mangled symbols (legacy symbols are demangled, e.g.
  `_ZN8my_crate4main17h...E` → `my_crate::main`).
- **SHA-256 and Shannon entropy** for the whole file and each section.
  High entropy (above ~7.5 bits/byte) usually means compressed, encrypted,
  or packed data.
- **Text or JSON reports**, plus a hex preview and format-specific
  suggested next steps.
- **Zero external crates** — builds offline with only a stable Rust
  toolchain. SHA-256, header parsing, and JSON rendering are implemented
  in-tree and covered by tests.

## Build

You need Rust. If you do not have it, install it from
<https://rustup.rs>.

```bash
git clone https://github.com/Rishabh55122/rustlens-re.git
cd rustlens-re
cargo build --release
```

The binary is created at `target/release/rustlens`
(`target\release\rustlens.exe` on Windows).

## Usage

```bash
# Analyze a Windows executable
rustlens app.exe

# Analyze a Linux/macOS binary, show more strings
rustlens ./my-app --max-strings 200

# JSON report for scripts or diffing two versions
rustlens sample.apk --json > report.json

# Firmware or unknown blob: longer strings, bigger hex preview
rustlens firmware.bin --min-string 6 --hex 512

# Strings in file order instead of most-informative first
rustlens app.exe --all-strings
```

| Option | Meaning | Default |
|---|---|---|
| `--json` | Print a JSON report | off |
| `--min-string <n>` | Minimum string length to extract | `4` |
| `--max-strings <n>` | Maximum strings to show | `80` |
| `--all-strings` | File order instead of most-informative first | off |
| `--hex <n>` | Bytes of hex preview (`0` hides it) | `256` |
| `-h`, `--help` | Show help | |
| `-V`, `--version` | Show version | |

Exit codes: `0` on success, `2` on usage or file errors.

## Example output

RustLens analyzing itself (trimmed; full version in `sample-report.txt`):

```text
RustLens RE report
==================

File:         ./target/release/rustlens
Size:         595.4 KiB (609736 bytes)
SHA-256:      03d37031f2a73a53f4ffa58e522088e2c39d664b0d68a2358be0cf242ce2751a
Entropy:      6.362 bits/byte (medium - typical of compiled code and mixed data)
Format:       ELF 64-bit shared object / PIE executable
Architecture: x86_64
  entry point: 0x9520
  section headers: 33

Sections
--------
name                         offset         size  entropy  flags
.text                           0x6050       403771    6.354  AX PROGBITS
.rodata                         0x69000        35144    6.254  A PROGBITS
...

Rust indicators
---------------
Score: 18 (likely a Rust binary)
  - Rust core library source path: library/core/src/num/flt2dec/strategy/grisu.rs
  - Demangled Rust symbols: std::sys_common::backtrace::__rust_begin_short_backtrace, std::rt::lang_start, ...
```

## How it works

```text
src/
  main.rs     CLI argument parsing and file handling
  lib.rs      Analysis pipeline, entropy, Rust indicators
  formats.rs  ELF / PE / Mach-O header and section parsing
  strings.rs  ASCII + UTF-16LE extraction, classification, demangling
  hash.rs     Dependency-free SHA-256
  report.rs   Text and JSON report rendering
tests/
  cli.rs      End-to-end CLI tests
```

Every header read is bounds-checked, because the input file is untrusted.
The whole file is read into memory, with a 1 GiB safety limit.

## Limitations

RustLens is a **triage** tool, not a decompiler:

- It does not disassemble code or recover source code. For that, use the
  report to decide where to look in Ghidra, Binary Ninja, Hopper, or JADX.
- It does not yet parse import/export tables or symbol tables.
- String categories and the Rust score are explainable hints, not proof.
  A stripped, packed, or obfuscated binary may show very little.
- Entropy suggests packing/compression; it does not prove it.
- Reports can contain secrets that were inside the analyzed file.
  Review a report before sharing it.

## Roadmap

- [ ] Import/export tables and symbol listing for PE, ELF, and Mach-O
- [ ] Crate-name extraction from Cargo registry paths
- [ ] YARA-style string rules (`--rules rules.txt`)
- [ ] Diff mode: compare two versions of an app (`rustlens diff old new`)
- [ ] x86/x86_64 disassembly of the entry point region
- [ ] HTML report

## Responsible use

Use RustLens on software you own, software you are authorized to analyze,
CTF challenges, and security research within the rules that apply to you.
Do not use it to bypass licensing, DRM, or access controls.

## Tests

```bash
cargo test
```

17 tests cover SHA-256 known answers, entropy bounds, string extraction and
classification, symbol demangling, ELF/PE parsing, truncated-file safety,
and the CLI end to end.

## License

MIT — see [LICENSE](LICENSE).
