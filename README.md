# RustLens 🔍

[![CI](https://github.com/Rishabh55122/rustlens-re/actions/workflows/ci.yml/badge.svg)](https://github.com/Rishabh55122/rustlens-re/actions/workflows/ci.yml)

A zero-dependency Rust CLI for **first-pass reverse-engineering triage** of
binaries and app files.

Give RustLens an `.exe`, ELF binary, Mach-O app, APK, or unknown file and it
answers the first questions you ask before opening a disassembler:

- What format and architecture is this?
- What sections does it have, and which look packed or encrypted?
- Which libraries does it link, what does it import, and what does it export?
- What strings, URLs, API endpoints, paths, and messages are inside?
- Was it probably written in Rust, what is the evidence, and which crates
  (with versions, when recorded) was it built from?
- What is its SHA-256 fingerprint?

Analyze and diff modes only **read** files. Patch mode makes small,
verified changes to a copy. RustLens never executes the analyzed program.

## Features

- **ELF, Windows PE, and Mach-O parsing** — header details, entry point,
  architecture, sections, flags, and per-section entropy. Malformed or
  truncated files produce a partial report instead of crashing.
- **Import/export parsing** — PE import, delay-load import, and export
  tables (including ordinal imports and forwarded exports); ELF dynamic
  symbols and `DT_NEEDED` libraries, even when section headers are stripped;
  Mach-O linked dylibs, symbol table, and dyld export trie. Imports are
  grouped by library in the report.
- **Crate extraction** — likely Rust crates and exact versions from Cargo
  registry/cache paths, plus Cargo git checkouts, workspace
  `crates/<name>/src` paths, standard-library paths, and demangled symbols.
  Registry and symbol spellings are merged (`serde-json` = `serde_json`),
  with evidence counts and sources for each crate.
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
- **Diff mode** — `rustlens diff old new` compares two versions: size,
  entropy, section changes, libraries/imports/exports added or removed,
  crate additions and version changes, string changes, and a heuristic
  similarity score. Text or JSON; exit code 0 identical, 1 different,
  2 on errors (script-friendly, like `diff`).
- **Patch mode** — `rustlens patch` makes small changes safely: replace a
  text string (ASCII/UTF-16LE, same length or padded) or write raw bytes at
  an offset with `--expect` verification. It writes a patched copy by
  default, supports `--dry-run`, creates a `.bak` backup for `--in-place`,
  keeps the file size unchanged, and verifies the written file.
- **AI patch assistant** — describe your idea in plain words and an
  OpenRouter model (free models by default, `openrouter/free`) proposes
  the exact patch, explains why it is the right change, and lists risks
  and alternatives. RustLens validates the proposal against the real
  file and previews it; nothing is written without `--apply`.
- **Local web UI** — `rustlens ui` opens a drag-and-drop page in your
  browser: analyse, compare, patch, and ask the AI assistant with
  buttons instead of flags. Localhost-only with a session token.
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

# Analyze a Linux/macOS binary, show more strings and symbols
rustlens ./my-app --max-strings 200 --max-symbols 500

# JSON report for scripts or diffing two versions
rustlens sample.apk --json > report.json

# Firmware or unknown blob: longer strings, bigger hex preview
rustlens firmware.bin --min-string 6 --hex 512

# Strings in file order instead of most-informative first
rustlens app.exe --all-strings

# Compare two versions of an app
rustlens diff app-v1.exe app-v2.exe
rustlens diff old.apk new.apk --json > diff.json

# Patch a copy: replace a server address (same length)
rustlens patch app.exe --replace "old.example.com" --with "new.example.com"

# Preview a byte patch without writing anything
rustlens patch app.exe --offset 0x1234 --bytes "90 90" --expect "74 05" --dry-run

# Shorter replacement, padded with spaces; edit original with .bak backup
rustlens patch app.exe --replace "Production" --with "Test" --pad spaces --in-place
```

| Option | Meaning | Default |
|---|---|---|
| `--json` | Print a JSON report | off |
| `--min-string <n>` | Minimum string length to extract | `4` |
| `--max-strings <n>` | Maximum strings to show | `80` |
| `--max-symbols <n>` | Maximum imports/exports to show | `100` |
| `--max-crates <n>` | Maximum Rust crates to show | `50` |
| `--all-strings` | File order instead of most-informative first | off |
| `--hex <n>` | Bytes of hex preview (`0` hides it) | `256` |
| `-h`, `--help` | Show help | |
| `-V`, `--version` | Show version | |

Exit codes: `0` on success (or identical files in diff mode), `1` when
diff mode finds differences, `2` on usage or file errors.

## Web UI (easiest way)

```powershell
rustlens ui
```

This opens RustLens in your browser at `http://127.0.0.1:7878` with a
private session token. Four tabs:

- **Analyze** — drop any app file; see format, entropy, sections,
  libraries, imports/exports, crates, and searchable strings
  (click a string to send it to the Patch tab)
- **Compare two files** — drop old and new versions; see similarity
  and exactly what was added/removed
- **Patch** — type old/new text, preview, download the patched copy
- **AI assistant** — describe your idea, review the validated
  proposal, apply and download

The server binds to `127.0.0.1` only, files stay in memory on your
computer, and nothing is executed or uploaded. Options:
`--port <n>` (0 = any free port), `--no-open` (print the URL only).
Press Ctrl+C to stop. Add your OpenRouter API key on the
**Settings** page (kept only in server memory for the session, never
saved to disk) or via the `OPENROUTER_API_KEY` environment variable.

## AI patch assistant

Don't know what to change? Describe your idea and let a free OpenRouter
model propose the patch:

```powershell
# One-time setup: free key from https://openrouter.ai/keys
$env:OPENROUTER_API_KEY = "sk-or-..."

# Preview only: AI proposes, RustLens validates, nothing is written
rustlens patch app.exe --ai "change the server address to new.example.com"

# Write the patched copy
rustlens patch app.exe --ai "rename the app title to MyApp" --apply

# Choose a specific free model, or keep strings private
rustlens patch app.exe --ai "your idea" --model google/gemma-4-31b-it:free
rustlens patch app.exe --ai "your idea" --ai-no-strings
```

How it works: RustLens sends an **analysis summary** (format, sections,
libraries, imports/exports, crates, and up to 120 informative strings
with offsets) plus your idea to OpenRouter — never the file itself.
The model replies with one proposed patch, an explanation, confidence,
risks, and alternatives. RustLens then checks the proposal against the
real file: the text must exist, the length must fit, expected bytes
must match. Invalid proposals are rejected with the reason. The API
call uses the system `curl` (included with Windows 10+), so RustLens
still has zero crate dependencies. Free models have rate limits and
can be wrong — that is why validation and preview come first.

## Example output

RustLens analyzing itself (trimmed; full version in `sample-report.txt`):

```text
RustLens RE report
==================

File:         ./target/release/rustlens
Size:         1.2 MiB (1257192 bytes)
SHA-256:      4162006a52ffc3f319658d28f7f30366c70d229e789306c81aeedc02df6c24c5
Entropy:      6.565 bits/byte (medium - typical of compiled code and mixed data)
Format:       ELF 64-bit shared object / PIE executable
Architecture: x86_64
  entry point: 0x2f8c0
  section headers: 33

Sections
--------
name                         offset         size  entropy  flags
.text                       0x2e8c0       873622    6.364  AX PROGBITS
.rodata                      0xa570        89746    6.469  A PROGBITS
...

Libraries, imports, and exports
-------------------------------
Linked libraries (3): libgcc_s.so.1, libm.so.6, libc.so.6
Imports: 130
  (library not recorded per symbol) (66):
    _Unwind_Backtrace
    __libc_start_main
    abort
    calloc
    ...
Exports: 0

Rust indicators
---------------
Score: 18 (likely a Rust binary)
  - Rust core library source path: library/core/src/num/flt2dec/strategy/grisu.rs
  - Demangled Rust symbols: std::sys_common::backtrace::__rust_begin_short_backtrace, std::rt::lang_start, ...

Rust crates detected (3)
-----------------------
  core [rust-stdlib] (26 evidence)
  std [rust-stdlib] (35 evidence)
  alloc [rust-stdlib] (9 evidence)
  rustlens_re [symbol] (46 evidence)
  gimli [symbol] (28 evidence)
  ...
```

## How it works

```text
src/
  main.rs     CLI argument parsing and file handling
  lib.rs      Analysis pipeline, entropy, Rust indicators
  formats.rs  ELF / PE / Mach-O headers, sections, imports, exports
  crates.rs   Rust crate name/version extraction from paths and symbols
  diff.rs     Two-file comparison (sections, symbols, crates, strings)
  patch.rs    Safe same-size string/byte patching
  ai.rs       OpenRouter AI patch assistant (proposal + validation)
  ui.rs       Local web UI server (127.0.0.1 + session token)
  ui.html     Web UI page (embedded in the binary)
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
- ELF does not record which library provides each imported symbol, so ELF
  imports are listed together with the `DT_NEEDED` libraries separately.
  Mach-O fat (multi-architecture) binaries are identified but their slices
  are not parsed yet.
- String categories and the Rust score are explainable hints, not proof.
  Crate versions are exact only when a Cargo registry/cache path recorded
  them; symbol-only crates have no version, and a stripped binary may
  reveal few or no crates.
  A stripped, packed, or obfuscated binary may show very little.
- Entropy suggests packing/compression; it does not prove it.
- Reports can contain secrets that were inside the analyzed file.
  Review a report before sharing it.

## Roadmap

- [x] Import/export tables and symbol listing for PE, ELF, and Mach-O
- [x] Crate-name extraction from Cargo registry paths and symbols
- [x] Safe patch mode (string replacement and byte patches with backup)
- [x] AI patch assistant via OpenRouter free models (`patch --ai "idea"`)
- [x] Local web UI (`rustlens ui`)
- [ ] YARA-style string rules (`--rules rules.txt`)
- [x] Diff mode: compare two versions of an app (`rustlens diff old new`)
- [ ] x86/x86_64 disassembly of the entry point region
- [ ] HTML report

## Responsible use

Use RustLens on software you own, software you are authorized to analyze,
CTF challenges, and security research within the rules that apply to you.
Patch mode is for your own files and authorized testing. Do not use it to
bypass licensing, DRM, or access controls. Patching can break code
signatures and checksums, so test the patched copy and keep the backup.

## Tests

```bash
cargo test
```

43 tests cover SHA-256 known answers, entropy bounds, string extraction and
classification, symbol demangling, ELF/PE/Mach-O parsing including synthetic
import/export tables, crate extraction, diff mode, patch mode, AI
proposal parsing/validation,
truncated-file safety,
and the CLI
end to end.

## License

MIT — see [LICENSE](LICENSE).
