# Changelog

## 0.7.4 - 2026-12-19

- Fix AI assistant on Windows: curl config values are now escaped and
  the temporary body path uses forward slashes, so paths like
  `C:\Users\...\Temp\...` no longer break curl's config parser
  ("config file option 'data-binary' error"). Regression test added;
  44 tests total.

## 0.7.3 - 2026-12-19

- Add API key in the UI: Settings page now has an OpenRouter API key
  field with Save/Clear and live status (UI key, environment key, or
  none). The key is kept only in the local server's memory for the
  session — never written to disk, never returned to the browser —
  and takes precedence over `OPENROUTER_API_KEY` for AI requests.

## 0.7.2 - 2026-12-19

- Applied the dashboard design consistently to every UI page
  (Analyze, Compare, Patch, AI Assistant, History, Settings, About):
  icon card titles, cream primary buttons, matching inputs/selects
  with focus states, warm message/chip colours, and icon drop zones.

## 0.7.1 - 2026-12-19

- Web UI redesign to a warm black-and-cream dashboard: left sidebar
  (Analyze, Compare Files, Patch, AI Assistant, History, Settings,
  About), page headings with subtitles, pill tab bar, icon cards, and
  a local-only badge. History lists files opened this session,
  Settings sets the default AI model, About links the repository.
  All analysis/patch/AI behaviour unchanged.

## 0.7.0 - 2026-12-19

- Local web UI: `rustlens ui [--port <n>] [--no-open]` serves a
  drag-and-drop page on 127.0.0.1 with a random session token.
  Tabs: Analyze (cards, sections, libraries, imports/exports, crates,
  searchable strings; click a string to patch it), Compare two files
  (similarity + added/removed), Patch (preview + download patched
  copy), and AI assistant (idea, explanation, validation, apply).
- Files stay in memory on the local machine, are never executed or
  uploaded; originals are never modified. Still zero crate
  dependencies (std-only HTTP server, embedded HTML page).
- 43 tests, including UI JSON/query handling; all UI endpoints
  verified live against a running server.

## 0.6.0 - 2026-12-19

- AI patch assistant: `rustlens patch <file> --ai "<your idea>"` asks an
  OpenRouter model (default `openrouter/free`, `--model` to choose) to
  propose the exact patch from a plain-language idea, with explanation,
  confidence, risks, and alternatives.
- RustLens validates every AI proposal against the real file (text must
  exist, length must fit, expected bytes must match) and previews it as
  a dry run. Nothing is written without `--apply`.
- Privacy: only an analysis summary is sent, never the file;
  `--ai-no-strings` excludes extracted strings. The API key comes from
  `OPENROUTER_API_KEY` and is never stored. The HTTPS call uses system
  curl, keeping zero crate dependencies.
- 40 tests, including AI proposal parsing and a canned-response CLI test.

## 0.5.0 - 2026-12-19

- Patch mode: `rustlens patch <file>` makes small, verified changes.
  - Replace text strings in ASCII and/or UTF-16LE (`--replace`/`--with`),
    with `--all`, `--occurrence`, `--encoding`, and `--pad spaces|zero`
    for shorter replacements. Ambiguous matches are refused with offsets.
  - Write raw bytes at an offset (`--offset`/`--bytes`) with optional
    `--expect` verification of the current bytes.
  - Writes a patched copy by default (`<name>.patched.<ext>` or
    `--output`), `--dry-run` previews without writing, and `--in-place`
    creates a `.bak` backup first. Existing outputs/backups are not
    overwritten without `--force`.
  - File size never changes; the written file is re-read and verified,
    with before/after SHA-256 and format reported (text or JSON).
- 35 tests, including patch unit and CLI tests.

## 0.4.0 - 2026-12-19

- Diff mode: `rustlens diff <old> <new>` compares size, SHA-256, entropy,
  format/architecture, Rust score, section additions/removals/changes,
  libraries, imports, exports (including changed addresses/forwarders),
  Rust crate additions/removals/version changes, and added/removed strings.
- Heuristic similarity score (weighted Jaccard overlap of strings,
  imports, exports, sections, and crates).
- Text and JSON diff reports; `--max-strings`, `--max-symbols`, and
  `--max-crates` cap the change lists.
- Diff exit codes: 0 identical, 1 differences found, 2 errors.
- 29 tests, including diff unit and CLI exit-code tests.

## 0.3.0 - 2026-12-19

- Rust crate-name extraction with versions and evidence sources:
  Cargo registry/cache paths (exact versions), Cargo git checkouts,
  workspace `crates/<name>/src` paths, standard-library paths, and
  demangled legacy symbols from strings and import/export tables.
- Registry and symbol spellings are merged (`serde-json`/`serde_json`);
  multiple versions of one crate are listed together.
- Text and JSON reports gain a crates section; new `--max-crates`
  option (default 50).
- 25 tests, including crate extraction and false-positive guards.

## 0.2.0 - 2026-12-19

- Import/export parsing for all three executable formats:
  - PE: import table, delay-load imports, ordinal imports, export table
    with ordinals and forwarded exports.
  - ELF: dynamic symbol imports/exports and `DT_NEEDED` libraries, via
    section headers or the dynamic table when sections are stripped.
  - Mach-O: linked dylibs, symbol-table imports/exports with library
    ordinals, and the dyld export trie.
- Reports group imports by library and show linked libraries, import and
  export counts, ordinals, addresses, and forwarders in text and JSON.
- New `--max-symbols` option (default 100).
- 20 tests, including synthetic ELF/PE/Mach-O import/export tables.

## 0.1.0 - 2026-12-19

First release.

- ELF, Windows PE, and Mach-O header/section parsing with per-section entropy.
- Magic-byte detection for APK, JAR, ZIP, WebAssembly, PDF, images, and gzip.
- ASCII and UTF-16LE string extraction with category hints for URLs, API
  endpoints, emails, IPv4 addresses, paths, messages, and sensitive keywords.
- Rust-binary indicators: panic messages, Cargo/core/std source paths, and
  legacy symbol demangling.
- SHA-256, whole-file entropy, hex preview, text and JSON reports.
- Zero external dependencies; builds offline with a stable Rust toolchain.
