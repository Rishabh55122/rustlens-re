# Changelog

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
