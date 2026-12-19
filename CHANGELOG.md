# Changelog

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
