# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-18

### Added
- Pure-Rust, zero-dependency CLI (`rewincrypt`) 100% binary-compatible with legacy `WinCrypt.exe` (v0.1.0.0) `.dat` vaults.
- Default SCrypt key derivation (`UTF-16LE`, `N = 262144`, `r = 8`, `p = 1`, `dkLen = 32`) and legacy `-altkeyexpansion` (`--legacy-key`) support.
- `Twofish_NET`-compatible 128/192/256-bit Twofish-CBC cipher (reproducing the non-swapping final-round quirk and zero-padding behavior).
- Streaming 1 MiB chunked encryption, decryption, listing (`list`), and integrity verification (`verify`) with zero temporary staging files.
- Selective file extraction (`--file`), separate IV file support (`--iv-file`, `--iv-hex`), and Windows-safe filename sanitization.
- Flexible password input (`-p/--password`, `--password-env`, `--password-stdin`, or interactive prompt).
