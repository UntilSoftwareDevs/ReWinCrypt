# ReWinCrypt

A fast, zero-dependency Rust CLI replacement that is **100% binary-compatible** with legacy `WinCrypt.exe` (v0.1.0.0) `.dat` encrypted vaults.

- **Zero external crate dependencies** — builds cleanly offline with only the Rust standard library.
- **High-throughput streaming I/O** — 1 MiB chunked cipher & disk streaming with zero temporary staging files.
- **Single-pass key derivation** — computes SCrypt once per operation instead of twice.
- **Full CLI automation** — supports `list`, `verify`, `decrypt`, `encrypt`, selective extraction, separate IV files, and safe filename sanitization.
- **Cross-platform** — runs on Windows, Linux, and macOS.

---

## 中文简要使用说明

### 获取与安装
- **直接下载（Windows x64）**：前往 [GitHub Releases](https://github.com/UntilSoftwareDevs/ReWinCrypt/releases) 下载 `rewincrypt-v0.1.0-x86_64-pc-windows-msvc.exe`（可重命名为 `rewincrypt.exe` 并放入 `PATH` 目录）。
- **源码编译**（需要 Rust 2021 工具链，无任何第三方 Crate 依赖）：
  ```bash
  cargo build --release
  ```

### 常用命令

```powershell
# 1. 查看加密包内的文件列表与大小（不解密载荷）
rewincrypt list vault.dat -p 123456

# 2. 校验密码、文件表及末尾零填充完整性
rewincrypt verify vault.dat -p 123456

# 3. 解密全部文件到指定目录（默认解压到当前目录 .）
rewincrypt decrypt vault.dat -p 123456 -o ./out

# 4. 仅提取加密包中的指定文件（可重复传入 --file）
rewincrypt decrypt vault.dat -p 123456 --file photo.jpg -o ./out

# 5. 加密单个或多个文件生成兼容原版 WinCrypt 的 .dat 加密包
rewincrypt encrypt photo.jpg notes.txt -p 123456 -o archive.dat
```

### 密码与高级选项
- **安全传参（避免密码留在命令行历史中）**：
  - `--password-env MY_PASS`：从环境变量读取密码。
  - `--password-stdin`：从标准输入第一行读取密码。
  - 省略 `-p` 时会在终端交互提示输入密码。
- **分离式 IV 文件**：使用 `--iv-file vault.iv` 读取或生成独立的 16 字节 IV 文件。
- **旧版密钥派生模式**：使用 `--legacy-key` 兼容原版 `-altkeyexpansion`（16/24/32 字节 ASCII 密钥）。
- **覆盖输出与静默模式**：`-f / --overwrite` 允许覆盖已有文件，`-q / --quiet` 仅在出错时输出。

---

## CLI Usage Reference

```text
rewincrypt <COMMAND> [OPTIONS] <PATH...>

COMMANDS:
    list, ls <vault>              List files and sizes inside a vault
    decrypt, dec, d <vault>       Decrypt files from a vault
    encrypt, enc, e <file>...     Encrypt one or more files into a vault
    verify <vault>                Verify password, file table, and trailing zero-padding

OPTIONS:
    -p, --password <PASS>         Vault password
        --password-env <VAR>      Read password from environment variable
        --password-stdin          Read password from standard input (first line)
    -o, --output <PATH>           Output directory for decrypt (default: '.')
                                  Output .dat file for encrypt (default: random 16-char .dat)
        --iv-file <PATH>          Separate 16-byte IV file
        --iv-hex <32-HEX>         Custom 16-byte IV (32 hex chars) for encrypt
        --legacy-key              Use WinCrypt -altkeyexpansion (16/24/32-byte ASCII key)
        --file <NAME>             Extract only matching filename(s) on decrypt (repeatable)
        --ascii-filenames         Encode filenames as ASCII ('?' for non-ASCII) like WinCrypt
    -f, --overwrite               Overwrite existing output file(s)
    -q, --quiet                   Suppress timing and status output
    -h, --help                    Print help
    -V, --version                 Print version
```

---

## Cryptographic Specification

1. **Key Derivation (`Crypt.cryptography::getValidKey`)**:
   - **Default (`SCrypt`)**:
     - Password encoding: **UTF-16LE** (`.NET Encoding.Unicode.GetBytes(password)`).
     - Fixed 64-byte salt:
       ```text
       34C6E3283FDABC13D2B53296914685DB963F9C699DCA40586D8794000FAD789C
       98CCEA4E56EE6CCCFA99116D81C967C9B774BC239D25EACED0680CB3F8723F47
       ```
     - Parameters: `N = 262144` (`0x40000`), `r = 8`, `p = 1`, `dkLen = 32` (256-bit key).
   - **Legacy (`--legacy-key`, matching `-altkeyexpansion`)**:
     - Legal key sizes: 16 bytes (`<= 16` chars), 24 bytes (`17..=24` chars), or 32 bytes (`>= 25` chars).
     - ASCII encoding (`?` for non-ASCII UTF-16 units), truncated or right-padded with ASCII spaces (`0x20`).

2. **Cipher (`Twofish_NET.Twofish` + `Twofish_NET.TwofishBase`)**:
   - **Twofish** (128/192/256-bit key, 128-bit block) in **CBC mode**, little-endian 32-bit words.
   - **Implementation Quirk**: `Twofish_NET.TwofishBase` omits the final `(x0, x1) <-> (x2, x3)` swap before output whitening in `blockEncrypt` (and omits the initial swap in `blockDecrypt`). Standard Twofish libraries follow the published specification with the swap and therefore cannot decrypt legacy WinCrypt vaults.
   - **Zero-padding (`TwofishEncryption::TransformFinalBlock`)**:
     - If plaintext length is a multiple of 16 bytes, `0` padding bytes are appended.
     - Otherwise, `16 - (len % 16)` zero bytes (`0x00`) are appended.

3. **Vault Container Format**:
   - **IV placement**: embedded as the first 16 bytes of the `.dat` vault by default, or stored separately via `--iv-file`.
   - **Decrypted plaintext stream**:
     1. File table entries: `<filename_bytes> 0x03 <7-byte little-endian file length>`
     2. End-of-table marker: `0x1C`
     3. Raw file payloads concatenated in file-table order
     4. `0..15` trailing `0x00` bytes to 16-byte alignment

---

## Why Legacy `WinCrypt.exe` Is Slow and Buggy

- **3-byte I/O buffer (`new byte[3]`)**: `encrypt` and `decrypt` read and write 3 bytes per loop iteration, while `decrypt` also scans `filesToDecrypt.IndexOf(...)` every 3 bytes.
- **Duplicate SCrypt computation**: Opening a vault computes `SCrypt` (`N = 262144`) in `decryptFileTable`, discards the key, and computes `SCrypt` again in `decrypt`.
- **`ArgumentNullException` (`"Value cannot be null. Parameter name: path"` / `"参数为null，参数名path"`)**: `openButton_Click` resets `currentVaultFile = null`, enables the Decrypt button before parsing succeeds, and only assigns `currentVaultFile` at the end. Any failure (such as wrong password or icon temp-file creation in `Path.GetTempPath()` failing on `?` characters produced by ASCII-encoding non-ASCII filenames) leaves `currentVaultFile` as `null`, crashing when Decrypt is clicked. Additionally, staging via `%TEMP%` with `File.Move` breaks across volumes or on invalid filename characters.
- **4 GiB+ size decoding bug**: Shifting `byte` values by `32/40/48` bits in C# without casting to `long` shifts a 32-bit `int` (masking shift counts with `& 31`), corrupting sizes >= 4 GiB.
- **Broken cancel button on decryption**: `decryptButton_Click` calls `encryptWorker.CancelAsync()` instead of `decryptWorker.CancelAsync()`.

---

## Building from Source

```bash
git clone https://github.com/UntilSoftwareDevs/ReWinCrypt.git
cd ReWinCrypt
cargo test --release
cargo build --release
```

The compiled binary will be at `target/release/rewincrypt.exe` (Windows) or `target/release/rewincrypt` (Linux/macOS).

## License

Licensed under the [MIT License](LICENSE).
