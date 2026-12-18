//! Streaming WinCrypt vault reader, writer, validator, and filename sanitizer.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::twofish::{CbcDecryptor, CbcEncryptor, TwofishNet};

const BUF_SIZE: usize = 1024 * 1024; // 1 MiB (must be a multiple of 16)
const MAX_HEADER_FILENAME_BYTES: usize = 1024;

#[derive(Debug, Clone)]
pub struct VaultEntry {
    pub raw_name: Vec<u8>,
    pub display_name: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct ExtractedFile {
    pub vault_name: String,
    pub output_path: PathBuf,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct EncryptSummary {
    pub output_path: PathBuf,
    pub iv_file: Option<PathBuf>,
    pub iv: [u8; 16],
    pub file_count: usize,
    pub total_input_bytes: u64,
    pub total_output_bytes: u64,
}

#[cfg(windows)]
pub fn generate_random_iv() -> Result<[u8; 16], String> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    let mut iv = [0u8; 16];
    let status = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            iv.as_mut_ptr(),
            iv.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(format!("BCryptGenRandom failed with NTSTATUS 0x{status:08x}"));
    }
    Ok(iv)
}

#[cfg(not(windows))]
pub fn generate_random_iv() -> Result<[u8; 16], String> {
    let mut f = File::open("/dev/urandom")
        .map_err(|e| format!("Failed to open /dev/urandom for IV generation: {e}"))?;
    let mut iv = [0u8; 16];
    f.read_exact(&mut iv)
        .map_err(|e| format!("Failed to read IV from /dev/urandom: {e}"))?;
    Ok(iv)
}

/// Generates a random 16-character alphanumeric `.dat` filename matching WinCrypt's convention.
pub fn generate_random_vault_name() -> Result<String, String> {
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let rnd = generate_random_iv()?;
    let mut name = String::with_capacity(20);
    for b in rnd {
        name.push(CHARSET[(b as usize) % CHARSET.len()] as char);
    }
    name.push_str(".dat");
    Ok(name)
}

/// Sanitizes a raw filename from a vault into a safe Windows/cross-platform basename.
pub fn sanitize_filename(raw: &[u8]) -> String {
    let lossy = String::from_utf8_lossy(raw);
    let base = lossy
        .rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())
        .unwrap_or("unnamed");

    let mut cleaned: String = base
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if (c as u32) < 0x20 => '_',
            c => c,
        })
        .collect();

    while cleaned.ends_with('.') || cleaned.ends_with(' ') {
        cleaned.pop();
    }

    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return "_unnamed".to_string();
    }

    let stem = cleaned.split('.').next().unwrap_or("");
    let upper = stem.to_ascii_uppercase();
    let is_reserved = matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_reserved {
        format!("_{cleaned}")
    } else {
        cleaned
    }
}

fn deduplicate_name(candidate: &str, used: &mut HashSet<String>) -> String {
    let lower = candidate.to_ascii_lowercase();
    if used.insert(lower) {
        return candidate.to_string();
    }

    let path = Path::new(candidate);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(candidate);
    let ext = path.extension().and_then(|e| e.to_str());

    let mut idx = 1usize;
    loop {
        let alt = match ext {
            Some(e) => format!("{stem} ({idx}).{e}"),
            None => format!("{stem} ({idx})"),
        };
        if used.insert(alt.to_ascii_lowercase()) {
            return alt;
        }
        idx += 1;
    }
}

/// Streaming vault decryptor positioned at the start of the decrypted stream.
struct VaultReader {
    file: File,
    dec: CbcDecryptor,
    ciphertext_len: u64,
    bytes_read_from_ct: u64,
    buf: Vec<u8>,
    buf_pos: usize,
    buf_len: usize,
}

impl VaultReader {
    fn open(vault_path: &Path, key: &[u8], iv_file: Option<&Path>) -> Result<Self, String> {
        let cipher = TwofishNet::new(key)?;
        let mut vault_file = File::open(vault_path)
            .map_err(|e| format!("Failed to open vault '{}': {e}", vault_path.display()))?;
        let vault_len = vault_file
            .metadata()
            .map_err(|e| format!("Failed to stat vault '{}': {e}", vault_path.display()))?
            .len();

        let (iv, ciphertext_len) = if let Some(iv_path) = iv_file {
            let mut iv_f = File::open(iv_path)
                .map_err(|e| format!("Failed to open IV file '{}': {e}", iv_path.display()))?;
            let mut iv = [0u8; 16];
            iv_f.read_exact(&mut iv)
                .map_err(|e| format!("Failed to read 16-byte IV from '{}': {e}", iv_path.display()))?;
            (iv, vault_len)
        } else {
            if vault_len < 32 {
                return Err(format!(
                    "Vault '{}' is too small ({vault_len} bytes; expected at least 32 bytes)",
                    vault_path.display()
                ));
            }
            let mut iv = [0u8; 16];
            vault_file
                .read_exact(&mut iv)
                .map_err(|e| format!("Failed to read embedded IV from '{}': {e}", vault_path.display()))?;
            (iv, vault_len - 16)
        };

        if ciphertext_len == 0 || ciphertext_len % 16 != 0 {
            return Err(format!(
                "Invalid ciphertext length ({ciphertext_len} bytes): must be a positive multiple of 16"
            ));
        }

        Ok(Self {
            file: vault_file,
            dec: CbcDecryptor::new(cipher, iv),
            ciphertext_len,
            bytes_read_from_ct: 0,
            buf: vec![0u8; BUF_SIZE],
            buf_pos: 0,
            buf_len: 0,
        })
    }

    fn refill(&mut self) -> Result<bool, String> {
        let remaining = self.ciphertext_len - self.bytes_read_from_ct;
        if remaining == 0 {
            self.buf_pos = 0;
            self.buf_len = 0;
            return Ok(false);
        }
        let to_read = (remaining.min(BUF_SIZE as u64)) as usize;
        // `ciphertext_len` and `BUF_SIZE` are multiples of 16, so `to_read` is always a multiple of 16.
        let mut filled = 0usize;
        while filled < to_read {
            let n = self
                .file
                .read(&mut self.buf[filled..to_read])
                .map_err(|e| format!("I/O error reading vault: {e}"))?;
            if n == 0 {
                return Err("Unexpected EOF while reading vault ciphertext".to_string());
            }
            filled += n;
        }
        self.dec.process_blocks(&mut self.buf[..to_read]);
        self.bytes_read_from_ct += to_read as u64;
        self.buf_pos = 0;
        self.buf_len = to_read;
        Ok(true)
    }

    fn read_byte(&mut self) -> Result<Option<u8>, String> {
        if self.buf_pos >= self.buf_len && !self.refill()? {
            return Ok(None);
        }
        let b = self.buf[self.buf_pos];
        self.buf_pos += 1;
        Ok(Some(b))
    }

    fn read_exact_bytes(&mut self, mut dst: &mut [u8]) -> Result<(), String> {
        while !dst.is_empty() {
            if self.buf_pos >= self.buf_len && !self.refill()? {
                return Err("Invalid password or corrupted vault (unexpected EOF)".to_string());
            }
            let avail = self.buf_len - self.buf_pos;
            let take = avail.min(dst.len());
            dst[..take].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + take]);
            self.buf_pos += take;
            dst = &mut dst[take..];
        }
        Ok(())
    }

    fn stream_n_bytes<W: Write>(&mut self, mut count: u64, mut writer: Option<&mut W>) -> Result<(), String> {
        while count > 0 {
            if self.buf_pos >= self.buf_len && !self.refill()? {
                return Err("Corrupted vault: unexpected EOF inside file payload".to_string());
            }
            let avail = (self.buf_len - self.buf_pos) as u64;
            let take = avail.min(count) as usize;
            if let Some(w) = writer.as_deref_mut() {
                w.write_all(&self.buf[self.buf_pos..self.buf_pos + take])
                    .map_err(|e| format!("Failed writing output file: {e}"))?;
            }
            self.buf_pos += take;
            count -= take as u64;
        }
        Ok(())
    }

    fn parse_file_table(&mut self) -> Result<(Vec<VaultEntry>, u64), String> {
        let mut entries = Vec::new();
        let mut header_bytes = 0u64;

        loop {
            let mut raw_name = Vec::new();
            let delim = loop {
                let b = self.read_byte()?.ok_or_else(|| {
                    "Invalid password or corrupted vault (unexpected EOF in file table)".to_string()
                })?;
                if b == 0x03 || b == 0x1C {
                    break b;
                }
                raw_name.push(b);
                if raw_name.len() > MAX_HEADER_FILENAME_BYTES {
                    return Err(
                        "Invalid password or corrupted vault (file table header invalid)".to_string(),
                    );
                }
            };

            if delim == 0x1C {
                if !raw_name.is_empty() {
                    return Err(
                        "Invalid password or corrupted vault (unexpected FS byte in filename)".to_string(),
                    );
                }
                header_bytes = header_bytes
                    .checked_add(1)
                    .ok_or_else(|| "Vault header overflow".to_string())?;
                break;
            }

            if raw_name.is_empty() {
                return Err("Invalid password or corrupted vault (empty filename entry)".to_string());
            }

            let mut size_buf = [0u8; 8];
            self.read_exact_bytes(&mut size_buf[..7])?;
            let size = u64::from_le_bytes(size_buf);

            header_bytes = header_bytes
                .checked_add(raw_name.len() as u64 + 1 + 7)
                .ok_or_else(|| "Vault header overflow".to_string())?;

            let display_name = sanitize_filename(&raw_name);
            entries.push(VaultEntry {
                raw_name,
                display_name,
                size,
            });
        }

        if entries.is_empty() {
            return Err("Invalid password or corrupted vault (no files in table)".to_string());
        }

        let mut total_payload = 0u64;
        for entry in &entries {
            total_payload = total_payload
                .checked_add(entry.size)
                .ok_or_else(|| "Invalid password or corrupted vault (size overflow)".to_string())?;
        }

        let total_plain = header_bytes
            .checked_add(total_payload)
            .ok_or_else(|| "Invalid password or corrupted vault (size overflow)".to_string())?;

        if total_plain > self.ciphertext_len || (self.ciphertext_len - total_plain) >= 16 {
            return Err(
                "Invalid password or corrupted vault (file table validation failed)".to_string(),
            );
        }

        Ok((entries, header_bytes))
    }

    fn verify_trailing_zero_padding(&mut self) -> Result<(), String> {
        let mut idx = 0usize;
        while let Some(b) = self.read_byte()? {
            if b != 0 {
                return Err(format!(
                    "Vault padding check failed at trailing byte {idx}: expected 0x00, got 0x{b:02x}"
                ));
            }
            idx += 1;
        }
        if idx >= 16 {
            return Err(format!(
                "Vault padding check failed: unexpected {idx} trailing bytes"
            ));
        }
        Ok(())
    }
}

/// Lists files stored inside a WinCrypt vault without extracting payloads.
pub fn list_vault(
    vault_path: &Path,
    key: &[u8],
    iv_file: Option<&Path>,
) -> Result<Vec<VaultEntry>, String> {
    let mut reader = VaultReader::open(vault_path, key, iv_file)?;
    let (entries, _) = reader.parse_file_table()?;
    Ok(entries)
}

/// Verifies a vault's key, file table, payload bounds, and trailing zero-padding across the entire file.
pub fn verify_vault(
    vault_path: &Path,
    key: &[u8],
    iv_file: Option<&Path>,
) -> Result<Vec<VaultEntry>, String> {
    let mut reader = VaultReader::open(vault_path, key, iv_file)?;
    let (entries, _) = reader.parse_file_table()?;
    for entry in &entries {
        reader.stream_n_bytes::<File>(entry.size, None)?;
    }
    reader.verify_trailing_zero_padding()?;
    Ok(entries)
}

/// Decrypts all or selected files from a WinCrypt vault into `output_dir`.
pub fn decrypt_vault(
    vault_path: &Path,
    key: &[u8],
    iv_file: Option<&Path>,
    output_dir: &Path,
    filter_files: Option<&[String]>,
    overwrite: bool,
) -> Result<Vec<ExtractedFile>, String> {
    let mut reader = VaultReader::open(vault_path, key, iv_file)?;
    let (entries, _) = reader.parse_file_table()?;

    let mut selected_flags = vec![true; entries.len()];
    if let Some(filters) = filter_files {
        if !filters.is_empty() {
            selected_flags.fill(false);
            for wanted in filters {
                let mut matched_any = false;
                for (i, entry) in entries.iter().enumerate() {
                    let raw_str = String::from_utf8_lossy(&entry.raw_name);
                    if entry.display_name == *wanted || raw_str == *wanted {
                        selected_flags[i] = true;
                        matched_any = true;
                    }
                }
                if !matched_any {
                    return Err(format!("Requested file '{wanted}' not found in vault"));
                }
            }
        }
    }

    let mut used_names = HashSet::new();
    let mut target_paths: Vec<Option<PathBuf>> = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        if selected_flags[i] {
            let unique_name = deduplicate_name(&entry.display_name, &mut used_names);
            let out_path = output_dir.join(unique_name);
            if !overwrite && out_path.exists() {
                return Err(format!(
                    "Output file '{}' already exists (use --overwrite to replace)",
                    out_path.display()
                ));
            }
            target_paths.push(Some(out_path));
        } else {
            target_paths.push(None);
        }
    }

    fs::create_dir_all(output_dir).map_err(|e| {
        format!(
            "Failed to create output directory '{}': {e}",
            output_dir.display()
        )
    })?;

    let last_selected_idx = selected_flags.iter().rposition(|&s| s);
    let mut extracted = Vec::new();

    for (i, entry) in entries.iter().enumerate() {
        if let Some(out_path) = &target_paths[i] {
            let mut out_file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(out_path)
                .map_err(|e| format!("Failed to create '{}': {e}", out_path.display()))?;
            reader.stream_n_bytes(entry.size, Some(&mut out_file))?;
            out_file
                .flush()
                .map_err(|e| format!("Failed to flush '{}': {e}", out_path.display()))?;
            extracted.push(ExtractedFile {
                vault_name: entry.display_name.clone(),
                output_path: out_path.clone(),
                size: entry.size,
            });
            if Some(i) == last_selected_idx && filter_files.is_some_and(|f| !f.is_empty()) {
                return Ok(extracted);
            }
        } else {
            reader.stream_n_bytes::<File>(entry.size, None)?;
        }
    }

    reader.verify_trailing_zero_padding()?;
    Ok(extracted)
}

fn encode_vault_filename(path: &Path, ascii_filenames: bool) -> Result<Vec<u8>, String> {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("Invalid input filename '{}'", path.display()))?;

    let bytes: Vec<u8> = if ascii_filenames {
        fname
            .encode_utf16()
            .map(|u| if u <= 0x7F { u as u8 } else { b'?' })
            .collect()
    } else {
        fname.as_bytes().to_vec()
    };

    if bytes.is_empty() {
        return Err(format!("Empty filename for '{}'", path.display()));
    }
    if bytes.len() > 255 {
        return Err(format!(
            "Filename '{fname}' is too long ({} bytes, max 255)",
            bytes.len()
        ));
    }
    if bytes.contains(&0x03) || bytes.contains(&0x1C) {
        return Err(format!(
            "Filename '{fname}' contains reserved control characters (0x03 or 0x1C)"
        ));
    }
    Ok(bytes)
}

struct EncryptionWriter {
    out_file: File,
    enc: CbcEncryptor,
    staging: Vec<u8>,
    bytes_written: u64,
}

impl EncryptionWriter {
    fn new(out_file: File, enc: CbcEncryptor) -> Self {
        Self {
            out_file,
            enc,
            staging: Vec::with_capacity(BUF_SIZE + 16),
            bytes_written: 0,
        }
    }

    fn push(&mut self, data: &[u8]) -> Result<(), String> {
        self.staging.extend_from_slice(data);
        if self.staging.len() >= BUF_SIZE {
            self.flush_full_blocks()?;
        }
        Ok(())
    }

    fn flush_full_blocks(&mut self) -> Result<(), String> {
        let full_len = (self.staging.len() / 16) * 16;
        if full_len == 0 {
            return Ok(());
        }
        self.enc.process_blocks(&mut self.staging[..full_len]);
        self.out_file
            .write_all(&self.staging[..full_len])
            .map_err(|e| format!("Failed writing encrypted vault: {e}"))?;
        self.bytes_written += full_len as u64;
        self.staging.drain(..full_len);
        Ok(())
    }

    fn finish(mut self) -> Result<u64, String> {
        self.flush_full_blocks()?;
        if !self.staging.is_empty() {
            // Twofish_NET.TwofishEncryption.TransformFinalBlock zero-pads only when remainder > 0.
            while self.staging.len() < 16 {
                self.staging.push(0);
            }
            self.enc.process_blocks(&mut self.staging[..16]);
            self.out_file
                .write_all(&self.staging[..16])
                .map_err(|e| format!("Failed writing final block: {e}"))?;
            self.bytes_written += 16;
        }
        self.out_file
            .flush()
            .map_err(|e| format!("Failed flushing encrypted vault: {e}"))?;
        Ok(self.bytes_written)
    }
}

/// Encrypts one or more files into a WinCrypt-compatible `.dat` vault.
pub fn encrypt_vault(
    input_files: &[PathBuf],
    output_path: &Path,
    key: &[u8],
    iv_file: Option<&Path>,
    custom_iv: Option<[u8; 16]>,
    ascii_filenames: bool,
    overwrite: bool,
) -> Result<EncryptSummary, String> {
    if input_files.is_empty() {
        return Err("No input files specified".to_string());
    }
    if !overwrite && output_path.exists() {
        return Err(format!(
            "Output file '{}' already exists (use --overwrite to replace)",
            output_path.display()
        ));
    }
    if let Some(iv_p) = iv_file {
        if !overwrite && iv_p.exists() {
            return Err(format!(
                "IV file '{}' already exists (use --overwrite to replace)",
                iv_p.display()
            ));
        }
    }

    let cipher = TwofishNet::new(key)?;
    let mut prepared = Vec::with_capacity(input_files.len());
    let mut total_input_bytes = 0u64;
    for path in input_files {
        let meta = fs::metadata(path)
            .map_err(|e| format!("Failed to access input file '{}': {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("Input '{}' is not a regular file", path.display()));
        }
        let size = meta.len();
        if size >= (1u64 << 56) {
            return Err(format!(
                "Input '{}' is too large ({size} bytes; max 56-bit size)",
                path.display()
            ));
        }
        let name_bytes = encode_vault_filename(path, ascii_filenames)?;
        total_input_bytes = total_input_bytes
            .checked_add(size)
            .ok_or_else(|| "Total input size overflow".to_string())?;
        prepared.push((path.clone(), name_bytes, size));
    }

    let iv = match custom_iv {
        Some(v) => v,
        None => generate_random_iv()?,
    };

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Failed to create parent directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
    }

    let mut out_file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(output_path)
        .map_err(|e| format!("Failed to create output vault '{}': {e}", output_path.display()))?;

    let mut total_output_bytes = 0u64;
    if let Some(iv_p) = iv_file {
        if let Some(parent) = iv_p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "Failed to create parent directory '{}': {e}",
                        parent.display()
                    )
                })?;
            }
        }
        let mut iv_out = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(iv_p)
            .map_err(|e| format!("Failed to create IV file '{}': {e}", iv_p.display()))?;
        iv_out
            .write_all(&iv)
            .map_err(|e| format!("Failed to write IV file '{}': {e}", iv_p.display()))?;
        iv_out
            .flush()
            .map_err(|e| format!("Failed to flush IV file '{}': {e}", iv_p.display()))?;
    } else {
        out_file
            .write_all(&iv)
            .map_err(|e| format!("Failed to write embedded IV: {e}"))?;
        total_output_bytes += 16;
    }

    let mut writer = EncryptionWriter::new(out_file, CbcEncryptor::new(cipher, iv));
    for (_, name_bytes, size) in &prepared {
        writer.push(name_bytes)?;
        writer.push(&[0x03])?;
        writer.push(&size.to_le_bytes()[..7])?;
    }
    writer.push(&[0x1C])?;

    let mut io_buf = vec![0u8; BUF_SIZE];
    for (path, _, _) in &prepared {
        let mut f = File::open(path)
            .map_err(|e| format!("Failed to open input '{}': {e}", path.display()))?;
        loop {
            let n = f
                .read(&mut io_buf)
                .map_err(|e| format!("Failed reading '{}': {e}", path.display()))?;
            if n == 0 {
                break;
            }
            writer.push(&io_buf[..n])?;
        }
    }

    total_output_bytes += writer.finish()?;

    Ok(EncryptSummary {
        output_path: output_path.to_path_buf(),
        iv_file: iv_file.map(Path::to_path_buf),
        iv,
        file_count: prepared.len(),
        total_input_bytes,
        total_output_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scrypt::derive_legacy_key;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let mut p = std::env::temp_dir();
            let uniq = format!(
                "rewincrypt_test_{tag}_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            p.push(uniq);
            fs::create_dir_all(&p).unwrap();
            Self { path: p }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn sanitize_filename_handles_edge_cases() {
        assert_eq!(sanitize_filename(b"??.jpg"), "__.jpg");
        assert_eq!(sanitize_filename(b"../evil.txt"), "evil.txt");
        assert_eq!(sanitize_filename(b"a<b>c:d.txt"), "a_b_c_d.txt");
        assert_eq!(sanitize_filename(b"CON.txt"), "_CON.txt");
        assert_eq!(sanitize_filename(b"nul"), "_nul");
        assert_eq!(sanitize_filename(b"   ..  "), "_unnamed");
        assert_eq!(sanitize_filename("测试文件.png".as_bytes()), "测试文件.png");
    }

    #[test]
    fn multi_file_roundtrip_and_selective_decrypt() {
        let dir = TempDir::new("multi");
        let f1 = dir.path.join("alpha.bin");
        let f2 = dir.path.join("beta.txt");
        let f1_data: Vec<u8> = (0..5000).map(|i| (i * 13 % 251) as u8).collect();
        let f2_data = b"Hello WinCrypt compatible vault!".to_vec();
        fs::write(&f1, &f1_data).unwrap();
        fs::write(&f2, &f2_data).unwrap();

        let vault = dir.path.join("vault.dat");
        let key = derive_legacy_key("secret-pass");
        encrypt_vault(
            &[f1, f2],
            &vault,
            &key,
            None,
            Some([0x5Au8; 16]),
            false,
            false,
        )
        .unwrap();

        let listed = list_vault(&vault, &key, None).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].display_name, "alpha.bin");
        assert_eq!(listed[0].size, f1_data.len() as u64);
        assert_eq!(listed[1].display_name, "beta.txt");
        assert_eq!(listed[1].size, f2_data.len() as u64);

        verify_vault(&vault, &key, None).unwrap();

        let out_sel = dir.path.join("out_sel");
        let extracted = decrypt_vault(
            &vault,
            &key,
            None,
            &out_sel,
            Some(&["beta.txt".to_string()]),
            false,
        )
        .unwrap();
        assert_eq!(extracted.len(), 1);
        assert!(!out_sel.join("alpha.bin").exists());
        assert_eq!(fs::read(out_sel.join("beta.txt")).unwrap(), f2_data);

        let out_all = dir.path.join("out_all");
        let extracted_all = decrypt_vault(&vault, &key, None, &out_all, None, false).unwrap();
        assert_eq!(extracted_all.len(), 2);
        assert_eq!(fs::read(out_all.join("alpha.bin")).unwrap(), f1_data);
        assert_eq!(fs::read(out_all.join("beta.txt")).unwrap(), f2_data);

        let wrong_key = derive_legacy_key("wrong-pass");
        assert!(list_vault(&vault, &wrong_key, None).is_err());
    }

    #[test]
    fn separate_iv_and_alignment_padding_edges() {
        let dir = TempDir::new("align");
        // Header for "a.bin" + 0x03 + 7B size + 0x1C = 5 + 1 + 7 + 1 = 14 bytes.
        // Payload of 2 bytes => total 16 bytes (exact multiple of 16 -> 0 padding bytes!).
        // Payload of 3 bytes => total 17 bytes (15 padding bytes).
        // Payload of 1 byte  => total 15 bytes (1 padding byte).
        for payload_len in [1usize, 2, 3, 18] {
            let f = dir.path.join("a.bin");
            let data = vec![0xABu8; payload_len];
            fs::write(&f, &data).unwrap();

            let vault = dir.path.join(format!("v_{payload_len}.dat"));
            let iv_file = dir.path.join(format!("v_{payload_len}.iv"));
            let key = derive_legacy_key("12345678901234567890"); // 192-bit legacy key
            let summary = encrypt_vault(
                &[f],
                &vault,
                &key,
                Some(&iv_file),
                None,
                false,
                true,
            )
            .unwrap();

            let plain_len = 14 + payload_len as u64;
            let expected_ct = ((plain_len + 15) / 16) * 16;
            assert_eq!(summary.total_output_bytes, expected_ct);

            verify_vault(&vault, &key, Some(&iv_file)).unwrap();
            let out_dir = dir.path.join(format!("out_{payload_len}"));
            decrypt_vault(&vault, &key, Some(&iv_file), &out_dir, None, false).unwrap();
            assert_eq!(fs::read(out_dir.join("a.bin")).unwrap(), data);
        }
    }
}
