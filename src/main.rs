mod scrypt;
mod twofish;
mod vault;

use std::env;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process;
use std::time::Instant;

use scrypt::{derive_legacy_key, derive_wincrypt_key};
use vault::{
    decrypt_vault, encrypt_vault, generate_random_vault_name, list_vault, verify_vault,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, PartialEq, Eq)]
enum Command {
    List,
    Decrypt,
    Encrypt,
    Verify,
}

struct CliArgs {
    command: Command,
    positionals: Vec<PathBuf>,
    password: Option<String>,
    password_env: Option<String>,
    password_stdin: bool,
    output: Option<PathBuf>,
    iv_file: Option<PathBuf>,
    iv_hex: Option<String>,
    legacy_key: bool,
    filter_files: Vec<String>,
    ascii_filenames: bool,
    overwrite: bool,
    quiet: bool,
}

fn print_help() {
    println!(
        "\
rewincrypt {VERSION} — Fast CLI compatible with WinCrypt.exe (SCrypt + Twofish-NET CBC)

USAGE:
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
    -V, --version                 Print version"
    );
}

fn parse_args() -> Result<CliArgs, String> {
    let raw: Vec<String> = env::args().skip(1).collect();
    if raw.is_empty() {
        print_help();
        process::exit(0);
    }

    let mut iter = raw.into_iter();
    let first = iter.next().unwrap();
    if first == "-h" || first == "--help" {
        print_help();
        process::exit(0);
    }
    if first == "-V" || first == "--version" {
        println!("rewincrypt {VERSION}");
        process::exit(0);
    }

    let command = match first.as_str() {
        "list" | "ls" => Command::List,
        "decrypt" | "dec" | "d" => Command::Decrypt,
        "encrypt" | "enc" | "e" => Command::Encrypt,
        "verify" => Command::Verify,
        other => return Err(format!("Unknown command '{other}'. Run with --help for usage.")),
    };

    let mut args = CliArgs {
        command,
        positionals: Vec::new(),
        password: None,
        password_env: None,
        password_stdin: false,
        output: None,
        iv_file: None,
        iv_hex: None,
        legacy_key: false,
        filter_files: Vec::new(),
        ascii_filenames: false,
        overwrite: false,
        quiet: false,
    };

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                process::exit(0);
            }
            "-V" | "--version" => {
                println!("rewincrypt {VERSION}");
                process::exit(0);
            }
            "-p" | "--password" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("Missing value for {arg}"))?;
                args.password = Some(val);
            }
            "--password-env" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing variable name for --password-env".to_string())?;
                args.password_env = Some(val);
            }
            "--password-stdin" => args.password_stdin = true,
            "-o" | "--output" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("Missing path for {arg}"))?;
                args.output = Some(PathBuf::from(val));
            }
            "--iv-file" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing path for --iv-file".to_string())?;
                args.iv_file = Some(PathBuf::from(val));
            }
            "--iv-hex" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing 32-char hex string for --iv-hex".to_string())?;
                args.iv_hex = Some(val);
            }
            "--legacy-key" | "--alt-key-expansion" => args.legacy_key = true,
            "--file" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing filename for --file".to_string())?;
                args.filter_files.push(val);
            }
            "--ascii-filenames" => args.ascii_filenames = true,
            "-f" | "--overwrite" => args.overwrite = true,
            "-q" | "--quiet" => args.quiet = true,
            "--" => {
                for rest in iter.by_ref() {
                    args.positionals.push(PathBuf::from(rest));
                }
                break;
            }
            s if s.starts_with('-') => {
                return Err(format!("Unknown option '{s}'. Run with --help for usage."));
            }
            _ => args.positionals.push(PathBuf::from(arg)),
        }
    }

    Ok(args)
}

fn resolve_password(args: &CliArgs) -> Result<String, String> {
    if let Some(p) = &args.password {
        return Ok(p.clone());
    }
    if let Some(var) = &args.password_env {
        return env::var(var)
            .map_err(|_| format!("Environment variable '{var}' is not set or invalid UTF-8"));
    }
    if args.password_stdin {
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("Failed reading password from stdin: {e}"))?;
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        return Ok(line);
    }

    eprint!("Password: ");
    let _ = io::stderr().flush();
    let mut line = String::new();
    let n = io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("Failed reading password from stdin: {e}"))?;
    if n == 0 {
        return Err(
            "No password provided (use -p, --password-env, or --password-stdin)".to_string(),
        );
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

fn parse_iv_hex(hex: &str) -> Result<[u8; 16], String> {
    let trimmed = hex.trim();
    if trimmed.len() != 32 {
        return Err(format!(
            "--iv-hex must be exactly 32 hex characters (got {})",
            trimmed.len()
        ));
    }
    let mut iv = [0u8; 16];
    let bytes = trimmed.as_bytes();
    for i in 0..16 {
        let hi = (bytes[i * 2] as char)
            .to_digit(16)
            .ok_or_else(|| format!("Invalid hex character in --iv-hex: '{}'", bytes[i * 2] as char))?;
        let lo = (bytes[i * 2 + 1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("Invalid hex character in --iv-hex: '{}'", bytes[i * 2 + 1] as char))?;
        iv[i] = ((hi << 4) | lo) as u8;
    }
    Ok(iv)
}

fn derive_key(password: &str, legacy_key: bool) -> Vec<u8> {
    if legacy_key {
        derive_legacy_key(password)
    } else {
        derive_wincrypt_key(password).to_vec()
    }
}

fn format_throughput(bytes: u64, secs: f64) -> String {
    if secs <= 0.0 {
        return "inf MB/s".to_string();
    }
    let mib_per_sec = (bytes as f64 / (1024.0 * 1024.0)) / secs;
    format!("{mib_per_sec:.2} MB/s")
}

fn run() -> Result<(), String> {
    let args = parse_args()?;

    match args.command {
        Command::List => {
            if args.positionals.len() != 1 {
                return Err("`list` expects exactly 1 <vault> argument".to_string());
            }
            let password = resolve_password(&args)?;
            let t_kdf = Instant::now();
            let key = derive_key(&password, args.legacy_key);
            let kdf_secs = t_kdf.elapsed().as_secs_f64();

            let t_io = Instant::now();
            let entries = list_vault(&args.positionals[0], &key, args.iv_file.as_deref())?;
            let io_secs = t_io.elapsed().as_secs_f64();

            let mut total_bytes = 0u64;
            for entry in &entries {
                total_bytes = total_bytes.saturating_add(entry.size);
                println!("{:>14}  {}", entry.size, entry.display_name);
            }
            if !args.quiet {
                eprintln!(
                    "{} file(s), {} bytes | KDF: {:.3}s, list: {:.3}s",
                    entries.len(),
                    total_bytes,
                    kdf_secs,
                    io_secs
                );
            }
        }
        Command::Verify => {
            if args.positionals.len() != 1 {
                return Err("`verify` expects exactly 1 <vault> argument".to_string());
            }
            let password = resolve_password(&args)?;
            let t_kdf = Instant::now();
            let key = derive_key(&password, args.legacy_key);
            let kdf_secs = t_kdf.elapsed().as_secs_f64();

            let t_io = Instant::now();
            let entries = verify_vault(&args.positionals[0], &key, args.iv_file.as_deref())?;
            let io_secs = t_io.elapsed().as_secs_f64();

            let total_bytes: u64 = entries.iter().map(|e| e.size).sum();
            if !args.quiet {
                println!(
                    "OK: {} file(s), {} bytes verified (KDF: {:.3}s, cipher+I/O: {:.3}s, {})",
                    entries.len(),
                    total_bytes,
                    kdf_secs,
                    io_secs,
                    format_throughput(total_bytes, io_secs)
                );
            }
        }
        Command::Decrypt => {
            if args.positionals.len() != 1 {
                return Err("`decrypt` expects exactly 1 <vault> argument".to_string());
            }
            let out_dir = args.output.clone().unwrap_or_else(|| PathBuf::from("."));
            let password = resolve_password(&args)?;

            let t_kdf = Instant::now();
            let key = derive_key(&password, args.legacy_key);
            let kdf_secs = t_kdf.elapsed().as_secs_f64();

            let t_io = Instant::now();
            let filter_opt = if args.filter_files.is_empty() {
                None
            } else {
                Some(args.filter_files.as_slice())
            };
            let extracted = decrypt_vault(
                &args.positionals[0],
                &key,
                args.iv_file.as_deref(),
                &out_dir,
                filter_opt,
                args.overwrite,
            )?;
            let io_secs = t_io.elapsed().as_secs_f64();

            let total_bytes: u64 = extracted.iter().map(|e| e.size).sum();
            if !args.quiet {
                for item in &extracted {
                    println!(
                        "Extracted {} ({} bytes) -> {}",
                        item.vault_name,
                        item.size,
                        item.output_path.display()
                    );
                }
                eprintln!(
                    "Done: {} file(s), {} bytes | KDF: {:.3}s, cipher+I/O: {:.3}s ({})",
                    extracted.len(),
                    total_bytes,
                    kdf_secs,
                    io_secs,
                    format_throughput(total_bytes, io_secs)
                );
            }
        }
        Command::Encrypt => {
            if args.positionals.is_empty() {
                return Err("`encrypt` expects at least 1 input <file>".to_string());
            }
            let custom_iv = match &args.iv_hex {
                Some(h) => Some(parse_iv_hex(h)?),
                None => None,
            };
            let output_path = match &args.output {
                Some(p) => p.clone(),
                None => PathBuf::from(generate_random_vault_name()?),
            };
            let password = resolve_password(&args)?;

            let t_kdf = Instant::now();
            let key = derive_key(&password, args.legacy_key);
            let kdf_secs = t_kdf.elapsed().as_secs_f64();

            let t_io = Instant::now();
            let summary = encrypt_vault(
                &args.positionals,
                &output_path,
                &key,
                args.iv_file.as_deref(),
                custom_iv,
                args.ascii_filenames,
                args.overwrite,
            )?;
            let io_secs = t_io.elapsed().as_secs_f64();

            if !args.quiet {
                let iv_hex: String = summary.iv.iter().map(|b| format!("{b:02x}")).collect();
                println!(
                    "Encrypted {} file(s) ({} bytes) -> {} ({} bytes, IV: {})",
                    summary.file_count,
                    summary.total_input_bytes,
                    summary.output_path.display(),
                    summary.total_output_bytes,
                    iv_hex
                );
                if let Some(iv_p) = &summary.iv_file {
                    println!("Separate IV written to {}", iv_p.display());
                }
                eprintln!(
                    "KDF: {:.3}s, cipher+I/O: {:.3}s ({})",
                    kdf_secs,
                    io_secs,
                    format_throughput(summary.total_input_bytes, io_secs)
                );
            }
        }
    }

    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("Error: {err}");
        process::exit(1);
    }
}
