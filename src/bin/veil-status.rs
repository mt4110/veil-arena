//! Lightweight Pure-Rust unified L1-L7 observability & short-TTL exception CLI (`veil-status`).

#[path = "../resilience/status_ops.rs"]
mod status_ops;

use ed25519_dalek::{SigningKey, VerifyingKey};
use status_ops::{
    LayerHealth, TempExceptionGrant, TempExceptionIssueRequest, append_exception_record,
    inspect_stack_status, issue_temp_exception, now_unix_secs, verify_temp_exception,
};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const MAX_KEY_FILE_BYTES: u64 = 1024;
const MAX_GRANT_FILE_BYTES: u64 = 64 * 1024;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

const HELP: &str = "veil-status — Unified L1-L7 Veil Stack Observability & Short-TTL Exception CLI

Usage:
  veil-status --version | -V
  veil-status check --state-dir PATH [--json] [--now-unix TS]
  veil-status exception issue --id ID --layer L1..L7 --scope SCOPE --reason REASON
                        --ttl-secs SECS --bft-commit SHA256_HEX --key-id ID
                        --secret-hex-file PATH --out PATH [--log-jsonl PATH] [--now-unix TS]
  veil-status exception verify --grant PATH --public-hex-file PATH
                        --layer L1..L7 --scope SCOPE [--now-unix TS] [--json]

Snapshot Boundaries:
  `check` inspects local state files under --state-dir and does not probe kernel/network
  subsystems directly. In particular, L3 (l3-pf-status.json), L5 (l5-runtime-status.json),
  and L7 (bft-quorum-status.json) snapshots must be emitted by their external components;
  absent snapshot files are reported as `missing` (non-healthy).";

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8` inside `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn read_regular_bytes_strict(
    path: &Path,
    max_bytes: u64,
    require_mode_0600: bool,
) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing symlink or non-regular file {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let file = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!("refusing non-regular file {}", path.display()));
    }
    #[cfg(unix)]
    if require_mode_0600 && (fmeta.permissions().mode() & 0o777) != 0o600 {
        return Err(format!(
            "secret key file {} must have 0600 permissions (got {:04o})",
            path.display(),
            fmeta.permissions().mode() & 0o777
        ));
    }
    #[cfg(not(unix))]
    let _ = require_mode_0600;
    if fmeta.len() > max_bytes {
        return Err(format!(
            "file {} exceeds {max_bytes} B limit",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(fmeta.len().min(max_bytes) as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        zeroize_bytes(&mut buf);
        return Err(format!(
            "file {} exceeds {max_bytes} B limit",
            path.display()
        ));
    }
    Ok(buf)
}

fn read_regular_string_strict(path: &Path, max_bytes: u64) -> Result<String, String> {
    let bytes = read_regular_bytes_strict(path, max_bytes, false)?;
    String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
}

fn load_secret_signing_key(path: &Path) -> Result<SigningKey, String> {
    let mut raw_bytes = read_regular_bytes_strict(path, MAX_KEY_FILE_BYTES, true)?;
    let decoded = std::str::from_utf8(&raw_bytes)
        .map_err(|e| format!("invalid UTF-8 in secret hex: {e}"))
        .and_then(decode_hex32);
    zeroize_bytes(&mut raw_bytes);
    let mut key_bytes = decoded?;
    let sk = SigningKey::from_bytes(&key_bytes);
    zeroize_bytes(&mut key_bytes);
    Ok(sk)
}

fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pmeta = fs::symlink_metadata(parent)
        .map_err(|e| format!("stat output parent {}: {e}", parent.display()))?;
    if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
        return Err(format!(
            "refusing symlink or non-directory output parent {}",
            parent.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular output {}",
            path.display()
        ));
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid output filename {}", path.display()))?;
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(
        ".{name}.{}.{}.{nanos:x}.tmp",
        std::process::id(),
        seq
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("create temp output {}: {e}", tmp.display()))?;
    let write_res = (|| -> Result<(), String> {
        #[cfg(unix)]
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 temp output: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("write temp output: {e}"))?;
        f.sync_all().map_err(|e| format!("sync temp output: {e}"))?;
        Ok(())
    })();
    drop(f);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename temp output -> {}: {err}", path.display()));
    }
    Ok(())
}

fn decode_hex32(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(format!("expected 64-char hex key, got {}", trimmed.len()));
    }
    let mut out = [0u8; 32];
    let bytes = trimmed.as_bytes();
    for i in 0..32 {
        let hi = (bytes[i * 2] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_owned())?;
        let lo = (bytes[i * 2 + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_owned())?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

fn next_arg(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn run(args: Vec<String>) -> Result<i32, String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        println!("{HELP}");
        return Ok(0);
    };
    if cmd == "--help" || cmd == "-h" {
        println!("{HELP}");
        return Ok(0);
    }
    if cmd == "--version" || cmd == "-V" {
        println!("veil-status {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    match cmd {
        "check" => {
            let mut state_dir: Option<PathBuf> = None;
            let mut json = false;
            let mut now_unix: Option<u64> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--state-dir" => {
                        state_dir = Some(PathBuf::from(next_arg(&args, &mut i, "--state-dir")?))
                    }
                    "--json" => json = true,
                    "--now-unix" => {
                        now_unix = Some(
                            next_arg(&args, &mut i, "--now-unix")?
                                .parse::<u64>()
                                .map_err(|_| "invalid --now-unix".to_owned())?,
                        );
                    }
                    other => return Err(format!("unknown check flag: {other}")),
                }
                i += 1;
            }
            let dir = state_dir.ok_or_else(|| "--state-dir is required".to_owned())?;
            let now = now_unix.unwrap_or_else(now_unix_secs);
            let summary = inspect_stack_status(&dir, now)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary.to_json_value())
                        .map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", summary.render_table());
            }
            Ok(if summary.overall_health == LayerHealth::Healthy {
                0
            } else {
                1
            })
        }
        "exception" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("");
            match sub {
                "issue" => {
                    let mut id = None;
                    let mut layer = None;
                    let mut scope = None;
                    let mut reason = None;
                    let mut ttl_secs = None;
                    let mut bft_commit = None;
                    let mut key_id = None;
                    let mut secret_hex_file = None;
                    let mut out = None;
                    let mut log_jsonl = None;
                    let mut now_unix = None;
                    let mut i = 2;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--id" => id = Some(next_arg(&args, &mut i, "--id")?),
                            "--layer" => layer = Some(next_arg(&args, &mut i, "--layer")?),
                            "--scope" => scope = Some(next_arg(&args, &mut i, "--scope")?),
                            "--reason" => reason = Some(next_arg(&args, &mut i, "--reason")?),
                            "--ttl-secs" => {
                                ttl_secs = Some(
                                    next_arg(&args, &mut i, "--ttl-secs")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --ttl-secs".to_owned())?,
                                );
                            }
                            "--bft-commit" => {
                                bft_commit = Some(next_arg(&args, &mut i, "--bft-commit")?);
                            }
                            "--key-id" => key_id = Some(next_arg(&args, &mut i, "--key-id")?),
                            "--secret-hex-file" => {
                                secret_hex_file = Some(PathBuf::from(next_arg(
                                    &args,
                                    &mut i,
                                    "--secret-hex-file",
                                )?));
                            }
                            "--out" => out = Some(PathBuf::from(next_arg(&args, &mut i, "--out")?)),
                            "--log-jsonl" => {
                                log_jsonl =
                                    Some(PathBuf::from(next_arg(&args, &mut i, "--log-jsonl")?));
                            }
                            "--now-unix" => {
                                now_unix = Some(
                                    next_arg(&args, &mut i, "--now-unix")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --now-unix".to_owned())?,
                                );
                            }
                            other => return Err(format!("unknown exception issue flag: {other}")),
                        }
                        i += 1;
                    }
                    let sk_path = secret_hex_file
                        .ok_or_else(|| "--secret-hex-file is required".to_owned())?;
                    let sk = load_secret_signing_key(&sk_path)?;
                    let grant = issue_temp_exception(
                        TempExceptionIssueRequest {
                            exception_id: id.ok_or_else(|| "--id is required".to_owned())?,
                            layer: layer.ok_or_else(|| "--layer is required".to_owned())?,
                            scope: scope.ok_or_else(|| "--scope is required".to_owned())?,
                            reason: reason.ok_or_else(|| "--reason is required".to_owned())?,
                            ttl_secs: ttl_secs
                                .ok_or_else(|| "--ttl-secs is required".to_owned())?,
                            now_unix: now_unix.unwrap_or_else(now_unix_secs),
                            bft_audit_commit_sha256: bft_commit
                                .ok_or_else(|| "--bft-commit is required".to_owned())?,
                            issuer_key_id: key_id
                                .ok_or_else(|| "--key-id is required".to_owned())?,
                        },
                        &sk,
                    )?;
                    let serialized = serde_json::to_string_pretty(&grant.to_json_value())
                        .map_err(|e| e.to_string())?;
                    let out_path = out.ok_or_else(|| "--out is required".to_owned())?;
                    // Append audit log BEFORE placing the signed grant file so an unlogged grant
                    // is never left on disk if --log-jsonl fails.
                    if let Some(log_path) = log_jsonl {
                        append_exception_record(&log_path, &grant)?;
                    }
                    write_atomic_0600(&out_path, format!("{serialized}\n").as_bytes())?;
                    println!(
                        "EXCEPTION_ISSUED id={} layer={} scope={} expires_at={}",
                        grant.exception_id, grant.layer, grant.scope, grant.expires_at_unix
                    );
                    Ok(0)
                }
                "verify" => {
                    let mut grant_path = None;
                    let mut pub_hex_file = None;
                    let mut layer = None;
                    let mut scope = None;
                    let mut now_unix = None;
                    let mut json = false;
                    let mut i = 2;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--grant" => {
                                grant_path =
                                    Some(PathBuf::from(next_arg(&args, &mut i, "--grant")?));
                            }
                            "--public-hex-file" => {
                                pub_hex_file = Some(PathBuf::from(next_arg(
                                    &args,
                                    &mut i,
                                    "--public-hex-file",
                                )?));
                            }
                            "--layer" => layer = Some(next_arg(&args, &mut i, "--layer")?),
                            "--scope" => scope = Some(next_arg(&args, &mut i, "--scope")?),
                            "--now-unix" => {
                                now_unix = Some(
                                    next_arg(&args, &mut i, "--now-unix")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --now-unix".to_owned())?,
                                );
                            }
                            "--json" => json = true,
                            other => return Err(format!("unknown exception verify flag: {other}")),
                        }
                        i += 1;
                    }
                    let gp = grant_path.ok_or_else(|| "--grant is required".to_owned())?;
                    let pp =
                        pub_hex_file.ok_or_else(|| "--public-hex-file is required".to_owned())?;
                    let raw = read_regular_string_strict(&gp, MAX_GRANT_FILE_BYTES)?;
                    let v: serde_json::Value =
                        serde_json::from_str(&raw).map_err(|e| format!("parse grant: {e}"))?;
                    let grant = TempExceptionGrant::from_json_value(&v)?;
                    let pk_raw = read_regular_string_strict(&pp, MAX_KEY_FILE_BYTES)?;
                    let vk = VerifyingKey::from_bytes(&decode_hex32(&pk_raw)?)
                        .map_err(|_| "invalid Ed25519 public key".to_owned())?;
                    let res = verify_temp_exception(
                        &grant,
                        &vk,
                        &layer.ok_or_else(|| "--layer is required".to_owned())?,
                        &scope.ok_or_else(|| "--scope is required".to_owned())?,
                        now_unix.unwrap_or_else(now_unix_secs),
                    );
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "valid": res.is_ok(),
                                "error": res.as_ref().err(),
                                "exception_id": grant.exception_id,
                            })
                        );
                    } else if res.is_ok() {
                        println!("EXCEPTION_VALID id={}", grant.exception_id);
                    } else if let Err(e) = &res {
                        eprintln!("EXCEPTION_DENIED: {e}");
                    }
                    Ok(if res.is_ok() { 0 } else { 3 })
                }
                _ => Err("exception subcommand must be `issue` or `verify`".to_owned()),
            }
        }
        other => Err(format!("unknown subcommand `{other}`. Run --help.")),
    }
}

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(err) => {
            eprintln!("veil-status error: {err}");
            ExitCode::from(2)
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    #[test]
    fn cli_enforces_secret_0600_no_symlinks_size_limits_and_atomic_0600_out() {
        let base = std::env::temp_dir().join(format!("veil-status-cli-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let sk_bytes = [9u8; 32];
        let sk = SigningKey::from_bytes(&sk_bytes);
        let pk_bytes = sk.verifying_key().to_bytes();

        let sk_file = base.join("sk.hex");
        let pk_file = base.join("pk.hex");
        fs::write(&sk_file, format!("{}\n", hex_encode(&sk_bytes))).unwrap();
        fs::write(&pk_file, format!("{}\n", hex_encode(&pk_bytes))).unwrap();

        // 0644 secret key file must be rejected fail-closed.
        fs::set_permissions(&sk_file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_secret_signing_key(&sk_file).is_err());

        // Tightening to 0600 succeeds.
        fs::set_permissions(&sk_file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_secret_signing_key(&sk_file).is_ok());

        // Symlink secret/public/grant/out paths must be rejected.
        let sk_link = base.join("sk.link");
        std::os::unix::fs::symlink(&sk_file, &sk_link).unwrap();
        assert!(load_secret_signing_key(&sk_link).is_err());

        let pk_link = base.join("pk.link");
        std::os::unix::fs::symlink(&pk_file, &pk_link).unwrap();
        assert!(read_regular_string_strict(&pk_link, MAX_KEY_FILE_BYTES).is_err());

        let out_file = base.join("grant.json");
        let log_file = base.join("exceptions.jsonl");
        let bft = "b".repeat(64);
        let code = run(vec![
            "exception".into(),
            "issue".into(),
            "--id".into(),
            "exc-cli-1".into(),
            "--layer".into(),
            "L5".into(),
            "--scope".into(),
            "sql:orders:read".into(),
            "--reason".into(),
            "incident_triage".into(),
            "--ttl-secs".into(),
            "120".into(),
            "--bft-commit".into(),
            bft,
            "--key-id".into(),
            "hub-root".into(),
            "--secret-hex-file".into(),
            sk_file.display().to_string(),
            "--out".into(),
            out_file.display().to_string(),
            "--log-jsonl".into(),
            log_file.display().to_string(),
            "--now-unix".into(),
            "1800000000".into(),
        ])
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(
            fs::symlink_metadata(&out_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(&log_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Verify succeeds on regular grant + regular public key.
        let vcode = run(vec![
            "exception".into(),
            "verify".into(),
            "--grant".into(),
            out_file.display().to_string(),
            "--public-hex-file".into(),
            pk_file.display().to_string(),
            "--layer".into(),
            "L5".into(),
            "--scope".into(),
            "sql:orders:read".into(),
            "--now-unix".into(),
            "1800000060".into(),
        ])
        .unwrap();
        assert_eq!(vcode, 0);

        // Symlink --out must be rejected without touching target.
        let decoy = base.join("decoy.json");
        fs::write(&decoy, b"untouched").unwrap();
        let out_link = base.join("out.link");
        std::os::unix::fs::symlink(&decoy, &out_link).unwrap();
        assert!(write_atomic_0600(&out_link, b"evil").is_err());
        assert_eq!(fs::read(&decoy).unwrap(), b"untouched");

        // Failing --log-jsonl (symlink) must abort BEFORE creating --out (no unlogged grant).
        let unlogged_out = base.join("should-not-exist.json");
        let bad_log_link = base.join("bad-log.jsonl");
        std::os::unix::fs::symlink(&decoy, &bad_log_link).unwrap();
        let issue_err = run(vec![
            "exception".into(),
            "issue".into(),
            "--id".into(),
            "exc-cli-logfail".into(),
            "--layer".into(),
            "L5".into(),
            "--scope".into(),
            "sql:orders:read".into(),
            "--reason".into(),
            "incident_triage".into(),
            "--ttl-secs".into(),
            "120".into(),
            "--bft-commit".into(),
            "c".repeat(64),
            "--key-id".into(),
            "hub-root".into(),
            "--secret-hex-file".into(),
            sk_file.display().to_string(),
            "--out".into(),
            unlogged_out.display().to_string(),
            "--log-jsonl".into(),
            bad_log_link.display().to_string(),
            "--now-unix".into(),
            "1800000000".into(),
        ]);
        assert!(issue_err.is_err());
        assert!(
            !unlogged_out.exists(),
            "--out must not be written when --log-jsonl fails"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
