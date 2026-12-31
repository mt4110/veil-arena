//! Lightweight Pure-Rust unified L1-L7 observability & short-TTL exception CLI (`veil-status`).

#[allow(dead_code)]
#[path = "../resilience/ab_deploy_ops.rs"]
mod ab_deploy_ops;
#[path = "../resilience/breakglass_ops.rs"]
mod breakglass_ops;
#[path = "../resilience/deadman_ops.rs"]
mod deadman_ops;
#[allow(dead_code)]
#[path = "../resilience/dr_ops.rs"]
mod dr_ops;
#[path = "../resilience/home_bridge.rs"]
mod home_bridge;
#[path = "../resilience/status_ops.rs"]
mod status_ops;

use ab_deploy_ops::AbDeployStateV1;
use breakglass_ops::{
    BREAKGLASS_AUDIT_SCHEMA_V1, BREAKGLASS_STATUS_SCHEMA_V1, BreakGlassGrantV1,
    BreakGlassOpenRequest, BreakGlassRevokeRequest, evaluate_breakglass_state_with_pin,
    load_breakglass_ledger, open_breakglass, revoke_breakglass, verify_breakglass_grant,
};
use deadman_ops::{
    DeadmanEvaluation, DeadmanHeartbeatV1, DeadmanState, FlapController, HeartbeatIssueRequest,
    build_zero_secret_alert, evaluate_deadman_heartbeat, issue_deadman_heartbeat,
    post_webhook_alert,
};
use dr_ops::DrDrillReportV1;
use ed25519_dalek::{SigningKey, VerifyingKey};
use home_bridge::{
    BridgeAbDeploySummary, BridgeBreakGlassSummary, BridgeDrSummary, BridgeSlaSummary,
    HomeBridgeExportOptions, HomeBridgeSnapshotV1, HomeBridgeTelemetryV1_1,
    export_home_bridge_snapshot, export_home_bridge_snapshot_v1_1, validate_home_bridge_snapshot,
};
use status_ops::{
    LayerHealth, MAX_STATE_FILE_BYTES, TempExceptionGrant, TempExceptionIssueRequest,
    append_exception_record, inspect_stack_status, issue_temp_exception, now_unix_secs,
    verify_temp_exception,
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

const HELP: &str = "veil-status — Unified L1-L7 Veil Stack Observability, Bridge Contract & Short-TTL Exception CLI

Usage:
  veil-status --version | -V
  veil-status check --state-dir PATH [--json] [--now-unix TS]
  veil-status bridge export --state-dir PATH --host-id ID --release-version VER --binary-sha256 HEX
                        [--schema-v1-1] [--breakglass-ledger PATH] [--breakglass-public-hex-file PATH]
                        [--breakglass-min-seq N] [--breakglass-expected-tip-sha256 HEX64]
                        [--ab-state PATH] [--dr-report PATH] [--sla-json PATH]
                        [--secret-hex-file PATH] [--out PATH] [--now-unix TS]
  veil-status bridge validate --input PATH (--public-hex-file PATH | --allow-unsigned)
                        [--max-age-secs SECS] [--now-unix TS] [--json]
  veil-status deadman beat --subject ID --host-id ID --pid PID --seq N --max-interval-secs SECS
                        --state-sha256 HEX64 --secret-hex-file PATH --out PATH [--now-unix TS]
  veil-status deadman check --subject ID --heartbeat PATH (--public-hex-file PATH | --allow-unsigned)
                        [--last-seen-seq N] [--check-pid] [--webhook-addr IP:PORT]
                        [--webhook-path PATH] [--alert-secret-hex-file PATH]
                        [--now-unix TS] [--json]
  veil-status deadman flap-sim --events N --max-queue Q --max-subjects S [--json]
  veil-status exception issue --id ID --layer L1..L7 --scope SCOPE --reason REASON
                        --ttl-secs SECS --bft-commit SHA256_HEX --key-id ID
                        --secret-hex-file PATH --out PATH [--log-jsonl PATH] [--now-unix TS]
  veil-status exception verify --grant PATH --public-hex-file PATH
                        --layer L1..L7 --scope SCOPE [--now-unix TS] [--json]
  veil-status breakglass open --id ID --layer L1..L7 --scope SCOPE --reason REASON
                        --ttl-secs 1..900 --key-id ID --secret-hex-file PATH
                        --ledger PATH [--out PATH] [--now-unix TS] [--json]
  veil-status breakglass revoke --id ID --reason REASON --key-id ID
                        --secret-hex-file PATH --ledger PATH [--now-unix TS] [--json]
  veil-status breakglass status --ledger PATH --public-hex-file PATH
                        [--grant PATH --layer L1..L7 --scope SCOPE] [--min-seq N]
                        [--expected-tip-sha256 HEX64] [--now-unix TS] [--json]
  veil-status breakglass audit --ledger PATH --public-hex-file PATH [--min-seq N]
                        [--expected-tip-sha256 HEX64] [--now-unix TS] [--json]

Snapshot Boundaries:
  `check` and `bridge export` inspect local state files under --state-dir and do not probe
  kernel/network subsystems directly. `veil-home-bridge.v1` exports read-only, zero-secret
  snapshots without local filesystem paths for safe external consumption (`Veil Home`).";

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
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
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
        "bridge" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("");
            match sub {
                "export" => {
                    let mut state_dir: Option<PathBuf> = None;
                    let mut host_id: Option<String> = None;
                    let mut release_version: Option<String> = None;
                    let mut binary_sha256: Option<String> = None;
                    let mut secret_hex_file: Option<PathBuf> = None;
                    let mut schema_v1_1 = false;
                    let mut breakglass_ledger: Option<PathBuf> = None;
                    let mut breakglass_pub_file: Option<PathBuf> = None;
                    let mut breakglass_min_seq: Option<u64> = None;
                    let mut breakglass_expected_tip: Option<String> = None;
                    let mut ab_state_file: Option<PathBuf> = None;
                    let mut dr_report_file: Option<PathBuf> = None;
                    let mut sla_json_file: Option<PathBuf> = None;
                    let mut out: Option<PathBuf> = None;
                    let mut now_unix: Option<u64> = None;
                    let mut i = 2;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--state-dir" => {
                                state_dir =
                                    Some(PathBuf::from(next_arg(&args, &mut i, "--state-dir")?));
                            }
                            "--host-id" => host_id = Some(next_arg(&args, &mut i, "--host-id")?),
                            "--release-version" => {
                                release_version =
                                    Some(next_arg(&args, &mut i, "--release-version")?);
                            }
                            "--binary-sha256" => {
                                binary_sha256 = Some(next_arg(&args, &mut i, "--binary-sha256")?);
                            }
                            "--secret-hex-file" => {
                                secret_hex_file = Some(PathBuf::from(next_arg(
                                    &args,
                                    &mut i,
                                    "--secret-hex-file",
                                )?));
                            }
                            "--schema-v1-1" => schema_v1_1 = true,
                            "--breakglass-ledger" => {
                                breakglass_ledger = Some(PathBuf::from(next_arg(
                                    &args,
                                    &mut i,
                                    "--breakglass-ledger",
                                )?));
                            }
                            "--breakglass-public-hex-file" => {
                                breakglass_pub_file = Some(PathBuf::from(next_arg(
                                    &args,
                                    &mut i,
                                    "--breakglass-public-hex-file",
                                )?));
                            }
                            "--breakglass-min-seq" => {
                                breakglass_min_seq = Some(
                                    next_arg(&args, &mut i, "--breakglass-min-seq")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --breakglass-min-seq".to_owned())?,
                                );
                            }
                            "--breakglass-expected-tip-sha256" => {
                                breakglass_expected_tip = Some(next_arg(
                                    &args,
                                    &mut i,
                                    "--breakglass-expected-tip-sha256",
                                )?);
                            }
                            "--ab-state" => {
                                ab_state_file =
                                    Some(PathBuf::from(next_arg(&args, &mut i, "--ab-state")?));
                            }
                            "--dr-report" => {
                                dr_report_file =
                                    Some(PathBuf::from(next_arg(&args, &mut i, "--dr-report")?));
                            }
                            "--sla-json" => {
                                sla_json_file =
                                    Some(PathBuf::from(next_arg(&args, &mut i, "--sla-json")?));
                            }
                            "--out" => out = Some(PathBuf::from(next_arg(&args, &mut i, "--out")?)),
                            "--now-unix" => {
                                now_unix = Some(
                                    next_arg(&args, &mut i, "--now-unix")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --now-unix".to_owned())?,
                                );
                            }
                            other => return Err(format!("unknown bridge export flag: {other}")),
                        }
                        i += 1;
                    }
                    if !schema_v1_1
                        && (breakglass_ledger.is_some()
                            || breakglass_pub_file.is_some()
                            || breakglass_min_seq.is_some()
                            || breakglass_expected_tip.is_some()
                            || ab_state_file.is_some()
                            || dr_report_file.is_some()
                            || sla_json_file.is_some())
                    {
                        return Err(
                            "v1.1 telemetry flags (--breakglass-ledger, --breakglass-min-seq, --breakglass-expected-tip-sha256, --ab-state, --dr-report, --sla-json) require --schema-v1-1"
                                .to_owned(),
                        );
                    }
                    if breakglass_ledger.is_none()
                        && (breakglass_min_seq.is_some() || breakglass_expected_tip.is_some())
                    {
                        return Err(
                            "--breakglass-min-seq and --breakglass-expected-tip-sha256 require --breakglass-ledger"
                                .to_owned(),
                        );
                    }
                    let dir = state_dir.ok_or_else(|| "--state-dir is required".to_owned())?;
                    let now = now_unix.unwrap_or_else(now_unix_secs);
                    let summary = inspect_stack_status(&dir, now)?;
                    let sk = match secret_hex_file {
                        Some(p) => Some(load_secret_signing_key(&p)?),
                        None => None,
                    };
                    let export_opts = HomeBridgeExportOptions {
                        host_id: host_id.ok_or_else(|| "--host-id is required".to_owned())?,
                        host_os: env::consts::OS.to_owned(),
                        host_arch: env::consts::ARCH.to_owned(),
                        release_version: release_version
                            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned()),
                        binary_sha256: binary_sha256
                            .ok_or_else(|| "--binary-sha256 is required".to_owned())?,
                    };
                    let snap = if schema_v1_1 {
                        let breakglass = match breakglass_ledger {
                            Some(bg_path) => {
                                // Ensure regular non-symlink file exists first.
                                let _ = read_regular_string_strict(&bg_path, MAX_STATE_FILE_BYTES)?;
                                let bg_vk = match &breakglass_pub_file {
                                    Some(pp) => {
                                        let pk_raw =
                                            read_regular_string_strict(pp, MAX_KEY_FILE_BYTES)?;
                                        VerifyingKey::from_bytes(&decode_hex32(&pk_raw)?)
                                            .map_err(|_| "invalid Ed25519 public key".to_owned())?
                                    }
                                    None => sk.as_ref().map(SigningKey::verifying_key).ok_or_else(
                                        || {
                                            "--breakglass-ledger requires --breakglass-public-hex-file or --secret-hex-file"
                                                .to_owned()
                                        },
                                    )?,
                                };
                                match load_breakglass_ledger(&bg_path, false).and_then(|entries| {
                                    evaluate_breakglass_state_with_pin(
                                        &entries,
                                        &bg_vk,
                                        now,
                                        breakglass_min_seq,
                                        breakglass_expected_tip.as_deref(),
                                    )
                                }) {
                                    Ok(st) => Some(BridgeBreakGlassSummary {
                                        active_count: st.active_count,
                                        expired_count: st.expired_count,
                                        revoked_count: st.revoked_count,
                                        chain_valid: true,
                                    }),
                                    Err(e)
                                        if breakglass_min_seq.is_some()
                                            || breakglass_expected_tip.is_some() =>
                                    {
                                        return Err(format!(
                                            "breakglass ledger pin verification failed: {e}"
                                        ));
                                    }
                                    Err(_) => Some(BridgeBreakGlassSummary {
                                        active_count: 0,
                                        expired_count: 0,
                                        revoked_count: 0,
                                        chain_valid: false,
                                    }),
                                }
                            }
                            None => None,
                        };
                        let ab_deploy = match ab_state_file {
                            Some(p) => {
                                let raw = read_regular_string_strict(&p, MAX_STATE_FILE_BYTES)?;
                                let val: serde_json::Value = serde_json::from_str(&raw)
                                    .map_err(|e| format!("parse --ab-state JSON: {e}"))?;
                                let st = AbDeployStateV1::from_json_value(&val)?;
                                Some(BridgeAbDeploySummary {
                                    active_slot: st.active_slot.as_str().to_owned(),
                                    active_version: st.active_version,
                                    rollback_count: st.rollback_count,
                                    last_rollback_ms: st.last_rollback_ms,
                                    boot_loop_guarded: st.max_consecutive_rollbacks > 0
                                        && !st.boot_loop_tripped,
                                })
                            }
                            None => None,
                        };
                        let dr = match dr_report_file {
                            Some(p) => {
                                let raw = read_regular_string_strict(&p, MAX_STATE_FILE_BYTES)?;
                                let val: serde_json::Value = serde_json::from_str(&raw)
                                    .map_err(|e| format!("parse --dr-report JSON: {e}"))?;
                                let rep = DrDrillReportV1::from_json_value(&val)?;
                                Some(BridgeDrSummary {
                                    last_verified_unix: rep.verified_at_unix,
                                    rpo_secs: rep.rpo_secs,
                                    rto_ms: rep.rto_ms,
                                    revoked_lost_key_rejected: rep.lost_key_rejected
                                        && rep.restored_ok,
                                })
                            }
                            None => None,
                        };
                        let sla = match sla_json_file {
                            Some(p) => {
                                let raw = read_regular_string_strict(&p, MAX_STATE_FILE_BYTES)?;
                                let val: serde_json::Value = serde_json::from_str(&raw)
                                    .map_err(|e| format!("parse --sla-json: {e}"))?;
                                Some(BridgeSlaSummary::from_input_json_value(&val)?)
                            }
                            None => None,
                        };
                        export_home_bridge_snapshot_v1_1(
                            &summary,
                            export_opts,
                            HomeBridgeTelemetryV1_1 {
                                breakglass,
                                ab_deploy,
                                dr,
                                sla,
                                recovery_guide: None,
                            },
                            sk.as_ref(),
                        )?
                    } else {
                        export_home_bridge_snapshot(&summary, export_opts, sk.as_ref())?
                    };
                    let serialized = serde_json::to_string_pretty(&snap.to_json_value())
                        .map_err(|e| e.to_string())?;
                    if let Some(out_path) = out {
                        write_atomic_0600(&out_path, format!("{serialized}\n").as_bytes())?;
                    } else {
                        println!("{serialized}");
                    }
                    Ok(
                        if snap.overall_health == LayerHealth::Healthy
                            && snap.breakglass.as_ref().is_none_or(|b| b.chain_valid)
                        {
                            0
                        } else {
                            1
                        },
                    )
                }
                "validate" => {
                    let mut input: Option<PathBuf> = None;
                    let mut pub_hex_file: Option<PathBuf> = None;
                    let mut allow_unsigned = false;
                    let mut max_age_secs: Option<u64> = None;
                    let mut now_unix: Option<u64> = None;
                    let mut json = false;
                    let mut i = 2;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--input" => {
                                input = Some(PathBuf::from(next_arg(&args, &mut i, "--input")?));
                            }
                            "--public-hex-file" => {
                                pub_hex_file = Some(PathBuf::from(next_arg(
                                    &args,
                                    &mut i,
                                    "--public-hex-file",
                                )?));
                            }
                            "--allow-unsigned" => allow_unsigned = true,
                            "--max-age-secs" => {
                                max_age_secs = Some(
                                    next_arg(&args, &mut i, "--max-age-secs")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --max-age-secs".to_owned())?,
                                );
                            }
                            "--now-unix" => {
                                now_unix = Some(
                                    next_arg(&args, &mut i, "--now-unix")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --now-unix".to_owned())?,
                                );
                            }
                            "--json" => json = true,
                            other => return Err(format!("unknown bridge validate flag: {other}")),
                        }
                        i += 1;
                    }
                    let in_path = input.ok_or_else(|| "--input is required".to_owned())?;
                    let raw = read_regular_string_strict(&in_path, MAX_STATE_FILE_BYTES)?;
                    let vk = match pub_hex_file {
                        Some(pp) => {
                            let pk_raw = read_regular_string_strict(&pp, MAX_KEY_FILE_BYTES)?;
                            Some(
                                VerifyingKey::from_bytes(&decode_hex32(&pk_raw)?)
                                    .map_err(|_| "invalid Ed25519 public key".to_owned())?,
                            )
                        }
                        None if allow_unsigned => None,
                        None => {
                            return Err(
                                "--public-hex-file is required (or pass --allow-unsigned explicitly)"
                                    .to_owned(),
                            );
                        }
                    };
                    let now = now_unix.unwrap_or_else(now_unix_secs);
                    let res = serde_json::from_str::<serde_json::Value>(&raw)
                        .map_err(|e| format!("parse bridge JSON: {e}"))
                        .and_then(|v| HomeBridgeSnapshotV1::from_json_value(&v))
                        .and_then(|snap| {
                            validate_home_bridge_snapshot(&snap, vk.as_ref(), now, max_age_secs)
                                .map(|()| snap)
                        });
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "valid": res.is_ok(),
                                "schema_version": res
                                    .as_ref()
                                    .ok()
                                    .map(|s| s.schema_version.as_str())
                                    .unwrap_or(home_bridge::BRIDGE_SCHEMA_V1),
                                "host_id": res.as_ref().ok().map(|s| s.host_id.as_str()),
                                "overall_health": res.as_ref().ok().map(|s| s.overall_health.as_str()),
                                "error": res.as_ref().err(),
                            })
                        );
                    } else if let Ok(snap) = &res {
                        println!(
                            "BRIDGE_VALID host={} overall={} payload_sha256={}",
                            snap.host_id,
                            snap.overall_health.as_str(),
                            snap.payload_sha256
                        );
                    } else if let Err(e) = &res {
                        eprintln!("BRIDGE_INVALID: {e}");
                    }
                    Ok(if res.is_ok() { 0 } else { 3 })
                }
                _ => Err("bridge subcommand must be `export` or `validate`".to_owned()),
            }
        }
        "deadman" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("");
            match sub {
                "beat" => {
                    let mut subject = None;
                    let mut host_id = None;
                    let mut pid = None;
                    let mut seq = None;
                    let mut max_interval_secs = None;
                    let mut state_sha256 = None;
                    let mut secret_hex_file = None;
                    let mut out = None;
                    let mut now_unix = None;
                    let mut i = 2;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--subject" => subject = Some(next_arg(&args, &mut i, "--subject")?),
                            "--host-id" => host_id = Some(next_arg(&args, &mut i, "--host-id")?),
                            "--pid" => {
                                pid = Some(
                                    next_arg(&args, &mut i, "--pid")?
                                        .parse::<u32>()
                                        .map_err(|_| "invalid --pid".to_owned())?,
                                );
                            }
                            "--seq" => {
                                seq = Some(
                                    next_arg(&args, &mut i, "--seq")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --seq".to_owned())?,
                                );
                            }
                            "--max-interval-secs" => {
                                max_interval_secs = Some(
                                    next_arg(&args, &mut i, "--max-interval-secs")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --max-interval-secs".to_owned())?,
                                );
                            }
                            "--state-sha256" => {
                                state_sha256 = Some(next_arg(&args, &mut i, "--state-sha256")?);
                            }
                            "--secret-hex-file" => {
                                secret_hex_file = Some(PathBuf::from(next_arg(
                                    &args,
                                    &mut i,
                                    "--secret-hex-file",
                                )?));
                            }
                            "--out" => out = Some(PathBuf::from(next_arg(&args, &mut i, "--out")?)),
                            "--now-unix" => {
                                now_unix = Some(
                                    next_arg(&args, &mut i, "--now-unix")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --now-unix".to_owned())?,
                                );
                            }
                            other => return Err(format!("unknown deadman beat flag: {other}")),
                        }
                        i += 1;
                    }
                    let sk = load_secret_signing_key(
                        &secret_hex_file
                            .ok_or_else(|| "--secret-hex-file is required".to_owned())?,
                    )?;
                    let hb = issue_deadman_heartbeat(
                        HeartbeatIssueRequest {
                            subject_id: subject
                                .ok_or_else(|| "--subject is required".to_owned())?,
                            host_id: host_id.ok_or_else(|| "--host-id is required".to_owned())?,
                            pid: pid.ok_or_else(|| "--pid is required".to_owned())?,
                            seq: seq.ok_or_else(|| "--seq is required".to_owned())?,
                            emitted_at_unix: now_unix.unwrap_or_else(now_unix_secs),
                            max_interval_secs: max_interval_secs.unwrap_or(60),
                            state_sha256: state_sha256
                                .ok_or_else(|| "--state-sha256 is required".to_owned())?,
                        },
                        &sk,
                    )?;
                    let out_path = out.ok_or_else(|| "--out is required".to_owned())?;
                    let serialized = serde_json::to_string_pretty(&hb.to_json_value())
                        .map_err(|e| e.to_string())?;
                    write_atomic_0600(&out_path, format!("{serialized}\n").as_bytes())?;
                    println!(
                        "DEADMAN_BEAT subject={} seq={} emitted_at={}",
                        hb.subject_id, hb.seq, hb.emitted_at_unix
                    );
                    Ok(0)
                }
                "check" => {
                    let mut subject = None;
                    let mut heartbeat = None;
                    let mut pub_hex_file = None;
                    let mut allow_unsigned = false;
                    let mut last_seen_seq = None;
                    let mut check_pid = false;
                    let mut webhook_addr = None;
                    let mut webhook_path = "/alerts".to_owned();
                    let mut alert_sk_file = None;
                    let mut now_unix = None;
                    let mut json = false;
                    let mut i = 2;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--subject" => subject = Some(next_arg(&args, &mut i, "--subject")?),
                            "--heartbeat" => {
                                heartbeat =
                                    Some(PathBuf::from(next_arg(&args, &mut i, "--heartbeat")?));
                            }
                            "--public-hex-file" => {
                                pub_hex_file = Some(PathBuf::from(next_arg(
                                    &args,
                                    &mut i,
                                    "--public-hex-file",
                                )?));
                            }
                            "--allow-unsigned" => allow_unsigned = true,
                            "--last-seen-seq" => {
                                last_seen_seq = Some(
                                    next_arg(&args, &mut i, "--last-seen-seq")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --last-seen-seq".to_owned())?,
                                );
                            }
                            "--check-pid" => check_pid = true,
                            "--webhook-addr" => {
                                webhook_addr = Some(
                                    next_arg(&args, &mut i, "--webhook-addr")?
                                        .parse::<std::net::SocketAddr>()
                                        .map_err(|_| "invalid --webhook-addr".to_owned())?,
                                );
                            }
                            "--webhook-path" => {
                                webhook_path = next_arg(&args, &mut i, "--webhook-path")?;
                            }
                            "--alert-secret-hex-file" => {
                                alert_sk_file = Some(PathBuf::from(next_arg(
                                    &args,
                                    &mut i,
                                    "--alert-secret-hex-file",
                                )?));
                            }
                            "--now-unix" => {
                                now_unix = Some(
                                    next_arg(&args, &mut i, "--now-unix")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --now-unix".to_owned())?,
                                );
                            }
                            "--json" => json = true,
                            other => return Err(format!("unknown deadman check flag: {other}")),
                        }
                        i += 1;
                    }
                    let subj = subject.ok_or_else(|| "--subject is required".to_owned())?;
                    let hb_path = heartbeat.ok_or_else(|| "--heartbeat is required".to_owned())?;
                    let vk = match pub_hex_file {
                        Some(pp) => {
                            let pk_raw = read_regular_string_strict(&pp, MAX_KEY_FILE_BYTES)?;
                            Some(
                                VerifyingKey::from_bytes(&decode_hex32(&pk_raw)?)
                                    .map_err(|_| "invalid Ed25519 public key".to_owned())?,
                            )
                        }
                        None if allow_unsigned => None,
                        None => {
                            return Err(
                                "--public-hex-file is required (or pass --allow-unsigned explicitly)"
                                    .to_owned(),
                            );
                        }
                    };
                    let now = now_unix.unwrap_or_else(now_unix_secs);
                    let eval = match fs::symlink_metadata(&hb_path) {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            evaluate_deadman_heartbeat(
                                &subj,
                                None,
                                vk.as_ref(),
                                last_seen_seq,
                                now,
                                check_pid,
                            )
                        }
                        Err(_) => deadman_ops::DeadmanEvaluation {
                            subject_id: subj.clone(),
                            state: deadman_ops::DeadmanState::Tampered,
                            age_secs: None,
                            detail: "heartbeat_stat_error".to_owned(),
                        },
                        Ok(_) => match read_regular_string_strict(&hb_path, MAX_GRANT_FILE_BYTES)
                            .and_then(|raw| {
                                serde_json::from_str::<serde_json::Value>(&raw)
                                    .map_err(|e| e.to_string())
                            })
                            .and_then(|v| DeadmanHeartbeatV1::from_json_value(&v))
                        {
                            Ok(hb) => evaluate_deadman_heartbeat(
                                &subj,
                                Some(&hb),
                                vk.as_ref(),
                                last_seen_seq,
                                now,
                                check_pid,
                            ),
                            Err(_) => deadman_ops::DeadmanEvaluation {
                                subject_id: subj.clone(),
                                state: deadman_ops::DeadmanState::Tampered,
                                age_secs: None,
                                detail: "heartbeat_corrupt_or_symlink".to_owned(),
                            },
                        },
                    };
                    let mut webhook_status: Option<u16> = None;
                    let mut webhook_error: Option<String> = None;
                    if eval.state.is_alert()
                        && let Some(addr) = webhook_addr
                    {
                        let sk_res = match alert_sk_file {
                            Some(p) => load_secret_signing_key(&p).map(Some),
                            None => Ok(None),
                        };
                        match sk_res
                            .and_then(|sk| build_zero_secret_alert(&eval, now, sk.as_ref()))
                            .and_then(|alert| {
                                post_webhook_alert(addr, &webhook_path, &alert, false, 1000)
                            }) {
                            Ok(code) => webhook_status = Some(code),
                            Err(err) => {
                                eprintln!("deadman webhook warning: {err}");
                                webhook_error = Some(err);
                            }
                        }
                    }
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "subject_id": eval.subject_id,
                                "state": eval.state.as_str(),
                                "alert": eval.state.is_alert(),
                                "age_secs": eval.age_secs,
                                "detail": eval.detail,
                                "webhook_http_status": webhook_status,
                                "webhook_error": webhook_error,
                            })
                        );
                    } else {
                        println!(
                            "DEADMAN_CHECK subject={} state={} detail={}",
                            eval.subject_id,
                            eval.state.as_str(),
                            eval.detail
                        );
                    }
                    Ok(if eval.state.is_alert() { 1 } else { 0 })
                }
                "flap-sim" => {
                    let mut events: u64 = 200;
                    let mut max_queue: usize = 8;
                    let mut max_subjects: usize = 4;
                    let mut json = false;
                    let mut i = 2;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--events" => {
                                events = next_arg(&args, &mut i, "--events")?
                                    .parse::<u64>()
                                    .map_err(|_| "invalid --events".to_owned())?;
                            }
                            "--max-queue" => {
                                max_queue = next_arg(&args, &mut i, "--max-queue")?
                                    .parse::<usize>()
                                    .map_err(|_| "invalid --max-queue".to_owned())?;
                            }
                            "--max-subjects" => {
                                max_subjects = next_arg(&args, &mut i, "--max-subjects")?
                                    .parse::<usize>()
                                    .map_err(|_| "invalid --max-subjects".to_owned())?;
                            }
                            "--json" => json = true,
                            other => return Err(format!("unknown deadman flap-sim flag: {other}")),
                        }
                        i += 1;
                    }
                    let mut ctrl = FlapController::new(10, 60, max_queue, max_subjects)?;
                    let mut emitted = 0u64;
                    for idx in 0..events.min(10_000) {
                        let subj = if idx % 2 == 0 {
                            "svc-hot".to_owned()
                        } else {
                            format!("svc-{}", idx % (max_subjects as u64 * 3 + 1))
                        };
                        let eval = DeadmanEvaluation {
                            subject_id: subj,
                            state: DeadmanState::Stale,
                            age_secs: Some(90),
                            detail: "heartbeat_stale:age=90s>max=30s".to_owned(),
                        };
                        let alert = build_zero_secret_alert(&eval, 1_800_000_000 + idx, None)?;
                        if ctrl.should_notify(&alert) {
                            emitted += 1;
                            ctrl.enqueue_for_retry(alert);
                        }
                    }
                    let bounded = ctrl.queue_len() <= max_queue
                        && ctrl.tracked_subjects() <= max_subjects
                        && (events < 4 || ctrl.suppressed_count() > 0);
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "events": events.min(10_000),
                                "emitted": emitted,
                                "suppressed": ctrl.suppressed_count(),
                                "dropped_overflow": ctrl.dropped_overflow_count(),
                                "queue_len": ctrl.queue_len(),
                                "max_queue": max_queue,
                                "tracked_subjects": ctrl.tracked_subjects(),
                                "max_subjects": max_subjects,
                                "bounded_o1": bounded,
                            })
                        );
                    } else {
                        println!(
                            "DEADMAN_FLAP_SIM emitted={emitted} suppressed={} queue={}/{} subjects={}/{} bounded={bounded}",
                            ctrl.suppressed_count(),
                            ctrl.queue_len(),
                            max_queue,
                            ctrl.tracked_subjects(),
                            max_subjects
                        );
                    }
                    Ok(if bounded { 0 } else { 1 })
                }
                _ => Err("deadman subcommand must be `beat`, `check`, or `flap-sim`".to_owned()),
            }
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
                    let exp_layer = layer.ok_or_else(|| "--layer is required".to_owned())?;
                    let exp_scope = scope.ok_or_else(|| "--scope is required".to_owned())?;
                    let raw = read_regular_string_strict(&gp, MAX_GRANT_FILE_BYTES)?;
                    let pk_raw = read_regular_string_strict(&pp, MAX_KEY_FILE_BYTES)?;
                    let vk = VerifyingKey::from_bytes(&decode_hex32(&pk_raw)?)
                        .map_err(|_| "invalid Ed25519 public key".to_owned())?;
                    let now = now_unix.unwrap_or_else(now_unix_secs);
                    let res = serde_json::from_str::<serde_json::Value>(&raw)
                        .map_err(|e| format!("parse grant: {e}"))
                        .and_then(|v| TempExceptionGrant::from_json_value(&v))
                        .and_then(|grant| {
                            verify_temp_exception(&grant, &vk, &exp_layer, &exp_scope, now)
                                .map(|()| grant)
                        });
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "valid": res.is_ok(),
                                "error": res.as_ref().err(),
                                "exception_id": res.as_ref().ok().map(|g| g.exception_id.as_str()),
                            })
                        );
                    } else if let Ok(grant) = &res {
                        println!("EXCEPTION_VALID id={}", grant.exception_id);
                    } else if let Err(e) = &res {
                        eprintln!("EXCEPTION_DENIED: {e}");
                    }
                    Ok(if res.is_ok() { 0 } else { 3 })
                }
                _ => Err("exception subcommand must be `issue` or `verify`".to_owned()),
            }
        }
        "breakglass" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("");
            match sub {
                "open" => {
                    let mut id = None;
                    let mut layer = None;
                    let mut scope = None;
                    let mut reason = None;
                    let mut ttl_secs = None;
                    let mut key_id = None;
                    let mut secret_hex_file = None;
                    let mut ledger = None;
                    let mut out = None;
                    let mut now_unix = None;
                    let mut json = false;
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
                            "--key-id" => key_id = Some(next_arg(&args, &mut i, "--key-id")?),
                            "--secret-hex-file" => {
                                secret_hex_file = Some(PathBuf::from(next_arg(
                                    &args,
                                    &mut i,
                                    "--secret-hex-file",
                                )?));
                            }
                            "--ledger" => {
                                ledger = Some(PathBuf::from(next_arg(&args, &mut i, "--ledger")?));
                            }
                            "--out" => out = Some(PathBuf::from(next_arg(&args, &mut i, "--out")?)),
                            "--now-unix" => {
                                now_unix = Some(
                                    next_arg(&args, &mut i, "--now-unix")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --now-unix".to_owned())?,
                                );
                            }
                            "--json" => json = true,
                            other => return Err(format!("unknown breakglass open flag: {other}")),
                        }
                        i += 1;
                    }
                    let sk_path = secret_hex_file
                        .ok_or_else(|| "--secret-hex-file is required".to_owned())?;
                    let ledger_path = ledger.ok_or_else(|| "--ledger is required".to_owned())?;
                    if let Some(out_path) = &out
                        && let Ok(meta) = fs::symlink_metadata(out_path)
                        && (meta.file_type().is_symlink() || !meta.is_file())
                    {
                        return Err(format!(
                            "refusing symlink or non-regular output {}",
                            out_path.display()
                        ));
                    }
                    let sk = load_secret_signing_key(&sk_path)?;
                    let (grant, audit_entry) = open_breakglass(
                        &ledger_path,
                        BreakGlassOpenRequest {
                            grant_id: id.ok_or_else(|| "--id is required".to_owned())?,
                            layer: layer.ok_or_else(|| "--layer is required".to_owned())?,
                            scope: scope.ok_or_else(|| "--scope is required".to_owned())?,
                            reason: reason.ok_or_else(|| "--reason is required".to_owned())?,
                            ttl_secs: ttl_secs
                                .ok_or_else(|| "--ttl-secs is required".to_owned())?,
                            now_unix: now_unix.unwrap_or_else(now_unix_secs),
                            key_id: key_id.ok_or_else(|| "--key-id is required".to_owned())?,
                        },
                        &sk,
                    )?;
                    if let Some(out_path) = out {
                        let serialized = serde_json::to_string_pretty(&grant.to_json_value())
                            .map_err(|e| e.to_string())?;
                        write_atomic_0600(&out_path, format!("{serialized}\n").as_bytes())?;
                    }
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "grant": grant.to_json_value(),
                                "audit_entry": audit_entry.to_json_value(),
                            }))
                            .map_err(|e| e.to_string())?
                        );
                    } else {
                        println!(
                            "BREAKGLASS_OPENED id={} layer={} scope={} expires_at={} seq={}",
                            grant.grant_id,
                            grant.layer,
                            grant.scope,
                            grant.expires_at_unix,
                            audit_entry.seq
                        );
                    }
                    Ok(0)
                }
                "revoke" => {
                    let mut id = None;
                    let mut reason = None;
                    let mut key_id = None;
                    let mut secret_hex_file = None;
                    let mut ledger = None;
                    let mut now_unix = None;
                    let mut json = false;
                    let mut i = 2;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--id" => id = Some(next_arg(&args, &mut i, "--id")?),
                            "--reason" => reason = Some(next_arg(&args, &mut i, "--reason")?),
                            "--key-id" => key_id = Some(next_arg(&args, &mut i, "--key-id")?),
                            "--secret-hex-file" => {
                                secret_hex_file = Some(PathBuf::from(next_arg(
                                    &args,
                                    &mut i,
                                    "--secret-hex-file",
                                )?));
                            }
                            "--ledger" => {
                                ledger = Some(PathBuf::from(next_arg(&args, &mut i, "--ledger")?));
                            }
                            "--now-unix" => {
                                now_unix = Some(
                                    next_arg(&args, &mut i, "--now-unix")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --now-unix".to_owned())?,
                                );
                            }
                            "--json" => json = true,
                            other => {
                                return Err(format!("unknown breakglass revoke flag: {other}"));
                            }
                        }
                        i += 1;
                    }
                    let sk = load_secret_signing_key(
                        &secret_hex_file
                            .ok_or_else(|| "--secret-hex-file is required".to_owned())?,
                    )?;
                    let ledger_path = ledger.ok_or_else(|| "--ledger is required".to_owned())?;
                    let audit_entry = revoke_breakglass(
                        &ledger_path,
                        BreakGlassRevokeRequest {
                            grant_id: id.ok_or_else(|| "--id is required".to_owned())?,
                            reason: reason.ok_or_else(|| "--reason is required".to_owned())?,
                            now_unix: now_unix.unwrap_or_else(now_unix_secs),
                            key_id: key_id.ok_or_else(|| "--key-id is required".to_owned())?,
                        },
                        &sk,
                    )?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "revoked": true,
                                "audit_entry": audit_entry.to_json_value(),
                            }))
                            .map_err(|e| e.to_string())?
                        );
                    } else {
                        println!(
                            "BREAKGLASS_REVOKED id={} seq={}",
                            audit_entry.grant_id, audit_entry.seq
                        );
                    }
                    Ok(0)
                }
                "status" | "audit" => {
                    let is_audit = sub == "audit";
                    let mut ledger = None;
                    let mut pub_hex_file = None;
                    let mut grant_file = None;
                    let mut exp_layer = None;
                    let mut exp_scope = None;
                    let mut min_seq = None;
                    let mut expected_tip_sha256 = None;
                    let mut now_unix = None;
                    let mut json = false;
                    let mut i = 2;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--ledger" => {
                                ledger = Some(PathBuf::from(next_arg(&args, &mut i, "--ledger")?));
                            }
                            "--public-hex-file" => {
                                pub_hex_file = Some(PathBuf::from(next_arg(
                                    &args,
                                    &mut i,
                                    "--public-hex-file",
                                )?));
                            }
                            "--grant" if !is_audit => {
                                grant_file =
                                    Some(PathBuf::from(next_arg(&args, &mut i, "--grant")?));
                            }
                            "--layer" if !is_audit => {
                                exp_layer = Some(next_arg(&args, &mut i, "--layer")?);
                            }
                            "--scope" if !is_audit => {
                                exp_scope = Some(next_arg(&args, &mut i, "--scope")?);
                            }
                            "--min-seq" => {
                                min_seq = Some(
                                    next_arg(&args, &mut i, "--min-seq")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --min-seq".to_owned())?,
                                );
                            }
                            "--expected-tip-sha256" => {
                                expected_tip_sha256 =
                                    Some(next_arg(&args, &mut i, "--expected-tip-sha256")?);
                            }
                            "--now-unix" => {
                                now_unix = Some(
                                    next_arg(&args, &mut i, "--now-unix")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --now-unix".to_owned())?,
                                );
                            }
                            "--json" => json = true,
                            other => {
                                return Err(format!("unknown breakglass {sub} flag: {other}"));
                            }
                        }
                        i += 1;
                    }
                    if grant_file.is_some() && (exp_layer.is_none() || exp_scope.is_none()) {
                        return Err(
                            "--grant requires --layer and --scope on `breakglass status`"
                                .to_owned(),
                        );
                    }
                    let ledger_path = ledger.ok_or_else(|| "--ledger is required".to_owned())?;
                    let pk_path = pub_hex_file.ok_or_else(|| {
                        "--public-hex-file is required (unsigned breakglass evaluation is forbidden)"
                            .to_owned()
                    })?;
                    let pk_raw = read_regular_string_strict(&pk_path, MAX_KEY_FILE_BYTES)?;
                    let vk = VerifyingKey::from_bytes(&decode_hex32(&pk_raw)?)
                        .map_err(|_| "invalid Ed25519 public key".to_owned())?;
                    let now = now_unix.unwrap_or_else(now_unix_secs);

                    let allow_missing =
                        !is_audit && min_seq.unwrap_or(0) == 0 && expected_tip_sha256.is_none();
                    let eval_res = load_breakglass_ledger(&ledger_path, allow_missing)
                        .and_then(|entries| {
                            evaluate_breakglass_state_with_pin(
                                &entries,
                                &vk,
                                now,
                                min_seq,
                                expected_tip_sha256.as_deref(),
                            )
                            .map(|state| (entries, state))
                        })
                        .and_then(|(entries, state)| {
                            if let Some(gp) = &grant_file {
                                let g_raw = read_regular_string_strict(gp, MAX_GRANT_FILE_BYTES)?;
                                let g_val: serde_json::Value = serde_json::from_str(&g_raw)
                                    .map_err(|e| format!("parse grant: {e}"))?;
                                let grant = BreakGlassGrantV1::from_json_value(&g_val)?;
                                verify_breakglass_grant(
                                    &grant,
                                    &vk,
                                    exp_layer.as_deref().unwrap_or(""),
                                    exp_scope.as_deref().unwrap_or(""),
                                    now,
                                )?;
                                let active_in_ledger = state.active_grants.iter().any(|a| {
                                    a.grant_id == grant.grant_id
                                        && a.layer == grant.layer
                                        && a.scope == grant.scope
                                        && a.expires_at_unix == grant.expires_at_unix
                                });
                                if !active_in_ledger {
                                    return Err(
                                        "grant is absent or revoked in breakglass audit ledger"
                                            .to_owned(),
                                    );
                                }
                            }
                            Ok((entries, state))
                        });
                    match eval_res {
                        Ok((entries, state)) => {
                            if json {
                                if is_audit {
                                    let entry_vals: Vec<serde_json::Value> = entries
                                        .iter()
                                        .map(breakglass_ops::BreakGlassAuditEntryV1::to_json_value)
                                        .collect();
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&serde_json::json!({
                                            "valid": true,
                                            "schema_version": BREAKGLASS_AUDIT_SCHEMA_V1,
                                            "state": state.to_json_value(),
                                            "entries": entry_vals,
                                        }))
                                        .map_err(|e| e.to_string())?
                                    );
                                } else {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&state.to_json_value())
                                            .map_err(|e| e.to_string())?
                                    );
                                }
                            } else if is_audit {
                                println!(
                                    "BREAKGLASS_AUDIT_VALID entries={} tip={} active={} expired={} revoked={}",
                                    state.ledger_entries_verified,
                                    state.chain_tip_hash,
                                    state.active_count,
                                    state.expired_count,
                                    state.revoked_count
                                );
                            } else {
                                println!(
                                    "BREAKGLASS_STATUS engaged={} active={} expired={} revoked={}",
                                    state.breakglass_engaged,
                                    state.active_count,
                                    state.expired_count,
                                    state.revoked_count
                                );
                            }
                            Ok(0)
                        }
                        Err(_) => {
                            // Emit static zero-path, zero-secret error codes so host paths never leak.
                            if json {
                                println!(
                                    "{}",
                                    serde_json::json!({
                                        "valid": false,
                                        "schema_version": if is_audit {
                                            BREAKGLASS_AUDIT_SCHEMA_V1
                                        } else {
                                            BREAKGLASS_STATUS_SCHEMA_V1
                                        },
                                        "error": "breakglass_ledger_verification_failed",
                                    })
                                );
                            } else {
                                eprintln!(
                                    "BREAKGLASS_INVALID: breakglass_ledger_verification_failed"
                                );
                            }
                            Ok(3)
                        }
                    }
                }
                _ => Err(
                    "breakglass subcommand must be `open`, `revoke`, `status`, or `audit`"
                        .to_owned(),
                ),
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

        // Bridge export -> validate roundtrip (unsigned & signed) + tamper fail-closed.
        let st_dir = base.join("state");
        fs::create_dir_all(&st_dir).unwrap();
        fs::set_permissions(&st_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(st_dir.join(".metadata_never_index"), b"").unwrap();
        fs::write(
            st_dir.join("trust-bundle.json"),
            serde_json::to_vec(&serde_json::json!({
                "bundle_epoch": 3,
                "active_keys": [{"key_id": "mb-k2", "not_after_unix": 1800200000u64}],
                "revocations": []
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            st_dir.join("l2-alerts-status.json"),
            b"{\"received_count\":0,\"rejected_count\":0}",
        )
        .unwrap();
        fs::write(
            st_dir.join("l3-pf-status.json"),
            b"{\"mode\":\"audit_only\",\"healthy\":true}",
        )
        .unwrap();
        fs::write(
            st_dir.join("ready.json"),
            b"{\"status\":\"ready\",\"listen\":\"127.0.0.1:18080\",\"adoption_source\":\"launchd_socket\"}",
        )
        .unwrap();
        fs::write(
            st_dir.join("l5-runtime-status.json"),
            b"{\"seatbelt_enforced\":true,\"sql_guard_enforced\":true,\"blocked_events\":0}",
        )
        .unwrap();
        fs::write(
            st_dir.join("hygiene-status.json"),
            b"{\"macos_hygiene_eligible\":true}",
        )
        .unwrap();
        fs::write(
            st_dir.join("bft-quorum-status.json"),
            b"{\"nodes_online\":4,\"quorum_required\":3,\"wal_tip_consistent\":true}",
        )
        .unwrap();

        let bridge_out = base.join("bridge.json");
        let bexp = run(vec![
            "bridge".into(),
            "export".into(),
            "--state-dir".into(),
            st_dir.display().to_string(),
            "--host-id".into(),
            "mac-mini-hub".into(),
            "--release-version".into(),
            "0.23.0".into(),
            "--binary-sha256".into(),
            "a".repeat(64),
            "--secret-hex-file".into(),
            sk_file.display().to_string(),
            "--out".into(),
            bridge_out.display().to_string(),
            "--now-unix".into(),
            "1800000000".into(),
        ])
        .unwrap();
        assert_eq!(bexp, 0);
        let bval = run(vec![
            "bridge".into(),
            "validate".into(),
            "--input".into(),
            bridge_out.display().to_string(),
            "--public-hex-file".into(),
            pk_file.display().to_string(),
            "--max-age-secs".into(),
            "300".into(),
            "--now-unix".into(),
            "1800000060".into(),
            "--json".into(),
        ])
        .unwrap();
        assert_eq!(bval, 0);

        // Stale bridge snapshot must return exit code 3.
        let bstale = run(vec![
            "bridge".into(),
            "validate".into(),
            "--input".into(),
            bridge_out.display().to_string(),
            "--public-hex-file".into(),
            pk_file.display().to_string(),
            "--max-age-secs".into(),
            "300".into(),
            "--now-unix".into(),
            "1800000500".into(),
        ])
        .unwrap();
        assert_eq!(bstale, 3);

        // Break-Glass CLI end-to-end: open -> status -> post-TTL auto-relock -> revoke -> audit -> tamper fail-closed.
        let bg_ledger = base.join("breakglass.jsonl");
        let bg_grant = base.join("breakglass-grant.json");

        // Reject TTL > 900s, scope wildcard/`all`, and secret/path in reason on CLI.
        assert!(
            run(vec![
                "breakglass".into(),
                "open".into(),
                "--id".into(),
                "bg-bad-ttl".into(),
                "--layer".into(),
                "L4".into(),
                "--scope".into(),
                "proxy.hotfix".into(),
                "--reason".into(),
                "emergency cert rotation triage".into(),
                "--ttl-secs".into(),
                "901".into(),
                "--key-id".into(),
                "hub-root".into(),
                "--secret-hex-file".into(),
                sk_file.display().to_string(),
                "--ledger".into(),
                bg_ledger.display().to_string(),
                "--now-unix".into(),
                "1800000000".into(),
            ])
            .is_err()
        );
        assert!(
            run(vec![
                "breakglass".into(),
                "open".into(),
                "--id".into(),
                "bg-bad-scope".into(),
                "--layer".into(),
                "L4".into(),
                "--scope".into(),
                "all".into(),
                "--reason".into(),
                "emergency cert rotation triage".into(),
                "--ttl-secs".into(),
                "300".into(),
                "--key-id".into(),
                "hub-root".into(),
                "--secret-hex-file".into(),
                sk_file.display().to_string(),
                "--ledger".into(),
                bg_ledger.display().to_string(),
                "--now-unix".into(),
                "1800000000".into(),
            ])
            .is_err()
        );

        // Missing --public-hex-file on status/audit must be rejected fail-closed.
        assert!(
            run(vec![
                "breakglass".into(),
                "status".into(),
                "--ledger".into(),
                bg_ledger.display().to_string(),
            ])
            .is_err()
        );

        // Valid open writes 0600 ledger + 0600 grant.
        let bg_open1 = run(vec![
            "breakglass".into(),
            "open".into(),
            "--id".into(),
            "bg-cli-1".into(),
            "--layer".into(),
            "L4".into(),
            "--scope".into(),
            "proxy.hotfix".into(),
            "--reason".into(),
            "emergency cert rotation triage".into(),
            "--ttl-secs".into(),
            "300".into(),
            "--key-id".into(),
            "hub-root".into(),
            "--secret-hex-file".into(),
            sk_file.display().to_string(),
            "--ledger".into(),
            bg_ledger.display().to_string(),
            "--out".into(),
            bg_grant.display().to_string(),
            "--now-unix".into(),
            "1800000000".into(),
            "--json".into(),
        ])
        .unwrap();
        assert_eq!(bg_open1, 0);
        assert_eq!(
            fs::symlink_metadata(&bg_ledger)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(&bg_grant)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Open second grant and explicitly revoke it; verify status & audit pass.
        assert_eq!(
            run(vec![
                "breakglass".into(),
                "open".into(),
                "--id".into(),
                "bg-cli-2".into(),
                "--layer".into(),
                "L5".into(),
                "--scope".into(),
                "db.readonly".into(),
                "--reason".into(),
                "emergency billing verification".into(),
                "--ttl-secs".into(),
                "600".into(),
                "--key-id".into(),
                "hub-root".into(),
                "--secret-hex-file".into(),
                sk_file.display().to_string(),
                "--ledger".into(),
                bg_ledger.display().to_string(),
                "--now-unix".into(),
                "1800000030".into(),
            ])
            .unwrap(),
            0
        );
        assert_eq!(
            run(vec![
                "breakglass".into(),
                "revoke".into(),
                "--id".into(),
                "bg-cli-2".into(),
                "--reason".into(),
                "verification complete early".into(),
                "--key-id".into(),
                "hub-root".into(),
                "--secret-hex-file".into(),
                sk_file.display().to_string(),
                "--ledger".into(),
                bg_ledger.display().to_string(),
                "--now-unix".into(),
                "1800000060".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        // Active grant verified against both grant JSON + hash-chained ledger; auto-relocked after 300s TTL.
        assert_eq!(
            run(vec![
                "breakglass".into(),
                "status".into(),
                "--ledger".into(),
                bg_ledger.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--grant".into(),
                bg_grant.display().to_string(),
                "--layer".into(),
                "L4".into(),
                "--scope".into(),
                "proxy.hotfix".into(),
                "--now-unix".into(),
                "1800000100".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        assert_eq!(
            run(vec![
                "breakglass".into(),
                "status".into(),
                "--ledger".into(),
                bg_ledger.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--grant".into(),
                bg_grant.display().to_string(),
                "--layer".into(),
                "L4".into(),
                "--scope".into(),
                "proxy.hotfix".into(),
                "--now-unix".into(),
                "1800000400".into(),
                "--json".into(),
            ])
            .unwrap(),
            3
        );
        assert_eq!(
            run(vec![
                "breakglass".into(),
                "status".into(),
                "--ledger".into(),
                bg_ledger.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--now-unix".into(),
                "1800000400".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        assert_eq!(
            run(vec![
                "breakglass".into(),
                "audit".into(),
                "--ledger".into(),
                bg_ledger.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--min-seq".into(),
                "3".into(),
                "--now-unix".into(),
                "1800000400".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        // Truncated ledger simulation: `--min-seq 4` on a 3-entry ledger must fail closed (exit code 3).
        assert_eq!(
            run(vec![
                "breakglass".into(),
                "status".into(),
                "--ledger".into(),
                bg_ledger.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--min-seq".into(),
                "4".into(),
                "--now-unix".into(),
                "1800000400".into(),
                "--json".into(),
            ])
            .unwrap(),
            3
        );
        assert_eq!(
            run(vec![
                "breakglass".into(),
                "audit".into(),
                "--ledger".into(),
                bg_ledger.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--min-seq".into(),
                "4".into(),
                "--now-unix".into(),
                "1800000400".into(),
                "--json".into(),
            ])
            .unwrap(),
            3
        );

        // 1-byte tamper in ledger file must return exit code 3 on both status and audit.
        let mut raw_ledger = fs::read_to_string(&bg_ledger).unwrap();
        raw_ledger = raw_ledger.replacen("proxy.hotfix", "proxy.hotfiX", 1);
        fs::write(&bg_ledger, raw_ledger).unwrap();
        assert_eq!(
            run(vec![
                "breakglass".into(),
                "status".into(),
                "--ledger".into(),
                bg_ledger.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--now-unix".into(),
                "1800000400".into(),
                "--json".into(),
            ])
            .unwrap(),
            3
        );
        assert_eq!(
            run(vec![
                "breakglass".into(),
                "audit".into(),
                "--ledger".into(),
                bg_ledger.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--now-unix".into(),
                "1800000400".into(),
                "--json".into(),
            ])
            .unwrap(),
            3
        );

        // Lv 67: Bridge v1.1 export & validate CLI roundtrip with breakglass, ab-state, dr-report, sla-json.
        let bg_v11_ledger = base.join("bg-v11.jsonl");
        assert_eq!(
            run(vec![
                "breakglass".into(),
                "open".into(),
                "--id".into(),
                "bg-v11-1".into(),
                "--layer".into(),
                "L4".into(),
                "--scope".into(),
                "proxy.diag".into(),
                "--reason".into(),
                "emergency latency inspection".into(),
                "--ttl-secs".into(),
                "300".into(),
                "--key-id".into(),
                "hub-root".into(),
                "--secret-hex-file".into(),
                sk_file.display().to_string(),
                "--ledger".into(),
                bg_v11_ledger.display().to_string(),
                "--now-unix".into(),
                "1800000000".into(),
            ])
            .unwrap(),
            0
        );
        let ab_state_json = base.join("ab-state.json");
        fs::write(
            &ab_state_json,
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema_version": "veil-ab-deploy-state.v1",
                "bin_name": "veil-proxy",
                "active_slot": "slot_b",
                "active_version": "0.24.0",
                "active_sha256": "a".repeat(64),
                "previous_slot": "slot_a",
                "previous_version": "0.23.0",
                "previous_sha256": "b".repeat(64),
                "rollback_count": 1,
                "consecutive_rollbacks": 0,
                "max_consecutive_rollbacks": 3,
                "last_rollback_ms": 95,
                "boot_loop_tripped": false
            }))
            .unwrap(),
        )
        .unwrap();
        let dr_rep_json = base.join("dr-report.json");
        fs::write(
            &dr_rep_json,
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema_version": "veil-dr-drill-report.v1",
                "bundle_id": "dr-01",
                "source_host_id": "mac-mini-hub",
                "target_host_id": "linux-standby",
                "verified_at_unix": 1799999950u64,
                "restored_trust_epoch": 4,
                "revoked_device_id": "lost-mb",
                "revoked_key_id": "lost-k1",
                "replacement_key_id": "standby-k2",
                "policy_sha256": "c".repeat(64),
                "audit_chain_tip_sha256": "d".repeat(64),
                "audit_chain_seq": 19,
                "audit_entries_lost": 0,
                "restored_ok": true,
                "lost_key_rejected": true,
                "new_key_accepted": true,
                "audit_chain_intact": true,
                "secret_leaked_bytes": 0,
                "rpo_secs": 10,
                "rto_ms": 12
            }))
            .unwrap(),
        )
        .unwrap();
        let sla_file = base.join("sla.json");
        fs::write(
            &sla_file,
            serde_json::to_vec_pretty(&serde_json::json!({
                "p50_latency_ms": 0.45,
                "p99_latency_ms": 1.92,
                "fp_rate_ppm": 0,
                "rss_slope_kib_per_hour": -0.5,
                "disk_usage_pct": 28.75
            }))
            .unwrap(),
        )
        .unwrap();

        // Passing v1.1 flags without --schema-v1-1 must fail closed so v1 stays untouched.
        assert!(
            run(vec![
                "bridge".into(),
                "export".into(),
                "--state-dir".into(),
                st_dir.display().to_string(),
                "--host-id".into(),
                "mac-mini-hub".into(),
                "--binary-sha256".into(),
                "a".repeat(64),
                "--ab-state".into(),
                ab_state_json.display().to_string(),
            ])
            .is_err()
        );

        let bridge_v11_out = base.join("bridge-v11.json");
        assert_eq!(
            run(vec![
                "bridge".into(),
                "export".into(),
                "--schema-v1-1".into(),
                "--state-dir".into(),
                st_dir.display().to_string(),
                "--host-id".into(),
                "mac-mini-hub".into(),
                "--release-version".into(),
                "0.24.0".into(),
                "--binary-sha256".into(),
                "a".repeat(64),
                "--breakglass-ledger".into(),
                bg_v11_ledger.display().to_string(),
                "--ab-state".into(),
                ab_state_json.display().to_string(),
                "--dr-report".into(),
                dr_rep_json.display().to_string(),
                "--sla-json".into(),
                sla_file.display().to_string(),
                "--secret-hex-file".into(),
                sk_file.display().to_string(),
                "--out".into(),
                bridge_v11_out.display().to_string(),
                "--now-unix".into(),
                "1800000010".into(),
            ])
            .unwrap(),
            0
        );
        assert_eq!(
            run(vec![
                "bridge".into(),
                "validate".into(),
                "--input".into(),
                bridge_v11_out.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--max-age-secs".into(),
                "300".into(),
                "--now-unix".into(),
                "1800000030".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        let raw_v11 = fs::read_to_string(&bridge_v11_out).unwrap();
        let parsed_v11: serde_json::Value = serde_json::from_str(&raw_v11).unwrap();
        assert_eq!(parsed_v11["schema_version"], "veil-home-bridge.v1.1");
        assert_eq!(parsed_v11["breakglass"]["active_count"], 1);
        assert_eq!(parsed_v11["ab_deploy"]["active_slot"], "slot_b");
        assert_eq!(parsed_v11["dr"]["revoked_lost_key_rejected"], true);
        assert_eq!(parsed_v11["sla"]["p99_latency_ms_x1000"], 1920);

        // 1-byte tamper in v1.1 SLA telemetry must fail validation (exit code 3).
        let tampered_v11 = base.join("bridge-v11-tampered.json");
        fs::write(
            &tampered_v11,
            raw_v11.replacen("\"rollback_count\": 1", "\"rollback_count\": 0", 1),
        )
        .unwrap();
        assert_eq!(
            run(vec![
                "bridge".into(),
                "validate".into(),
                "--input".into(),
                tampered_v11.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--now-unix".into(),
                "1800000030".into(),
            ])
            .unwrap(),
            3
        );

        // R2A-09: Truncated Break-Glass ledger must fail closed when `--breakglass-min-seq` is passed.
        let bridge_pin_fail_out = base.join("bridge-v11-pin-fail.json");
        assert!(
            run(vec![
                "bridge".into(),
                "export".into(),
                "--schema-v1-1".into(),
                "--state-dir".into(),
                st_dir.display().to_string(),
                "--host-id".into(),
                "mac-mini-hub".into(),
                "--release-version".into(),
                "0.24.0".into(),
                "--binary-sha256".into(),
                "a".repeat(64),
                "--breakglass-ledger".into(),
                bg_v11_ledger.display().to_string(),
                "--breakglass-min-seq".into(),
                "2".into(),
                "--secret-hex-file".into(),
                sk_file.display().to_string(),
                "--out".into(),
                bridge_pin_fail_out.display().to_string(),
                "--now-unix".into(),
                "1800000010".into(),
            ])
            .is_err(),
            "truncated 1-entry ledger must fail closed when --breakglass-min-seq 2 is passed"
        );
        assert!(
            !bridge_pin_fail_out.exists(),
            "pin-failed bridge export must not write output snapshot"
        );

        // Passing matching `--breakglass-min-seq 1` succeeds cleanly.
        let bridge_pin_ok_out = base.join("bridge-v11-pin-ok.json");
        assert_eq!(
            run(vec![
                "bridge".into(),
                "export".into(),
                "--schema-v1-1".into(),
                "--state-dir".into(),
                st_dir.display().to_string(),
                "--host-id".into(),
                "mac-mini-hub".into(),
                "--release-version".into(),
                "0.24.0".into(),
                "--binary-sha256".into(),
                "a".repeat(64),
                "--breakglass-ledger".into(),
                bg_v11_ledger.display().to_string(),
                "--breakglass-min-seq".into(),
                "1".into(),
                "--secret-hex-file".into(),
                sk_file.display().to_string(),
                "--out".into(),
                bridge_pin_ok_out.display().to_string(),
                "--now-unix".into(),
                "1800000010".into(),
            ])
            .unwrap(),
            0
        );

        let _ = fs::remove_dir_all(&base);
    }
}
