//! Lightweight Pure-Rust unified L1-L7 observability & short-TTL exception CLI (`veil-status`).

#[allow(dead_code)]
#[path = "../resilience/ab_deploy_ops.rs"]
mod ab_deploy_ops;
#[allow(dead_code)]
#[path = "../resilience/binary_drift.rs"]
mod binary_drift;
#[path = "../resilience/breakglass_ops.rs"]
mod breakglass_ops;
#[path = "../resilience/deadman_ops.rs"]
mod deadman_ops;
#[allow(dead_code)]
#[path = "../resilience/defense_scorecard.rs"]
mod defense_scorecard;
#[allow(dead_code)]
#[path = "../resilience/dr_ops.rs"]
mod dr_ops;
#[path = "../resilience/home_bridge.rs"]
mod home_bridge;
#[allow(dead_code)]
#[path = "../resilience/provenance.rs"]
mod provenance;
#[path = "../resilience/status_ops.rs"]
mod status_ops;

use ab_deploy_ops::AbDeployStateV1;
use binary_drift::{
    BinaryDriftCheckRequest, check_binary_drift, reject_symlink_ancestors_and_parent_traversal,
    sign_sums_manifest_file, write_binary_drift_report_file,
};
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
use defense_scorecard::{HomeDefenseScorecardV1, verify_defense_scorecard};
use dr_ops::DrDrillReportV1;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use home_bridge::{
    BridgeAbDeploySummary, BridgeBreakGlassSummary, BridgeDefenseScorecardSummary, BridgeDrSummary,
    BridgeSlaSummary, HomeBridgeExportOptions, HomeBridgeSnapshotV1, HomeBridgeTelemetryV1_1,
    contains_local_path_leak, export_home_bridge_snapshot, export_home_bridge_snapshot_v1_1,
    validate_home_bridge_snapshot,
};
use sha2::{Digest, Sha256};
use status_ops::{
    LayerHealth, MAX_STATE_FILE_BYTES, TempExceptionGrant, TempExceptionIssueRequest,
    append_exception_record, combine_health, contains_secret_like_token, encode_hex_lower,
    inspect_stack_status, issue_temp_exception, now_unix_secs, verify_temp_exception,
};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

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
                        [--defense-scorecard PATH] [--defense-scorecard-public-hex-file PATH]
                        [--allow-unsigned-scorecard] [--recent-locks N] [--recent-unlocks N]
                        [--secret-hex-file PATH] [--out PATH] [--now-unix TS]
  veil-status bridge validate --input PATH (--public-hex-file PATH | --allow-unsigned)
                        [--max-age-secs SECS] [--now-unix TS] [--json]
  veil-status home-check --node PATH [--node PATH ...] (--public-hex-file PATH | --allow-unsigned)
                        [--max-age-secs SECS] [--now-unix TS] [--json]
  veil-status notify (--input PATH | --node PATH [--node PATH ...]) (--public-hex-file PATH | --allow-unsigned)
                        --channel loopback-webhook|macos-dry-run|macos-live
                        [--state-file PATH] [--cooldown-secs SECS]
                        [--webhook-addr 127.0.0.1:PORT] [--webhook-path PATH]
                        [--alert-secret-hex-file PATH] [--max-age-secs SECS] [--now-unix TS] [--json]
  veil-status binary-drift [check] --bin-dir DIR [--sums-file PATH]...
                        [--sums-sig-file PATH --sums-public-hex-file PATH]
                        [--slsa-bundle PATH]... [--binary NAME]... [--out PATH] [--now-unix TS] [--json]
  veil-status binary-drift sign-sums --sums-file PATH --secret-hex-file PATH --out PATH [--json]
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
    reject_symlink_ancestors_and_parent_traversal(path)?;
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
    reject_symlink_ancestors_and_parent_traversal(path)?;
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
                    let mut defense_scorecard_file: Option<PathBuf> = None;
                    let mut defense_scorecard_pub_file: Option<PathBuf> = None;
                    let mut allow_unsigned_scorecard = false;
                    let mut recent_locks: Option<u64> = None;
                    let mut recent_unlocks: Option<u64> = None;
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
                            "--defense-scorecard" => {
                                defense_scorecard_file = Some(PathBuf::from(next_arg(
                                    &args,
                                    &mut i,
                                    "--defense-scorecard",
                                )?));
                            }
                            "--defense-scorecard-public-hex-file" => {
                                defense_scorecard_pub_file = Some(PathBuf::from(next_arg(
                                    &args,
                                    &mut i,
                                    "--defense-scorecard-public-hex-file",
                                )?));
                            }
                            "--allow-unsigned-scorecard" => allow_unsigned_scorecard = true,
                            "--recent-locks" => {
                                recent_locks = Some(
                                    next_arg(&args, &mut i, "--recent-locks")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --recent-locks".to_owned())?,
                                );
                            }
                            "--recent-unlocks" => {
                                recent_unlocks = Some(
                                    next_arg(&args, &mut i, "--recent-unlocks")?
                                        .parse::<u64>()
                                        .map_err(|_| "invalid --recent-unlocks".to_owned())?,
                                );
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
                            || sla_json_file.is_some()
                            || defense_scorecard_file.is_some()
                            || defense_scorecard_pub_file.is_some()
                            || allow_unsigned_scorecard
                            || recent_locks.is_some()
                            || recent_unlocks.is_some())
                    {
                        return Err(
                            "v1.1 telemetry flags (--breakglass-ledger, --breakglass-min-seq, --breakglass-expected-tip-sha256, --ab-state, --dr-report, --sla-json, --defense-scorecard, --defense-scorecard-public-hex-file, --allow-unsigned-scorecard, --recent-locks, --recent-unlocks) require --schema-v1-1"
                                .to_owned(),
                        );
                    }
                    if defense_scorecard_file.is_none()
                        && (recent_locks.is_some()
                            || recent_unlocks.is_some()
                            || defense_scorecard_pub_file.is_some()
                            || allow_unsigned_scorecard)
                    {
                        return Err(
                            "--defense-scorecard-public-hex-file, --allow-unsigned-scorecard, --recent-locks, and --recent-unlocks require --defense-scorecard"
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
                                    Ok(st) => {
                                        let min_remaining_ttl_secs = st
                                            .active_grants
                                            .iter()
                                            .map(|g| g.remaining_ttl_secs)
                                            .min();
                                        let max_expires_at_unix = st
                                            .active_grants
                                            .iter()
                                            .map(|g| g.expires_at_unix)
                                            .max();
                                        Some(BridgeBreakGlassSummary {
                                            active_count: st.active_count,
                                            expired_count: st.expired_count,
                                            revoked_count: st.revoked_count,
                                            chain_valid: true,
                                            min_remaining_ttl_secs,
                                            max_expires_at_unix,
                                        })
                                    }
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
                                        min_remaining_ttl_secs: None,
                                        max_expires_at_unix: None,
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
                        let defense_scorecard = match defense_scorecard_file {
                            Some(p) => {
                                let raw = read_regular_string_strict(&p, MAX_STATE_FILE_BYTES)?;
                                let val: serde_json::Value = serde_json::from_str(&raw)
                                    .map_err(|e| format!("parse --defense-scorecard JSON: {e}"))?;
                                let sc = HomeDefenseScorecardV1::from_json_value(&val)?;
                                let sc_vk = match &defense_scorecard_pub_file {
                                    Some(pp) => {
                                        let pk_raw =
                                            read_regular_string_strict(pp, MAX_KEY_FILE_BYTES)?;
                                        Some(
                                            VerifyingKey::from_bytes(&decode_hex32(&pk_raw)?)
                                                .map_err(|_| {
                                                    "invalid Ed25519 public key".to_owned()
                                                })?,
                                        )
                                    }
                                    None if allow_unsigned_scorecard => None,
                                    None => match sk.as_ref() {
                                        Some(key) => Some(key.verifying_key()),
                                        None => {
                                            return Err(
                                                "--defense-scorecard requires --defense-scorecard-public-hex-file (or --secret-hex-file matching signer) or explicit --allow-unsigned-scorecard"
                                                    .to_owned(),
                                            );
                                        }
                                    },
                                };
                                verify_defense_scorecard(&sc, sc_vk.as_ref())?;
                                Some(BridgeDefenseScorecardSummary {
                                    coverage_pct_x100: sc.coverage_pct_x100,
                                    covered_threats: sc.covered_threats,
                                    total_threats: sc.total_threats,
                                    tier1_count: sc.tier1_count,
                                    tier2_count: sc.tier2_count,
                                    tier3_count: sc.tier3_count,
                                    out_of_scope_count: sc.out_of_scope_count,
                                    recent_locks: recent_locks.unwrap_or(0),
                                    recent_unlocks: recent_unlocks.unwrap_or(0),
                                    scorecard_sha256: sc.content_sha256,
                                })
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
                                defense_scorecard,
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
        "home-check" => run_home_check(&args[1..]),
        "notify" => run_notify(&args[1..]),
        "binary-drift" => run_binary_drift(&args[1..]),
        other => Err(format!("unknown subcommand `{other}`. Run --help.")),
    }
}

const MAX_COCKPIT_NODES: usize = 64;
const MAX_NOTIFY_COOLDOWN_SECS: u64 = 86_400;
const HOME_COCKPIT_SCHEMA_V1: &str = "veil-home-cockpit.v1";
const HOME_NOTIFICATION_SCHEMA_V1: &str = "veil-home-notification.v1";
const HOME_NOTIFY_STATE_SCHEMA_V1: &str = "veil-home-notify-state.v1";
const HOME_NOTIFICATION_DOMAIN_V1: &[u8] = b"VEIL_HOME_NOTIFICATION_V1\0";

fn contains_pii_pattern(text: &str) -> bool {
    // Email pattern check: non-empty local@domain.tld
    for tok in text.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '(' | ')' | '<' | '>')
    }) {
        if let Some((local, domain)) = tok.split_once('@')
            && !local.is_empty()
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
            && local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
            && domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return true;
        }
    }
    // Phone number pattern check: contiguous phone-like span with >= 10 digits and phone separators
    let mut digits = 0usize;
    let mut has_sep = false;
    let mut has_plus = false;
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            digits += 1;
        } else if matches!(ch, '-' | ' ' | '(' | ')') && digits > 0 {
            has_sep = true;
        } else if ch == '+' && digits == 0 {
            has_plus = true;
        } else {
            if digits >= 10 && (has_sep || has_plus) {
                return true;
            }
            digits = 0;
            has_sep = false;
            has_plus = false;
        }
    }
    digits >= 10 && (has_sep || has_plus)
}

fn validate_clean_notification_text(field: &str, text: &str, max_len: usize) -> Result<(), String> {
    if text.is_empty() || text.len() > max_len {
        return Err(format!("{field} must be 1..={max_len} bytes"));
    }
    if text.chars().any(|c| c.is_control() || !c.is_ascii()) {
        return Err(format!(
            "{field} must be printable ASCII without control chars"
        ));
    }
    if text
        .bytes()
        .any(|b| matches!(b, b'`' | b'$' | b';' | b'|' | b'&' | b'\\' | b'"' | b'\''))
    {
        return Err(format!("{field} forbids shell/AppleScript metacharacters"));
    }
    if contains_secret_like_token(text) {
        return Err(format!("refusing {field} containing secret-like token"));
    }
    if contains_local_path_leak(text) {
        return Err(format!("refusing {field} containing local host path"));
    }
    if contains_pii_pattern(text) {
        return Err(format!("refusing {field} containing PII (email/phone)"));
    }
    Ok(())
}

fn run_home_check(args: &[String]) -> Result<i32, String> {
    let mut node_paths: Vec<PathBuf> = Vec::new();
    let mut pub_hex_file: Option<PathBuf> = None;
    let mut allow_unsigned = false;
    let mut max_age_secs: u64 = 300;
    let mut now_unix: Option<u64> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--node" => node_paths.push(PathBuf::from(next_arg(args, &mut i, "--node")?)),
            "--public-hex-file" => {
                pub_hex_file = Some(PathBuf::from(next_arg(args, &mut i, "--public-hex-file")?));
            }
            "--allow-unsigned" => allow_unsigned = true,
            "--max-age-secs" => {
                max_age_secs = next_arg(args, &mut i, "--max-age-secs")?
                    .parse::<u64>()
                    .map_err(|_| "invalid --max-age-secs".to_owned())?;
            }
            "--now-unix" => {
                now_unix = Some(
                    next_arg(args, &mut i, "--now-unix")?
                        .parse::<u64>()
                        .map_err(|_| "invalid --now-unix".to_owned())?,
                );
            }
            "--json" => json_out = true,
            other => return Err(format!("unknown home-check flag: {other}")),
        }
        i += 1;
    }

    if node_paths.is_empty() {
        return Err("home-check requires at least one --node PATH".to_owned());
    }
    if node_paths.len() > MAX_COCKPIT_NODES {
        return Err(format!(
            "home-check supports at most {MAX_COCKPIT_NODES} nodes"
        ));
    }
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
                "home-check requires --public-hex-file PATH (or explicit --allow-unsigned)"
                    .to_owned(),
            );
        }
    };

    let now = now_unix.unwrap_or_else(now_unix_secs);
    let mut snapshots: Vec<HomeBridgeSnapshotV1> = Vec::with_capacity(node_paths.len());
    let mut seen_hosts: BTreeSet<String> = BTreeSet::new();

    for path in &node_paths {
        let raw = match read_regular_string_strict(path, MAX_STATE_FILE_BYTES) {
            Ok(s) => s,
            Err(_) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::json!({
                            "schema_version": HOME_COCKPIT_SCHEMA_V1,
                            "read_only": true,
                            "valid": false,
                            "error": "node_snapshot_read_rejected",
                        })
                    );
                } else {
                    eprintln!("HOME_CHECK_INVALID: node_snapshot_read_rejected");
                }
                return Ok(3);
            }
        };
        let parsed = serde_json::from_str::<serde_json::Value>(&raw)
            .map_err(|_| "node_snapshot_json_invalid".to_owned())
            .and_then(|v| HomeBridgeSnapshotV1::from_json_value(&v))
            .and_then(|snap| {
                validate_home_bridge_snapshot(&snap, vk.as_ref(), now, Some(max_age_secs))
                    .map(|()| snap)
            });
        let snap = match parsed {
            Ok(s) => s,
            Err(_) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::json!({
                            "schema_version": HOME_COCKPIT_SCHEMA_V1,
                            "read_only": true,
                            "valid": false,
                            "error": "node_snapshot_validation_failed",
                        })
                    );
                } else {
                    eprintln!("HOME_CHECK_INVALID: node_snapshot_validation_failed");
                }
                return Ok(3);
            }
        };
        if !seen_hosts.insert(snap.host_id.clone()) {
            if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "schema_version": HOME_COCKPIT_SCHEMA_V1,
                        "read_only": true,
                        "valid": false,
                        "error": "duplicate_host_id_in_fleet",
                    })
                );
            } else {
                eprintln!("HOME_CHECK_INVALID: duplicate_host_id_in_fleet");
            }
            return Ok(3);
        }
        snapshots.push(snap);
    }

    let mut overall_health = LayerHealth::Healthy;
    let mut healthy_nodes = 0usize;
    let mut warning_nodes = 0usize;
    let mut degraded_nodes = 0usize;
    let mut missing_nodes = 0usize;
    let mut breakglass_active_total = 0usize;
    let mut breakglass_min_remaining_ttl_secs: Option<u64> = None;
    let mut any_invalid_breakglass_chain = false;

    let mut sc_nodes_reporting = 0usize;
    let mut sc_min_coverage_pct_x100: Option<u64> = None;
    let mut sc_total_locks = 0u64;
    let mut sc_total_unlocks = 0u64;
    let mut sc_tier1_sum = 0u64;
    let mut sc_tier2_sum = 0u64;
    let mut sc_tier3_sum = 0u64;
    let mut sc_oos_sum = 0u64;

    // Deduplicated 1-Action recovery commands keyed by (layer, reason_code, one_action_cmd) -> hosts
    let mut dedup_actions: BTreeMap<(String, String, String), BTreeSet<String>> = BTreeMap::new();
    let mut nodes_json: Vec<serde_json::Value> = Vec::with_capacity(snapshots.len());

    for snap in &snapshots {
        overall_health = combine_health(overall_health, snap.overall_health);
        match snap.overall_health {
            LayerHealth::Healthy => healthy_nodes += 1,
            LayerHealth::Warn => warning_nodes += 1,
            LayerHealth::Degraded => degraded_nodes += 1,
            LayerHealth::Missing => missing_nodes += 1,
        }
        let (bg_active, bg_node_min_ttl) = snap
            .breakglass
            .as_ref()
            .map(|b| {
                if !b.chain_valid {
                    any_invalid_breakglass_chain = true;
                }
                let node_min = if b.active_count > 0 {
                    b.min_remaining_ttl_secs
                } else {
                    None
                };
                (b.active_count, node_min)
            })
            .unwrap_or((0, None));
        breakglass_active_total = breakglass_active_total.saturating_add(bg_active);
        if let Some(ttl) = bg_node_min_ttl {
            breakglass_min_remaining_ttl_secs = Some(match breakglass_min_remaining_ttl_secs {
                Some(prev) => prev.min(ttl),
                None => ttl,
            });
        }

        if let Some(sc) = &snap.defense_scorecard {
            sc_nodes_reporting += 1;
            sc_min_coverage_pct_x100 = Some(match sc_min_coverage_pct_x100 {
                Some(prev) => prev.min(sc.coverage_pct_x100),
                None => sc.coverage_pct_x100,
            });
            sc_total_locks = sc_total_locks.saturating_add(sc.recent_locks);
            sc_total_unlocks = sc_total_unlocks.saturating_add(sc.recent_unlocks);
            sc_tier1_sum = sc_tier1_sum.saturating_add(u64::from(sc.tier1_count));
            sc_tier2_sum = sc_tier2_sum.saturating_add(u64::from(sc.tier2_count));
            sc_tier3_sum = sc_tier3_sum.saturating_add(u64::from(sc.tier3_count));
            sc_oos_sum = sc_oos_sum.saturating_add(u64::from(sc.out_of_scope_count));
        }

        for item in &snap.recovery_guide {
            dedup_actions
                .entry((
                    item.layer.clone(),
                    item.reason_code.clone(),
                    item.one_action_cmd.clone(),
                ))
                .or_default()
                .insert(snap.host_id.clone());
        }

        let layers_map: serde_json::Map<String, serde_json::Value> = snap
            .layers
            .iter()
            .map(|l| (l.layer.clone(), serde_json::json!(l.health.as_str())))
            .collect();
        nodes_json.push(serde_json::json!({
            "host_id": snap.host_id,
            "host_os": snap.host_os,
            "host_arch": snap.host_arch,
            "release_version": snap.release_version,
            "overall_health": snap.overall_health.as_str(),
            "layers": layers_map,
            "l2_recent_alerts": snap.l2_recent_alerts,
            "breakglass_active": bg_active,
            "breakglass_min_remaining_ttl_secs": bg_node_min_ttl,
            "defense_scorecard": snap.defense_scorecard.as_ref().map(BridgeDefenseScorecardSummary::to_json_value),
        }));
    }

    let recovery_actions: Vec<serde_json::Value> = dedup_actions
        .into_iter()
        .map(|((layer, reason_code, one_action_cmd), hosts)| {
            let host_list: Vec<String> = hosts.into_iter().collect();
            serde_json::json!({
                "layer": layer,
                "reason_code": reason_code,
                "one_action_cmd": one_action_cmd,
                "hosts": host_list,
            })
        })
        .collect();

    let scorecard_summary = if sc_nodes_reporting > 0 {
        let min_x100 = sc_min_coverage_pct_x100.unwrap_or(0);
        serde_json::json!({
            "nodes_reporting": sc_nodes_reporting,
            "min_coverage_pct_x100": min_x100,
            "min_coverage_pct": (min_x100 as f64) / 100.0,
            "tier1_sum": sc_tier1_sum,
            "tier2_sum": sc_tier2_sum,
            "tier3_sum": sc_tier3_sum,
            "out_of_scope_sum": sc_oos_sum,
            "recent_locks_total": sc_total_locks,
            "recent_unlocks_total": sc_total_unlocks,
        })
    } else {
        serde_json::Value::Null
    };

    let output = serde_json::json!({
        "schema_version": HOME_COCKPIT_SCHEMA_V1,
        "read_only": true,
        "valid": true,
        "checked_at_unix": now,
        "node_count": snapshots.len(),
        "overall_health": overall_health.as_str(),
        "healthy_nodes": healthy_nodes,
        "warning_nodes": warning_nodes,
        "degraded_nodes": degraded_nodes,
        "missing_nodes": missing_nodes,
        "breakglass_active_total": breakglass_active_total,
        "breakglass_min_remaining_ttl_secs": breakglass_min_remaining_ttl_secs,
        "defense_scorecard": scorecard_summary,
        "nodes": nodes_json,
        "recovery_actions": recovery_actions,
    });
    let serialized = serde_json::to_string_pretty(&output).map_err(|e| e.to_string())?;
    if contains_secret_like_token(&serialized) || contains_local_path_leak(&serialized) {
        return Err("refusing cockpit output containing secret or local host path".to_owned());
    }

    if json_out {
        println!("{serialized}");
    } else {
        let ttl_suffix = match breakglass_min_remaining_ttl_secs {
            Some(secs) => format!(" breakglass_min_ttl_secs={secs}"),
            None => String::new(),
        };
        println!(
            "VEIL_HOME_COCKPIT nodes={} overall={} healthy={} warn={} degraded={} missing={} breakglass_active={}{} actions={}",
            snapshots.len(),
            overall_health.as_str(),
            healthy_nodes,
            warning_nodes,
            degraded_nodes,
            missing_nodes,
            breakglass_active_total,
            ttl_suffix,
            recovery_actions.len()
        );
    }

    Ok(
        if overall_health == LayerHealth::Healthy && !any_invalid_breakglass_chain {
            0
        } else {
            1
        },
    )
}

fn push_len_prefixed_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn post_home_notification_loopback(
    target: SocketAddr,
    path: &str,
    payload_json: &str,
    sig_hex: Option<&str>,
    timeout_ms: u64,
) -> Result<u16, String> {
    if !target.ip().is_loopback() {
        return Err(format!(
            "refusing non-loopback notification webhook target {target}"
        ));
    }
    if !path.starts_with('/') || path.len() > 128 || path.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err("invalid webhook HTTP path".to_owned());
    }
    if payload_json.len() > 4096 {
        return Err("refusing oversized notification payload (> 4096 B)".to_owned());
    }
    if contains_secret_like_token(payload_json)
        || contains_local_path_leak(payload_json)
        || contains_pii_pattern(payload_json)
    {
        return Err(
            "refusing notification webhook dispatch containing secret, host path, or PII"
                .to_owned(),
        );
    }
    let timeout = Duration::from_millis(timeout_ms.clamp(100, 5000));
    let mut stream = TcpStream::connect_timeout(&target, timeout)
        .map_err(|e| format!("webhook connect: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let sig_header = match sig_hex {
        Some(sig) => {
            if sig.len() != 128
                || !sig
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("invalid signature_hex header".to_owned());
            }
            format!("X-Veil-Signature-Hex: {sig}\r\n")
        }
        None => String::new(),
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {target}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{sig_header}\r\n{payload_json}",
        payload_json.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("webhook write: {e}"))?;
    let mut resp_buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    while resp_buf.len() < 512 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(512 - resp_buf.len());
                resp_buf.extend_from_slice(&chunk[..take]);
                if resp_buf.contains(&b'\n') {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("webhook read: {e}")),
        }
    }
    let status_line = std::str::from_utf8(&resp_buf)
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    if !(status_line.starts_with("HTTP/1.1 ") || status_line.starts_with("HTTP/1.0 ")) {
        return Err(format!("malformed webhook HTTP status line: {status_line}"));
    }
    let code_str = status_line.split_whitespace().nth(1).unwrap_or("");
    let code: u16 = code_str
        .parse()
        .map_err(|_| format!("invalid webhook HTTP status code: {status_line}"))?;
    Ok(code)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FleetNodeNotifyStatus {
    overall_health: LayerHealth,
    unhealthy_layers: usize,
    breakglass_active: usize,
    breakglass_chain_invalid: bool,
    ab_boot_loop_unhealthy: bool,
    dr_failed: bool,
}

impl FleetNodeNotifyStatus {
    fn has_telemetry_critical(&self) -> bool {
        self.breakglass_chain_invalid || self.ab_boot_loop_unhealthy || self.dr_failed
    }

    fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "overall_health": self.overall_health.as_str(),
            "unhealthy_layers": self.unhealthy_layers,
            "breakglass_active": self.breakglass_active,
            "breakglass_chain_invalid": self.breakglass_chain_invalid,
            "ab_boot_loop_unhealthy": self.ab_boot_loop_unhealthy,
            "dr_failed": self.dr_failed,
        })
    }

    fn from_json_value(v: &serde_json::Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "notify state node entry must be a JSON object".to_owned())?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "overall_health"
                    | "unhealthy_layers"
                    | "breakglass_active"
                    | "breakglass_chain_invalid"
                    | "ab_boot_loop_unhealthy"
                    | "dr_failed"
            ) {
                return Err(format!("unexpected notify state node field `{k}`"));
            }
        }
        let health_str = obj
            .get("overall_health")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "missing notify state overall_health".to_owned())?;
        let unhealthy_layers = usize::try_from(
            obj.get("unhealthy_layers")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| "missing notify state unhealthy_layers".to_owned())?,
        )
        .map_err(|_| "unhealthy_layers overflow".to_owned())?;
        let breakglass_active = usize::try_from(
            obj.get("breakglass_active")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| "missing notify state breakglass_active".to_owned())?,
        )
        .map_err(|_| "breakglass_active overflow".to_owned())?;
        let get_opt_bool = |k: &str| -> Result<bool, String> {
            match obj.get(k) {
                None => Ok(false),
                Some(val) => val
                    .as_bool()
                    .ok_or_else(|| format!("notify state {k} must be bool")),
            }
        };
        Ok(Self {
            overall_health: LayerHealth::parse_str(health_str)?,
            unhealthy_layers,
            breakglass_active,
            breakglass_chain_invalid: get_opt_bool("breakglass_chain_invalid")?,
            ab_boot_loop_unhealthy: get_opt_bool("ab_boot_loop_unhealthy")?,
            dr_failed: get_opt_bool("dr_failed")?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FleetNotifyStateV1 {
    schema_version: String,
    updated_at_unix: u64,
    last_notified_unix: Option<u64>,
    overall_health: LayerHealth,
    nodes: BTreeMap<String, FleetNodeNotifyStatus>,
}

impl FleetNotifyStateV1 {
    fn to_json_value(&self) -> serde_json::Value {
        let mut nodes_obj = serde_json::Map::new();
        for (host, st) in &self.nodes {
            nodes_obj.insert(host.clone(), st.to_json_value());
        }
        serde_json::json!({
            "schema_version": self.schema_version,
            "updated_at_unix": self.updated_at_unix,
            "last_notified_unix": self.last_notified_unix,
            "overall_health": self.overall_health.as_str(),
            "nodes": nodes_obj,
        })
    }

    fn from_json_value(v: &serde_json::Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "notify state file must be a JSON object".to_owned())?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "schema_version"
                    | "updated_at_unix"
                    | "last_notified_unix"
                    | "overall_health"
                    | "nodes"
            ) {
                return Err(format!("unexpected notify state field `{k}`"));
            }
        }
        let schema_version = obj
            .get("schema_version")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "missing notify state schema_version".to_owned())?
            .to_owned();
        if schema_version != HOME_NOTIFY_STATE_SCHEMA_V1 {
            return Err(format!(
                "unsupported notify state schema_version `{schema_version}`"
            ));
        }
        let updated_at_unix = obj
            .get("updated_at_unix")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| "missing notify state updated_at_unix".to_owned())?;
        let last_notified_unix =
            match obj.get("last_notified_unix") {
                None | Some(serde_json::Value::Null) => None,
                Some(val) => Some(val.as_u64().ok_or_else(|| {
                    "notify state last_notified_unix must be u64 or null".to_owned()
                })?),
            };
        let overall_health = LayerHealth::parse_str(
            obj.get("overall_health")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "missing notify state overall_health".to_owned())?,
        )?;
        let nodes_obj = obj
            .get("nodes")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| "missing notify state nodes object".to_owned())?;
        if nodes_obj.len() > MAX_COCKPIT_NODES {
            return Err("notify state exceeds max cockpit nodes".to_owned());
        }
        let mut nodes = BTreeMap::new();
        for (host, val) in nodes_obj {
            nodes.insert(host.clone(), FleetNodeNotifyStatus::from_json_value(val)?);
        }
        Ok(Self {
            schema_version,
            updated_at_unix,
            last_notified_unix,
            overall_health,
            nodes,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FleetNotifyDiffDecision {
    state_changed: bool,
    should_dispatch: bool,
    suppressed_reason: Option<&'static str>,
    tamper_warning: Option<&'static str>,
    changes: Vec<String>,
}

fn evaluate_fleet_notify_diff(
    prev: Option<&FleetNotifyStateV1>,
    current_nodes: &BTreeMap<String, FleetNodeNotifyStatus>,
    overall_health: LayerHealth,
    breakglass_active_total: usize,
    now_unix: u64,
    cooldown_secs: u64,
) -> FleetNotifyDiffDecision {
    let mut changes: Vec<String> = Vec::new();
    let tamper_warning = prev.and_then(|p| {
        if p.updated_at_unix > now_unix || p.last_notified_unix.is_some_and(|t| t > now_unix) {
            Some("notify_state_clock_rollback_or_future_timestamp_tamper_detected")
        } else {
            None
        }
    });
    if tamper_warning.is_some() {
        changes.push("state_file:clock_rollback_or_tamper_detected".to_owned());
    }
    for (host, cur) in current_nodes {
        match prev {
            Some(p) => match p.nodes.get(host) {
                None => {
                    if cur.has_telemetry_critical() {
                        let mut flags = Vec::new();
                        if cur.breakglass_chain_invalid {
                            flags.push("breakglass_chain_invalid");
                        }
                        if cur.ab_boot_loop_unhealthy {
                            flags.push("ab_boot_loop_unhealthy");
                        }
                        if cur.dr_failed {
                            flags.push("dr_failed");
                        }
                        changes.push(format!(
                            "{host}:added->{}({})",
                            cur.overall_health.as_str(),
                            flags.join("+")
                        ));
                    } else {
                        changes.push(format!("{host}:added->{}", cur.overall_health.as_str()));
                    }
                }
                Some(old) if old != cur => {
                    if old.overall_health != cur.overall_health {
                        changes.push(format!(
                            "{host}:{}->{}",
                            old.overall_health.as_str(),
                            cur.overall_health.as_str()
                        ));
                    } else if old.unhealthy_layers != cur.unhealthy_layers
                        || old.breakglass_active != cur.breakglass_active
                    {
                        changes.push(format!(
                            "{host}:layers({}->{})/bg({}->{})",
                            old.unhealthy_layers,
                            cur.unhealthy_layers,
                            old.breakglass_active,
                            cur.breakglass_active
                        ));
                    }
                    if old.breakglass_chain_invalid != cur.breakglass_chain_invalid {
                        changes.push(format!(
                            "{host}:breakglass_chain({}->{})",
                            if old.breakglass_chain_invalid {
                                "invalid"
                            } else {
                                "valid"
                            },
                            if cur.breakglass_chain_invalid {
                                "invalid"
                            } else {
                                "valid"
                            }
                        ));
                    }
                    if old.ab_boot_loop_unhealthy != cur.ab_boot_loop_unhealthy {
                        changes.push(format!(
                            "{host}:ab_boot_loop({}->{})",
                            if old.ab_boot_loop_unhealthy {
                                "unhealthy"
                            } else {
                                "guarded"
                            },
                            if cur.ab_boot_loop_unhealthy {
                                "unhealthy"
                            } else {
                                "guarded"
                            }
                        ));
                    }
                    if old.dr_failed != cur.dr_failed {
                        changes.push(format!(
                            "{host}:dr({}->{})",
                            if old.dr_failed { "failed" } else { "ok" },
                            if cur.dr_failed { "failed" } else { "ok" }
                        ));
                    }
                }
                Some(_) => {}
            },
            None => {
                if cur.overall_health != LayerHealth::Healthy
                    || cur.breakglass_active > 0
                    || cur.has_telemetry_critical()
                {
                    if cur.has_telemetry_critical() {
                        let mut flags = Vec::new();
                        if cur.breakglass_chain_invalid {
                            flags.push("breakglass_chain_invalid");
                        }
                        if cur.ab_boot_loop_unhealthy {
                            flags.push("ab_boot_loop_unhealthy");
                        }
                        if cur.dr_failed {
                            flags.push("dr_failed");
                        }
                        changes.push(format!(
                            "{host}:initial->{}({})",
                            cur.overall_health.as_str(),
                            flags.join("+")
                        ));
                    } else {
                        changes.push(format!("{host}:initial->{}", cur.overall_health.as_str()));
                    }
                }
            }
        }
    }
    if let Some(p) = prev {
        for host in p.nodes.keys() {
            if !current_nodes.contains_key(host) {
                changes.push(format!("{host}:removed"));
            }
        }
    }

    let any_telemetry_critical = current_nodes
        .values()
        .any(FleetNodeNotifyStatus::has_telemetry_critical);
    let is_all_healthy = overall_health == LayerHealth::Healthy
        && breakglass_active_total == 0
        && !any_telemetry_critical;
    let state_changed = !changes.is_empty();

    if tamper_warning.is_some() {
        return FleetNotifyDiffDecision {
            state_changed: true,
            should_dispatch: true,
            suppressed_reason: None,
            tamper_warning,
            changes,
        };
    }
    if state_changed {
        return FleetNotifyDiffDecision {
            state_changed: true,
            should_dispatch: true,
            suppressed_reason: None,
            tamper_warning: None,
            changes,
        };
    }
    if is_all_healthy {
        return FleetNotifyDiffDecision {
            state_changed: false,
            should_dispatch: false,
            suppressed_reason: Some("all_healthy_no_change"),
            tamper_warning: None,
            changes,
        };
    }
    if let Some(last) = prev.and_then(|p| p.last_notified_unix)
        && now_unix >= last
        && (now_unix - last) < cooldown_secs
    {
        return FleetNotifyDiffDecision {
            state_changed: false,
            should_dispatch: false,
            suppressed_reason: Some("cooldown_active"),
            tamper_warning: None,
            changes,
        };
    }
    FleetNotifyDiffDecision {
        state_changed: false,
        should_dispatch: true,
        suppressed_reason: None,
        tamper_warning: None,
        changes,
    }
}

#[derive(Debug)]
struct NotifyStateLock {
    #[cfg(unix)]
    _file: fs::File,
}

impl NotifyStateLock {
    fn lock_path_for(state_file: &Path) -> PathBuf {
        let mut os = state_file.as_os_str().to_os_string();
        os.push(".lock");
        PathBuf::from(os)
    }

    fn acquire(state_file: &Path) -> Result<Self, String> {
        reject_symlink_ancestors_and_parent_traversal(state_file)?;
        let lock_path = Self::lock_path_for(state_file);
        reject_symlink_ancestors_and_parent_traversal(&lock_path)?;
        let parent = lock_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let pmeta = fs::symlink_metadata(parent)
            .map_err(|e| format!("stat notify lock parent {}: {e}", parent.display()))?;
        if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
            return Err(format!(
                "refusing symlink or non-directory notify lock parent {}",
                parent.display()
            ));
        }
        if let Ok(meta) = fs::symlink_metadata(&lock_path)
            && (meta.file_type().is_symlink() || !meta.is_file())
        {
            return Err(format!(
                "refusing symlink or non-regular notify lock file {}",
                lock_path.display()
            ));
        }
        #[cfg(unix)]
        {
            let mut opts = OpenOptions::new();
            opts.read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let file = opts
                .open(&lock_path)
                .map_err(|e| format!("open notify lock {}: {e}", lock_path.display()))?;
            let fmeta = file
                .metadata()
                .map_err(|e| format!("fstat notify lock {}: {e}", lock_path.display()))?;
            if !fmeta.is_file() {
                return Err(format!(
                    "refusing non-regular notify lock file {}",
                    lock_path.display()
                ));
            }
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            let deadline = Instant::now() + Duration::from_millis(500);
            loop {
                // SAFETY: `file` owns this live file descriptor; `flock` does not take ownership,
                // and dropping `file` releases the advisory exclusive lock cleanly.
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc == 0 {
                    return Ok(Self { _file: file });
                }
                let err = std::io::Error::last_os_error();
                let retryable = matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                );
                if retryable && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                return Err(format!(
                    "acquire exclusive notify state lock {}: {err}",
                    lock_path.display()
                ));
            }
        }
        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }
}

fn load_fleet_notify_state(path: &Path) -> Result<Option<FleetNotifyStateV1>, String> {
    reject_symlink_ancestors_and_parent_traversal(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => {
            let raw = read_regular_string_strict(path, MAX_STATE_FILE_BYTES)?;
            let val: serde_json::Value =
                serde_json::from_str(&raw).map_err(|e| format!("parse notify state file: {e}"))?;
            Ok(Some(FleetNotifyStateV1::from_json_value(&val)?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("stat notify state file: {e}")),
    }
}

fn save_fleet_notify_state(path: &Path, state: &FleetNotifyStateV1) -> Result<(), String> {
    let serialized =
        serde_json::to_string_pretty(&state.to_json_value()).map_err(|e| e.to_string())?;
    if contains_secret_like_token(&serialized)
        || contains_local_path_leak(&serialized)
        || contains_pii_pattern(&serialized)
    {
        return Err("refusing notify state containing secret, local host path, or PII".to_owned());
    }
    write_atomic_0600(path, format!("{serialized}\n").as_bytes())
}

fn truncate_ascii_bytes(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        return s.to_owned();
    }
    let mut end = max_len;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn run_notify(args: &[String]) -> Result<i32, String> {
    let mut input: Option<PathBuf> = None;
    let mut node_paths: Vec<PathBuf> = Vec::new();
    let mut state_file: Option<PathBuf> = None;
    let mut cooldown_secs: u64 = 300;
    let mut cooldown_secs_explicit = false;
    let mut pub_hex_file: Option<PathBuf> = None;
    let mut allow_unsigned = false;
    let mut channel: Option<String> = None;
    let mut webhook_addr: Option<SocketAddr> = None;
    let mut webhook_path = "/veil/notify".to_owned();
    let mut alert_secret_file: Option<PathBuf> = None;
    let mut max_age_secs: Option<u64> = Some(300);
    let mut now_unix: Option<u64> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut i, "--input")?)),
            "--node" => node_paths.push(PathBuf::from(next_arg(args, &mut i, "--node")?)),
            "--state-file" => {
                state_file = Some(PathBuf::from(next_arg(args, &mut i, "--state-file")?));
            }
            "--cooldown-secs" => {
                cooldown_secs = next_arg(args, &mut i, "--cooldown-secs")?
                    .parse::<u64>()
                    .map_err(|_| "invalid --cooldown-secs".to_owned())?;
                if cooldown_secs > MAX_NOTIFY_COOLDOWN_SECS {
                    return Err(format!(
                        "--cooldown-secs must be in 0..={MAX_NOTIFY_COOLDOWN_SECS}"
                    ));
                }
                cooldown_secs_explicit = true;
            }
            "--public-hex-file" => {
                pub_hex_file = Some(PathBuf::from(next_arg(args, &mut i, "--public-hex-file")?));
            }
            "--allow-unsigned" => allow_unsigned = true,
            "--channel" => channel = Some(next_arg(args, &mut i, "--channel")?),
            "--webhook-addr" => {
                let raw = next_arg(args, &mut i, "--webhook-addr")?;
                webhook_addr = Some(
                    raw.parse::<SocketAddr>()
                        .map_err(|_| format!("invalid --webhook-addr `{raw}`"))?,
                );
            }
            "--webhook-path" => webhook_path = next_arg(args, &mut i, "--webhook-path")?,
            "--alert-secret-hex-file" => {
                alert_secret_file = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--alert-secret-hex-file",
                )?));
            }
            "--max-age-secs" => {
                max_age_secs = Some(
                    next_arg(args, &mut i, "--max-age-secs")?
                        .parse::<u64>()
                        .map_err(|_| "invalid --max-age-secs".to_owned())?,
                );
            }
            "--now-unix" => {
                now_unix = Some(
                    next_arg(args, &mut i, "--now-unix")?
                        .parse::<u64>()
                        .map_err(|_| "invalid --now-unix".to_owned())?,
                );
            }
            "--json" => json_out = true,
            other => return Err(format!("unknown notify flag: {other}")),
        }
        i += 1;
    }

    if input.is_some() && !node_paths.is_empty() {
        return Err("specify either --input PATH or --node PATH..., not both".to_owned());
    }
    if input.is_none() && node_paths.is_empty() {
        return Err("notify requires --input PATH or at least one --node PATH".to_owned());
    }
    if input.is_some() && (state_file.is_some() || cooldown_secs_explicit) {
        return Err("--state-file and --cooldown-secs require multi-node --node mode".to_owned());
    }
    if node_paths.len() > MAX_COCKPIT_NODES {
        return Err(format!(
            "notify supports at most {MAX_COCKPIT_NODES} --node inputs"
        ));
    }
    let channel = channel.ok_or_else(|| {
        "--channel is required (loopback-webhook|macos-dry-run|macos-live)".to_owned()
    })?;
    if !matches!(
        channel.as_str(),
        "loopback-webhook" | "macos-dry-run" | "macos-live"
    ) {
        return Err(format!(
            "invalid --channel `{channel}` (expected loopback-webhook|macos-dry-run|macos-live)"
        ));
    }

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
                "notify requires --public-hex-file PATH (or explicit --allow-unsigned)".to_owned(),
            );
        }
    };
    let now = now_unix.unwrap_or_else(now_unix_secs);

    // Multi-node fleet diff mode (`--node ...`).
    if !node_paths.is_empty() {
        let mut snapshots: Vec<HomeBridgeSnapshotV1> = Vec::with_capacity(node_paths.len());
        let mut seen_hosts: BTreeSet<String> = BTreeSet::new();
        for path in &node_paths {
            let raw = read_regular_string_strict(path, MAX_STATE_FILE_BYTES)?;
            let snap = serde_json::from_str::<serde_json::Value>(&raw)
                .map_err(|e| format!("parse fleet bridge JSON: {e}"))
                .and_then(|v| HomeBridgeSnapshotV1::from_json_value(&v))
                .and_then(|s| {
                    validate_home_bridge_snapshot(&s, vk.as_ref(), now, max_age_secs).map(|()| s)
                })?;
            if !seen_hosts.insert(snap.host_id.clone()) {
                return Err("duplicate host_id in fleet notify inputs".to_owned());
            }
            snapshots.push(snap);
        }
        snapshots.sort_by(|a, b| a.host_id.cmp(&b.host_id));

        let mut overall_health = LayerHealth::Healthy;
        let mut current_nodes: BTreeMap<String, FleetNodeNotifyStatus> = BTreeMap::new();
        let mut breakglass_active_total = 0usize;
        let mut breakglass_min_ttl: Option<u64> = None;
        let mut sc_min_cov_x100: Option<u64> = None;
        let mut degraded_count = 0usize;
        let mut fleet_hash_input = String::new();

        for snap in &snapshots {
            overall_health = combine_health(overall_health, snap.overall_health);
            let breakglass_chain_invalid = snap.breakglass.as_ref().is_some_and(|b| !b.chain_valid);
            let ab_boot_loop_unhealthy = snap
                .ab_deploy
                .as_ref()
                .is_some_and(|a| !a.boot_loop_guarded);
            let dr_failed = snap
                .dr
                .as_ref()
                .is_some_and(|d| !d.revoked_lost_key_rejected);
            if snap.overall_health != LayerHealth::Healthy
                || breakglass_chain_invalid
                || ab_boot_loop_unhealthy
                || dr_failed
            {
                degraded_count += 1;
            }
            let unhealthy_layers = snap
                .layers
                .iter()
                .filter(|l| l.health != LayerHealth::Healthy)
                .count();
            let bg_active = snap
                .breakglass
                .as_ref()
                .map(|b| {
                    if b.active_count > 0
                        && let Some(ttl) = b.min_remaining_ttl_secs
                    {
                        breakglass_min_ttl = Some(match breakglass_min_ttl {
                            Some(prev) => prev.min(ttl),
                            None => ttl,
                        });
                    }
                    b.active_count
                })
                .unwrap_or(0);
            breakglass_active_total = breakglass_active_total.saturating_add(bg_active);
            if let Some(sc) = &snap.defense_scorecard {
                sc_min_cov_x100 = Some(match sc_min_cov_x100 {
                    Some(prev) => prev.min(sc.coverage_pct_x100),
                    None => sc.coverage_pct_x100,
                });
            }
            current_nodes.insert(
                snap.host_id.clone(),
                FleetNodeNotifyStatus {
                    overall_health: snap.overall_health,
                    unhealthy_layers,
                    breakglass_active: bg_active,
                    breakglass_chain_invalid,
                    ab_boot_loop_unhealthy,
                    dr_failed,
                },
            );
            fleet_hash_input.push_str(&snap.host_id);
            fleet_hash_input.push(':');
            fleet_hash_input.push_str(&snap.payload_sha256);
            fleet_hash_input.push('\n');
        }

        let _state_lock = match &state_file {
            Some(sf) => Some(NotifyStateLock::acquire(sf)?),
            None => None,
        };
        let prev_state = match &state_file {
            Some(sf) => load_fleet_notify_state(sf)?,
            None => None,
        };
        let decision = evaluate_fleet_notify_diff(
            prev_state.as_ref(),
            &current_nodes,
            overall_health,
            breakglass_active_total,
            now,
            cooldown_secs,
        );

        if !decision.should_dispatch {
            if let Some(sf) = &state_file {
                let next_state = FleetNotifyStateV1 {
                    schema_version: HOME_NOTIFY_STATE_SCHEMA_V1.to_owned(),
                    updated_at_unix: now,
                    last_notified_unix: prev_state.as_ref().and_then(|p| p.last_notified_unix),
                    overall_health,
                    nodes: current_nodes,
                };
                save_fleet_notify_state(sf, &next_state)?;
            }
            let reason = decision.suppressed_reason.unwrap_or("suppressed");
            let out = serde_json::json!({
                "schema_version": HOME_NOTIFICATION_SCHEMA_V1,
                "fleet_mode": true,
                "node_count": snapshots.len(),
                "overall_health": overall_health.as_str(),
                "channel": channel,
                "state_changed": decision.state_changed,
                "dispatched": false,
                "suppressed_reason": reason,
                "tamper_warning": decision.tamper_warning,
                "cooldown_secs": cooldown_secs,
                "changes": decision.changes,
                "breakglass_active_total": breakglass_active_total,
                "breakglass_min_remaining_ttl_secs": breakglass_min_ttl,
                "secret_leaked_bytes": 0,
            });
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "NOTIFY_FLEET_SUPPRESSED nodes={} overall={} reason={reason}",
                    snapshots.len(),
                    overall_health.as_str()
                );
            }
            return Ok(0);
        }

        let any_breakglass_chain_invalid =
            current_nodes.values().any(|n| n.breakglass_chain_invalid);
        let any_ab_boot_loop_unhealthy = current_nodes.values().any(|n| n.ab_boot_loop_unhealthy);
        let any_dr_failed = current_nodes.values().any(|n| n.dr_failed);
        let any_telemetry_critical =
            any_breakglass_chain_invalid || any_ab_boot_loop_unhealthy || any_dr_failed;
        let severity = if any_telemetry_critical
            || matches!(overall_health, LayerHealth::Degraded | LayerHealth::Missing)
        {
            "critical"
        } else if overall_health == LayerHealth::Warn {
            "warning"
        } else {
            "info"
        };
        let host_id = format!("fleet-{}nodes", snapshots.len());
        let title = truncate_ascii_bytes(
            &format!(
                "Veil Home Fleet ({} nodes): {}",
                snapshots.len(),
                overall_health.as_str()
            ),
            128,
        );
        let mut body_parts: Vec<String> = Vec::new();
        if !decision.changes.is_empty() {
            body_parts.push(format!("Changes: {}", decision.changes.join(", ")));
        } else {
            body_parts.push(format!("Reminder: {degraded_count} node(s) non-healthy"));
        }
        if any_breakglass_chain_invalid {
            body_parts.push("Break-Glass audit chain INVALID".to_owned());
        }
        if any_ab_boot_loop_unhealthy {
            body_parts.push("A/B boot-loop guard UNHEALTHY".to_owned());
        }
        if any_dr_failed {
            body_parts.push("DR verification FAILED".to_owned());
        }
        if breakglass_active_total > 0 {
            if let Some(min_ttl) = breakglass_min_ttl {
                body_parts.push(format!(
                    "Break-Glass active={breakglass_active_total} min_ttl={min_ttl}s"
                ));
            } else {
                body_parts.push(format!("Break-Glass active={breakglass_active_total}"));
            }
        }
        if let Some(min_cov) = sc_min_cov_x100 {
            body_parts.push(format!("MinScorecard={:.2}%", (min_cov as f64) / 100.0));
        }
        let body = truncate_ascii_bytes(&body_parts.join(", "), 512);
        validate_clean_notification_text("notification title", &title, 128)?;
        validate_clean_notification_text("notification body", &body, 512)?;

        let fleet_payload_sha = encode_hex_lower(&Sha256::digest(fleet_hash_input.as_bytes()));
        let nid_hash = Sha256::digest(
            format!(
                "{host_id}:{}:{now}:{fleet_payload_sha}",
                overall_health.as_str()
            )
            .as_bytes(),
        );
        let notification_id = format!("vhn-{}", &encode_hex_lower(&nid_hash)[..16]);

        let sig_hex = match alert_secret_file {
            Some(sk_path) => {
                let sk = load_secret_signing_key(&sk_path)?;
                let mut msg = Vec::with_capacity(256);
                msg.extend_from_slice(HOME_NOTIFICATION_DOMAIN_V1);
                push_len_prefixed_bytes(&mut msg, HOME_NOTIFICATION_SCHEMA_V1.as_bytes());
                push_len_prefixed_bytes(&mut msg, notification_id.as_bytes());
                push_len_prefixed_bytes(&mut msg, host_id.as_bytes());
                push_len_prefixed_bytes(&mut msg, overall_health.as_str().as_bytes());
                push_len_prefixed_bytes(&mut msg, severity.as_bytes());
                msg.extend_from_slice(&now.to_be_bytes());
                push_len_prefixed_bytes(&mut msg, title.as_bytes());
                push_len_prefixed_bytes(&mut msg, body.as_bytes());
                push_len_prefixed_bytes(&mut msg, fleet_payload_sha.as_bytes());
                Some(encode_hex_lower(&sk.sign(&msg).to_bytes()))
            }
            None => None,
        };

        let notification_payload = serde_json::json!({
            "schema_version": HOME_NOTIFICATION_SCHEMA_V1,
            "notification_id": notification_id,
            "host_id": host_id,
            "overall_health": overall_health.as_str(),
            "severity": severity,
            "emitted_at_unix": now,
            "title": title,
            "body": body,
            "snapshot_payload_sha256": fleet_payload_sha,
            "signature_hex": sig_hex,
        });
        let payload_str =
            serde_json::to_string(&notification_payload).map_err(|e| e.to_string())?;
        if contains_secret_like_token(&payload_str)
            || contains_local_path_leak(&payload_str)
            || contains_pii_pattern(&payload_str)
        {
            return Err(
                "refusing fleet notification payload containing secret, host path, or PII"
                    .to_owned(),
            );
        }

        let (dispatched, exit_code, channel_extra) = match channel.as_str() {
            "loopback-webhook" => {
                let addr = webhook_addr.ok_or_else(|| {
                    "--webhook-addr 127.0.0.1:PORT is required for --channel loopback-webhook"
                        .to_owned()
                })?;
                let status = post_home_notification_loopback(
                    addr,
                    &webhook_path,
                    &payload_str,
                    sig_hex.as_deref(),
                    2000,
                )?;
                let ok = (200..300).contains(&status);
                (
                    ok,
                    if ok { 0 } else { 1 },
                    serde_json::json!({ "http_status": status }),
                )
            }
            "macos-dry-run" => {
                let osascript_args = vec![
                    "-e".to_owned(),
                    "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run".to_owned(),
                    "--".to_owned(),
                    title.clone(),
                    body.clone(),
                ];
                (
                    true,
                    0,
                    serde_json::json!({
                        "executed": false,
                        "osascript_program": "/usr/bin/osascript",
                        "osascript_args": osascript_args,
                    }),
                )
            }
            "macos-live" => {
                #[cfg(not(target_os = "macos"))]
                {
                    return Err("macos-live notification channel requires macOS".to_owned());
                }
                #[cfg(target_os = "macos")]
                {
                    let osascript_args = vec![
                        "-e".to_owned(),
                        "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run".to_owned(),
                        "--".to_owned(),
                        title.clone(),
                        body.clone(),
                    ];
                    let status = Command::new("/usr/bin/osascript")
                        .args(&osascript_args)
                        .status()
                        .map_err(|e| format!("spawn /usr/bin/osascript: {e}"))?;
                    let ok = status.success();
                    (
                        ok,
                        if ok { 0 } else { 1 },
                        serde_json::json!({ "executed": true }),
                    )
                }
            }
            _ => unreachable!(),
        };

        if dispatched && let Some(sf) = &state_file {
            let next_state = FleetNotifyStateV1 {
                schema_version: HOME_NOTIFY_STATE_SCHEMA_V1.to_owned(),
                updated_at_unix: now,
                last_notified_unix: Some(now),
                overall_health,
                nodes: current_nodes,
            };
            save_fleet_notify_state(sf, &next_state)?;
        }

        let mut out = serde_json::Map::new();
        out.insert(
            "schema_version".to_owned(),
            serde_json::json!(HOME_NOTIFICATION_SCHEMA_V1),
        );
        out.insert("fleet_mode".to_owned(), serde_json::json!(true));
        out.insert("node_count".to_owned(), serde_json::json!(snapshots.len()));
        out.insert(
            "overall_health".to_owned(),
            serde_json::json!(overall_health.as_str()),
        );
        out.insert("channel".to_owned(), serde_json::json!(channel));
        out.insert(
            "state_changed".to_owned(),
            serde_json::json!(decision.state_changed),
        );
        out.insert("dispatched".to_owned(), serde_json::json!(dispatched));
        out.insert("suppressed_reason".to_owned(), serde_json::Value::Null);
        out.insert(
            "tamper_warning".to_owned(),
            serde_json::json!(decision.tamper_warning),
        );
        out.insert("cooldown_secs".to_owned(), serde_json::json!(cooldown_secs));
        out.insert("changes".to_owned(), serde_json::json!(decision.changes));
        out.insert(
            "breakglass_active_total".to_owned(),
            serde_json::json!(breakglass_active_total),
        );
        out.insert(
            "breakglass_min_remaining_ttl_secs".to_owned(),
            serde_json::json!(breakglass_min_ttl),
        );
        out.insert("secret_leaked_bytes".to_owned(), serde_json::json!(0));
        out.insert("notification".to_owned(), notification_payload);
        if let Some(extra_obj) = channel_extra.as_object() {
            for (k, v) in extra_obj {
                out.insert(k.clone(), v.clone());
            }
        }
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::Value::Object(out))
                    .map_err(|e| e.to_string())?
            );
        } else {
            println!(
                "NOTIFY_FLEET dispatched={dispatched} nodes={} overall={} title={title}",
                snapshots.len(),
                overall_health.as_str()
            );
        }
        return Ok(exit_code);
    }

    // Legacy single `--input <PATH>` mode (100% backward compatible).
    let in_path = input.ok_or_else(|| "--input is required".to_owned())?;
    let raw = read_regular_string_strict(&in_path, MAX_STATE_FILE_BYTES)?;
    let snap = serde_json::from_str::<serde_json::Value>(&raw)
        .map_err(|e| format!("parse bridge JSON: {e}"))
        .and_then(|v| HomeBridgeSnapshotV1::from_json_value(&v))
        .and_then(|s| {
            validate_home_bridge_snapshot(&s, vk.as_ref(), now, max_age_secs).map(|()| s)
        })?;

    let breakglass_chain_invalid = snap.breakglass.as_ref().is_some_and(|b| !b.chain_valid);
    let ab_boot_loop_unhealthy = snap
        .ab_deploy
        .as_ref()
        .is_some_and(|a| !a.boot_loop_guarded);
    let dr_failed = snap
        .dr
        .as_ref()
        .is_some_and(|d| !d.revoked_lost_key_rejected);
    let any_telemetry_critical = breakglass_chain_invalid || ab_boot_loop_unhealthy || dr_failed;
    let severity = if any_telemetry_critical
        || matches!(
            snap.overall_health,
            LayerHealth::Degraded | LayerHealth::Missing
        ) {
        "critical"
    } else if snap.overall_health == LayerHealth::Warn {
        "warning"
    } else {
        "info"
    };
    let affected_layers: Vec<&str> = snap
        .layers
        .iter()
        .filter(|l| l.health != LayerHealth::Healthy)
        .map(|l| l.layer.as_str())
        .collect();
    let title = format!(
        "Veil Home [{}]: {}",
        snap.host_id,
        snap.overall_health.as_str()
    );
    let mut body_parts: Vec<String> = Vec::new();
    if !affected_layers.is_empty() {
        body_parts.push(format!("Attention layers: {}", affected_layers.join(",")));
    } else if !any_telemetry_critical {
        body_parts.push("All L1-L7 layers healthy".to_owned());
    }
    if breakglass_chain_invalid {
        body_parts.push("Break-Glass audit chain INVALID".to_owned());
    }
    if ab_boot_loop_unhealthy {
        body_parts.push("A/B boot-loop guard UNHEALTHY".to_owned());
    }
    if dr_failed {
        body_parts.push("DR verification FAILED".to_owned());
    }
    if snap.l2_recent_alerts > 0 {
        body_parts.push(format!("L2 alerts={}", snap.l2_recent_alerts));
    }
    if let Some(bg) = &snap.breakglass
        && bg.active_count > 0
    {
        if let Some(min_ttl) = bg.min_remaining_ttl_secs {
            body_parts.push(format!(
                "Break-Glass active={} min_ttl={}s",
                bg.active_count, min_ttl
            ));
        } else {
            body_parts.push(format!("Break-Glass active={}", bg.active_count));
        }
    }
    if let Some(sc) = &snap.defense_scorecard {
        body_parts.push(format!(
            "Scorecard={}/{} ({:.2}%)",
            sc.covered_threats,
            sc.total_threats,
            (sc.coverage_pct_x100 as f64) / 100.0
        ));
    }
    let body = body_parts.join(", ");

    // Fail-closed hygiene check on both title & body: zero secrets, zero host paths, zero PII.
    validate_clean_notification_text("notification title", &title, 128)?;
    validate_clean_notification_text("notification body", &body, 512)?;

    let nid_hash = Sha256::digest(
        format!(
            "{}:{}:{}:{}",
            snap.host_id,
            snap.overall_health.as_str(),
            now,
            snap.payload_sha256
        )
        .as_bytes(),
    );
    let notification_id = format!("vhn-{}", &encode_hex_lower(&nid_hash)[..16]);

    let sig_hex = match alert_secret_file {
        Some(sk_path) => {
            let sk = load_secret_signing_key(&sk_path)?;
            let mut msg = Vec::with_capacity(256);
            msg.extend_from_slice(HOME_NOTIFICATION_DOMAIN_V1);
            push_len_prefixed_bytes(&mut msg, HOME_NOTIFICATION_SCHEMA_V1.as_bytes());
            push_len_prefixed_bytes(&mut msg, notification_id.as_bytes());
            push_len_prefixed_bytes(&mut msg, snap.host_id.as_bytes());
            push_len_prefixed_bytes(&mut msg, snap.overall_health.as_str().as_bytes());
            push_len_prefixed_bytes(&mut msg, severity.as_bytes());
            msg.extend_from_slice(&now.to_be_bytes());
            push_len_prefixed_bytes(&mut msg, title.as_bytes());
            push_len_prefixed_bytes(&mut msg, body.as_bytes());
            push_len_prefixed_bytes(&mut msg, snap.payload_sha256.as_bytes());
            Some(encode_hex_lower(&sk.sign(&msg).to_bytes()))
        }
        None => None,
    };

    let notification_payload = serde_json::json!({
        "schema_version": HOME_NOTIFICATION_SCHEMA_V1,
        "notification_id": notification_id,
        "host_id": snap.host_id,
        "overall_health": snap.overall_health.as_str(),
        "severity": severity,
        "emitted_at_unix": now,
        "title": title,
        "body": body,
        "snapshot_payload_sha256": snap.payload_sha256,
        "signature_hex": sig_hex,
    });
    let payload_str = serde_json::to_string(&notification_payload).map_err(|e| e.to_string())?;
    if contains_secret_like_token(&payload_str)
        || contains_local_path_leak(&payload_str)
        || contains_pii_pattern(&payload_str)
    {
        return Err(
            "refusing notification payload containing secret, host path, or PII".to_owned(),
        );
    }

    match channel.as_str() {
        "loopback-webhook" => {
            let addr = webhook_addr.ok_or_else(|| {
                "--webhook-addr 127.0.0.1:PORT is required for --channel loopback-webhook"
                    .to_owned()
            })?;
            let status = post_home_notification_loopback(
                addr,
                &webhook_path,
                &payload_str,
                sig_hex.as_deref(),
                2000,
            )?;
            let out = serde_json::json!({
                "schema_version": HOME_NOTIFICATION_SCHEMA_V1,
                "channel": "loopback-webhook",
                "dispatched": (200..300).contains(&status),
                "http_status": status,
                "secret_leaked_bytes": 0,
                "notification": notification_payload,
            });
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                );
            } else {
                println!("NOTIFY_WEBHOOK status={status} title={title}");
            }
            Ok(if (200..300).contains(&status) { 0 } else { 1 })
        }
        "macos-dry-run" => {
            let osascript_args = vec![
                "-e".to_owned(),
                "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run".to_owned(),
                "--".to_owned(),
                title.clone(),
                body.clone(),
            ];
            let out = serde_json::json!({
                "schema_version": HOME_NOTIFICATION_SCHEMA_V1,
                "channel": "macos-dry-run",
                "executed": false,
                "osascript_program": "/usr/bin/osascript",
                "osascript_args": osascript_args,
                "secret_leaked_bytes": 0,
                "notification": notification_payload,
            });
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                );
            } else {
                println!("NOTIFY_MACOS_DRY_RUN title={title} body={body}");
            }
            Ok(0)
        }
        "macos-live" => {
            #[cfg(not(target_os = "macos"))]
            {
                Err("macos-live notification channel requires macOS".to_owned())
            }
            #[cfg(target_os = "macos")]
            {
                let osascript_args = vec![
                    "-e".to_owned(),
                    "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run".to_owned(),
                    "--".to_owned(),
                    title.clone(),
                    body.clone(),
                ];
                let status = Command::new("/usr/bin/osascript")
                    .args(&osascript_args)
                    .status()
                    .map_err(|e| format!("spawn /usr/bin/osascript: {e}"))?;
                let ok = status.success();
                let out = serde_json::json!({
                    "schema_version": HOME_NOTIFICATION_SCHEMA_V1,
                    "channel": "macos-live",
                    "executed": true,
                    "dispatched": ok,
                    "secret_leaked_bytes": 0,
                    "notification": notification_payload,
                });
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                    );
                } else {
                    println!("NOTIFY_MACOS_LIVE dispatched={ok} title={title}");
                }
                Ok(if ok { 0 } else { 1 })
            }
        }
        _ => unreachable!(),
    }
}

fn run_binary_drift(args: &[String]) -> Result<i32, String> {
    if args.first().map(String::as_str) == Some("sign-sums") {
        let rest = &args[1..];
        let mut sums_file: Option<PathBuf> = None;
        let mut secret_hex_file: Option<PathBuf> = None;
        let mut out_path: Option<PathBuf> = None;
        let mut json_out = false;
        let mut i = 0;
        while i < rest.len() {
            match rest[i].as_str() {
                "--sums-file" => {
                    sums_file = Some(PathBuf::from(next_arg(rest, &mut i, "--sums-file")?));
                }
                "--secret-hex-file" => {
                    secret_hex_file =
                        Some(PathBuf::from(next_arg(rest, &mut i, "--secret-hex-file")?));
                }
                "--out" => out_path = Some(PathBuf::from(next_arg(rest, &mut i, "--out")?)),
                "--json" => json_out = true,
                other => return Err(format!("unknown binary-drift sign-sums flag: {other}")),
            }
            i += 1;
        }
        let sums = sums_file
            .ok_or_else(|| "binary-drift sign-sums requires --sums-file PATH".to_owned())?;
        let sk_path = secret_hex_file
            .ok_or_else(|| "binary-drift sign-sums requires --secret-hex-file PATH".to_owned())?;
        let out =
            out_path.ok_or_else(|| "binary-drift sign-sums requires --out PATH".to_owned())?;
        let sk = load_secret_signing_key(&sk_path)?;
        let sig_hex = sign_sums_manifest_file(&sums, &sk, &out)?;
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "signed": true,
                    "domain": "VEIL_BINARY_SUMS_V1",
                    "signature_hex": sig_hex,
                }))
                .map_err(|e| e.to_string())?
            );
        } else {
            println!("BINARY_SUMS_SIGNED signature_hex={sig_hex}");
        }
        return Ok(0);
    }

    let rest = match args.first().map(String::as_str) {
        Some("check") => &args[1..],
        _ => args,
    };
    let mut bin_dir: Option<PathBuf> = None;
    let mut sums_files: Vec<PathBuf> = Vec::new();
    let mut sums_sig_file: Option<PathBuf> = None;
    let mut sums_public_hex_file: Option<PathBuf> = None;
    let mut slsa_bundles: Vec<PathBuf> = Vec::new();
    let mut binaries: Vec<String> = Vec::new();
    let mut out_path: Option<PathBuf> = None;
    let mut now_unix: Option<u64> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--bin-dir" => bin_dir = Some(PathBuf::from(next_arg(rest, &mut i, "--bin-dir")?)),
            "--sums-file" => {
                sums_files.push(PathBuf::from(next_arg(rest, &mut i, "--sums-file")?));
            }
            "--sums-sig-file" => {
                sums_sig_file = Some(PathBuf::from(next_arg(rest, &mut i, "--sums-sig-file")?));
            }
            "--sums-public-hex-file" => {
                sums_public_hex_file = Some(PathBuf::from(next_arg(
                    rest,
                    &mut i,
                    "--sums-public-hex-file",
                )?));
            }
            "--slsa-bundle" => {
                slsa_bundles.push(PathBuf::from(next_arg(rest, &mut i, "--slsa-bundle")?));
            }
            "--binary" => binaries.push(next_arg(rest, &mut i, "--binary")?),
            "--out" => out_path = Some(PathBuf::from(next_arg(rest, &mut i, "--out")?)),
            "--now-unix" => {
                now_unix = Some(
                    next_arg(rest, &mut i, "--now-unix")?
                        .parse::<u64>()
                        .map_err(|_| "invalid --now-unix".to_owned())?,
                );
            }
            "--json" => json_out = true,
            other => return Err(format!("unknown binary-drift flag: {other}")),
        }
        i += 1;
    }

    let bin_dir = bin_dir.ok_or_else(|| "binary-drift requires --bin-dir DIR".to_owned())?;
    if sums_files.is_empty() && slsa_bundles.is_empty() {
        return Err(
            "binary-drift requires at least one --sums-file PATH or --slsa-bundle PATH".to_owned(),
        );
    }
    let report = check_binary_drift(&BinaryDriftCheckRequest {
        bin_dir,
        sums_files,
        sums_sig_file,
        sums_public_hex_file,
        slsa_bundles,
        binaries,
        now_unix: now_unix.unwrap_or_else(now_unix_secs),
    })?;
    if let Some(out) = &out_path {
        write_binary_drift_report_file(&report, out)?;
    }
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report.to_json_value()).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "BINARY_DRIFT passed={} checked={} drift={} sums_sig_verified={} tier={}",
            report.passed,
            report.checked_count,
            report.drift_count,
            report.sums_signature_verified,
            report.evidence_tier
        );
    }
    Ok(if report.passed { 0 } else { 1 })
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

    #[test]
    fn lv75_bridge_scorecard_home_check_cockpit_and_notify_channels() {
        use std::net::TcpListener;
        use std::thread;

        let base =
            std::env::temp_dir().join(format!("veil-status-lv75-cli-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let sk_bytes = [75u8; 32];
        let sk = SigningKey::from_bytes(&sk_bytes);
        let pk_bytes = sk.verifying_key().to_bytes();
        let sk_file = base.join("sk.hex");
        let pk_file = base.join("pk.hex");
        write_atomic_0600(&sk_file, format!("{}\n", hex_encode(&sk_bytes)).as_bytes()).unwrap();
        fs::write(&pk_file, format!("{}\n", hex_encode(&pk_bytes))).unwrap();

        // Build valid 55-threat defense scorecard fixture (54/55 = 98.18%).
        let ev_dir = base.join("evidence");
        fs::create_dir_all(&ev_dir).unwrap();
        let mut tmap = serde_json::Map::new();
        for (idx, entry) in defense_scorecard::THREAT_CATALOG_V1.iter().enumerate() {
            if entry.is_out_of_scope_residual {
                continue;
            }
            let tier = match idx % 3 {
                0 => "tier1_physical_hardware",
                1 => "tier2_isolated_vm",
                _ => "tier3_formal_unit",
            };
            tmap.insert(
                entry.id.to_owned(),
                serde_json::json!({
                    "passed": true,
                    "evidence_tier": tier,
                    "source_artifact": "primary.json",
                    "secret_leaked_bytes": 0,
                }),
            );
        }
        fs::write(
            ev_dir.join("evidence.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "generated_at_unix": 1_800_000_000u64,
                "threats": tmap,
            }))
            .unwrap(),
        )
        .unwrap();
        let sc =
            defense_scorecard::build_defense_scorecard(&ev_dir, Some(&sk), 1_800_000_000).unwrap();
        let sc_file = base.join("scorecard.json");
        fs::write(
            &sc_file,
            serde_json::to_string_pretty(&sc.to_json_value()).unwrap(),
        )
        .unwrap();

        // Prepare healthy state_dir for 2 nodes.
        let st_dir = base.join("state");
        fs::create_dir_all(&st_dir).unwrap();
        fs::set_permissions(&st_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(st_dir.join(".metadata_never_index"), b"").unwrap();
        fs::write(
            st_dir.join("trust-bundle.json"),
            serde_json::to_vec(&serde_json::json!({
                "bundle_epoch": 3,
                "active_keys": [{"key_id": "mb-k2", "not_after_unix": 1805000000u64}],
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

        let node1_snap = base.join("node1.json");
        let node2_snap = base.join("node2.json");
        for (host, out_p, locks) in [
            ("mac-mini-hub", &node1_snap, "3"),
            ("linux-lab-01", &node2_snap, "1"),
        ] {
            assert_eq!(
                run(vec![
                    "bridge".into(),
                    "export".into(),
                    "--schema-v1-1".into(),
                    "--state-dir".into(),
                    st_dir.display().to_string(),
                    "--host-id".into(),
                    host.into(),
                    "--release-version".into(),
                    "0.26.0".into(),
                    "--binary-sha256".into(),
                    "a".repeat(64),
                    "--defense-scorecard".into(),
                    sc_file.display().to_string(),
                    "--recent-locks".into(),
                    locks.into(),
                    "--recent-unlocks".into(),
                    "1".into(),
                    "--secret-hex-file".into(),
                    sk_file.display().to_string(),
                    "--out".into(),
                    out_p.display().to_string(),
                    "--now-unix".into(),
                    "1800000010".into(),
                ])
                .unwrap(),
                0
            );
        }

        // 1. Read-only fleet cockpit `home-check` across multiple nodes succeeds cleanly.
        assert_eq!(
            run(vec![
                "home-check".into(),
                "--node".into(),
                node1_snap.display().to_string(),
                "--node".into(),
                node2_snap.display().to_string(),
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

        // Duplicate host_id in fleet fails closed (exit 3).
        assert_eq!(
            run(vec![
                "home-check".into(),
                "--node".into(),
                node1_snap.display().to_string(),
                "--node".into(),
                node1_snap.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--now-unix".into(),
                "1800000030".into(),
            ])
            .unwrap(),
            3
        );

        // 2. `notify --channel macos-dry-run` builds sanitized osascript argv without executing.
        assert_eq!(
            run(vec![
                "notify".into(),
                "--input".into(),
                node1_snap.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--channel".into(),
                "macos-dry-run".into(),
                "--now-unix".into(),
                "1800000030".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );

        // R1-15: `notify` enforces default max_age_secs=300 and rejects stale snapshots (>300s old).
        assert!(
            run(vec![
                "notify".into(),
                "--input".into(),
                node1_snap.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--channel".into(),
                "macos-dry-run".into(),
                "--now-unix".into(),
                "1800000400".into(),
                "--json".into(),
            ])
            .is_err(),
            "stale snapshot (>300s) must be rejected by notify default max_age_secs=300"
        );
        // Explicit --max-age-secs 600 overrides default and accepts 390s-old snapshot.
        assert_eq!(
            run(vec![
                "notify".into(),
                "--input".into(),
                node1_snap.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--channel".into(),
                "macos-dry-run".into(),
                "--max-age-secs".into(),
                "600".into(),
                "--now-unix".into(),
                "1800000400".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );

        // 3. `notify --channel loopback-webhook` dispatches signed zero-secret JSON over loopback.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let n = conn.read(&mut buf).unwrap();
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        assert_eq!(
            run(vec![
                "notify".into(),
                "--input".into(),
                node1_snap.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--channel".into(),
                "loopback-webhook".into(),
                "--webhook-addr".into(),
                addr.to_string(),
                "--webhook-path".into(),
                "/veil/notify".into(),
                "--alert-secret-hex-file".into(),
                sk_file.display().to_string(),
                "--now-unix".into(),
                "1800000030".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        let received = handle.join().unwrap();
        assert!(received.contains("X-Veil-Signature-Hex:"));
        assert!(received.contains(HOME_NOTIFICATION_SCHEMA_V1));
        assert!(!contains_secret_like_token(&received));
        assert!(!contains_local_path_leak(&received));

        // Non-loopback webhook fails closed!
        assert!(
            run(vec![
                "notify".into(),
                "--input".into(),
                node1_snap.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--channel".into(),
                "loopback-webhook".into(),
                "--webhook-addr".into(),
                "192.0.2.5:8080".into(),
                "--now-unix".into(),
                "1800000030".into(),
            ])
            .is_err()
        );

        // PII guard unit assertions (email & phone patterns rejected).
        assert!(contains_pii_pattern("contact alice@example.com now"));
        assert!(contains_pii_pattern("call +1-555-123-4567"));
        assert!(contains_pii_pattern("phone 090-1234-5678"));
        assert!(!contains_pii_pattern(
            "Veil Home [mac-mini-hub]: healthy, Scorecard=54/55 (98.18%)"
        ));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r2a_03_bridge_export_verifies_defense_scorecard_signature_fail_closed() {
        let base = std::env::temp_dir().join(format!(
            "veil-status-r2a-03-scorecard-sig-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let bridge_sk_bytes = [81u8; 32];
        let bridge_sk = SigningKey::from_bytes(&bridge_sk_bytes);
        let bridge_sk_file = base.join("bridge.sk.hex");
        write_atomic_0600(
            &bridge_sk_file,
            format!("{}\n", hex_encode(&bridge_sk_bytes)).as_bytes(),
        )
        .unwrap();

        let sc_sk_bytes = [82u8; 32];
        let sc_sk = SigningKey::from_bytes(&sc_sk_bytes);
        let sc_pk_file = base.join("scorecard.pk.hex");
        fs::write(
            &sc_pk_file,
            format!("{}\n", hex_encode(&sc_sk.verifying_key().to_bytes())),
        )
        .unwrap();

        let ev_dir = base.join("evidence");
        fs::create_dir_all(&ev_dir).unwrap();
        let mut tmap = serde_json::Map::new();
        for (idx, entry) in defense_scorecard::THREAT_CATALOG_V1.iter().enumerate() {
            if entry.is_out_of_scope_residual {
                continue;
            }
            let tier = match idx % 3 {
                0 => "tier1_physical_hardware",
                1 => "tier2_isolated_vm",
                _ => "tier3_formal_unit",
            };
            tmap.insert(
                entry.id.to_owned(),
                serde_json::json!({
                    "passed": true,
                    "evidence_tier": tier,
                    "source_artifact": "primary.json",
                    "secret_leaked_bytes": 0,
                }),
            );
        }
        fs::write(
            ev_dir.join("evidence.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "generated_at_unix": 1_800_000_000u64,
                "threats": tmap,
            }))
            .unwrap(),
        )
        .unwrap();

        let unsigned_sc =
            defense_scorecard::build_defense_scorecard(&ev_dir, None, 1_800_000_000).unwrap();
        let unsigned_sc_file = base.join("scorecard-unsigned.json");
        fs::write(
            &unsigned_sc_file,
            serde_json::to_string_pretty(&unsigned_sc.to_json_value()).unwrap(),
        )
        .unwrap();

        let bridge_signed_sc =
            defense_scorecard::build_defense_scorecard(&ev_dir, Some(&bridge_sk), 1_800_000_000)
                .unwrap();
        let bridge_signed_sc_file = base.join("scorecard-bridge-signed.json");
        fs::write(
            &bridge_signed_sc_file,
            serde_json::to_string_pretty(&bridge_signed_sc.to_json_value()).unwrap(),
        )
        .unwrap();

        let separate_signed_sc =
            defense_scorecard::build_defense_scorecard(&ev_dir, Some(&sc_sk), 1_800_000_000)
                .unwrap();
        let separate_signed_sc_file = base.join("scorecard-separate-signed.json");
        fs::write(
            &separate_signed_sc_file,
            serde_json::to_string_pretty(&separate_signed_sc.to_json_value()).unwrap(),
        )
        .unwrap();

        let mut forged_val = bridge_signed_sc.to_json_value();
        forged_val["signature_hex"] = serde_json::json!("0".repeat(128));
        let forged_sc_file = base.join("scorecard-forged.json");
        fs::write(
            &forged_sc_file,
            serde_json::to_string_pretty(&forged_val).unwrap(),
        )
        .unwrap();

        let st_dir = base.join("state");
        fs::create_dir_all(&st_dir).unwrap();
        fs::set_permissions(&st_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(st_dir.join(".metadata_never_index"), b"").unwrap();
        fs::write(
            st_dir.join("trust-bundle.json"),
            serde_json::to_vec(&serde_json::json!({
                "bundle_epoch": 3,
                "active_keys": [{"key_id": "mb-k2", "not_after_unix": 1805000000u64}],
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
            b"{\"status\":\"ready\",\"listen\":\"127.0.0.1:18080\"}",
        )
        .unwrap();
        fs::write(
            st_dir.join("l5-runtime-status.json"),
            b"{\"seatbelt_enforced\":true,\"sql_guard_enforced\":true}",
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

        let base_args = |sc_path: &Path, out_path: &Path| -> Vec<String> {
            vec![
                "bridge".into(),
                "export".into(),
                "--schema-v1-1".into(),
                "--state-dir".into(),
                st_dir.display().to_string(),
                "--host-id".into(),
                "mac-mini-hub".into(),
                "--release-version".into(),
                "0.26.0".into(),
                "--binary-sha256".into(),
                "a".repeat(64),
                "--defense-scorecard".into(),
                sc_path.display().to_string(),
                "--out".into(),
                out_path.display().to_string(),
                "--now-unix".into(),
                "1800000010".into(),
            ]
        };

        // 1. Unsigned scorecard with --secret-hex-file fails closed.
        let out_unsigned_fail = base.join("out-unsigned-fail.json");
        let mut args = base_args(&unsigned_sc_file, &out_unsigned_fail);
        args.extend([
            "--secret-hex-file".into(),
            bridge_sk_file.display().to_string(),
        ]);
        assert!(
            run(args).is_err(),
            "unsigned scorecard must fail closed under --secret-hex-file"
        );
        assert!(!out_unsigned_fail.exists());

        // 2. Unsigned scorecard without any key or --allow-unsigned-scorecard fails closed.
        let out_no_key_fail = base.join("out-no-key-fail.json");
        assert!(
            run(base_args(&unsigned_sc_file, &out_no_key_fail)).is_err(),
            "scorecard without verifying key or --allow-unsigned-scorecard must fail closed"
        );
        assert!(!out_no_key_fail.exists());

        // 3. Forged-signature scorecard with --secret-hex-file fails closed.
        let out_forged_fail = base.join("out-forged-fail.json");
        let mut args = base_args(&forged_sc_file, &out_forged_fail);
        args.extend([
            "--secret-hex-file".into(),
            bridge_sk_file.display().to_string(),
        ]);
        assert!(
            run(args).is_err(),
            "forged-signature scorecard must fail closed under --secret-hex-file"
        );
        assert!(!out_forged_fail.exists());

        // 4. Scorecard signed by separate key fails under --secret-hex-file alone...
        let out_wrong_key = base.join("out-wrong-key.json");
        let mut args = base_args(&separate_signed_sc_file, &out_wrong_key);
        args.extend([
            "--secret-hex-file".into(),
            bridge_sk_file.display().to_string(),
        ]);
        assert!(
            run(args).is_err(),
            "scorecard signed by different key must fail closed without matching --defense-scorecard-public-hex-file"
        );
        assert!(!out_wrong_key.exists());

        // ...and succeeds when --defense-scorecard-public-hex-file matches the scorecard signer.
        let out_separate_ok = base.join("out-separate-ok.json");
        let mut args = base_args(&separate_signed_sc_file, &out_separate_ok);
        args.extend([
            "--secret-hex-file".into(),
            bridge_sk_file.display().to_string(),
            "--defense-scorecard-public-hex-file".into(),
            sc_pk_file.display().to_string(),
        ]);
        assert_eq!(run(args).unwrap(), 0);
        assert!(out_separate_ok.exists());

        // 5. Scorecard signed by the same key as --secret-hex-file succeeds.
        let out_same_key_ok = base.join("out-same-key-ok.json");
        let mut args = base_args(&bridge_signed_sc_file, &out_same_key_ok);
        args.extend([
            "--secret-hex-file".into(),
            bridge_sk_file.display().to_string(),
        ]);
        assert_eq!(run(args).unwrap(), 0);
        assert!(out_same_key_ok.exists());

        // 6. Unsigned scorecard succeeds with explicit --allow-unsigned-scorecard.
        let out_unsigned_ok = base.join("out-unsigned-ok.json");
        let mut args = base_args(&unsigned_sc_file, &out_unsigned_ok);
        args.extend([
            "--secret-hex-file".into(),
            bridge_sk_file.display().to_string(),
            "--allow-unsigned-scorecard".into(),
        ]);
        assert_eq!(run(args).unwrap(), 0);
        assert!(out_unsigned_ok.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn lv84_lv85_four_node_home_check_breakglass_ttl_fleet_diff_cooldown_and_binary_drift() {
        use std::net::TcpListener;
        use std::thread;

        let base =
            std::env::temp_dir().join(format!("veil-status-lv84-85-fleet-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let sk_bytes = [85u8; 32];
        let sk = SigningKey::from_bytes(&sk_bytes);
        let sk_file = base.join("fleet.sk.hex");
        let pk_file = base.join("fleet.pk.hex");
        write_atomic_0600(&sk_file, format!("{}\n", hex_encode(&sk_bytes)).as_bytes()).unwrap();
        fs::write(
            &pk_file,
            format!("{}\n", hex_encode(&sk.verifying_key().to_bytes())),
        )
        .unwrap();

        // Build a signed v2 62-threat defense scorecard (`61/62 = 98.39%`).
        let ev_v2_dir = base.join("ev-v2");
        fs::create_dir_all(&ev_v2_dir).unwrap();
        let mut tmap_v2 = serde_json::Map::new();
        for (idx, item) in defense_scorecard::THREAT_CATALOG_V2.iter().enumerate() {
            if item.is_out_of_scope_residual {
                continue;
            }
            let tier = match idx % 3 {
                0 => "tier1_physical_hardware",
                1 => "tier2_isolated_vm",
                _ => "tier3_formal_unit",
            };
            tmap_v2.insert(
                item.id.to_owned(),
                serde_json::json!({
                    "passed": true,
                    "evidence_tier": tier,
                    "source_artifact": "primary-v2.json",
                    "secret_leaked_bytes": 0,
                }),
            );
        }
        fs::write(
            ev_v2_dir.join("evidence.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "generated_at_unix": 1_800_000_000u64,
                "threats": tmap_v2,
            }))
            .unwrap(),
        )
        .unwrap();
        let sc_v2 =
            defense_scorecard::build_defense_scorecard_v2(&ev_v2_dir, Some(&sk), 1_800_000_000)
                .unwrap();
        let sc_v2_file = base.join("scorecard-v2.json");
        fs::write(
            &sc_v2_file,
            serde_json::to_string_pretty(&sc_v2.to_json_value()).unwrap(),
        )
        .unwrap();

        // Helper to create a clean state_dir (either healthy or L2-degraded).
        let write_state = |dir: &Path, degraded_l2: bool| {
            fs::create_dir_all(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::write(dir.join(".metadata_never_index"), b"").unwrap();
            fs::write(
                dir.join("trust-bundle.json"),
                serde_json::to_vec(&serde_json::json!({
                    "bundle_epoch": 5,
                    "active_keys": [{"key_id": "k1", "not_after_unix": 1805000000u64}],
                    "revocations": []
                }))
                .unwrap(),
            )
            .unwrap();
            let alerts = if degraded_l2 { 3 } else { 0 };
            fs::write(
                dir.join("l2-alerts-status.json"),
                format!("{{\"received_count\":{alerts},\"rejected_count\":0}}"),
            )
            .unwrap();
            fs::write(
                dir.join("l3-pf-status.json"),
                b"{\"mode\":\"audit_only\",\"healthy\":true}",
            )
            .unwrap();
            fs::write(
                dir.join("ready.json"),
                b"{\"status\":\"ready\",\"listen\":\"127.0.0.1:18080\"}",
            )
            .unwrap();
            fs::write(
                dir.join("l5-runtime-status.json"),
                b"{\"seatbelt_enforced\":true,\"sql_guard_enforced\":true}",
            )
            .unwrap();
            fs::write(
                dir.join("hygiene-status.json"),
                b"{\"macos_hygiene_eligible\":true}",
            )
            .unwrap();
            fs::write(
                dir.join("bft-quorum-status.json"),
                b"{\"nodes_online\":4,\"quorum_required\":3,\"wal_tip_consistent\":true}",
            )
            .unwrap();
        };

        // Open Break-Glass grants on node-1 (TTL 600s) and node-2 (TTL 240s) -> fleet min remaining TTL == 240s!
        let bg_ledger_1 = base.join("bg1.jsonl");
        let bg_ledger_2 = base.join("bg2.jsonl");
        assert_eq!(
            run(vec![
                "breakglass".into(),
                "open".into(),
                "--id".into(),
                "bg-n1".into(),
                "--layer".into(),
                "L4".into(),
                "--scope".into(),
                "proxy-restart".into(),
                "--reason".into(),
                "Emergency L4 proxy maintenance window".into(),
                "--ttl-secs".into(),
                "600".into(),
                "--key-id".into(),
                "ops-k1".into(),
                "--secret-hex-file".into(),
                sk_file.display().to_string(),
                "--ledger".into(),
                bg_ledger_1.display().to_string(),
                "--now-unix".into(),
                "1800000000".into(),
            ])
            .unwrap(),
            0
        );
        assert_eq!(
            run(vec![
                "breakglass".into(),
                "open".into(),
                "--id".into(),
                "bg-n2".into(),
                "--layer".into(),
                "L4".into(),
                "--scope".into(),
                "proxy-restart".into(),
                "--reason".into(),
                "Emergency L4 diagnostic inspection".into(),
                "--ttl-secs".into(),
                "240".into(),
                "--key-id".into(),
                "ops-k1".into(),
                "--secret-hex-file".into(),
                sk_file.display().to_string(),
                "--ledger".into(),
                bg_ledger_2.display().to_string(),
                "--now-unix".into(),
                "1800000000".into(),
            ])
            .unwrap(),
            0
        );

        let export_node =
            |host_id: &str, st_dir: &Path, bg_ledger: Option<&Path>, out_path: &Path, ts: u64| {
                let mut cmd = vec![
                    "bridge".into(),
                    "export".into(),
                    "--schema-v1-1".into(),
                    "--state-dir".into(),
                    st_dir.display().to_string(),
                    "--host-id".into(),
                    host_id.to_owned(),
                    "--release-version".into(),
                    "0.26.0".into(),
                    "--binary-sha256".into(),
                    "b".repeat(64),
                    "--defense-scorecard".into(),
                    sc_v2_file.display().to_string(),
                    "--secret-hex-file".into(),
                    sk_file.display().to_string(),
                    "--out".into(),
                    out_path.display().to_string(),
                    "--now-unix".into(),
                    ts.to_string(),
                ];
                if let Some(bg) = bg_ledger {
                    cmd.extend(["--breakglass-ledger".into(), bg.display().to_string()]);
                }
                let code = run(cmd).unwrap();
                assert!(code == 0 || code == 1);
            };

        // 1. Export 4 nodes: node-1 (BG 600s -> 590s at +10), node-2 (BG 240s -> 230s at +10), node-3 & node-4 healthy.
        let mut node_dirs = Vec::new();
        let mut node_snaps = Vec::new();
        for idx in 1..=4 {
            let sd = base.join(format!("st-node-{idx}"));
            write_state(&sd, false);
            let sn = base.join(format!("snap-node-{idx}.json"));
            let bg = match idx {
                1 => Some(bg_ledger_1.as_path()),
                2 => Some(bg_ledger_2.as_path()),
                _ => None,
            };
            export_node(&format!("home-node-{idx}"), &sd, bg, &sn, 1_800_000_010);
            node_dirs.push(sd);
            node_snaps.push(sn);
        }

        // Verify v2 scorecard + Break-Glass remaining TTL fields in exported bridge v1.1 JSON.
        let snap2_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&node_snaps[1]).unwrap()).unwrap();
        assert_eq!(snap2_json["defense_scorecard"]["total_threats"], 62);
        assert_eq!(snap2_json["defense_scorecard"]["coverage_pct_x100"], 9839);
        assert_eq!(snap2_json["breakglass"]["min_remaining_ttl_secs"], 230);
        assert_eq!(
            snap2_json["breakglass"]["max_expires_at_unix"],
            1_800_000_240u64
        );

        // 4-node `home-check` succeeds with active Break-Glass TTLs.
        assert_eq!(
            run(vec![
                "home-check".into(),
                "--node".into(),
                node_snaps[0].display().to_string(),
                "--node".into(),
                node_snaps[1].display().to_string(),
                "--node".into(),
                node_snaps[2].display().to_string(),
                "--node".into(),
                node_snaps[3].display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--now-unix".into(),
                "1800000020".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );

        // 2. Test 4-node `notify` fleet diff + cooldown suppression + recovery immediate dispatch!
        // Re-export all 4 nodes cleanly without Break-Glass first for pure Healthy baseline.
        for idx in 1..=4 {
            export_node(
                &format!("home-node-{idx}"),
                &node_dirs[idx - 1],
                None,
                &node_snaps[idx - 1],
                1_800_001_000,
            );
        }
        let state_file = base.join("fleet-notify-state.json");

        // Step A: Initial all-healthy 4-node run -> suppressed (`all_healthy_no_change`), no webhook sent!
        assert_eq!(
            run(vec![
                "notify".into(),
                "--node".into(),
                node_snaps[0].display().to_string(),
                "--node".into(),
                node_snaps[1].display().to_string(),
                "--node".into(),
                node_snaps[2].display().to_string(),
                "--node".into(),
                node_snaps[3].display().to_string(),
                "--state-file".into(),
                state_file.display().to_string(),
                "--cooldown-secs".into(),
                "300".into(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--channel".into(),
                "macos-dry-run".into(),
                "--now-unix".into(),
                "1800001005".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        let st_after_a = load_fleet_notify_state(&state_file).unwrap().unwrap();
        assert_eq!(st_after_a.last_notified_unix, None);

        // Step B: node-3 degrades -> immediate signed `loopback-webhook` dispatch!
        write_state(&node_dirs[2], true);
        for idx in 1..=4 {
            export_node(
                &format!("home-node-{idx}"),
                &node_dirs[idx - 1],
                None,
                &node_snaps[idx - 1],
                1_800_001_050,
            );
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let n = conn.read(&mut buf).unwrap();
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        assert_eq!(
            run(vec![
                "notify".into(),
                "--node".into(),
                node_snaps[0].display().to_string(),
                "--node".into(),
                node_snaps[1].display().to_string(),
                "--node".into(),
                node_snaps[2].display().to_string(),
                "--node".into(),
                node_snaps[3].display().to_string(),
                "--state-file".into(),
                state_file.display().to_string(),
                "--cooldown-secs".into(),
                "300".into(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--channel".into(),
                "loopback-webhook".into(),
                "--webhook-addr".into(),
                addr.to_string(),
                "--alert-secret-hex-file".into(),
                sk_file.display().to_string(),
                "--now-unix".into(),
                "1800001060".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        let received = handle.join().unwrap();
        assert!(received.contains("X-Veil-Signature-Hex:"));
        assert!(received.contains("home-node-3:healthy->degraded"));
        assert!(!contains_secret_like_token(&received));
        assert!(!contains_local_path_leak(&received));
        assert!(!contains_pii_pattern(&received));
        let st_after_b = load_fleet_notify_state(&state_file).unwrap().unwrap();
        assert_eq!(st_after_b.last_notified_unix, Some(1_800_001_060));

        // Step C: Unchanged degraded at +100s (< 300s cooldown) -> suppressed (`cooldown_active`)!
        // Notice even with an unreachable loopback port, suppression must NOT attempt a network call!
        for idx in 1..=4 {
            export_node(
                &format!("home-node-{idx}"),
                &node_dirs[idx - 1],
                None,
                &node_snaps[idx - 1],
                1_800_001_150,
            );
        }
        assert_eq!(
            run(vec![
                "notify".into(),
                "--node".into(),
                node_snaps[0].display().to_string(),
                "--node".into(),
                node_snaps[1].display().to_string(),
                "--node".into(),
                node_snaps[2].display().to_string(),
                "--node".into(),
                node_snaps[3].display().to_string(),
                "--state-file".into(),
                state_file.display().to_string(),
                "--cooldown-secs".into(),
                "300".into(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--channel".into(),
                "loopback-webhook".into(),
                "--webhook-addr".into(),
                "127.0.0.1:1".into(),
                "--now-unix".into(),
                "1800001160".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        let st_after_c = load_fleet_notify_state(&state_file).unwrap().unwrap();
        assert_eq!(st_after_c.last_notified_unix, Some(1_800_001_060));

        // Step D: Unchanged degraded at +310s (>= 300s cooldown) -> reminder dispatched!
        for idx in 1..=4 {
            export_node(
                &format!("home-node-{idx}"),
                &node_dirs[idx - 1],
                None,
                &node_snaps[idx - 1],
                1_800_001_360,
            );
        }
        assert_eq!(
            run(vec![
                "notify".into(),
                "--node".into(),
                node_snaps[0].display().to_string(),
                "--node".into(),
                node_snaps[1].display().to_string(),
                "--node".into(),
                node_snaps[2].display().to_string(),
                "--node".into(),
                node_snaps[3].display().to_string(),
                "--state-file".into(),
                state_file.display().to_string(),
                "--cooldown-secs".into(),
                "300".into(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--channel".into(),
                "macos-dry-run".into(),
                "--now-unix".into(),
                "1800001370".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        let st_after_d = load_fleet_notify_state(&state_file).unwrap().unwrap();
        assert_eq!(st_after_d.last_notified_unix, Some(1_800_001_370));

        // Step E: Recovery `Degraded -> Healthy` at +20s (inside cooldown!) -> immediate dispatch!
        write_state(&node_dirs[2], false);
        for idx in 1..=4 {
            export_node(
                &format!("home-node-{idx}"),
                &node_dirs[idx - 1],
                None,
                &node_snaps[idx - 1],
                1_800_001_385,
            );
        }
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let handle2 = thread::spawn(move || {
            let (mut conn, _) = listener2.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let n = conn.read(&mut buf).unwrap();
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        assert_eq!(
            run(vec![
                "notify".into(),
                "--node".into(),
                node_snaps[0].display().to_string(),
                "--node".into(),
                node_snaps[1].display().to_string(),
                "--node".into(),
                node_snaps[2].display().to_string(),
                "--node".into(),
                node_snaps[3].display().to_string(),
                "--state-file".into(),
                state_file.display().to_string(),
                "--cooldown-secs".into(),
                "300".into(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--channel".into(),
                "loopback-webhook".into(),
                "--webhook-addr".into(),
                addr2.to_string(),
                "--alert-secret-hex-file".into(),
                sk_file.display().to_string(),
                "--now-unix".into(),
                "1800001390".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        let rec_body = handle2.join().unwrap();
        assert!(rec_body.contains("home-node-3:degraded->healthy"));
        let st_after_e = load_fleet_notify_state(&state_file).unwrap().unwrap();
        assert_eq!(st_after_e.last_notified_unix, Some(1_800_001_390));

        // 3. `veil-status binary-drift` thin wrapper PASS and 1-byte tamper FAIL-CLOSED.
        let bin_dir = base.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let test_bin = bin_dir.join("veil-status");
        fs::write(&test_bin, b"veil-status-release-bin").unwrap();
        let sha = encode_hex_lower(&Sha256::digest(b"veil-status-release-bin"));
        let sums = base.join("SHA256SUMS");
        fs::write(&sums, format!("{sha}  veil-status\n")).unwrap();
        assert_eq!(
            run(vec![
                "binary-drift".into(),
                "check".into(),
                "--bin-dir".into(),
                bin_dir.display().to_string(),
                "--sums-file".into(),
                sums.display().to_string(),
                "--binary".into(),
                "veil-status".into(),
                "--now-unix".into(),
                "1800001400".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        fs::write(&test_bin, b"veil-status-release-biX").unwrap();
        assert_eq!(
            run(vec![
                "binary-drift".into(),
                "--bin-dir".into(),
                bin_dir.display().to_string(),
                "--sums-file".into(),
                sums.display().to_string(),
                "--binary".into(),
                "veil-status".into(),
                "--now-unix".into(),
                "1800001401".into(),
                "--json".into(),
            ])
            .unwrap(),
            1
        );

        // 4. R1-11 CLI: `veil-status binary-drift sign-sums` + signed `check` -> Tier 1!
        fs::write(&test_bin, b"veil-status-release-bin").unwrap();
        let sig_file = base.join("SHA256SUMS.sig");
        let drift_out = base.join("signed-drift-report.json");
        assert_eq!(
            run(vec![
                "binary-drift".into(),
                "sign-sums".into(),
                "--sums-file".into(),
                sums.display().to_string(),
                "--secret-hex-file".into(),
                sk_file.display().to_string(),
                "--out".into(),
                sig_file.display().to_string(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        assert_eq!(
            run(vec![
                "binary-drift".into(),
                "check".into(),
                "--bin-dir".into(),
                bin_dir.display().to_string(),
                "--sums-file".into(),
                sums.display().to_string(),
                "--sums-sig-file".into(),
                sig_file.display().to_string(),
                "--sums-public-hex-file".into(),
                pk_file.display().to_string(),
                "--binary".into(),
                "veil-status".into(),
                "--out".into(),
                drift_out.display().to_string(),
                "--now-unix".into(),
                "1800001402".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        let drift_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&drift_out).unwrap()).unwrap();
        assert_eq!(drift_json["sums_signature_verified"], true);
        assert_eq!(drift_json["slsa_signatures_verified"], false);
        assert_eq!(drift_json["evidence_tier"], "tier1_physical_hardware");
        assert!(drift_json["signature_warning"].is_null());

        // 5. R1-17: Future-timestamp tampered notify state file MUST NOT suppress degraded alert,
        //    and exclusive flock on `<state-file>.lock` prevents concurrent state corruption!
        write_state(&node_dirs[2], true);
        for idx in 1..=4 {
            export_node(
                &format!("home-node-{idx}"),
                &node_dirs[idx - 1],
                None,
                &node_snaps[idx - 1],
                1_800_002_000,
            );
        }
        let mut poisoned_nodes = BTreeMap::new();
        for idx in 1..=4 {
            poisoned_nodes.insert(
                format!("home-node-{idx}"),
                FleetNodeNotifyStatus {
                    overall_health: if idx == 3 {
                        LayerHealth::Degraded
                    } else {
                        LayerHealth::Healthy
                    },
                    unhealthy_layers: if idx == 3 { 1 } else { 0 },
                    breakglass_active: 0,
                    breakglass_chain_invalid: false,
                    ab_boot_loop_unhealthy: false,
                    dr_failed: false,
                },
            );
        }
        let poisoned_state = FleetNotifyStateV1 {
            schema_version: HOME_NOTIFY_STATE_SCHEMA_V1.to_owned(),
            updated_at_unix: 1_800_009_999,
            last_notified_unix: Some(1_800_009_999),
            overall_health: LayerHealth::Degraded,
            nodes: poisoned_nodes.clone(),
        };
        save_fleet_notify_state(&state_file, &poisoned_state).unwrap();

        // Pure diff evaluator must detect tamper and force immediate dispatch.
        let tamper_dec = evaluate_fleet_notify_diff(
            Some(&poisoned_state),
            &poisoned_nodes,
            LayerHealth::Degraded,
            0,
            1_800_002_010,
            300,
        );
        assert!(tamper_dec.should_dispatch);
        assert_eq!(tamper_dec.suppressed_reason, None);
        assert!(tamper_dec.tamper_warning.is_some());

        // End-to-end CLI notify with poisoned state MUST dispatch webhook (cannot be suppressed!).
        let listener3 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let handle3 = thread::spawn(move || {
            let (mut conn, _) = listener3.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let n = conn.read(&mut buf).unwrap();
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        assert_eq!(
            run(vec![
                "notify".into(),
                "--node".into(),
                node_snaps[0].display().to_string(),
                "--node".into(),
                node_snaps[1].display().to_string(),
                "--node".into(),
                node_snaps[2].display().to_string(),
                "--node".into(),
                node_snaps[3].display().to_string(),
                "--state-file".into(),
                state_file.display().to_string(),
                "--cooldown-secs".into(),
                "300".into(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--channel".into(),
                "loopback-webhook".into(),
                "--webhook-addr".into(),
                addr3.to_string(),
                "--now-unix".into(),
                "1800002010".into(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        let tamper_req = handle3.join().unwrap();
        assert!(
            tamper_req.contains("state_file:clock_rollback_or_tamper_detected"),
            "webhook body missing tamper indicator: {tamper_req}"
        );
        let healed_state = load_fleet_notify_state(&state_file).unwrap().unwrap();
        assert_eq!(healed_state.updated_at_unix, 1_800_002_010);
        assert_eq!(healed_state.last_notified_unix, Some(1_800_002_010));

        // Exclusive advisory flock contention check: while held, second acquire fails after bounded timeout.
        let held_lock = NotifyStateLock::acquire(&state_file).unwrap();
        let contended = NotifyStateLock::acquire(&state_file);
        assert!(contended.is_err());
        drop(held_lock);
        assert!(NotifyStateLock::acquire(&state_file).is_ok());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r2a_02_r2a_07_r2a_12_breakglass_chain_invalid_alerts_symlink_ancestors_and_cli_mode_guard() {
        use std::net::TcpListener;
        use std::thread;

        let base =
            std::env::temp_dir().join(format!("veil-status-r2-remediation-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let sk_bytes = [77u8; 32];
        let sk = SigningKey::from_bytes(&sk_bytes);
        let sk_file = base.join("r2.sk.hex");
        let pk_file = base.join("r2.pk.hex");
        write_atomic_0600(&sk_file, format!("{}\n", hex_encode(&sk_bytes)).as_bytes()).unwrap();
        fs::write(
            &pk_file,
            format!("{}\n", hex_encode(&sk.verifying_key().to_bytes())),
        )
        .unwrap();

        let st_dir = base.join("state-healthy");
        fs::create_dir_all(&st_dir).unwrap();
        fs::set_permissions(&st_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(st_dir.join(".metadata_never_index"), b"").unwrap();
        fs::write(
            st_dir.join("trust-bundle.json"),
            serde_json::to_vec(&serde_json::json!({
                "bundle_epoch": 5,
                "active_keys": [{"key_id": "k1", "not_after_unix": 1805000000u64}],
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
            b"{\"status\":\"ready\",\"listen\":\"127.0.0.1:18080\"}",
        )
        .unwrap();
        fs::write(
            st_dir.join("l5-runtime-status.json"),
            b"{\"seatbelt_enforced\":true,\"sql_guard_enforced\":true}",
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

        // Build a signed v1.1 snapshot where ALL L1-L7 layers are Healthy, but Break-Glass audit
        // chain is tampered (`chain_valid: false`).
        let now = 1_800_005_000u64;
        let summary = inspect_stack_status(&st_dir, now).unwrap();
        assert_eq!(summary.overall_health, LayerHealth::Healthy);
        let tampered_bg_snap = export_home_bridge_snapshot_v1_1(
            &summary,
            HomeBridgeExportOptions {
                host_id: "node-tampered-bg".to_owned(),
                host_os: env::consts::OS.to_owned(),
                host_arch: env::consts::ARCH.to_owned(),
                release_version: "0.26.0".to_owned(),
                binary_sha256: "a".repeat(64),
            },
            HomeBridgeTelemetryV1_1 {
                breakglass: Some(BridgeBreakGlassSummary {
                    active_count: 0,
                    expired_count: 0,
                    revoked_count: 0,
                    chain_valid: false,
                    min_remaining_ttl_secs: None,
                    max_expires_at_unix: None,
                }),
                ..Default::default()
            },
            Some(&sk),
        )
        .unwrap();
        let snap_path = base.join("node-tampered-bg.v1.1.json");
        write_atomic_0600(
            &snap_path,
            format!(
                "{}\n",
                serde_json::to_string_pretty(&tampered_bg_snap.to_json_value()).unwrap()
            )
            .as_bytes(),
        )
        .unwrap();

        // R2A-02 (1): Pure `evaluate_fleet_notify_diff` never suppresses `breakglass_chain_invalid`,
        // `ab_boot_loop_unhealthy`, or `dr_failed` as `all_healthy_no_change`.
        let mut nodes_bg_bad = BTreeMap::new();
        nodes_bg_bad.insert(
            "node-tampered-bg".to_owned(),
            FleetNodeNotifyStatus {
                overall_health: LayerHealth::Healthy,
                unhealthy_layers: 0,
                breakglass_active: 0,
                breakglass_chain_invalid: true,
                ab_boot_loop_unhealthy: false,
                dr_failed: false,
            },
        );
        let dec_initial =
            evaluate_fleet_notify_diff(None, &nodes_bg_bad, LayerHealth::Healthy, 0, now + 5, 300);
        assert!(dec_initial.should_dispatch);
        assert_eq!(dec_initial.suppressed_reason, None);
        assert!(
            dec_initial
                .changes
                .iter()
                .any(|c| c.contains("breakglass_chain_invalid")),
            "expected breakglass_chain_invalid in changes: {:?}",
            dec_initial.changes
        );

        // R2A-02 (2): Fleet `--node` mode dispatches immediate critical alert over webhook with
        // `"Break-Glass audit chain INVALID"` even though L1-L7 are all Healthy!
        let fleet_state = base.join("r2a02-fleet-state.json");
        let listener_fleet = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_fleet = listener_fleet.local_addr().unwrap();
        let handle_fleet = thread::spawn(move || {
            let (mut conn, _) = listener_fleet.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let n = conn.read(&mut buf).unwrap();
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        assert_eq!(
            run(vec![
                "notify".into(),
                "--node".into(),
                snap_path.display().to_string(),
                "--state-file".into(),
                fleet_state.display().to_string(),
                "--cooldown-secs".into(),
                "300".into(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--channel".into(),
                "loopback-webhook".into(),
                "--webhook-addr".into(),
                addr_fleet.to_string(),
                "--now-unix".into(),
                (now + 10).to_string(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        let fleet_req = handle_fleet.join().unwrap();
        assert!(
            fleet_req.contains("\"severity\":\"critical\""),
            "fleet alert must be critical: {fleet_req}"
        );
        assert!(
            fleet_req.contains("Break-Glass audit chain INVALID"),
            "fleet alert body must mention Break-Glass audit chain INVALID: {fleet_req}"
        );

        // R2A-02 (3): Single `--input` mode also emits immediate critical alert with
        // `"Break-Glass audit chain INVALID"` when L1-L7 are Healthy!
        let listener_single = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_single = listener_single.local_addr().unwrap();
        let handle_single = thread::spawn(move || {
            let (mut conn, _) = listener_single.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let n = conn.read(&mut buf).unwrap();
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        assert_eq!(
            run(vec![
                "notify".into(),
                "--input".into(),
                snap_path.display().to_string(),
                "--public-hex-file".into(),
                pk_file.display().to_string(),
                "--channel".into(),
                "loopback-webhook".into(),
                "--webhook-addr".into(),
                addr_single.to_string(),
                "--now-unix".into(),
                (now + 15).to_string(),
                "--json".into(),
            ])
            .unwrap(),
            0
        );
        let single_req = handle_single.join().unwrap();
        assert!(
            single_req.contains("\"severity\":\"critical\""),
            "single-node alert must be critical: {single_req}"
        );
        assert!(
            single_req.contains("Break-Glass audit chain INVALID"),
            "single-node alert body must mention Break-Glass audit chain INVALID: {single_req}"
        );

        // R2A-02 (4): Legacy state JSON without new boolean fields still parses cleanly (default false).
        let legacy_node_val = serde_json::json!({
            "overall_health": "healthy",
            "unhealthy_layers": 0,
            "breakglass_active": 0
        });
        let legacy_parsed = FleetNodeNotifyStatus::from_json_value(&legacy_node_val).unwrap();
        assert!(!legacy_parsed.breakglass_chain_invalid);
        assert!(!legacy_parsed.ab_boot_loop_unhealthy);
        assert!(!legacy_parsed.dr_failed);

        // R2A-07: Symlinked ancestor directory must fail closed in `read_regular_bytes_strict`,
        // `write_atomic_0600`, and `NotifyStateLock::acquire`.
        let real_sub = base.join("real_sub");
        fs::create_dir_all(&real_sub).unwrap();
        let real_file = real_sub.join("data.txt");
        fs::write(&real_file, b"ok").unwrap();
        let link_sub = base.join("link_sub");
        std::os::unix::fs::symlink(&real_sub, &link_sub).unwrap();

        assert!(
            read_regular_bytes_strict(&link_sub.join("data.txt"), 1024, false)
                .unwrap_err()
                .contains("symlink")
        );
        assert!(
            write_atomic_0600(&link_sub.join("new.txt"), b"x")
                .unwrap_err()
                .contains("symlink")
        );
        assert!(
            NotifyStateLock::acquire(&link_sub.join("state.json"))
                .unwrap_err()
                .contains("symlink")
        );

        // R2A-12: `--state-file` or `--cooldown-secs` in single `--input` mode must fail closed.
        let err_sf = run(vec![
            "notify".into(),
            "--input".into(),
            snap_path.display().to_string(),
            "--state-file".into(),
            fleet_state.display().to_string(),
            "--public-hex-file".into(),
            pk_file.display().to_string(),
            "--channel".into(),
            "macos-dry-run".into(),
            "--now-unix".into(),
            (now + 20).to_string(),
        ])
        .unwrap_err();
        assert!(
            err_sf.contains("--state-file and --cooldown-secs require multi-node --node mode"),
            "unexpected error for --state-file with --input: {err_sf}"
        );

        let err_cd = run(vec![
            "notify".into(),
            "--input".into(),
            snap_path.display().to_string(),
            "--cooldown-secs".into(),
            "60".into(),
            "--public-hex-file".into(),
            pk_file.display().to_string(),
            "--channel".into(),
            "macos-dry-run".into(),
            "--now-unix".into(),
            (now + 20).to_string(),
        ])
        .unwrap_err();
        assert!(
            err_cd.contains("--state-file and --cooldown-secs require multi-node --node mode"),
            "unexpected error for --cooldown-secs with --input: {err_cd}"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
