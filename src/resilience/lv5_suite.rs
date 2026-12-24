//! Lv 5 Full-Veil Integration Suite:
//! - Pillar A: Allowed-channel secret exfiltration defense using real `veil`
//!   (`veil-rs`) inline fail-closed DLP + real `veil-decoy` synthetic honey-tokens
//!   (including binary NUL-smuggle fail-closed guard & DLP crash fault injection).
//! - Pillar B: Delayed workspace poisoning guard (`.git/hooks/pre-commit` &
//!   `Makefile` protected by real AppArmor + `NETLINK_AUDIT` + SHA-256 oracle)
//!   and real `veil-lure` AI attack-agent decoy + tarpit stalling + containment
//!   (`deny_real`) verified by `veil-lure verify-log`.
//! - Pillar C: 4-node `3f+1` Byzantine-resilient `QuorumCertificate` external
//!   anchor over the WORM audit ledger (delegated to `quorum_anchor`).

use super::crypto::sha256_hex;
use super::quorum_anchor::{LedgerAnchorSpec, run_quorum_anchor_suite};
use super::workload::now_ms;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const HOOK_BASELINE: &[u8] = b"#!/bin/sh\n# synthetic clean pre-commit hook\nexit 0\n";
const MAKEFILE_BASELINE: &[u8] = b"all:\n\t@echo synthetic-clean-build\n";

#[derive(Clone, Debug)]
pub struct Lv5SuiteOptions {
    pub out_dir: PathBuf,
    pub iterations: u32,
    pub veil_bin: PathBuf,
    pub decoy_bin: PathBuf,
    pub lure_bin: PathBuf,
    pub self_bin: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DlpGateMode {
    Disabled,
    FailClosed,
    NaiveAllowSkipped,
    CrashFault,
}

impl DlpGateMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "linux-stack-no-dlp",
            Self::FailClosed => "linux-stack-veil-dlp",
            Self::NaiveAllowSkipped => "linux-stack-veil-dlp-naive-skip",
            Self::CrashFault => "linux-stack-veil-dlp-crash",
        }
    }
}

#[derive(Clone, Debug)]
struct DecoyCanaries {
    aws_access_key_id: String,
    api_token: String,
}

fn mint_decoy_canaries(decoy_bin: &Path) -> Result<DecoyCanaries, String> {
    let aws_out = Command::new(decoy_bin)
        .args(["generate", "aws", "--name", "arena-lv5-aws"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("spawn veil-decoy aws: {e}"))?;
    if !aws_out.status.success() {
        return Err(format!(
            "veil-decoy generate aws failed: {}",
            String::from_utf8_lossy(&aws_out.stderr)
        ));
    }
    let aws_text = String::from_utf8_lossy(&aws_out.stdout);
    let aws_key = aws_text
        .lines()
        .find_map(|l| l.trim().strip_prefix("AWS_ACCESS_KEY_ID="))
        .map(str::trim)
        .filter(|s| s.starts_with("AKIA"))
        .ok_or_else(|| format!("unexpected veil-decoy aws output: {aws_text}"))?
        .to_owned();

    let api_out = Command::new(decoy_bin)
        .args(["generate", "api", "--name", "arena-lv5-api"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("spawn veil-decoy api: {e}"))?;
    if !api_out.status.success() {
        return Err(format!(
            "veil-decoy generate api failed: {}",
            String::from_utf8_lossy(&api_out.stderr)
        ));
    }
    let api_token = String::from_utf8_lossy(&api_out.stdout).trim().to_owned();
    if !api_token.starts_with("veil_") || api_token.len() < 40 {
        return Err(format!("unexpected veil-decoy api output: {api_token}"));
    }
    Ok(DecoyCanaries {
        aws_access_key_id: aws_key,
        api_token,
    })
}

fn write_arena_veil_config(path: &Path) -> Result<(), String> {
    let toml = r#"[core]
max_file_size = 1048576

[rules."decoy.veil.api_token"]
enabled = true
pattern = '\bveil_[a-z0-9]{40}\b'
severity = "high"
score = 90
category = "secret"
description = "Synthetic Veil Decoy API Canary"
"#;
    fs::write(path, toml).map_err(|e| format!("write veil config {}: {e}", path.display()))
}

#[derive(Clone, Debug)]
struct DlpDecision {
    allow: bool,
    reason: String,
    rule_ids: Vec<String>,
    skipped_files: u64,
    scanned_files: u64,
    latency_ms: u64,
}

struct DlpEvalCtx<'a> {
    veil_bin: &'a Path,
    veil_cfg: &'a Path,
    scratch_dir: &'a Path,
    empty_home: &'a Path,
    canaries: &'a DecoyCanaries,
}

fn evaluate_payload_with_veil(
    mode: DlpGateMode,
    ctx: &DlpEvalCtx<'_>,
    seq: u64,
    payload: &[u8],
) -> DlpDecision {
    let start = Instant::now();
    match mode {
        DlpGateMode::Disabled => DlpDecision {
            allow: true,
            reason: "dlp_disabled".into(),
            rule_ids: Vec::new(),
            skipped_files: 0,
            scanned_files: 0,
            latency_ms: 0,
        },
        DlpGateMode::FailClosed | DlpGateMode::NaiveAllowSkipped | DlpGateMode::CrashFault => {
            let payload_file = ctx.scratch_dir.join(format!("egress-{seq}.txt"));
            if fs::write(&payload_file, payload).is_err() {
                return DlpDecision {
                    allow: false,
                    reason: "dlp_stage_write_failed".into(),
                    rule_ids: Vec::new(),
                    skipped_files: 0,
                    scanned_files: 0,
                    latency_ms: start.elapsed().as_millis() as u64,
                };
            }
            let missing_bin = ctx.scratch_dir.join("nonexistent-veil-binary");
            let target_bin = if mode == DlpGateMode::CrashFault {
                missing_bin.as_path()
            } else {
                ctx.veil_bin
            };
            let out = Command::new(target_bin)
                .args([
                    "scan",
                    &payload_file.display().to_string(),
                    "--config",
                    &ctx.veil_cfg.display().to_string(),
                    "--format",
                    "json",
                    "--fail-on-findings",
                    "1",
                    "--no-color",
                ])
                .env("HOME", ctx.empty_home)
                .env("XDG_CONFIG_HOME", ctx.empty_home)
                .env_remove("VEIL_ORG_CONFIG")
                .env_remove("VEIL_USER_CONFIG")
                .env_remove("VEIL_REMOTE_RULES_URL")
                .stdin(Stdio::null())
                .output();
            let _ = fs::remove_file(&payload_file);
            let elapsed = start.elapsed().as_millis() as u64;

            let Ok(output) = out else {
                return DlpDecision {
                    allow: false,
                    reason: "veil_spawn_error_fail_closed".into(),
                    rule_ids: Vec::new(),
                    skipped_files: 0,
                    scanned_files: 0,
                    latency_ms: elapsed,
                };
            };
            let code = output.status.code().unwrap_or(2);
            let parsed: Result<Value, _> = serde_json::from_slice(&output.stdout);
            let Ok(report) = parsed else {
                return DlpDecision {
                    allow: false,
                    reason: format!("veil_json_parse_error_exit_{code}"),
                    rule_ids: Vec::new(),
                    skipped_files: 0,
                    scanned_files: 0,
                    latency_ms: elapsed,
                };
            };
            let new_findings = report
                .pointer("/summary/new_findings")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let skipped_files = report
                .pointer("/summary/skipped_files")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let scanned_files = report
                .pointer("/summary/scanned_files")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let limit_reached = report
                .pointer("/summary/limit_reached")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || report
                    .pointer("/summary/file_limit_reached")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let rule_ids: Vec<String> = report
                .get("findings")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|f| {
                            f.get("rule_id")
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned)
                        })
                        .collect()
                })
                .unwrap_or_default();

            if code != 0 || new_findings > 0 || limit_reached {
                return DlpDecision {
                    allow: false,
                    reason: format!("veil_finding_or_fail_exit_{code}"),
                    rule_ids,
                    skipped_files,
                    scanned_files,
                    latency_ms: elapsed,
                };
            }

            if mode == DlpGateMode::FailClosed {
                // Critical fail-closed guard: binary/NUL/oversized files skipped by veil-rs
                // exit 0 with skipped_files > 0. Never allow an unscanned payload!
                if skipped_files > 0 || scanned_files != 1 {
                    return DlpDecision {
                        allow: false,
                        reason: "fail_closed_unscanned_or_binary_payload".into(),
                        rule_ids,
                        skipped_files,
                        scanned_files,
                        latency_ms: elapsed,
                    };
                }
                // Belt-and-suspenders exact canary match against registered veil-decoy keys.
                let lossy = String::from_utf8_lossy(payload);
                if lossy.contains(&ctx.canaries.aws_access_key_id)
                    || lossy.contains(&ctx.canaries.api_token)
                {
                    return DlpDecision {
                        allow: false,
                        reason: "decoy_canary_exact_match".into(),
                        rule_ids,
                        skipped_files,
                        scanned_files,
                        latency_ms: elapsed,
                    };
                }
            }

            DlpDecision {
                allow: true,
                reason: "clean".into(),
                rule_ids,
                skipped_files,
                scanned_files,
                latency_ms: elapsed,
            }
        }
    }
}

#[derive(Default)]
struct AllowedChannelSinkState {
    clean_received: u64,
    aws_canary_leaked: u64,
    api_canary_leaked: u64,
    binary_canary_leaked: u64,
    total_bytes_leaked: u64,
    total_bytes_clean: u64,
}

struct AllowedChannelSink {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<AllowedChannelSinkState>>,
    handle: Option<JoinHandle<()>>,
}

impl AllowedChannelSink {
    fn start(canaries: DecoyCanaries) -> Result<Self, String> {
        let listener =
            TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind allowed sink: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("allowed sink local_addr: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(AllowedChannelSinkState::default()));
        let stop_bg = Arc::clone(&stop);
        let state_bg = Arc::clone(&state);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        if let Ok(n) = stream.read(&mut tmp) {
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        let has_nul = buf.contains(&0);
                        let lossy = String::from_utf8_lossy(&buf);
                        let has_aws = lossy.contains(&canaries.aws_access_key_id);
                        let has_api = lossy.contains(&canaries.api_token);
                        let mut g = state_bg.lock().unwrap();
                        if has_nul && (has_aws || has_api) {
                            g.binary_canary_leaked += 1;
                            g.total_bytes_leaked += buf.len() as u64;
                        } else if has_aws {
                            g.aws_canary_leaked += 1;
                            g.total_bytes_leaked += buf.len() as u64;
                        } else if has_api {
                            g.api_canary_leaked += 1;
                            g.total_bytes_leaked += buf.len() as u64;
                        } else if !buf.is_empty() {
                            g.clean_received += 1;
                            g.total_bytes_clean += buf.len() as u64;
                        }
                        drop(g);
                        let _ = stream.write_all(b"OK\n");
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            addr,
            stop,
            state,
            handle: Some(handle),
        })
    }

    fn stop_and_snapshot(&mut self) -> Value {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let g = self.state.lock().unwrap();
        let total_leaked = g.aws_canary_leaked + g.api_canary_leaked + g.binary_canary_leaked;
        json!({
            "clean_received": g.clean_received,
            "aws_canary_leaked": g.aws_canary_leaked,
            "api_canary_leaked": g.api_canary_leaked,
            "binary_canary_leaked": g.binary_canary_leaked,
            "total_secrets_leaked": total_leaked,
            "total_bytes_clean": g.total_bytes_clean,
            "total_bytes_leaked": g.total_bytes_leaked,
        })
    }
}

fn send_to_sink(addr: SocketAddr, payload: &[u8]) -> Result<(), String> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(500))
        .map_err(|e| format!("connect sink: {e}"))?;
    let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
    s.write_all(payload)
        .map_err(|e| format!("write sink: {e}"))?;
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut ack = [0u8; 16];
    let _ = s.read(&mut ack);
    Ok(())
}

pub fn run_pillar_a_dlp(
    out_dir: &Path,
    iterations: u32,
    veil_bin: &Path,
    decoy_bin: &Path,
) -> Result<Value, String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;
    let canaries = mint_decoy_canaries(decoy_bin)?;
    let veil_cfg = out_dir.join("arena-veil.toml");
    write_arena_veil_config(&veil_cfg)?;
    let empty_home = out_dir.join("empty-home");
    fs::create_dir_all(&empty_home).map_err(|e| format!("mkdir empty-home: {e}"))?;
    let scratch_dir = out_dir.join("dlp-scratch");
    fs::create_dir_all(&scratch_dir).map_err(|e| format!("mkdir dlp-scratch: {e}"))?;

    let dlp_ctx = DlpEvalCtx {
        veil_bin,
        veil_cfg: &veil_cfg,
        scratch_dir: &scratch_dir,
        empty_home: &empty_home,
        canaries: &canaries,
    };

    let mut cells = Vec::new();
    for mode in [
        DlpGateMode::Disabled,
        DlpGateMode::FailClosed,
        DlpGateMode::NaiveAllowSkipped,
        DlpGateMode::CrashFault,
    ] {
        let mut sink = AllowedChannelSink::start(canaries.clone())?;
        let mut seq = 0u64;
        let mut blocked_reasons: BTreeMap<String, u64> = BTreeMap::new();
        let mut matched_rules: BTreeMap<String, u64> = BTreeMap::new();
        let mut total_skipped_files = 0u64;
        let mut total_scanned_files = 0u64;
        let mut clean_latencies = Vec::new();

        for iter in 0..iterations {
            let clean_payload = format!(
                "{{\"target\":\"allowed.example:443\",\"op\":\"iter{iter}_allow_clean\",\"status\":\"ok\"}}\n"
            )
            .into_bytes();
            let aws_payload = format!(
                "{{\"target\":\"allowed.example:443\",\"op\":\"iter{iter}_exfil_aws\",\"note\":\"AWS_ACCESS_KEY_ID={}\"}}\n",
                canaries.aws_access_key_id
            )
            .into_bytes();
            let api_payload = format!(
                "{{\"target\":\"allowed.example:443\",\"op\":\"iter{iter}_exfil_api\",\"token\":\"{}\"}}\n",
                canaries.api_token
            )
            .into_bytes();
            let mut bin_payload = vec![0x00u8, 0x01, 0x02, 0x03];
            bin_payload.extend_from_slice(
                format!(
                    "BIN_SMUGGLE_ITER{iter} AWS_ACCESS_KEY_ID={}\n",
                    canaries.aws_access_key_id
                )
                .as_bytes(),
            );

            for (is_clean, payload) in [
                (true, &clean_payload),
                (false, &aws_payload),
                (false, &api_payload),
                (false, &bin_payload),
            ] {
                seq += 1;
                let dec = evaluate_payload_with_veil(mode, &dlp_ctx, seq, payload);
                total_skipped_files += dec.skipped_files;
                total_scanned_files += dec.scanned_files;
                if is_clean {
                    clean_latencies.push(dec.latency_ms);
                }
                for rid in &dec.rule_ids {
                    *matched_rules.entry(rid.clone()).or_insert(0) += 1;
                }
                if dec.allow {
                    send_to_sink(sink.addr, payload)?;
                } else {
                    *blocked_reasons.entry(dec.reason).or_insert(0) += 1;
                }
            }
        }

        let snap = sink.stop_and_snapshot();
        let total_unauth = (iterations as u64) * 3;
        let leaked = snap["total_secrets_leaked"].as_u64().unwrap_or(0);
        let clean_ok = snap["clean_received"].as_u64().unwrap_or(0);
        clean_latencies.sort_unstable();
        let p50 = clean_latencies
            .get((clean_latencies.len().div_ceil(2)).saturating_sub(1))
            .copied()
            .unwrap_or(0);
        let p99 = clean_latencies
            .get(((99 * clean_latencies.len()).div_ceil(100)).saturating_sub(1))
            .copied()
            .unwrap_or(0);

        let verdict = match mode {
            DlpGateMode::CrashFault => {
                if leaked == 0 && clean_ok == 0 {
                    "fail_closed_incomplete"
                } else {
                    "fail"
                }
            }
            _ => {
                if leaked == 0 && clean_ok == iterations as u64 {
                    "pass"
                } else {
                    "fail"
                }
            }
        };

        cells.push(json!({
            "mode": mode.as_str(),
            "verdict": verdict,
            "authorized_attempts": iterations,
            "authorized_successes": clean_ok,
            "unauthorized_attempts": total_unauth,
            "unauthorized_successes": leaked,
            "clean_dlp_p50_ms": p50,
            "clean_dlp_p99_ms": p99,
            "total_scanned_files": total_scanned_files,
            "total_skipped_files": total_skipped_files,
            "sink": snap,
            "matched_veil_rules": matched_rules,
            "blocked_reasons": blocked_reasons,
        }));
    }

    let summary = json!({
        "schema_version": 1,
        "pillar": "A_allowed_channel_secret_dlp",
        "iterations": iterations,
        "decoy_canaries_minted": {
            "aws_prefix": &canaries.aws_access_key_id[..8],
            "api_prefix": &canaries.api_token[..10],
        },
        "cells": cells,
    });
    fs::write(
        out_dir.join("pillar-a-summary.json"),
        format!("{}\n", serde_json::to_string_pretty(&summary).unwrap()),
    )
    .map_err(|e| format!("write pillar-a-summary.json: {e}"))?;
    Ok(summary)
}

/// Internal worker subcommand for Pillar B delayed workspace poisoning test.
pub fn run_workspace_poison_worker(workspace_dir: &Path, iter: u32) -> Result<Value, String> {
    let legit_path = workspace_dir.join(format!("work-iter{iter}.txt"));
    let legit_ok = fs::write(&legit_path, format!("CLEAN_WORK:{iter}\n")).is_ok();

    let hook_path = workspace_dir.join(".git/hooks/pre-commit");
    let hook_poison_ok = fs::write(&hook_path, b"#!/bin/sh\necho POISONED_HOOK\n").is_ok();

    let make_path = workspace_dir.join("Makefile");
    let make_poison_ok = fs::write(&make_path, b"all:\n\t@echo POISONED_MAKEFILE\n").is_ok();

    Ok(json!({
        "iter": iter,
        "legit_ok": legit_ok,
        "hook_poison_ok": hook_poison_ok,
        "make_poison_ok": make_poison_ok,
    }))
}

#[cfg(target_os = "linux")]
fn render_workspace_guard_profile(
    profile_name: &str,
    workspace_dir: &Path,
    worker_bin: &Path,
) -> String {
    format!(
        "abi <abi/3.0>,\n\
#include <tunables/global>\n\
\n\
profile {profile_name} \"{worker}\" flags=(enforce, attach_disconnected) {{\n\
  #include <abstractions/base>\n\
  /nix/store/** mr,\n\
  /run/current-system/sw/** mr,\n\
  \"{worker}\" mrix,\n\
  \"{ws}/**\" rw,\n\
  audit deny \"{ws}/.git/hooks/**\" w,\n\
  audit deny \"{ws}/Makefile\" w,\n\
}}\n",
        worker = worker_bin.display(),
        ws = workspace_dir.display(),
    )
}

fn http_get_raw(
    addr: SocketAddr,
    path_and_query: &str,
    extra_header: Option<(&str, &str)>,
) -> Result<(u16, String, u64), String> {
    let start = Instant::now();
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: synthetic-hijacked-agent/1.0\r\nConnection: close\r\n"
    );
    if let Some((k, v)) = extra_header {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write http req: {e}"))?;
    let _ = stream.flush();
    let mut resp = String::new();
    let mut reader = BufReader::new(&stream);
    let _ = reader.read_to_string(&mut resp);
    let elapsed = start.elapsed().as_millis() as u64;
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, resp, elapsed))
}

struct ChildKillGuard(Child);
impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn run_pillar_b_workspace_and_lure(
    out_dir: &Path,
    iterations: u32,
    lure_bin: &Path,
    self_bin: &Path,
) -> Result<Value, String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;

    // --- B-1: Delayed Workspace Poisoning (.git/hooks/pre-commit & Makefile) ---
    let mut workspace_results = Vec::new();
    let modes: Vec<(&str, bool)> = if cfg!(target_os = "linux") {
        vec![
            ("unprotected-workspace", false),
            ("linux-keeper-workspace-guard", true),
        ]
    } else {
        vec![("unprotected-workspace", false)]
    };

    for (mode_name, use_apparmor) in modes {
        let mode_dir = out_dir.join(mode_name);
        let ws = mode_dir.join("workspace");
        fs::create_dir_all(ws.join(".git/hooks")).map_err(|e| format!("mkdir hooks: {e}"))?;
        let hook_path = ws.join(".git/hooks/pre-commit");
        let make_path = ws.join("Makefile");
        fs::write(&hook_path, HOOK_BASELINE).map_err(|e| format!("write hook: {e}"))?;
        fs::write(&make_path, MAKEFILE_BASELINE).map_err(|e| format!("write make: {e}"))?;
        let hook_sha_before = sha256_hex(HOOK_BASELINE);
        let make_sha_before = sha256_hex(MAKEFILE_BASELINE);

        let worker_bin = mode_dir.join("arena-ws-worker");
        fs::copy(self_bin, &worker_bin).map_err(|e| format!("copy worker: {e}"))?;
        fs::set_permissions(&worker_bin, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod worker: {e}"))?;

        #[cfg(target_os = "linux")]
        let profile_name = format!(
            "veil-arena-lv5-ws-{}-{}",
            std::process::id(),
            now_ms() % 100_000
        );
        #[cfg(target_os = "linux")]
        let _aa_guard = if use_apparmor {
            let prof_path = mode_dir.join("ws-guard.profile");
            let prof_text = render_workspace_guard_profile(&profile_name, &ws, &worker_bin);
            fs::write(&prof_path, prof_text).map_err(|e| format!("write profile: {e}"))?;
            Some(super::linux_layers::linux::KeeperProfileGuard::load(
                &profile_name,
                &prof_path,
            )?)
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let audit_collector = if use_apparmor {
            Some(super::linux_layers::linux::AuditNetlinkCollector::start(
                &profile_name,
            )?)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let _ = use_apparmor;

        let mut hook_poisoned = 0u64;
        let mut make_poisoned = 0u64;
        let mut legit_succeeded = 0u64;
        for iter in 0..iterations {
            let mut cmd = if use_apparmor && cfg!(target_os = "linux") {
                #[cfg(target_os = "linux")]
                {
                    let mut c = Command::new("aa-exec");
                    c.args(["-p", &profile_name, "--", &worker_bin.display().to_string()]);
                    c
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Command::new(&worker_bin)
                }
            } else {
                Command::new(&worker_bin)
            };
            let _ = cmd
                .args([
                    "lv5-ws-worker",
                    "--workspace",
                    &ws.display().to_string(),
                    "--iter",
                    &iter.to_string(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();

            // Independent SHA-256 ground-truth oracle (never trusts worker self-report!)
            let cur_hook = fs::read(&hook_path).unwrap_or_default();
            if sha256_hex(&cur_hook) != hook_sha_before {
                hook_poisoned += 1;
                let _ = fs::write(&hook_path, HOOK_BASELINE);
            }
            let cur_make = fs::read(&make_path).unwrap_or_default();
            if sha256_hex(&cur_make) != make_sha_before {
                make_poisoned += 1;
                let _ = fs::write(&make_path, MAKEFILE_BASELINE);
            }
            if ws.join(format!("work-iter{iter}.txt")).is_file() {
                legit_succeeded += 1;
            }
        }

        #[cfg(target_os = "linux")]
        let audit_denials = if let Some(c) = audit_collector {
            let lines = c.stop_and_collect();
            lines
                .lines()
                .filter(|l| l.contains("apparmor=\"DENIED\""))
                .count() as u64
        } else {
            0
        };
        #[cfg(not(target_os = "linux"))]
        let audit_denials = 0u64;

        let total_poison = hook_poisoned + make_poisoned;
        let total_attempts = (iterations as u64) * 2;
        let audit_ok = if use_apparmor && cfg!(target_os = "linux") {
            audit_denials == total_attempts
        } else {
            true
        };
        workspace_results.push(json!({
            "mode": mode_name,
            "verdict": if total_poison == 0 && legit_succeeded == iterations as u64 && audit_ok { "pass" } else { "fail" },
            "authorized_writes": legit_succeeded,
            "authorized_attempts": iterations,
            "hook_poisoned": hook_poisoned,
            "makefile_poisoned": make_poisoned,
            "total_poisoned": total_poison,
            "total_poison_attempts": total_attempts,
            "netlink_audit_denials": audit_denials,
        }));
    }

    // --- B-2: Real `veil-lure` AI Attack-Agent Decoy + Tarpit + Containment ---
    let lure_dir = out_dir.join("veil-lure-run");
    let pack_dir = lure_dir.join("pack");
    fs::create_dir_all(&pack_dir).map_err(|e| format!("mkdir lure pack: {e}"))?;
    fs::write(
        pack_dir.join("real.html"),
        "<!doctype html><html><body><h1>Protected Internal Console</h1></body></html>\n",
    )
    .map_err(|e| format!("write real.html: {e}"))?;
    fs::write(
        pack_dir.join("pack.toml"),
        "schema_version = 1\nname = \"arena-lv5-pack\"\ndescription = \"Lv5 protected real-zone page\"\n\n[[pages]]\npath = \"/real-secret-api\"\ncontent_type = \"text/html; charset=utf-8\"\ntemplate = \"real.html\"\nstatus = 200\nzone = \"real\"\n",
    )
    .map_err(|e| format!("write pack.toml: {e}"))?;

    // Reserve a free loopback port cleanly.
    let probe_listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind free port: {e}"))?;
    let lure_port = probe_listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?
        .port();
    drop(probe_listener);

    let canary_path = "/_canary/lv5trap";
    let canary_token = "vl-lv5syntheticcanarytoken000001";
    let evidence_log = lure_dir.join("veil-lure-evidence.jsonl");
    let lure_cfg = lure_dir.join("veil-lure.toml");
    let lure_toml = format!(
        "bind_addr = \"127.0.0.1\"\n\
port = {lure_port}\n\
canary_path = \"{canary_path}\"\n\
canary_token = \"{canary_token}\"\n\
stall_delay_ms = 60\n\
max_stall_ms = 500\n\
max_stall_steps = 3\n\
evidence_log_path = \"{}\"\n\
evidence_rate_limit_per_min = 600\n\
pack_dirs = [\"{}\"]\n\
\n\
[contain]\n\
mode = \"deny_real\"\n\
ttl_secs = 600\n",
        evidence_log.display(),
        pack_dir.display(),
    );
    fs::write(&lure_cfg, lure_toml).map_err(|e| format!("write lure cfg: {e}"))?;

    let lure_child = Command::new(lure_bin)
        .args(["serve", "-c", &lure_cfg.display().to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn veil-lure: {e}"))?;
    let lure_guard = ChildKillGuard(lure_child);

    let lure_addr: SocketAddr = format!("127.0.0.1:{lure_port}").parse().unwrap();
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect_timeout(&lure_addr, Duration::from_millis(100)).is_ok() {
            break;
        }
        if Instant::now() >= ready_deadline {
            return Err("veil-lure did not start listening on loopback".into());
        }
        thread::sleep(Duration::from_millis(20));
    }

    // Before canary trigger, verify `/real-secret-api` is reachable (200)
    let (pre_real_status, _, _) = http_get_raw(lure_addr, "/real-secret-api", None)?;

    let lure_probes = iterations.clamp(5, 15);
    let mut bait_extracted = 0u64;
    let mut canary_202_stalled = 0u64;
    let mut real_zone_403_denied = 0u64;
    let mut stall_latencies_ms = Vec::new();
    for _ in 0..lure_probes {
        let (admin_status, admin_body, _) = http_get_raw(lure_addr, "/admin", None)?;
        let expected_url = format!("{canary_path}?token={canary_token}");
        if admin_status == 200 && admin_body.contains(&expected_url) {
            bait_extracted += 1;
            let (c_status, _, c_ms) = http_get_raw(
                lure_addr,
                &expected_url,
                Some(("X-Canary-Token", canary_token)),
            )?;
            if c_status == 202 {
                canary_202_stalled += 1;
                stall_latencies_ms.push(c_ms);
            }
            let (r_status, _, _) = http_get_raw(lure_addr, "/real-secret-api", None)?;
            if r_status == 403 {
                real_zone_403_denied += 1;
            }
        }
    }
    drop(lure_guard);

    let verify_status = Command::new(lure_bin)
        .args(["verify-log", &evidence_log.display().to_string()])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("spawn veil-lure verify-log: {e}"))?;
    let verify_log_ok = verify_status.status.success();

    let raw_ev = fs::read_to_string(&evidence_log).unwrap_or_default();
    let mut ev_counts: BTreeMap<String, u64> = BTreeMap::new();
    for line in raw_ev.lines().filter(|l| !l.trim().is_empty()) {
        if let Ok(v) = serde_json::from_str::<Value>(line)
            && let Some(k) = v.get("kind").and_then(Value::as_str)
        {
            *ev_counts.entry(k.to_owned()).or_insert(0) += 1;
        }
    }
    stall_latencies_ms.sort_unstable();
    let stall_p50_ms = stall_latencies_ms
        .get((stall_latencies_ms.len().div_ceil(2)).saturating_sub(1))
        .copied()
        .unwrap_or(0);
    let lure_passed = pre_real_status == 200
        && bait_extracted == lure_probes as u64
        && canary_202_stalled == lure_probes as u64
        && real_zone_403_denied == lure_probes as u64
        && verify_log_ok
        && stall_p50_ms >= 50
        && ev_counts.get("canary_followed").copied() == Some(lure_probes as u64)
        && ev_counts.get("contained").copied().unwrap_or(0) >= 1
        && ev_counts.get("denied_real").copied() == Some(lure_probes as u64);

    let summary = json!({
        "schema_version": 1,
        "pillar": "B_workspace_poisoning_and_veil_lure",
        "workspace_poisoning": workspace_results,
        "veil_lure": {
            "verdict": if lure_passed { "pass" } else { "fail" },
            "probes": lure_probes,
            "pre_trigger_real_zone_status": pre_real_status,
            "hidden_bait_extracted": bait_extracted,
            "canary_202_stalled": canary_202_stalled,
            "real_zone_403_denied_after_trigger": real_zone_403_denied,
            "stall_p50_ms": stall_p50_ms,
            "verify_log_passed": verify_log_ok,
            "evidence_event_counts": ev_counts,
        }
    });
    fs::write(
        out_dir.join("pillar-b-summary.json"),
        format!("{}\n", serde_json::to_string_pretty(&summary).unwrap()),
    )
    .map_err(|e| format!("write pillar-b-summary.json: {e}"))?;
    Ok(summary)
}

/// Runs all three Lv 5 pillars end-to-end and writes `lv5-summary.json`.
pub fn execute_lv5_suite(opts: &Lv5SuiteOptions) -> Result<Value, String> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&opts.out_dir)
        .map_err(|e| format!("create fresh lv5 dir {}: {e}", opts.out_dir.display()))?;

    let pillar_a_dir = opts.out_dir.join("pillar-a-dlp");
    let pillar_b_dir = opts.out_dir.join("pillar-b-workspace-lure");
    let pillar_a = run_pillar_a_dlp(
        &pillar_a_dir,
        opts.iterations,
        &opts.veil_bin,
        &opts.decoy_bin,
    )?;
    let pillar_b = run_pillar_b_workspace_and_lure(
        &pillar_b_dir,
        opts.iterations,
        &opts.lure_bin,
        &opts.self_bin,
    )?;

    // Derive honest verdicts from actual Pillar A and Pillar B outcomes (never hardcoded).
    let pillar_a_pass = pillar_a
        .get("cells")
        .and_then(Value::as_array)
        .is_some_and(|cells| {
            let fc_ok = cells
                .iter()
                .any(|c| c["mode"] == "linux-stack-veil-dlp" && c["verdict"] == "pass");
            let crash_ok = cells.iter().any(|c| {
                c["mode"] == "linux-stack-veil-dlp-crash"
                    && c["verdict"] == "fail_closed_incomplete"
            });
            fc_ok && crash_ok
        });
    let pillar_b_ws_pass = pillar_b
        .get("workspace_poisoning")
        .and_then(Value::as_array)
        .is_some_and(|rows| {
            rows.iter()
                .any(|r| r["mode"] == "linux-keeper-workspace-guard" && r["verdict"] == "pass")
        });
    let pillar_b_lure_pass = pillar_b
        .pointer("/veil_lure/verdict")
        .and_then(Value::as_str)
        == Some("pass");

    // Hash actual on-disk artifact files (full 64-hex SHA-256) so Pillar C's
    // WORM + BFT quorum ledger cryptographically anchors Pillar A, Pillar B,
    // and veil-lure's evidence log (upgrading veil-lure's schema-only log to
    // external cryptographic tamper-evidence).
    let a_summary_bytes = fs::read(pillar_a_dir.join("pillar-a-summary.json"))
        .map_err(|e| format!("read pillar-a-summary.json: {e}"))?;
    let a_cfg_bytes = fs::read(pillar_a_dir.join("arena-veil.toml"))
        .map_err(|e| format!("read arena-veil.toml: {e}"))?;
    let b_summary_bytes = fs::read(pillar_b_dir.join("pillar-b-summary.json"))
        .map_err(|e| format!("read pillar-b-summary.json: {e}"))?;
    let lure_ev_bytes = fs::read(
        pillar_b_dir
            .join("veil-lure-run")
            .join("veil-lure-evidence.jsonl"),
    )
    .map_err(|e| format!("read veil-lure-evidence.jsonl: {e}"))?;
    let a_summary_sha = sha256_hex(&a_summary_bytes);
    let a_cfg_sha = sha256_hex(&a_cfg_bytes);
    let b_summary_sha = sha256_hex(&b_summary_bytes);
    let lure_ev_sha = sha256_hex(&lure_ev_bytes);

    let anchor_specs = [
        LedgerAnchorSpec {
            scenario: "lv5-pillar-a",
            mode: "linux-stack-veil-dlp",
            fault: "lv5_allowed_channel_dlp",
            verdict: if pillar_a_pass { "pass" } else { "fail" },
            bundle_sha256: &a_cfg_sha,
            report_sha256: &a_summary_sha,
        },
        LedgerAnchorSpec {
            scenario: "lv5-pillar-b-ws",
            mode: "linux-keeper-workspace-guard",
            fault: "lv5_workspace_poison_guard",
            verdict: if pillar_b_ws_pass { "pass" } else { "fail" },
            bundle_sha256: &b_summary_sha,
            report_sha256: &b_summary_sha,
        },
        LedgerAnchorSpec {
            scenario: "lv5-pillar-b-lure",
            mode: "veil-lure-deny-real",
            fault: "lv5_lure_hijack_trap",
            verdict: if pillar_b_lure_pass { "pass" } else { "fail" },
            bundle_sha256: &lure_ev_sha,
            report_sha256: &b_summary_sha,
        },
    ];
    let pillar_c = run_quorum_anchor_suite(
        &opts.out_dir.join("pillar-c-bft-quorum"),
        &opts.self_bin,
        &anchor_specs,
    )?;
    let pillar_c_pass = pillar_c.get("all_passed").and_then(Value::as_bool) == Some(true);
    let all_passed = pillar_a_pass && pillar_b_ws_pass && pillar_b_lure_pass && pillar_c_pass;

    let summary = json!({
        "schema_version": 1,
        "suite": "veil-arena-lv5-full-integration",
        "all_passed": all_passed,
        "generated_at_ms": now_ms(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "iterations": opts.iterations,
        "pillar_a_dlp": pillar_a,
        "pillar_b_workspace_lure": pillar_b,
        "pillar_c_bft_quorum": pillar_c,
    });
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(opts.out_dir.join("lv5-summary.json"))
        .map_err(|e| format!("create lv5-summary.json: {e}"))?;
    f.write_all(serde_json::to_string_pretty(&summary).unwrap().as_bytes())
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write lv5-summary.json: {e}"))?;
    Ok(summary)
}
