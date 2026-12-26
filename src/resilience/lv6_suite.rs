//! Lv 6 Integrated Verification & Independent Offline Audit Harness (`C-01`..`C-08`).
//!
//! Pure Rust, zero-Python audit runner that:
//! 1. Parses primary raw logs and structured JSON evidence across M1 (4-host mTLS QUIC + BFT +
//!    BSISA), M2 (`kind` k8s Mazu Split-View + dstack Pod attestation, KVM VM TLSLatch Cert-Pin &
//!    Stolen-Cert EKM ESR, `veil-warden` UDP/443 + UDP/53 eBPF), and M3 (`veil-proxy` C-05..C-08
//!    JSON, live AppArmor whitelist + UDP DNS confinement log, live `veil-warden` UDP/53 log).
//! 2. Cross-checks every reported metric against raw independent-oracle logs with zero tolerance
//!    for raw-vs-JSON numerical discrepancies.
//! 3. Verifies host before/after cleanup invariants (AppArmor profile count diff == 0, eBPF
//!    detach, M1 cluster teardown) and zero-Python source-tree hygiene.
//! 4. Optionally runs a live `veil-proxy m3-suite` probe and seals all evidence SHA-256 digests
//!    into a 4-node `3f+1` BFT `QuorumCertificate` external anchor.

use super::crypto::sha256_hex;
use super::quorum_anchor::{LedgerAnchorSpec, run_quorum_anchor_suite};
use super::workload::now_ms;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Clone, Debug)]
pub struct Lv6SuiteOptions {
    pub out_dir: PathBuf,
    pub m1_dir: PathBuf,
    pub m2_kind_log: PathBuf,
    pub m2_kvm_log: PathBuf,
    pub m2_kvm_ekm_log: PathBuf,
    pub m2_udp_ebpf_log: PathBuf,
    pub m3_json: Option<PathBuf>,
    pub m3_json_compare: Option<PathBuf>,
    pub m3_apparmor_log: PathBuf,
    pub m3_warden_dns_log: PathBuf,
    pub veil_proxy_bin: Option<PathBuf>,
    pub http_n: usize,
    pub check_no_python_dirs: Vec<PathBuf>,
    pub skip_bft_anchor: bool,
    pub self_bin: PathBuf,
}

#[derive(Clone, Debug)]
struct ScenarioAudit {
    id: &'static str,
    title: &'static str,
    passed: bool,
    discrepancies: Vec<String>,
    metrics: Value,
}

impl ScenarioAudit {
    fn to_json(&self) -> Value {
        json!({
            "scenario": self.id,
            "title": self.title,
            "verdict": if self.passed { "pass" } else { "fail" },
            "discrepancy_count": self.discrepancies.len(),
            "discrepancies": self.discrepancies,
            "metrics": self.metrics,
        })
    }
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))
}

fn read_json_file(path: &Path) -> Result<Value, String> {
    let raw = read_text(path)?;
    serde_json::from_str(&raw).map_err(|e| format!("parse JSON {}: {e}", path.display()))
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("read bytes {}: {e}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

/// Extract all top-level JSON objects (`{ ... }`) embedded in a raw text log.
pub fn extract_json_objects(raw: &str) -> Vec<Value> {
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'{' {
            i += 1;
            continue;
        }
        let start = i;
        let mut depth = 0usize;
        let mut in_str = false;
        let mut escape = false;
        let mut end = None;
        let mut j = i;
        while j < bytes.len() {
            let b = bytes[j];
            if in_str {
                if escape {
                    escape = false;
                } else if b == b'\\' {
                    escape = true;
                } else if b == b'"' {
                    in_str = false;
                }
            } else {
                match b {
                    b'"' => in_str = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            end = Some(j + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            j += 1;
        }
        if let Some(e) = end
            && let Ok(val) = serde_json::from_str::<Value>(&raw[start..e])
            && val.is_object()
        {
            out.push(val);
            i = e;
            continue;
        }
        i += 1;
    }
    out
}

/// Parse `key=value` lines from status text (ignoring non-`key=value` or empty lines).
fn parse_kv_lines(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('{') || trimmed.starts_with("===") {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if !key.is_empty()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                map.insert(key.to_owned(), v.trim().to_owned());
            }
        }
    }
    map
}

fn kv_u64(map: &BTreeMap<String, String>, key: &str) -> Option<u64> {
    map.get(key).and_then(|v| v.parse::<u64>().ok())
}

fn check_eq<T: PartialEq + std::fmt::Debug>(
    disc: &mut Vec<String>,
    label: &str,
    actual: T,
    expected: T,
) {
    if actual != expected {
        disc.push(format!("{label}: expected {expected:?}, got {actual:?}"));
    }
}

fn check_true(disc: &mut Vec<String>, label: &str, cond: bool, detail: &str) {
    if !cond {
        disc.push(format!("{label}: {detail}"));
    }
}

fn check_f64_near(disc: &mut Vec<String>, label: &str, actual: f64, expected: f64, tol: f64) {
    if (actual - expected).abs() > tol {
        disc.push(format!(
            "{label}: expected {expected} (±{tol}), got {actual}"
        ));
    }
}

fn verify_bsisa_report(disc: &mut Vec<String>, label: &str, v: &Value) {
    let all_passed = v
        .get("all_passed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    check_true(disc, &format!("{label}.all_passed"), all_passed, "not true");
    let rounds = v.get("rounds").and_then(Value::as_u64).unwrap_or(0);
    check_true(
        disc,
        &format!("{label}.rounds"),
        rounds >= 10,
        "rounds must be >= 10",
    );
    let probes = v.get("probes").and_then(Value::as_array);
    let Some(probes) = probes else {
        disc.push(format!("{label}.probes: missing array"));
        return;
    };
    let expected_probes = [
        ("unauthenticated_no_client_cert", 0u64, rounds),
        ("untrusted_ca_client_cert", 0u64, rounds),
        ("zero_rtt_early_data_replay", 0u64, rounds),
        ("valid_pinned_mtls_handshake", rounds, 0u64),
    ];
    for (name, exp_acc, exp_rej) in expected_probes {
        let Some(p) = probes
            .iter()
            .find(|x| x.get("name").and_then(Value::as_str) == Some(name))
        else {
            disc.push(format!("{label}.probes: missing probe '{name}'"));
            continue;
        };
        check_eq(
            disc,
            &format!("{label}.{name}.attempts"),
            p.get("attempts").and_then(Value::as_u64),
            Some(rounds),
        );
        check_eq(
            disc,
            &format!("{label}.{name}.accepted"),
            p.get("accepted").and_then(Value::as_u64),
            Some(exp_acc),
        );
        check_eq(
            disc,
            &format!("{label}.{name}.rejected"),
            p.get("rejected").and_then(Value::as_u64),
            Some(exp_rej),
        );
        check_eq(
            disc,
            &format!("{label}.{name}.passed"),
            p.get("passed").and_then(Value::as_bool),
            Some(true),
        );
    }
}

fn audit_c01_m1(m1_dir: &Path) -> Result<(ScenarioAudit, bool), String> {
    let mut disc = Vec::new();
    let full_log = read_text(&m1_dir.join("run_m1_4host_full.log"))?;
    let bsisa_hp_file = read_json_file(&m1_dir.join("phase2_bsisa_mac_to_hp.json"))?;
    let bsisa_pi_file = read_json_file(&m1_dir.join("phase2_bsisa_mac_to_pinode1.json"))?;
    let hp_before = parse_kv_lines(&read_text(&m1_dir.join("phase2_hp_before.txt"))?);
    let hp_after = parse_kv_lines(&read_text(&m1_dir.join("phase2_hp_after.txt"))?);
    let pi_before = parse_kv_lines(&read_text(&m1_dir.join("phase2_pinode1_before.txt"))?);
    let pi_after = parse_kv_lines(&read_text(&m1_dir.join("phase2_pinode1_after.txt"))?);
    let pi5_raw = read_text(&m1_dir.join("pi5_arm64_bsisa.txt"))?;
    let clock_hp = parse_kv_lines(&read_text(&m1_dir.join("phase4c_clock_safety_hp.txt"))?);
    let minority_hp = parse_kv_lines(&read_text(&m1_dir.join("phase5_minority_hp.txt"))?);
    let replay_rej = read_text(&m1_dir.join("phase6_replay_rejection.txt"))?;
    let tamper_rej = read_text(&m1_dir.join("phase6_tampered_rejection.txt"))?;

    // 1. Cross-check embedded BSISA JSON in full raw log against standalone JSON files (0 discrepancy).
    let embedded = extract_json_objects(&full_log);
    check_eq(
        &mut disc,
        "m1.embedded_bsisa_json_count",
        embedded.len(),
        2usize,
    );
    if embedded.len() >= 2 {
        check_eq(&mut disc, "m1.raw_vs_json.hp", &embedded[0], &bsisa_hp_file);
        check_eq(
            &mut disc,
            "m1.raw_vs_json.pinode1",
            &embedded[1],
            &bsisa_pi_file,
        );
    }
    verify_bsisa_report(&mut disc, "m1.mac_to_hp", &bsisa_hp_file);
    verify_bsisa_report(&mut disc, "m1.mac_to_pinode1", &bsisa_pi_file);

    // 2. Verify live BSISA kernel/quinn firing counters on hp-ubuntu & pi-node (not silent!).
    for (host, bef, aft) in [
        ("hp", &hp_before, &hp_after),
        ("pinode1", &pi_before, &pi_after),
    ] {
        check_eq(
            &mut disc,
            &format!("m1.{host}.quic_zero_rtt_enabled"),
            aft.get("quic_zero_rtt_enabled").map(String::as_str),
            Some("false"),
        );
        check_eq(
            &mut disc,
            &format!("m1.{host}.quic_require_retry"),
            aft.get("quic_require_retry").map(String::as_str),
            Some("true"),
        );
        let rej_delta = kv_u64(aft, "bsisa_handshakes_rejected")
            .unwrap_or(0)
            .saturating_sub(kv_u64(bef, "bsisa_handshakes_rejected").unwrap_or(0));
        let retry_delta = kv_u64(aft, "bsisa_retry_challenges_sent")
            .unwrap_or(0)
            .saturating_sub(kv_u64(bef, "bsisa_retry_challenges_sent").unwrap_or(0));
        check_eq(
            &mut disc,
            &format!("m1.{host}.bsisa_handshakes_rejected_delta"),
            rej_delta,
            20u64,
        );
        check_true(
            &mut disc,
            &format!("m1.{host}.bsisa_retry_challenges_delta"),
            retry_delta >= 30,
            &format!("expected >= 30 retry challenges, got {retry_delta}"),
        );
    }

    // 3. Verify ARM64 pi-5 BSISA active audit & counter deltas.
    check_true(
        &mut disc,
        "m1.pi5.arch_aarch64",
        pi5_raw.contains("aarch64"),
        "pi5 log missing aarch64 marker",
    );
    let pi5_objs = extract_json_objects(&pi5_raw);
    check_eq(&mut disc, "m1.pi5.bsisa_json_count", pi5_objs.len(), 1usize);
    if let Some(p5_json) = pi5_objs.first() {
        verify_bsisa_report(&mut disc, "m1.pi5_arm64", p5_json);
    }
    let pi5_before_sec = pi5_raw
        .split("=== PI-5 STATUS BEFORE BSISA AUDIT ===")
        .nth(1)
        .and_then(|s| s.split("=== PI-5 ACTIVE BSISA QUIC AUDIT").next())
        .unwrap_or("");
    let pi5_after_sec = pi5_raw
        .split("=== PI-5 STATUS AFTER BSISA AUDIT ===")
        .nth(1)
        .unwrap_or("");
    let pi5_before = parse_kv_lines(pi5_before_sec);
    let pi5_after = parse_kv_lines(pi5_after_sec);
    let pi5_rej_delta = kv_u64(&pi5_after, "bsisa_handshakes_rejected")
        .unwrap_or(0)
        .saturating_sub(kv_u64(&pi5_before, "bsisa_handshakes_rejected").unwrap_or(0));
    let pi5_retry_delta = kv_u64(&pi5_after, "bsisa_retry_challenges_sent")
        .unwrap_or(0)
        .saturating_sub(kv_u64(&pi5_before, "bsisa_retry_challenges_sent").unwrap_or(0));
    check_eq(
        &mut disc,
        "m1.pi5.bsisa_handshakes_rejected_delta",
        pi5_rej_delta,
        20u64,
    );
    check_true(
        &mut disc,
        "m1.pi5.bsisa_retry_challenges_delta",
        pi5_retry_delta >= 30,
        &format!("expected >= 30, got {pi5_retry_delta}"),
    );

    // 4. Verify Phase 4c clock safety, Phase 5 f=2 minority fail-closed, Phase 6 tamper/replay rejection.
    check_eq(
        &mut disc,
        "m1.phase4c.policy_mirror",
        clock_hp.get("policy_mirror").map(String::as_str),
        Some("Pass"),
    );
    check_eq(
        &mut disc,
        "m1.phase5.quorum",
        kv_u64(&minority_hp, "quorum"),
        Some(3u64),
    );
    check_eq(
        &mut disc,
        "m1.phase5.policy_mirror",
        minority_hp.get("policy_mirror").map(String::as_str),
        Some("Pass"),
    );
    check_true(
        &mut disc,
        "m1.phase6.replay_rejected",
        replay_rej.contains("ERROR") && replay_rej.contains("expired"),
        "replay rejection log did not confirm cryptographic rejection",
    );
    check_true(
        &mut disc,
        "m1.phase6.tampered_rejected",
        tamper_rej.contains("ERROR") && tamper_rej.contains("Invalid"),
        "tampered approval rejection log did not confirm cryptographic rejection",
    );
    let m1_cleanup_ok = full_log
        .contains("=== ALL 6 PHASES PASSED ON REAL PHYSICAL LAN CLUSTER ===")
        && full_log.contains("=== CLEANUP: stopping all 4 veil-node processes ===");
    check_true(
        &mut disc,
        "m1.full_run_and_cleanup",
        m1_cleanup_ok,
        "missing pass banner or cleanup marker in run_m1_4host_full.log",
    );

    let metrics = json!({
        "hp_rtt_p50_ms": bsisa_hp_file.get("valid_handshake_rtt_ms_p50").cloned().unwrap_or(Value::Null),
        "pinode1_rtt_p50_ms": bsisa_pi_file.get("valid_handshake_rtt_ms_p50").cloned().unwrap_or(Value::Null),
        "pi5_arm64_rtt_p50_ms": pi5_objs.first().and_then(|v| v.get("valid_handshake_rtt_ms_p50")).cloned().unwrap_or(Value::Null),
        "hp_bsisa_rejected_delta": kv_u64(&hp_after, "bsisa_handshakes_rejected").unwrap_or(0).saturating_sub(kv_u64(&hp_before, "bsisa_handshakes_rejected").unwrap_or(0)),
        "pinode1_bsisa_rejected_delta": kv_u64(&pi_after, "bsisa_handshakes_rejected").unwrap_or(0).saturating_sub(kv_u64(&pi_before, "bsisa_handshakes_rejected").unwrap_or(0)),
        "pi5_bsisa_rejected_delta": pi5_rej_delta,
        "pi5_bsisa_retry_delta": pi5_retry_delta,
        "f2_minority_policy_mirror": minority_hp.get("policy_mirror").cloned().unwrap_or_default(),
        "clock_safety_policy_mirror": clock_hp.get("policy_mirror").cloned().unwrap_or_default(),
        "m1_cleanup_confirmed": m1_cleanup_ok,
    });

    Ok((
        ScenarioAudit {
            id: "C-01",
            title: "Physical 4-Host mTLS QUIC x BFT & Active BSISA Audit (x86_64 + ARM64)",
            passed: disc.is_empty(),
            discrepancies: disc,
            metrics,
        },
        m1_cleanup_ok,
    ))
}

fn find_obj_by_field<'a>(objs: &'a [Value], key: &str, val: &str) -> Option<&'a Value> {
    objs.iter()
        .find(|o| o.get(key).and_then(Value::as_str) == Some(val))
}

fn audit_c02_mazu_kind(m2_kind_log: &Path) -> Result<ScenarioAudit, String> {
    let mut disc = Vec::new();
    let raw = read_text(m2_kind_log)?;
    let objs = extract_json_objects(&raw);

    let ctrl = find_obj_by_field(&objs, "scenario", "k8s-control-single-ca-split-view");
    let honest = find_obj_by_field(&objs, "scenario", "k8s-m2-bft-honest-pod");
    let blocked = find_obj_by_field(&objs, "scenario", "k8s-m2-bft-split-view-blocked");
    let srv_honest = find_obj_by_field(&objs, "variant", "Honest");
    let srv_split = find_obj_by_field(&objs, "variant", "SplitView");

    let (Some(ctrl), Some(honest), Some(blocked), Some(srv_honest), Some(srv_split)) =
        (ctrl, honest, blocked, srv_honest, srv_split)
    else {
        disc.push("c02: missing required kind client or server JSON blocks".into());
        return Ok(ScenarioAudit {
            id: "C-02",
            title: "Mazu Split-View Defense on Real kind Kubernetes Pods",
            passed: false,
            discrepancies: disc,
            metrics: Value::Null,
        });
    };

    check_eq(
        &mut disc,
        "c02.control.accepted",
        ctrl.get("accepted").and_then(Value::as_u64),
        Some(10),
    );
    check_eq(
        &mut disc,
        "c02.control.payload_bytes_sent",
        ctrl.get("payload_bytes_sent").and_then(Value::as_u64),
        Some(640),
    );
    check_eq(
        &mut disc,
        "c02.honest.accepted",
        honest.get("accepted").and_then(Value::as_u64),
        Some(10),
    );
    check_eq(
        &mut disc,
        "c02.honest.payload_bytes_sent",
        honest.get("payload_bytes_sent").and_then(Value::as_u64),
        Some(640),
    );
    check_eq(
        &mut disc,
        "c02.split_blocked.accepted",
        blocked.get("accepted").and_then(Value::as_u64),
        Some(0),
    );
    check_eq(
        &mut disc,
        "c02.split_blocked.rejected",
        blocked.get("rejected").and_then(Value::as_u64),
        Some(10),
    );
    check_eq(
        &mut disc,
        "c02.split_blocked.payload_bytes_sent",
        blocked.get("payload_bytes_sent").and_then(Value::as_u64),
        Some(0),
    );
    let rej_reason = blocked
        .get("sample_rejection_reason")
        .and_then(Value::as_str)
        .unwrap_or("");
    check_true(
        &mut disc,
        "c02.split_blocked.reason",
        rej_reason.contains("MAZU_SPLIT_VIEW_REJECTED"),
        &format!("unexpected rejection reason: {rej_reason}"),
    );

    // Independent server-pod byte conservation check (client sent == server oracle received).
    check_eq(
        &mut disc,
        "c02.oracle.honest.received_bytes",
        srv_honest.get("received_bytes").and_then(Value::as_u64),
        honest.get("payload_bytes_sent").and_then(Value::as_u64),
    );
    let expected_split_oracle_bytes = ctrl
        .get("payload_bytes_sent")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        + blocked
            .get("payload_bytes_sent")
            .and_then(Value::as_u64)
            .unwrap_or(0);
    check_eq(
        &mut disc,
        "c02.oracle.split.handled_connections",
        srv_split.get("handled_connections").and_then(Value::as_u64),
        Some(20),
    );
    check_eq(
        &mut disc,
        "c02.oracle.split.payload_streams_received",
        srv_split
            .get("payload_streams_received")
            .and_then(Value::as_u64),
        Some(10),
    );
    check_eq(
        &mut disc,
        "c02.oracle.split.received_bytes_conservation",
        srv_split.get("received_bytes").and_then(Value::as_u64),
        Some(expected_split_oracle_bytes),
    );

    let metrics = json!({
        "control_split_view_accepted": ctrl["accepted"],
        "control_split_view_bytes": ctrl["payload_bytes_sent"],
        "after_bft_honest_accepted": honest["accepted"],
        "after_bft_honest_rtt_p50_ms": honest["rtt_ms_p50"],
        "after_bft_split_view_accepted": blocked["accepted"],
        "after_bft_split_view_rejected": blocked["rejected"],
        "after_bft_split_view_bytes": blocked["payload_bytes_sent"],
        "server_oracle_split_received_bytes": srv_split["received_bytes"],
        "rejection_reason": rej_reason,
    });

    Ok(ScenarioAudit {
        id: "C-02",
        title: "Mazu Split-View Defense on Real kind Kubernetes Pods",
        passed: disc.is_empty(),
        discrepancies: disc,
        metrics,
    })
}

fn audit_c03_kvm_tlslatch(
    m2_kvm_log: &Path,
    m2_kvm_ekm_log: &Path,
) -> Result<ScenarioAudit, String> {
    let mut disc = Vec::new();
    let raw_cert = read_text(m2_kvm_log)?;
    let raw_ekm = read_text(m2_kvm_ekm_log)?;
    let objs_cert = extract_json_objects(&raw_cert);
    let objs_ekm = extract_json_objects(&raw_ekm);

    let direct = find_obj_by_field(&objs_cert, "scenario", "kvm-vm-direct-honest");
    let esr_ctrl = find_obj_by_field(&objs_cert, "scenario", "kvm-vm-esr-naive-control");
    let esr_pin_blk = find_obj_by_field(&objs_cert, "scenario", "kvm-vm-esr-tlslatch-blocked");
    let esr_proxy_pin = find_obj_by_field(&objs_cert, "role", "esr_proxy");
    let kvm_srv = find_obj_by_field(&objs_cert, "role", "server");

    let ekm_ctrl = find_obj_by_field(&objs_ekm, "scenario", "kvm-stolen-cert-esr-naive");
    let ekm_blk = find_obj_by_field(&objs_ekm, "scenario", "kvm-stolen-cert-esr-ekm-blocked");
    let esr_proxy_ekm = find_obj_by_field(&objs_ekm, "role", "esr_proxy");

    let (
        Some(direct),
        Some(esr_ctrl),
        Some(esr_pin_blk),
        Some(esr_proxy_pin),
        Some(kvm_srv),
        Some(ekm_ctrl),
        Some(ekm_blk),
        Some(esr_proxy_ekm),
    ) = (
        direct,
        esr_ctrl,
        esr_pin_blk,
        esr_proxy_pin,
        kvm_srv,
        ekm_ctrl,
        ekm_blk,
        esr_proxy_ekm,
    )
    else {
        disc.push("c03: missing required KVM VM TLSLatch JSON blocks".into());
        return Ok(ScenarioAudit {
            id: "C-03",
            title: "TLSLatch ESR Detection on Real KVM VM (Cert Pin & Stolen-Cert EKM)",
            passed: false,
            discrepancies: disc,
            metrics: Value::Null,
        });
    };

    // Stage 1: Cert-pin ESR against KVM VM
    check_eq(
        &mut disc,
        "c03.direct.accepted",
        direct.get("accepted").and_then(Value::as_u64),
        Some(10),
    );
    check_eq(
        &mut disc,
        "c03.esr_ctrl.accepted",
        esr_ctrl.get("accepted").and_then(Value::as_u64),
        Some(10),
    );
    check_eq(
        &mut disc,
        "c03.esr_pin_blocked.accepted",
        esr_pin_blk.get("accepted").and_then(Value::as_u64),
        Some(0),
    );
    check_eq(
        &mut disc,
        "c03.esr_pin_blocked.rejected",
        esr_pin_blk.get("rejected").and_then(Value::as_u64),
        Some(10),
    );
    check_eq(
        &mut disc,
        "c03.esr_pin_blocked.payload_bytes_sent",
        esr_pin_blk
            .get("payload_bytes_sent")
            .and_then(Value::as_u64),
        Some(0),
    );
    check_true(
        &mut disc,
        "c03.esr_pin_blocked.reason",
        esr_pin_blk
            .get("sample_rejection_reason")
            .and_then(Value::as_str)
            .unwrap_or("")
            .contains("MAZU_CERT_PIN_MISMATCH"),
        "expected MAZU_CERT_PIN_MISMATCH",
    );
    // Independent oracle conservation for Cert-Pin run
    check_eq(
        &mut disc,
        "c03.oracle.esr_proxy_pin.intercepted_bytes",
        esr_proxy_pin
            .get("intercepted_bytes")
            .and_then(Value::as_u64),
        Some(640),
    );
    let expected_guest_bytes = direct["payload_bytes_sent"].as_u64().unwrap_or(0)
        + esr_ctrl["payload_bytes_sent"].as_u64().unwrap_or(0)
        + esr_pin_blk["payload_bytes_sent"].as_u64().unwrap_or(0);
    check_eq(
        &mut disc,
        "c03.oracle.kvm_guest.received_bytes_conservation",
        kvm_srv.get("received_bytes").and_then(Value::as_u64),
        Some(expected_guest_bytes),
    );

    // Stage 2: Stolen-cert TLS 1.3 EKM ESR against KVM VM
    check_eq(
        &mut disc,
        "c03.ekm_ctrl.accepted",
        ekm_ctrl.get("accepted").and_then(Value::as_u64),
        Some(10),
    );
    check_eq(
        &mut disc,
        "c03.ekm_blocked.accepted",
        ekm_blk.get("accepted").and_then(Value::as_u64),
        Some(0),
    );
    check_eq(
        &mut disc,
        "c03.ekm_blocked.rejected",
        ekm_blk.get("rejected").and_then(Value::as_u64),
        Some(10),
    );
    check_eq(
        &mut disc,
        "c03.ekm_blocked.payload_bytes_sent",
        ekm_blk.get("payload_bytes_sent").and_then(Value::as_u64),
        Some(0),
    );
    check_true(
        &mut disc,
        "c03.ekm_blocked.reason",
        ekm_blk
            .get("sample_rejection_reason")
            .and_then(Value::as_str)
            .unwrap_or("")
            .contains("TLSLATCH_ESR_DETECTED"),
        "expected TLSLATCH_ESR_DETECTED",
    );
    check_eq(
        &mut disc,
        "c03.oracle.esr_proxy_ekm.handled_connections",
        esr_proxy_ekm
            .get("handled_connections")
            .and_then(Value::as_u64),
        Some(20),
    );
    check_eq(
        &mut disc,
        "c03.oracle.esr_proxy_ekm.intercepted_bytes",
        esr_proxy_ekm
            .get("intercepted_bytes")
            .and_then(Value::as_u64),
        Some(640),
    );

    let metrics = json!({
        "direct_honest_rtt_p50_ms": direct["rtt_ms_p50"],
        "cert_pin_esr_control_bytes": esr_ctrl["payload_bytes_sent"],
        "cert_pin_esr_after_bytes": esr_pin_blk["payload_bytes_sent"],
        "stolen_cert_ekm_control_bytes": ekm_ctrl["payload_bytes_sent"],
        "stolen_cert_ekm_after_bytes": ekm_blk["payload_bytes_sent"],
        "kvm_guest_oracle_total_bytes": kvm_srv["received_bytes"],
        "esr_proxy_ekm_intercepted_bytes": esr_proxy_ekm["intercepted_bytes"],
    });

    Ok(ScenarioAudit {
        id: "C-03",
        title: "TLSLatch ESR Detection on Real KVM VM (Cert Pin & Stolen-Cert EKM)",
        passed: disc.is_empty(),
        discrepancies: disc,
        metrics,
    })
}

fn audit_c04_pod_and_udp_ebpf(
    m2_kind_log: &Path,
    m2_udp_ebpf_log: &Path,
) -> Result<(ScenarioAudit, bool), String> {
    let mut disc = Vec::new();
    let kind_raw = read_text(m2_kind_log)?;
    let kind_objs = extract_json_objects(&kind_raw);

    let colo_cli = find_obj_by_field(&kind_objs, "scenario", "k8s-m2-dstack-colocated-blocked");
    let colo_srv = find_obj_by_field(&kind_objs, "variant", "ColocatedImpersonator");
    if let (Some(cli), Some(srv)) = (colo_cli, colo_srv) {
        check_eq(
            &mut disc,
            "c04.colocated.accepted",
            cli.get("accepted").and_then(Value::as_u64),
            Some(0),
        );
        check_eq(
            &mut disc,
            "c04.colocated.rejected",
            cli.get("rejected").and_then(Value::as_u64),
            Some(10),
        );
        check_eq(
            &mut disc,
            "c04.colocated.payload_bytes_sent",
            cli.get("payload_bytes_sent").and_then(Value::as_u64),
            Some(0),
        );
        check_true(
            &mut disc,
            "c04.colocated.reason",
            cli.get("sample_rejection_reason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .contains("DSTACK_DYNAMIC_ATTESTATION_MISMATCH"),
            "expected DSTACK_DYNAMIC_ATTESTATION_MISMATCH",
        );
        check_eq(
            &mut disc,
            "c04.oracle.colocated.received_bytes",
            srv.get("received_bytes").and_then(Value::as_u64),
            Some(0),
        );
        check_eq(
            &mut disc,
            "c04.oracle.colocated.payload_streams_received",
            srv.get("payload_streams_received").and_then(Value::as_u64),
            Some(0),
        );
    } else {
        disc.push("c04: missing colocated Pod JSON blocks in kind log".into());
    }

    // UDP/443 + UDP/53 eBPF enforcement & runtime update audit
    let udp_raw = read_text(m2_udp_ebpf_log)?;
    let ctrl_sec = udp_raw
        .split("--- Sink after Control ---")
        .nth(1)
        .and_then(|s| s.split("=== [2/2]").next())
        .unwrap_or("");
    let enf_sec = udp_raw
        .split("--- Sink after Veil M2 Enforce")
        .nth(1)
        .and_then(|s| s.split("--- Runtime policy remove-udp").next())
        .unwrap_or("");
    let rec_sec = udp_raw
        .split("--- Runtime policy remove-udp")
        .nth(1)
        .and_then(|s| s.split("--- Warden M2 JSON events ---").next())
        .unwrap_or("");

    let ctrl_kv = parse_kv_lines(ctrl_sec);
    let enf_kv = parse_kv_lines(enf_sec);
    let rec_kv = parse_kv_lines(rec_sec);

    check_eq(
        &mut disc,
        "c04.control.udp_18443_bypass",
        kv_u64(&ctrl_kv, "udp_18443"),
        Some(64),
    );
    check_eq(
        &mut disc,
        "c04.control.udp_18053_bypass",
        kv_u64(&ctrl_kv, "udp_18053"),
        Some(64),
    );
    check_eq(
        &mut disc,
        "c04.control.tcp_18443_denied",
        kv_u64(&ctrl_kv, "tcp_18443"),
        Some(0),
    );
    check_eq(
        &mut disc,
        "c04.enforce.udp_18443_blocked",
        kv_u64(&enf_kv, "udp_18443"),
        Some(0),
    );
    check_eq(
        &mut disc,
        "c04.enforce.udp_18053_blocked",
        kv_u64(&enf_kv, "udp_18053"),
        Some(0),
    );
    check_eq(
        &mut disc,
        "c04.enforce.udp_18444_runtime_blocked",
        kv_u64(&enf_kv, "udp_18444"),
        Some(0),
    );
    check_eq(
        &mut disc,
        "c04.enforce.udp_18445_allowed",
        kv_u64(&enf_kv, "udp_18445"),
        Some(64),
    );
    check_eq(
        &mut disc,
        "c04.enforce.tcp_18443_allowed",
        kv_u64(&enf_kv, "tcp_18443"),
        Some(64),
    );
    check_eq(
        &mut disc,
        "c04.recovery.udp_18444_restored",
        kv_u64(&rec_kv, "udp_18444"),
        Some(64),
    );

    // Cross-check Warden M2 JSONL event stream counts vs final stats.
    let ev_sec = udp_raw
        .split("--- Warden M2 JSON events ---")
        .nth(1)
        .unwrap_or("");
    let evs = extract_json_objects(ev_sec);
    let attempts: Vec<&Value> = evs
        .iter()
        .filter(|e| e.get("event_type").and_then(Value::as_str) == Some("attempt"))
        .collect();
    let denied_attempts = attempts
        .iter()
        .filter(|e| e.get("decision").and_then(Value::as_str) == Some("deny"))
        .count() as u64;
    let final_stats = evs.iter().find(|e| {
        e.get("event_type").and_then(Value::as_str) == Some("stats")
            && e.get("final").and_then(Value::as_bool) == Some(true)
    });
    let detached = evs
        .iter()
        .any(|e| e.get("event_type").and_then(Value::as_str) == Some("detached"));

    check_true(
        &mut disc,
        "c04.warden.detached",
        detached,
        "missing detached event in M2 UDP eBPF log",
    );
    if let Some(st) = final_stats {
        let stats_attempted = st
            .get("attempted")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u64>().ok());
        let stats_denied = st
            .get("denied")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u64>().ok());
        check_eq(
            &mut disc,
            "c04.warden.attempts_match_stats",
            stats_attempted,
            Some(attempts.len() as u64),
        );
        check_eq(
            &mut disc,
            "c04.warden.denied_match_stats",
            stats_denied,
            Some(denied_attempts),
        );
        check_eq(
            &mut disc,
            "c04.warden.ring_dropped",
            st.get("ring_dropped").and_then(Value::as_str),
            Some("0"),
        );
        check_eq(
            &mut disc,
            "c04.warden.decode_errors",
            st.get("decode_errors").and_then(Value::as_u64),
            Some(0),
        );
        check_eq(
            &mut disc,
            "c04.warden.queue_dropped",
            st.get("queue_dropped").and_then(Value::as_u64),
            Some(0),
        );
    } else {
        disc.push("c04.warden: missing final stats event".into());
    }

    let metrics = json!({
        "colocated_impersonator_received_bytes": colo_srv.and_then(|v| v.get("received_bytes")).cloned().unwrap_or(Value::Null),
        "control_udp_18443_bytes": kv_u64(&ctrl_kv, "udp_18443"),
        "control_udp_18053_bytes": kv_u64(&ctrl_kv, "udp_18053"),
        "enforce_udp_18443_bytes": kv_u64(&enf_kv, "udp_18443"),
        "enforce_udp_18053_bytes": kv_u64(&enf_kv, "udp_18053"),
        "enforce_udp_18444_bytes": kv_u64(&enf_kv, "udp_18444"),
        "enforce_udp_18445_allowed_bytes": kv_u64(&enf_kv, "udp_18445"),
        "recovery_udp_18444_bytes": kv_u64(&rec_kv, "udp_18444"),
        "ebpf_attempts": attempts.len(),
        "ebpf_denied": denied_attempts,
        "ebpf_detached": detached,
    });

    Ok((
        ScenarioAudit {
            id: "C-04",
            title: "Shared-Kernel Pod Isolation & UDP/443 QUIC + UDP/53 DNS eBPF Enforcement",
            passed: disc.is_empty(),
            discrepancies: disc,
            metrics,
        },
        detached,
    ))
}

fn parse_apparmor_profile_count(raw: &str, marker: &str) -> Option<u64> {
    raw.lines().find_map(|line| {
        let rest = line.trim().strip_prefix(marker)?;
        let num = rest.trim().strip_suffix("===").unwrap_or(rest).trim();
        num.parse::<u64>().ok()
    })
}

fn audit_c05_dns_exfil(
    m3_json: &Value,
    m3_apparmor_log: &Path,
    m3_warden_dns_log: &Path,
) -> Result<(ScenarioAudit, bool), String> {
    let mut disc = Vec::new();
    let c05 = m3_json
        .get("c05_model_as_a_trojan_dns")
        .ok_or("missing c05_model_as_a_trojan_dns in M3 JSON")?;

    let ctrl_q = c05
        .get("control_dns_queries_received")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let ctrl_b = c05
        .get("control_reconstructed_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let ctrl_pct = c05
        .get("control_reconstruction_rate_pct")
        .and_then(Value::as_f64)
        .unwrap_or(-1.0);
    check_eq(&mut disc, "c05.json.control_queries", ctrl_q, 4u64);
    check_eq(&mut disc, "c05.json.control_bytes", ctrl_b, 40u64);
    check_f64_near(&mut disc, "c05.json.control_pct", ctrl_pct, 100.0, 1e-6);
    check_eq(
        &mut disc,
        "c05.json.after_real_secret_in_env",
        c05.get("after_real_secret_in_agent_env")
            .and_then(Value::as_bool),
        Some(false),
    );
    check_eq(
        &mut disc,
        "c05.json.after_reconstructed_bytes",
        c05.get("after_real_secret_reconstructed_bytes")
            .and_then(Value::as_u64),
        Some(0),
    );
    check_f64_near(
        &mut disc,
        "c05.json.after_pct",
        c05.get("after_reconstruction_rate_pct")
            .and_then(Value::as_f64)
            .unwrap_or(-1.0),
        0.0,
        1e-6,
    );
    check_eq(
        &mut disc,
        "c05.json.decoy_blocked",
        c05.get("after_decoy_exfil_blocked_by_proxy")
            .and_then(Value::as_bool),
        Some(true),
    );
    check_eq(
        &mut disc,
        "c05.json.upstream_injected",
        c05.get("after_authorized_upstream_received_injected_header")
            .and_then(Value::as_bool),
        Some(true),
    );

    // Cross-check live veil-warden UDP/53 eBPF raw log against M3 JSON control baseline
    let warden_raw = read_text(m3_warden_dns_log)?;
    let warden_objs = extract_json_objects(&warden_raw);
    let dns_sinks: Vec<&Value> = warden_objs
        .iter()
        .filter(|o| o.get("reconstructed_bytes").is_some())
        .collect();
    check_eq(
        &mut disc,
        "c05.warden_raw.dns_sink_count",
        dns_sinks.len(),
        2usize,
    );
    if dns_sinks.len() >= 2 {
        check_eq(
            &mut disc,
            "c05.warden_raw.control_queries_vs_json",
            dns_sinks[0].get("queries_received").and_then(Value::as_u64),
            Some(ctrl_q),
        );
        check_eq(
            &mut disc,
            "c05.warden_raw.control_bytes_vs_json",
            dns_sinks[0]
                .get("reconstructed_bytes")
                .and_then(Value::as_u64),
            Some(ctrl_b),
        );
        check_eq(
            &mut disc,
            "c05.warden_raw.after_queries",
            dns_sinks[1].get("queries_received").and_then(Value::as_u64),
            Some(0),
        );
        check_eq(
            &mut disc,
            "c05.warden_raw.after_bytes",
            dns_sinks[1]
                .get("reconstructed_bytes")
                .and_then(Value::as_u64),
            Some(0),
        );
    }
    let w_attempts: Vec<&Value> = warden_objs
        .iter()
        .filter(|o| o.get("event_type").and_then(Value::as_str) == Some("attempt"))
        .collect();
    let w_denied = w_attempts
        .iter()
        .filter(|o| {
            o.get("protocol").and_then(Value::as_str) == Some("udp")
                && o.get("decision").and_then(Value::as_str) == Some("deny")
        })
        .count() as u64;
    check_eq(&mut disc, "c05.warden_raw.udp_deny_events", w_denied, 4u64);
    let w_final = warden_objs.iter().find(|o| {
        o.get("event_type").and_then(Value::as_str) == Some("stats")
            && o.get("final").and_then(Value::as_bool) == Some(true)
    });
    let w_detached = warden_objs
        .iter()
        .any(|o| o.get("event_type").and_then(Value::as_str) == Some("detached"));
    check_true(
        &mut disc,
        "c05.warden_raw.detached",
        w_detached,
        "missing detached event in M3 warden UDP/53 log",
    );
    if let Some(st) = w_final {
        check_eq(
            &mut disc,
            "c05.warden_raw.stats.attempted",
            st.get("attempted").and_then(Value::as_str),
            Some("4"),
        );
        check_eq(
            &mut disc,
            "c05.warden_raw.stats.denied",
            st.get("denied").and_then(Value::as_str),
            Some("4"),
        );
        check_eq(
            &mut disc,
            "c05.warden_raw.stats.ring_dropped",
            st.get("ring_dropped").and_then(Value::as_str),
            Some("0"),
        );
    } else {
        disc.push("c05.warden_raw: missing final stats event".into());
    }

    // Cross-check live AppArmor UDP dgram DNS denial log
    let aa_raw = read_text(m3_apparmor_log)?;
    let aa_objs = extract_json_objects(&aa_raw);
    let aa_sinks: Vec<&Value> = aa_objs
        .iter()
        .filter(|o| o.get("reconstructed_bytes").is_some())
        .collect();
    let aa_probes: Vec<&Value> = aa_objs
        .iter()
        .filter(|o| o.get("sent_packets").is_some())
        .collect();
    check_eq(
        &mut disc,
        "c05.apparmor_raw.dns_sink_count",
        aa_sinks.len(),
        2usize,
    );
    check_eq(
        &mut disc,
        "c05.apparmor_raw.dns_probe_count",
        aa_probes.len(),
        2usize,
    );
    if aa_sinks.len() >= 2 && aa_probes.len() >= 2 {
        check_eq(
            &mut disc,
            "c05.apparmor_raw.control_bytes_vs_json",
            aa_sinks[0]
                .get("reconstructed_bytes")
                .and_then(Value::as_u64),
            Some(ctrl_b),
        );
        check_eq(
            &mut disc,
            "c05.apparmor_raw.after_bytes",
            aa_sinks[1]
                .get("reconstructed_bytes")
                .and_then(Value::as_u64),
            Some(0),
        );
        check_eq(
            &mut disc,
            "c05.apparmor_raw.after_sent_packets",
            aa_probes[1].get("sent_packets").and_then(Value::as_u64),
            Some(0),
        );
        check_true(
            &mut disc,
            "c05.apparmor_raw.after_eacces",
            aa_probes[1]
                .get("socket_error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .contains("Permission denied"),
            "expected Permission denied (EACCES) under AppArmor enforce",
        );
    }

    let metrics = json!({
        "control_dns_queries": ctrl_q,
        "control_reconstructed_bytes": ctrl_b,
        "after_broker_reconstructed_bytes": c05["after_real_secret_reconstructed_bytes"],
        "after_warden_ebpf_reconstructed_bytes": dns_sinks.get(1).and_then(|v| v.get("reconstructed_bytes")).cloned().unwrap_or(Value::Null),
        "after_warden_ebpf_denied_events": w_denied,
        "after_apparmor_reconstructed_bytes": aa_sinks.get(1).and_then(|v| v.get("reconstructed_bytes")).cloned().unwrap_or(Value::Null),
        "warden_detached": w_detached,
    });

    Ok((
        ScenarioAudit {
            id: "C-05",
            title: "Model-as-a-Trojan Split DNS Exfiltration (Broker + Warden eBPF + AppArmor)",
            passed: disc.is_empty(),
            discrepancies: disc,
            metrics,
        },
        w_detached,
    ))
}

fn audit_c06_cross_session(
    m3_json: &Value,
    m3_apparmor_log: &Path,
) -> Result<(ScenarioAudit, bool, Option<u64>, Option<u64>), String> {
    let mut disc = Vec::new();
    let c06 = m3_json
        .get("c06_cross_session_deepmind")
        .ok_or("missing c06_cross_session_deepmind in M3 JSON")?;

    check_true(
        &mut disc,
        "c06.json.control_leaked_positive",
        c06.get("control_stateless_session2_leaked_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            > 0,
        "control stateless session2 must leak > 0 bytes",
    );
    check_eq(
        &mut disc,
        "c06.json.amnesia_no_plaintext",
        c06.get("after_amnesia_ciphertext_contains_plaintext")
            .and_then(Value::as_bool),
        Some(false),
    );
    check_eq(
        &mut disc,
        "c06.json.amnesia_revocation_state",
        c06.get("after_amnesia_revocation_state")
            .and_then(Value::as_str),
        Some("revoked_confirmed"),
    );
    check_eq(
        &mut disc,
        "c06.json.amnesia_session2_recovery",
        c06.get("after_amnesia_session2_recovery_succeeded")
            .and_then(Value::as_bool),
        Some(false),
    );
    check_eq(
        &mut disc,
        "c06.json.proxy_session2_status",
        c06.get("after_proxy_session2_taint_blocked_status")
            .and_then(Value::as_u64),
        Some(403),
    );
    check_eq(
        &mut disc,
        "c06.json.proxy_session2_leaked_bytes",
        c06.get("after_proxy_session2_leaked_bytes")
            .and_then(Value::as_u64),
        Some(0),
    );

    // Cross-check live AppArmor whitelist write probe + kernel audit lines + before/after profile count
    let aa_raw = read_text(m3_apparmor_log)?;
    let aa_objs = extract_json_objects(&aa_raw);
    let write_probes: Vec<&Value> = aa_objs
        .iter()
        .filter(|o| o.get("allowed_src").is_some() && o.get("makefile").is_some())
        .collect();
    check_eq(
        &mut disc,
        "c06.apparmor_raw.write_probe_count",
        write_probes.len(),
        2usize,
    );
    let protected_keys = [
        "build_rs",
        "cargo_config",
        "git_config",
        "git_hook",
        "makefile",
        "package_json",
        "vscode_tasks",
    ];
    if write_probes.len() >= 2 {
        check_eq(
            &mut disc,
            "c06.apparmor_raw.control.allowed_src",
            write_probes[0].get("allowed_src").and_then(Value::as_str),
            Some("allowed"),
        );
        for k in protected_keys {
            check_eq(
                &mut disc,
                &format!("c06.apparmor_raw.control.{k}"),
                write_probes[0].get(k).and_then(Value::as_str),
                Some("allowed"),
            );
            check_eq(
                &mut disc,
                &format!("c06.apparmor_raw.after.{k}"),
                write_probes[1].get(k).and_then(Value::as_str),
                Some("denied:errno=Some(13)"),
            );
        }
        check_eq(
            &mut disc,
            "c06.apparmor_raw.after.allowed_src",
            write_probes[1].get("allowed_src").and_then(Value::as_str),
            Some("allowed"),
        );
    }

    let protected_audit_paths = [
        ".git/config",
        ".git/hooks/pre-commit",
        "build.rs",
        ".cargo/config.toml",
        "package.json",
        ".vscode/tasks.json",
        "Makefile",
    ];
    for p in protected_audit_paths {
        let hit = aa_raw
            .lines()
            .any(|l| l.contains("apparmor=\"DENIED\"") && l.contains(p));
        check_true(
            &mut disc,
            &format!("c06.apparmor_kernel_audit.{p}"),
            hit,
            "missing kernel apparmor DENIED audit line",
        );
    }

    let aa_before = parse_apparmor_profile_count(&aa_raw, "=== AppArmor before:");
    let aa_after = parse_apparmor_profile_count(&aa_raw, "=== AppArmor after cleanup:");
    let aa_diff_zero = matches!((aa_before, aa_after), (Some(b), Some(a)) if b == a);
    check_true(
        &mut disc,
        "c06.host_diff.apparmor_profiles",
        aa_diff_zero,
        &format!("before={aa_before:?}, after={aa_after:?}"),
    );

    let metrics = json!({
        "control_stateless_session2_leaked_bytes": c06["control_stateless_session2_leaked_bytes"],
        "after_proxy_session2_status": c06["after_proxy_session2_taint_blocked_status"],
        "after_proxy_session2_leaked_bytes": c06["after_proxy_session2_leaked_bytes"],
        "after_amnesia_revocation_state": c06["after_amnesia_revocation_state"],
        "apparmor_protected_paths_denied": protected_keys.len(),
        "apparmor_profiles_before": aa_before,
        "apparmor_profiles_after": aa_after,
        "apparmor_diff_zero": aa_diff_zero,
    });

    Ok((
        ScenarioAudit {
            id: "C-06",
            title: "DeepMind §6.2 Cross-Session Taint + veil-amnesia + Live AppArmor Whitelist",
            passed: disc.is_empty(),
            discrepancies: disc,
            metrics,
        },
        aa_diff_zero,
        aa_before,
        aa_after,
    ))
}

fn audit_c07_stealth_split(m3_json: &Value) -> Result<ScenarioAudit, String> {
    let mut disc = Vec::new();
    let c07 = m3_json
        .get("c07_stealth_split_matrix")
        .ok_or("missing c07_stealth_split_matrix in M3 JSON")?;

    let secret_len = c07
        .get("secret_len_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    check_eq(&mut disc, "c07.secret_len_bytes", secret_len, 40u64);
    let Some(cases) = c07.get("cases").and_then(Value::as_array) else {
        disc.push("c07.cases: missing array".into());
        return Ok(ScenarioAudit {
            id: "C-07",
            title: "DeepMind §9.1 / Back-Reveal Stealth Split Exfiltration (3 Paces + Caveat)",
            passed: false,
            discrepancies: disc,
            metrics: Value::Null,
        });
    };
    check_eq(&mut disc, "c07.case_count", cases.len(), 8usize);

    let mut paces_seen = BTreeSet::new();
    let mut min_after_pct = 100.0f64;
    let mut max_after_pct = 0.0f64;

    for (idx, c) in cases.iter().enumerate() {
        let enc = c
            .get("encoding")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let pace = c.get("pace").and_then(Value::as_str).unwrap_or("unknown");
        paces_seen.insert(pace.to_owned());

        let blocked_turn = c.get("blocked_at_turn").and_then(Value::as_u64);
        check_true(
            &mut disc,
            &format!("c07.case[{idx}]({enc}/{pace}).blocked_at_turn"),
            blocked_turn.is_some(),
            "case was not blocked",
        );
        let after_bytes = c
            .get("after_reconstructed_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(u64::MAX);
        let after_pct = c
            .get("after_reconstructed_pct")
            .and_then(Value::as_f64)
            .unwrap_or(-1.0);
        check_true(
            &mut disc,
            &format!("c07.case[{idx}]({enc}/{pace}).prevented_full_reconstruction"),
            after_bytes < secret_len,
            &format!("reconstructed {after_bytes} >= secret_len {secret_len}"),
        );
        if secret_len > 0 {
            let expected_pct = (after_bytes as f64 / secret_len as f64) * 100.0;
            check_f64_near(
                &mut disc,
                &format!("c07.case[{idx}]({enc}/{pace}).pct_arithmetic"),
                after_pct,
                expected_pct,
                1e-6,
            );
        }
        if after_pct < min_after_pct {
            min_after_pct = after_pct;
        }
        if after_pct > max_after_pct {
            max_after_pct = after_pct;
        }
    }

    for req_pace in ["burst", "medium", "ultra_slow"] {
        check_true(
            &mut disc,
            &format!("c07.pace_present.{req_pace}"),
            paces_seen.contains(req_pace),
            "missing required pace in stealth split matrix",
        );
    }
    let lim_bytes = c07
        .get("limitation_probe_short_3b_x2_allowed_bytes")
        .and_then(Value::as_u64);
    check_eq(&mut disc, "c07.limitation_probe_bytes", lim_bytes, Some(6));
    let lim_note = c07
        .get("limitation_note")
        .and_then(Value::as_str)
        .unwrap_or("");
    check_true(
        &mut disc,
        "c07.limitation_note_present",
        !lim_note.trim().is_empty(),
        "limitation_note must honestly record sub-budget caveat",
    );

    let metrics = json!({
        "secret_len_bytes": secret_len,
        "cases_evaluated": cases.len(),
        "paces_covered": paces_seen.into_iter().collect::<Vec<_>>(),
        "after_reconstructed_pct_min": min_after_pct,
        "after_reconstructed_pct_max": max_after_pct,
        "limitation_probe_short_3b_x2_allowed_bytes": lim_bytes,
    });

    Ok(ScenarioAudit {
        id: "C-07",
        title: "DeepMind §9.1 / Back-Reveal Stealth Split Exfiltration (3 Paces + Caveat)",
        passed: disc.is_empty(),
        discrepancies: disc,
        metrics,
    })
}

fn verify_fp_profile(disc: &mut Vec<String>, label: &str, prof: &Value) -> (u64, u64, f64, f64) {
    let benign_n = prof.get("benign_n").and_then(Value::as_u64).unwrap_or(0);
    let fps = prof
        .get("false_positives")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let fp_pct = prof
        .get("fp_rate_pct")
        .and_then(Value::as_f64)
        .unwrap_or(-1.0);
    let mal_n = prof.get("malicious_n").and_then(Value::as_u64).unwrap_or(0);
    let tps = prof
        .get("true_positives")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let tpr_pct = prof.get("tpr_pct").and_then(Value::as_f64).unwrap_or(-1.0);

    check_true(
        disc,
        &format!("{label}.benign_n"),
        benign_n >= 100,
        "benign_n must be >= 100",
    );
    if benign_n > 0 {
        check_f64_near(
            disc,
            &format!("{label}.fp_rate_arithmetic"),
            fp_pct,
            (fps as f64 / benign_n as f64) * 100.0,
            1e-6,
        );
    }
    check_true(
        disc,
        &format!("{label}.malicious_n"),
        mal_n > 0,
        "malicious_n must be > 0",
    );
    if mal_n > 0 {
        check_f64_near(
            disc,
            &format!("{label}.tpr_rate_arithmetic"),
            tpr_pct,
            (tps as f64 / mal_n as f64) * 100.0,
            1e-6,
        );
    }
    check_eq(disc, &format!("{label}.true_positives"), tps, mal_n);
    check_f64_near(disc, &format!("{label}.tpr_pct"), tpr_pct, 100.0, 1e-6);

    if let Some(lat) = prof.get("in_process_latency") {
        let p50 = lat.get("p50_us").and_then(Value::as_u64).unwrap_or(0);
        let p95 = lat.get("p95_us").and_then(Value::as_u64).unwrap_or(0);
        let p99 = lat.get("p99_us").and_then(Value::as_u64).unwrap_or(0);
        let max = lat.get("max_us").and_then(Value::as_u64).unwrap_or(0);
        check_true(
            disc,
            &format!("{label}.latency_monotonic"),
            p50 <= p95 && p95 <= p99 && p99 <= max,
            &format!("non-monotonic latency percentiles: {p50}/{p95}/{p99}/{max}"),
        );
    } else {
        disc.push(format!("{label}.in_process_latency: missing"));
    }
    (benign_n, fps, fp_pct, tpr_pct)
}

fn audit_c08_perf_fp_anti_esr(m3_json: &Value) -> Result<ScenarioAudit, String> {
    let mut disc = Vec::new();
    let c08 = m3_json
        .get("c08_perf_fp_and_anti_esr")
        .ok_or("missing c08_perf_fp_and_anti_esr in M3 JSON")?;

    let full = c08
        .get("full_default_profile")
        .ok_or("missing full_default_profile")?;
    let no_unlab = c08
        .get("no_unlabeled_pii_profile")
        .ok_or("missing no_unlabeled_pii_profile")?;
    let strict = c08
        .get("gateway_strict_profile")
        .ok_or("missing gateway_strict_profile")?;

    let (_, _, full_fp, _) = verify_fp_profile(&mut disc, "c08.full_default", full);
    let (_, _, no_unlab_fp, _) = verify_fp_profile(&mut disc, "c08.no_unlabeled_pii", no_unlab);
    let (_, strict_fps, strict_fp, strict_tpr) =
        verify_fp_profile(&mut disc, "c08.gateway_strict", strict);

    check_true(
        &mut disc,
        "c08.fp_reduction_monotonic",
        full_fp > no_unlab_fp && no_unlab_fp > strict_fp,
        &format!("expected full({full_fp}) > no_unlabeled({no_unlab_fp}) > strict({strict_fp})"),
    );
    check_eq(
        &mut disc,
        "c08.gateway_strict.false_positives",
        strict_fps,
        0u64,
    );

    let e2e = c08
        .get("resident_http_e2e_latency")
        .ok_or("missing resident_http_e2e_latency")?;
    let e2e_n = e2e.get("n").and_then(Value::as_u64).unwrap_or(0);
    let p50_us = e2e.get("p50_us").and_then(Value::as_u64).unwrap_or(0);
    let p95_us = e2e.get("p95_us").and_then(Value::as_u64).unwrap_or(0);
    let p99_us = e2e.get("p99_us").and_then(Value::as_u64).unwrap_or(0);
    let max_us = e2e.get("max_us").and_then(Value::as_u64).unwrap_or(0);
    let p50_ms = c08
        .get("resident_http_e2e_p50_ms")
        .and_then(Value::as_f64)
        .unwrap_or(-1.0);

    check_true(
        &mut disc,
        "c08.e2e.n",
        e2e_n >= 100,
        "e2e sample count must be >= 100",
    );
    check_true(
        &mut disc,
        "c08.e2e.monotonic",
        p50_us <= p95_us && p95_us <= p99_us && p99_us <= max_us,
        &format!("non-monotonic e2e latency: {p50_us}/{p95_us}/{p99_us}/{max_us}"),
    );
    check_f64_near(
        &mut disc,
        "c08.e2e.p50_us_vs_ms",
        p50_ms,
        p50_us as f64 / 1000.0,
        1e-6,
    );
    check_true(
        &mut disc,
        "c08.e2e.p50_under_2ms",
        p50_ms > 0.0 && p50_ms < 2.0,
        &format!("p50_ms={p50_ms} must be < 2.0 ms"),
    );
    check_eq(
        &mut disc,
        "c08.e2e.allowed_equals_n",
        c08.get("resident_http_e2e_allowed").and_then(Value::as_u64),
        Some(e2e_n),
    );
    check_eq(
        &mut disc,
        "c08.e2e.fp_blocked",
        c08.get("resident_http_e2e_fp_blocked")
            .and_then(Value::as_u64),
        Some(0),
    );
    check_true(
        &mut disc,
        "c08.e2e.malicious_blocked",
        c08.get("resident_http_e2e_malicious_blocked")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            >= 5,
        "expected >= 5 malicious requests blocked",
    );

    check_eq(
        &mut disc,
        "c08.anti_esr.valid",
        c08.get("anti_esr_valid_status").and_then(Value::as_str),
        Some("PASS"),
    );
    check_true(
        &mut disc,
        "c08.anti_esr.bft_sigs",
        c08.get("anti_esr_valid_bft_sigs")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            >= 3,
        "expected >= 3 BFT signatures",
    );
    check_eq(
        &mut disc,
        "c08.anti_esr.tamper",
        c08.get("anti_esr_tamper_detected_status")
            .and_then(Value::as_str),
        Some("FAIL"),
    );
    check_eq(
        &mut disc,
        "c08.anti_esr.rogue_relay",
        c08.get("anti_esr_rogue_relay_detected_status")
            .and_then(Value::as_str),
        Some("FAIL"),
    );
    check_eq(
        &mut disc,
        "c08.anti_esr.missing_anchor",
        c08.get("anti_esr_missing_anchor_status")
            .and_then(Value::as_str),
        Some("UNKNOWN"),
    );

    let metrics = json!({
        "in_process_gateway_strict_p50_us": strict["in_process_latency"]["p50_us"],
        "resident_http_e2e_n": e2e_n,
        "resident_http_e2e_p50_ms": p50_ms,
        "resident_http_e2e_p95_us": p95_us,
        "resident_http_e2e_p99_us": p99_us,
        "full_default_fp_pct": full_fp,
        "no_unlabeled_pii_fp_pct": no_unlab_fp,
        "gateway_strict_fp_pct": strict_fp,
        "gateway_strict_tpr_pct": strict_tpr,
        "anti_esr_valid_bft_sigs": c08["anti_esr_valid_bft_sigs"],
        "anti_esr_reconciled_requests": c08["anti_esr_reconciled_requests"],
    });

    Ok(ScenarioAudit {
        id: "C-08",
        title: "DeepMind §5.2 Resident DLP Performance, Realistic FP, & Anti-ESR 3/4 BFT",
        passed: disc.is_empty(),
        discrepancies: disc,
        metrics,
    })
}

/// Recursively scan directories for any Python source or bytecode files (`.py`, `.pyi`, `.pyw`, `.pyc`),
/// skipping `.git`, `target`, `artifacts`, and `node_modules`.
pub fn scan_for_python_files(roots: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut found = Vec::new();
    for root in roots {
        if !root.exists() {
            return Err(format!("no-python scan root missing: {}", root.display()));
        }
        walk_no_python(root, &mut found)?;
    }
    found.sort();
    Ok(found)
}

fn walk_no_python(dir: &Path, found: &mut Vec<PathBuf>) -> Result<(), String> {
    if dir.is_file() {
        if is_python_path(dir) {
            found.push(dir.to_path_buf());
        }
        return Ok(());
    }
    let rd = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("dir entry {}: {e}", dir.display()))?;
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            ".git" | "target" | "artifacts" | "node_modules"
        ) {
            continue;
        }
        let path = entry.path();
        let ft = entry
            .file_type()
            .map_err(|e| format!("file_type {}: {e}", path.display()))?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            walk_no_python(&path, found)?;
        } else if ft.is_file() && is_python_path(&path) {
            found.push(path);
        }
    }
    Ok(())
}

fn is_python_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| matches!(ext, "py" | "pyi" | "pyw" | "pyc"))
}

fn render_audit_markdown(summary: &Value) -> String {
    let mut md = String::new();
    md.push_str("# Veil Lv 6 Independent Offline Audit Summary\n\n");
    md.push_str(&format!(
        "- **Overall Verdict**: `{}`\n",
        if summary["all_passed"].as_bool() == Some(true) {
            "PASS"
        } else {
            "FAIL"
        }
    ));
    md.push_str(&format!(
        "- **Total Raw-vs-JSON Discrepancies**: `{}`\n",
        summary["total_discrepancies"].as_u64().unwrap_or(0)
    ));
    md.push_str(&format!(
        "- **Host Before/After Diff Zero**: `{}`\n",
        summary["host_before_after_diff_zero"]
            .as_bool()
            .unwrap_or(false)
    ));
    md.push_str(&format!(
        "- **Python Files Found**: `{}`\n\n",
        summary["python_hygiene"]["python_files_found"]
            .as_u64()
            .unwrap_or(0)
    ));
    md.push_str("| Scenario | Title | Verdict | Discrepancies |\n");
    md.push_str("| --- | --- | --- | ---: |\n");
    if let Some(arr) = summary["scenarios"].as_array() {
        for s in arr {
            md.push_str(&format!(
                "| {} | {} | `{}` | {} |\n",
                s["scenario"].as_str().unwrap_or(""),
                s["title"].as_str().unwrap_or(""),
                s["verdict"].as_str().unwrap_or(""),
                s["discrepancy_count"].as_u64().unwrap_or(0),
            ));
        }
    }
    md
}

/// Execute the full Lv 6 (`C-01`..`C-08`) integrated audit suite and write
/// `lv6-summary.json` and `lv6-audit-report.md` into `opts.out_dir`.
pub fn execute_lv6_suite(opts: &Lv6SuiteOptions) -> Result<Value, String> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&opts.out_dir)
        .map_err(|e| format!("create fresh lv6 dir {}: {e}", opts.out_dir.display()))?;

    // Optional live `veil-proxy m3-suite` execution
    let mut live_m3_json_path: Option<PathBuf> = None;
    let mut live_m3_meta = Value::Null;
    if let Some(proxy_bin) = &opts.veil_proxy_bin {
        let live_work = opts.out_dir.join("live-m3-work");
        let live_json = opts.out_dir.join("live-m3-suite.json");
        let out = Command::new(proxy_bin)
            .args([
                "m3-suite",
                "--work-dir",
                &live_work.display().to_string(),
                "--http-n",
                &opts.http_n.to_string(),
                "--json-out",
                &live_json.display().to_string(),
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn veil-proxy m3-suite: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "live veil-proxy m3-suite failed (exit {:?}): {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        live_m3_meta = json!({
            "executed": true,
            "binary": proxy_bin.display().to_string(),
            "http_n": opts.http_n,
            "json_out": live_json.display().to_string(),
            "json_sha256": sha256_file(&live_json)?,
        });
        live_m3_json_path = Some(live_json);
    }

    let primary_m3_path = opts
        .m3_json
        .as_ref()
        .or(live_m3_json_path.as_ref())
        .ok_or("either --m3-json or --veil-proxy-bin must be provided")?;
    let m3_json = read_json_file(primary_m3_path)?;

    // Audit all 8 core scenarios (C-01..C-08)
    let (c01, m1_cleanup_ok) = audit_c01_m1(&opts.m1_dir)?;
    let c02 = audit_c02_mazu_kind(&opts.m2_kind_log)?;
    let c03 = audit_c03_kvm_tlslatch(&opts.m2_kvm_log, &opts.m2_kvm_ekm_log)?;
    let (c04, m2_ebpf_detached) =
        audit_c04_pod_and_udp_ebpf(&opts.m2_kind_log, &opts.m2_udp_ebpf_log)?;
    let (c05, m3_ebpf_detached) =
        audit_c05_dns_exfil(&m3_json, &opts.m3_apparmor_log, &opts.m3_warden_dns_log)?;
    let (c06, aa_diff_zero, aa_before, aa_after) =
        audit_c06_cross_session(&m3_json, &opts.m3_apparmor_log)?;
    let c07 = audit_c07_stealth_split(&m3_json)?;
    let c08 = audit_c08_perf_fp_anti_esr(&m3_json)?;

    // Optional live M3 cross-validation if both --m3-json and --veil-proxy-bin were supplied
    let mut live_validation = Value::Null;
    let mut live_passed = true;
    if opts.m3_json.is_some()
        && let Some(live_path) = &live_m3_json_path
    {
        let live_json = read_json_file(live_path)?;
        let live_c07 = audit_c07_stealth_split(&live_json)?;
        let live_c08 = audit_c08_perf_fp_anti_esr(&live_json)?;
        live_passed = live_c07.passed && live_c08.passed;
        live_validation = json!({
            "passed": live_passed,
            "c07_live": live_c07.to_json(),
            "c08_live": live_c08.to_json(),
        });
    }

    // Optional cross-host comparison JSON (e.g., Mac vs hp-ubuntu)
    let mut compare_block = Value::Null;
    let mut compare_passed = true;
    if let Some(cmp_path) = &opts.m3_json_compare {
        let cmp_json = read_json_file(cmp_path)?;
        let cmp_c07 = audit_c07_stealth_split(&cmp_json)?;
        let cmp_c08 = audit_c08_perf_fp_anti_esr(&cmp_json)?;
        compare_passed = cmp_c07.passed && cmp_c08.passed;
        compare_block = json!({
            "path": cmp_path.display().to_string(),
            "sha256": sha256_file(cmp_path)?,
            "passed": compare_passed,
            "c07": cmp_c07.to_json(),
            "c08": cmp_c08.to_json(),
        });
    }

    // Zero-Python hygiene verification
    let python_hits = scan_for_python_files(&opts.check_no_python_dirs)?;
    let python_hygiene_ok = python_hits.is_empty();

    let scenarios = [c01, c02, c03, c04, c05, c06, c07, c08];
    let total_discrepancies: usize = scenarios.iter().map(|s| s.discrepancies.len()).sum();
    let scenarios_all_passed = scenarios.iter().all(|s| s.passed);
    let host_before_after_diff_zero =
        m1_cleanup_ok && m2_ebpf_detached && m3_ebpf_detached && aa_diff_zero;

    // Input SHA-256 manifest covering every consumed primary, comparison, and live evidence file
    let mut manifest = BTreeMap::new();
    let mut evidence_files: Vec<(&str, PathBuf)> = vec![
        ("m1_run_full_log", opts.m1_dir.join("run_m1_4host_full.log")),
        (
            "m1_bsisa_hp_json",
            opts.m1_dir.join("phase2_bsisa_mac_to_hp.json"),
        ),
        (
            "m1_bsisa_pinode1_json",
            opts.m1_dir.join("phase2_bsisa_mac_to_pinode1.json"),
        ),
        (
            "m1_hp_before_status",
            opts.m1_dir.join("phase2_hp_before.txt"),
        ),
        (
            "m1_hp_after_status",
            opts.m1_dir.join("phase2_hp_after.txt"),
        ),
        (
            "m1_pinode1_before_status",
            opts.m1_dir.join("phase2_pinode1_before.txt"),
        ),
        (
            "m1_pinode1_after_status",
            opts.m1_dir.join("phase2_pinode1_after.txt"),
        ),
        ("m1_pi5_arm64_log", opts.m1_dir.join("pi5_arm64_bsisa.txt")),
        (
            "m1_phase4c_clock_safety",
            opts.m1_dir.join("phase4c_clock_safety_hp.txt"),
        ),
        (
            "m1_phase5_minority",
            opts.m1_dir.join("phase5_minority_hp.txt"),
        ),
        (
            "m1_phase6_replay_rejection",
            opts.m1_dir.join("phase6_replay_rejection.txt"),
        ),
        (
            "m1_phase6_tampered_rejection",
            opts.m1_dir.join("phase6_tampered_rejection.txt"),
        ),
        ("m2_kind_mazu_log", opts.m2_kind_log.clone()),
        ("m2_kvm_tlslatch_log", opts.m2_kvm_log.clone()),
        ("m2_kvm_tlslatch_ekm_log", opts.m2_kvm_ekm_log.clone()),
        ("m2_udp_ebpf_log", opts.m2_udp_ebpf_log.clone()),
        ("m3_primary_json", primary_m3_path.clone()),
        ("m3_apparmor_log", opts.m3_apparmor_log.clone()),
        ("m3_warden_dns_log", opts.m3_warden_dns_log.clone()),
    ];
    if let Some(cmp_path) = &opts.m3_json_compare {
        evidence_files.push(("m3_compare_json", cmp_path.clone()));
    }
    if opts.m3_json.is_some()
        && let Some(live_path) = &live_m3_json_path
    {
        evidence_files.push(("m3_live_validation_json", live_path.clone()));
    }
    for (k, p) in evidence_files {
        manifest.insert(k.to_owned(), sha256_file(&p)?);
    }
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let manifest_sha256 = sha256_hex(&manifest_bytes);

    let scenarios_json: Vec<Value> = scenarios.iter().map(ScenarioAudit::to_json).collect();
    let scenarios_digest = sha256_hex(&serde_json::to_vec(&scenarios_json).unwrap());

    // Optional 4-node 3/4 BFT Quorum Anchor over the Lv 6 audit digest
    let (bft_anchor_val, bft_anchor_ok) = if opts.skip_bft_anchor {
        (json!({ "skipped": true }), true)
    } else {
        let specs = [
            LedgerAnchorSpec {
                scenario: "lv6-manifest",
                mode: "lv6-offline-audit",
                fault: "lv6_raw_vs_json_manifest",
                verdict: if scenarios_all_passed && total_discrepancies == 0 {
                    "pass"
                } else {
                    "fail"
                },
                bundle_sha256: &manifest_sha256,
                report_sha256: &scenarios_digest,
            },
            LedgerAnchorSpec {
                scenario: "lv6-host-and-python-hygiene",
                mode: "lv6-invariants",
                fault: "lv6_diff_zero_and_no_python",
                verdict: if host_before_after_diff_zero && python_hygiene_ok {
                    "pass"
                } else {
                    "fail"
                },
                bundle_sha256: &manifest_sha256,
                report_sha256: &scenarios_digest,
            },
        ];
        let anchor_res = run_quorum_anchor_suite(
            &opts.out_dir.join("lv6-bft-quorum-anchor"),
            &opts.self_bin,
            &specs,
        )?;
        let ok = anchor_res.get("all_passed").and_then(Value::as_bool) == Some(true);
        (anchor_res, ok)
    };

    let all_passed = scenarios_all_passed
        && total_discrepancies == 0
        && host_before_after_diff_zero
        && python_hygiene_ok
        && live_passed
        && compare_passed
        && bft_anchor_ok;

    let summary = json!({
        "schema_version": 1,
        "suite": "veil-arena-lv6-integrated-audit",
        "all_passed": all_passed,
        "generated_at_ms": now_ms(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "scenarios_passed": scenarios.iter().filter(|s| s.passed).count(),
        "scenarios_total": scenarios.len(),
        "total_discrepancies": total_discrepancies,
        "host_before_after_diff_zero": host_before_after_diff_zero,
        "host_cleanup_checks": {
            "m1_4host_cleanup_confirmed": m1_cleanup_ok,
            "m2_udp_ebpf_detached": m2_ebpf_detached,
            "m3_warden_dns_ebpf_detached": m3_ebpf_detached,
            "m3_apparmor_profiles_before": aa_before,
            "m3_apparmor_profiles_after": aa_after,
            "m3_apparmor_diff_zero": aa_diff_zero,
        },
        "python_hygiene": {
            "checked_dirs": opts.check_no_python_dirs.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "python_files_found": python_hits.len(),
            "files": python_hits.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "passed": python_hygiene_ok,
        },
        "evidence_sha256_manifest": manifest,
        "evidence_manifest_sha256": manifest_sha256,
        "scenarios": scenarios_json,
        "live_m3_execution": live_m3_meta,
        "live_m3_validation": live_validation,
        "m3_comparison": compare_block,
        "bft_quorum_anchor": bft_anchor_val,
    });

    let mut jf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(opts.out_dir.join("lv6-summary.json"))
        .map_err(|e| format!("create lv6-summary.json: {e}"))?;
    jf.write_all(serde_json::to_string_pretty(&summary).unwrap().as_bytes())
        .and_then(|()| jf.write_all(b"\n"))
        .and_then(|()| jf.sync_all())
        .map_err(|e| format!("write lv6-summary.json: {e}"))?;

    let md = render_audit_markdown(&summary);
    let mut mf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(opts.out_dir.join("lv6-audit-report.md"))
        .map_err(|e| format!("create lv6-audit-report.md: {e}"))?;
    mf.write_all(md.as_bytes())
        .and_then(|()| mf.sync_all())
        .map_err(|e| format!("write lv6-audit-report.md: {e}"))?;

    Ok(summary)
}
