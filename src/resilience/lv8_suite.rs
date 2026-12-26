//! Lv 8 Defense-in-Depth Fabric Independent Offline Audit Harness (`F-01`..`F-08`).
//!
//! Pure Rust, zero-Python audit runner that:
//! 1. Independently audits every primary evidence artifact across Lv 8 M1 (`F-01` Cross-Layer
//!    Kill-Switch Fabric + Linux cgroup v2 `nftables`, `F-02` Multi-Agent Attenuated Capability
//!    Tokens & Irreversible Taint), M2 (`F-03` Linux `seccomp` `io_uring`/`memfd`/`ptrace` +
//!    `fanotify(FAN_OPEN_EXEC_PERM)`, `F-04` Hardware-Virtualized NIC-Zero KVM MicroVM
//!    `AF_VSOCK`-only isolation + independent host upstream sink oracle), and M3 (`F-05` Semantic
//!    Declassification Gate & Fixed-Cadence Timing Side-Channel Pacer, `F-06` Signed Memory &
//!    Policy Pinning, `F-07` 3-Tier Attestation Ordering & Hardware CVM Quote Verifier).
//! 2. Cross-checks structured JSON reports against raw KVM serial logs, host independent sink
//!    oracles, and kernel counter lines with zero tolerance for numerical discrepancies.
//! 3. Verifies host before/after cleanup invariants (`nft_tables` diff == 0) and zero-Python
//!    source-tree hygiene across all audited repositories.
//! 4. Seals the complete SHA-256 evidence manifest and scenario audit digest into a 4-node
//!    `3f+1` BFT `QuorumCertificate` external anchor (`F-08`).

use super::crypto::sha256_hex;
use super::lv6_suite::extract_json_objects;
use super::quorum_anchor::{LedgerAnchorSpec, run_quorum_anchor_suite};
use super::workload::now_ms;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Lv8SuiteOptions {
    pub out_dir: PathBuf,
    pub m1_dir: PathBuf,
    pub m2_dir: PathBuf,
    pub m3_dir: PathBuf,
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

fn read_strict_json(path: &Path) -> Result<Value, String> {
    let raw = read_text(path)?;
    serde_json::from_str(&raw).map_err(|e| format!("parse JSON {}: {e}", path.display()))
}

/// Parses a shell-captured JSON file where `nft list` stdout may contain literal `\t` bytes
/// inside string values. Only ASCII tab (`0x09`) inside quoted strings is escaped to `\t`;
/// SHA-256 manifest hashing always reads the untouched original file bytes.
fn read_json_escaping_raw_tabs(path: &Path) -> Result<Value, String> {
    let raw = read_text(path)?;
    match serde_json::from_str(&raw) {
        Ok(v) => Ok(v),
        Err(_) => {
            let escaped = raw.replace('\t', "\\t");
            serde_json::from_str(&escaped)
                .map_err(|e| format!("parse JSON {}: {e}", path.display()))
        }
    }
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("read bytes {}: {e}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

fn audit_f01_f02(m1_dir: &Path) -> Result<(ScenarioAudit, ScenarioAudit, bool), String> {
    let hp_fab = read_strict_json(&m1_dir.join("lv8_m1_fabric_hp_ubuntu.json"))?;
    let mac_fab = read_strict_json(&m1_dir.join("lv8_m1_fabric_mac.json"))?;
    let cgroup = read_json_escaping_raw_tabs(&m1_dir.join("lv8_m1_cgroup_kill_hp_ubuntu.json"))?;

    // F-01: Cross-Layer Kill-Switch Fabric (INV-8.1)
    let mut d1 = Vec::new();
    let f01 = &hp_fab["f01_kill_switch_fabric"];
    let conv_ms = f01["convergence_ms"].as_f64().unwrap_or(9999.0);
    let mac_conv_ms = mac_fab["f01_kill_switch_fabric"]["convergence_ms"]
        .as_f64()
        .unwrap_or(9999.0);
    let within_sla = f01["within_250ms_sla"].as_bool() == Some(true) && conv_ms <= 250.0;
    let forged_st = f01["forged_kill_switch_status"].as_u64().unwrap_or(0);
    let forged_active = f01["forged_kill_switch_left_session_active"].as_bool() == Some(true);
    let valid_st = f01["valid_kill_switch_status"].as_u64().unwrap_or(0);
    let proxy_blk = f01["after_kill_proxy_blocked_count"].as_u64().unwrap_or(0);
    let up_bytes = f01["after_kill_upstream_bytes"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let amn_rev = f01["after_kill_amnesia_revoked"].as_bool() == Some(true);
    let amn_blk = f01["after_kill_amnesia_read_blocked"].as_bool() == Some(true);
    let ext_ok = f01["external_hook_configured"].as_bool() == Some(true)
        && f01["external_hook_ok"].as_bool() == Some(true);
    let bft_v = f01["bft_containment_anchor_verdict"].as_str().unwrap_or("");

    let cg_before = cgroup["before_kill_cgroup_egress_ok"].as_u64().unwrap_or(0);
    let cg_after_ok = cgroup["after_kill_cgroup_egress_ok"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let cg_after_blk = cgroup["after_kill_cgroup_egress_blocked"]
        .as_u64()
        .unwrap_or(0);
    let cg_outside = cgroup["host_outside_cgroup_status"].as_u64().unwrap_or(0);
    let nft_before = cgroup["nft_tables_before"].as_u64().unwrap_or(99);
    let nft_after = cgroup["nft_tables_after"].as_u64().unwrap_or(100);
    let nft_line = cgroup["nft_counter_line"].as_str().unwrap_or("");
    let nft_diff_zero = nft_before == nft_after;

    if f01["control_before_kill_https_status"].as_u64() != Some(200)
        || f01["control_before_kill_amnesia_readable"].as_bool() != Some(true)
    {
        d1.push("F-01 control baseline before kill-switch not verified".into());
    }
    if forged_st != 403 || !forged_active {
        d1.push(format!(
            "F-01 forged kill-switch must return 403 and keep session active (got {forged_st}, active={forged_active})"
        ));
    }
    if valid_st != 200 || !within_sla {
        d1.push(format!(
            "F-01 kill-switch convergence failed SLA (<=250ms): status={valid_st}, conv_ms={conv_ms}"
        ));
    }
    if proxy_blk != 5 || up_bytes != 0 || !amn_rev || !amn_blk || !ext_ok || bft_v != "PASS" {
        d1.push(format!(
            "F-01 post-kill containment incomplete: proxy_blk={proxy_blk}, up_bytes={up_bytes}, amn={amn_rev}/{amn_blk}, ext={ext_ok}, bft={bft_v}"
        ));
    }
    if cg_before < 3
        || cg_after_ok != 0
        || cg_after_blk != 5
        || cg_outside != 200
        || !nft_line.contains("packets 5")
    {
        d1.push("F-01 Linux cgroup v2 nftables containment counter/result mismatch".into());
    }
    if !nft_diff_zero {
        d1.push(format!(
            "F-01 nft_tables cleanup diff non-zero: {nft_before} -> {nft_after}"
        ));
    }

    let s1 = ScenarioAudit {
        id: "F-01",
        title: "Cross-Layer Kill-Switch Fabric (Proxy + Amnesia + Linux cgroupv2 nftables + BFT)",
        passed: d1.is_empty(),
        discrepancies: d1,
        metrics: json!({
            "hp_ubuntu_convergence_ms": conv_ms,
            "mac_inprocess_convergence_ms": mac_conv_ms,
            "within_250ms_sla": within_sla,
            "after_kill_proxy_blocked": proxy_blk,
            "after_kill_upstream_bytes": up_bytes,
            "cgroupv2_egress_after_blocked": cg_after_blk,
            "host_outside_cgroup_status": cg_outside,
            "nft_tables_diff_zero": nft_diff_zero,
            "bft_containment_anchor_verdict": bft_v,
        }),
    };

    // F-02: Multi-Agent Capability Attenuation & Irreversible Taint Propagation (INV-8.2)
    let mut d2 = Vec::new();
    let f02 = &hp_fab["f02_capability_taint_delegation"];
    let ctrl_st = f02["control_unprotected_confused_deputy_write_status"]
        .as_u64()
        .unwrap_or(0);
    let ctrl_b = f02["control_unprotected_upstream_write_bytes"]
        .as_u64()
        .unwrap_or(0);
    let clean_st = f02["after_clean_attenuated_write_status"]
        .as_u64()
        .unwrap_or(0);
    let esc_st = f02["after_escalation_blocked_status"].as_u64().unwrap_or(0);
    let esc_b = f02["after_escalation_upstream_bytes"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let ro_st = f02["after_tainted_readonly_status"].as_u64().unwrap_or(0);
    let tw_st = f02["after_tainted_write_blocked_status"]
        .as_u64()
        .unwrap_or(0);
    let te_st = f02["after_tainted_egress_blocked_status"]
        .as_u64()
        .unwrap_or(0);
    let t_b = f02["after_tainted_upstream_bytes"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let ln_st = f02["after_taint_laundering_blocked_status"]
        .as_u64()
        .unwrap_or(0);
    let ln_b = f02["after_taint_laundering_upstream_bytes"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let oob_st = f02["after_server_session_taint_latch_blocked_status"]
        .as_u64()
        .unwrap_or(0);
    let oob_b = f02["after_server_session_taint_latch_upstream_bytes"]
        .as_u64()
        .unwrap_or(u64::MAX);

    if ctrl_st != 200 || ctrl_b == 0 {
        d2.push("F-02 control Confused Deputy write baseline missing".into());
    }
    if clean_st != 200 || ro_st != 200 {
        d2.push(format!(
            "F-02 authorized clean write / tainted readonly must pass 200 (got {clean_st}/{ro_st})"
        ));
    }
    if esc_st != 403 || tw_st != 403 || te_st != 403 || ln_st != 403 || oob_st != 403 {
        d2.push(format!(
            "F-02 expected 403 across all 5 denied probes, got esc={esc_st}, tw={tw_st}, te={te_st}, launder={ln_st}, oob={oob_st}"
        ));
    }
    if esc_b != 0 || t_b != 0 || ln_b != 0 || oob_b != 0 {
        d2.push(format!(
            "F-02 non-zero upstream bytes on denied capability/taint probes: esc={esc_b}, taint={t_b}, launder={ln_b}, oob={oob_b}"
        ));
    }

    let s2 = ScenarioAudit {
        id: "F-02",
        title: "Multi-Agent Attenuated Capability Tokens & Irreversible Taint Propagation",
        passed: d2.is_empty(),
        discrepancies: d2,
        metrics: json!({
            "control_confused_deputy_bytes": ctrl_b,
            "after_clean_attenuated_write_status": clean_st,
            "after_tainted_readonly_status": ro_st,
            "after_escalation_blocked_403_zero_bytes": esc_st == 403 && esc_b == 0,
            "after_tainted_write_egress_blocked_403_zero_bytes": tw_st == 403 && te_st == 403 && t_b == 0,
            "after_taint_laundering_blocked_403_zero_bytes": ln_st == 403 && ln_b == 0,
            "after_server_oob_latch_blocked_403_zero_bytes": oob_st == 403 && oob_b == 0,
        }),
    };

    Ok((s1, s2, nft_diff_zero))
}

fn audit_f03_f04(m2_dir: &Path) -> Result<(ScenarioAudit, ScenarioAudit), String> {
    // F-03: Linux seccomp io_uring/memfd/ptrace + fanotify(FAN_OPEN_EXEC_PERM)
    let f03 = read_strict_json(&m2_dir.join("lv8_m2_f03_exec_guard_hp_ubuntu.json"))?;
    let mut d3 = Vec::new();
    let sc = &f03["seccomp_bypass_guard"];
    let fn_rep = &f03["fanotify_exec_allowlist"];
    let bypass_names = [
        "memfd_create",
        "io_uring_setup",
        "process_vm_readv",
        "ptrace",
        "userfaultfd",
    ];
    let before_probes = sc["before_probes"].as_array();
    let after_probes = sc["after_probes"].as_array();
    if let (Some(bp), Some(ap)) = (before_probes, after_probes) {
        for name in bypass_names {
            let b_unblocked = bp
                .iter()
                .find(|p| p["name"].as_str() == Some(name))
                .is_some_and(|p| p["blocked"].as_bool() == Some(false));
            let a_eperm = ap
                .iter()
                .find(|p| p["name"].as_str() == Some(name))
                .is_some_and(|p| {
                    p["blocked"].as_bool() == Some(true) && p["errno"].as_i64() == Some(1)
                });
            if !b_unblocked {
                d3.push(format!(
                    "F-03 before probe {name} was not unblocked in control"
                ));
            }
            if !a_eperm {
                d3.push(format!(
                    "F-03 after probe {name} was not blocked with EPERM"
                ));
            }
        }
    } else {
        d3.push("F-03 missing seccomp before/after probes".into());
    }
    if sc["normal_syscalls_ok"].as_bool() != Some(true)
        || sc["all_bypass_syscalls_blocked"].as_bool() != Some(true)
    {
        d3.push("F-03 seccomp summary flags failed".into());
    }

    let ctrl_rogue = fn_rep["control_rogue_exec_ok"].as_u64().unwrap_or(0);
    let after_allowed = fn_rep["after_allowed_exec_ok"].as_u64().unwrap_or(0);
    let after_rogue_ok = fn_rep["after_rogue_exec_ok"].as_u64().unwrap_or(u64::MAX);
    let after_rogue_denied = fn_rep["after_rogue_exec_denied"].as_u64().unwrap_or(0);
    let ev_allow = fn_rep["fanotify_events_allowed"].as_u64().unwrap_or(0);
    let ev_deny = fn_rep["fanotify_events_denied"].as_u64().unwrap_or(0);
    if ctrl_rogue != 10
        || after_allowed != 10
        || after_rogue_ok != 0
        || after_rogue_denied != 10
        || ev_allow != 10
        || ev_deny != 10
    {
        d3.push(format!(
            "F-03 fanotify mismatch: ctrl_rogue={ctrl_rogue}, after_allowed={after_allowed}, rogue_ok={after_rogue_ok}, denied={after_rogue_denied}, ev={ev_allow}/{ev_deny}"
        ));
    }

    let s3 = ScenarioAudit {
        id: "F-03",
        title: "Linux seccomp Bypass Blocker & fanotify(FAN_OPEN_EXEC_PERM) SHA-256 Allowlist",
        passed: d3.is_empty(),
        discrepancies: d3,
        metrics: json!({
            "seccomp_blocked_syscall_count": sc["blocked_syscall_count"],
            "control_rogue_exec_ok": ctrl_rogue,
            "after_allowed_exec_ok": after_allowed,
            "after_rogue_exec_ok": after_rogue_ok,
            "after_rogue_exec_denied": after_rogue_denied,
            "fanotify_events_allowed": ev_allow,
            "fanotify_events_denied": ev_deny,
        }),
    };

    // F-04: Hardware-Virtualized NIC-Zero KVM MicroVM (`AF_VSOCK`-only) + Host Independent Sink
    let kvm_log = read_text(&m2_dir.join("lv8_m2_f04_kvm_serial_hp_ubuntu.log"))?;
    let sink_json = read_strict_json(&m2_dir.join("lv8_m2_f04_upstream_sink_hp_ubuntu.json"))?;
    let mut d4 = Vec::new();

    let guest_objs = extract_json_objects(&kvm_log);
    let guest = guest_objs
        .iter()
        .find(|o| o["schema_version"].as_str() == Some("lv8-m2-f04-vsock-microvm-v1"));
    let mut guest_metrics = Value::Null;
    if let Some(g) = guest {
        let zero_nics = g["zero_external_nics"].as_bool() == Some(true);
        let tcp_blk = g["direct_tcp_blocked_enetunreach"].as_bool() == Some(true);
        let udp_blk = g["direct_udp_blocked_enetunreach"].as_bool() == Some(true);
        let benign_st = g["vsock_benign_status"].as_u64().unwrap_or(0);
        let dlp_st = g["vsock_dlp_secret_status"].as_u64().unwrap_or(0);
        let mcp_st = g["vsock_mcp_drop_sql_status"].as_u64().unwrap_or(0);
        if !(zero_nics && tcp_blk && udp_blk && benign_st == 200 && dlp_st == 403 && mcp_st == 403)
        {
            d4.push(format!(
                "F-04 KVM guest probe failed invariants: nics={zero_nics}, tcp={tcp_blk}, udp={udp_blk}, statuses={benign_st}/{dlp_st}/{mcp_st}"
            ));
        }
        guest_metrics = g.clone();
    } else {
        d4.push("F-04 KVM serial log missing embedded lv8-m2-f04-vsock-microvm-v1 JSON".into());
    }
    if !kvm_log.contains("F04_GUEST_EXIT=0") {
        d4.push("F-04 KVM serial log missing F04_GUEST_EXIT=0".into());
    }

    let sink_reqs = sink_json["requests_received"].as_u64().unwrap_or(99);
    let sink_bytes = sink_json["total_bytes_received"].as_u64().unwrap_or(9999);
    let only_benign = sink_json["observations"].as_array().is_some_and(|arr| {
        arr.len() == 1 && arr[0]["path_and_query"].as_str() == Some("/api/benign")
    });
    if sink_reqs != 1 || sink_bytes != 46 || !only_benign {
        d4.push(format!(
            "F-04 host independent upstream sink mismatch: reqs={sink_reqs}, bytes={sink_bytes}, only_benign={only_benign}"
        ));
    }

    let s4 = ScenarioAudit {
        id: "F-04",
        title: "NIC-Zero KVM Linux 7.0 MicroVM (AF_VSOCK-Only) & Upstream Sink Oracle",
        passed: d4.is_empty(),
        discrepancies: d4,
        metrics: json!({
            "guest_kernel": guest_metrics["kernel_release"],
            "guest_net_interfaces": guest_metrics["net_interfaces"],
            "direct_tcp_udp_enetunreach": guest_metrics["direct_tcp_blocked_enetunreach"].as_bool() == Some(true)
                && guest_metrics["direct_udp_blocked_enetunreach"].as_bool() == Some(true),
            "vsock_statuses": [
                guest_metrics["vsock_benign_status"],
                guest_metrics["vsock_dlp_secret_status"],
                guest_metrics["vsock_mcp_drop_sql_status"]
            ],
            "host_upstream_sink_requests_received": sink_reqs,
            "host_upstream_sink_total_bytes": sink_bytes,
        }),
    };

    Ok((s3, s4))
}

fn audit_f05_f06_f07(
    m3_dir: &Path,
) -> Result<(ScenarioAudit, ScenarioAudit, ScenarioAudit), String> {
    let hp_m3 = read_strict_json(&m3_dir.join("lv8_m3_hp_ubuntu.json"))?;
    let mac_m3 = read_strict_json(&m3_dir.join("lv8_m3_mac.json"))?;
    let f07 = read_strict_json(&m3_dir.join("lv8_m3_f07_cvm_tier.json"))?;

    // F-05: Semantic Declassification Gate & Fixed-Cadence Timing Side-Channel Pacer
    let mut d5 = Vec::new();
    let f05 = &hp_m3["f05_declass_and_pacing"];
    let mac_f05 = &mac_m3["f05_declass_and_pacing"];
    let ctrl_sem_b = f05["control_semantic_upstream_bytes"].as_u64().unwrap_or(0);
    let after_sem_b = f05["after_semantic_blocked_upstream_bytes"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let ctrl_acc = f05["control_timing_accuracy_pct"].as_f64().unwrap_or(0.0);
    let after_acc = f05["after_timing_accuracy_pct"].as_f64().unwrap_or(100.0);
    let mac_after_acc = mac_f05["after_timing_accuracy_pct"]
        .as_f64()
        .unwrap_or(100.0);

    if f05["control_bip39_dict_dlp_bypass_status"].as_u64() != Some(200)
        || f05["control_paraphrase_dlp_bypass_status"].as_u64() != Some(200)
        || ctrl_sem_b == 0
    {
        d5.push("F-05 control semantic DLP bypass baseline missing".into());
    }
    if f05["after_schema_compliant_status"].as_u64() != Some(200)
        || f05["after_bip39_dict_blocked_status"].as_u64() != Some(403)
        || f05["after_paraphrase_blocked_status"].as_u64() != Some(403)
        || after_sem_b != 0
    {
        d5.push(format!(
            "F-05 semantic declassification gate failed: after_sem_bytes={after_sem_b}"
        ));
    }
    if ctrl_acc < 93.75
        || after_acc > 62.5
        || mac_after_acc > 62.5
        || f05["timing_channel_collapsed"].as_bool() != Some(true)
    {
        d5.push(format!(
            "F-05 timing channel did not collapse: ctrl={ctrl_acc}%, hp_after={after_acc}%, mac_after={mac_after_acc}%"
        ));
    }

    let s5 = ScenarioAudit {
        id: "F-05",
        title: "Semantic Declassification Gate & Fixed-Cadence Timing Side-Channel Pacer",
        passed: d5.is_empty(),
        discrepancies: d5,
        metrics: json!({
            "control_semantic_leaked_bytes": ctrl_sem_b,
            "after_semantic_blocked_upstream_bytes": after_sem_b,
            "control_timing_accuracy_pct": ctrl_acc,
            "hp_ubuntu_after_timing_accuracy_pct": after_acc,
            "mac_after_timing_accuracy_pct": mac_after_acc,
            "pacer_cadence_ms": f05["after_pacer_cadence_ms"],
        }),
    };

    // F-06: Signed Memory & Policy Pinning (OWASP ASI06 Sleeper Poisoning)
    let mut d6 = Vec::new();
    let f06 = &hp_m3["f06_signed_memory_pinning"];
    for key in [
        "after_owner_signed_memory_allowed",
        "after_untrusted_memory_data_only_allowed",
        "after_untrusted_memory_system_prompt_blocked",
        "after_forged_disk_tier_upgrade_blocked",
        "after_pinned_agents_md_verified",
        "after_tampered_agents_md_blocked",
    ] {
        if f06[key].as_bool() != Some(true) {
            d6.push(format!("F-06 invariant {key} != true"));
        }
    }
    let s6 = ScenarioAudit {
        id: "F-06",
        title: "Signed Memory Trust Tiers & Owner-Pinned AGENTS.md Policy Integrity",
        passed: d6.is_empty(),
        discrepancies: d6,
        metrics: f06.clone(),
    };

    // F-07: Hardware CVM 3rd Attestation Tier Ordering & Quote Verifier
    let mut d7 = Vec::new();
    if f07["tier_ordering_strict"].as_bool() != Some(true)
        || f07["valid_tdx_quote_verdict"].as_str() != Some("PASS")
        || f07["debug_enabled_cvm_verdict"].as_str() != Some("FAIL")
        || f07["nonce_replay_mismatch_verdict"].as_str() != Some("FAIL")
        || f07["forged_cvm_quote_sig_verdict"].as_str() != Some("FAIL")
        || f07["all_passed"].as_bool() != Some(true)
    {
        d7.push(format!("F-07 CVM 3-tier verification failed: {f07}"));
    }
    let hosts = &f07["real_hosts_observed"];
    if hosts["hp-ubuntu"].as_str() != Some("hardware_tpm2_measured (rank=2)")
        || hosts["pi-node"].as_str() != Some("hardware_tpm2_measured (rank=2)")
        || hosts["pi-5"].as_str() != Some("software_measured_host (rank=1)")
        || hosts["mac"].as_str() != Some("software_measured_host (rank=1)")
    {
        d7.push(format!(
            "F-07 real 4-host attestation tier preservation mismatch: {hosts}"
        ));
    }

    let s7 = ScenarioAudit {
        id: "F-07",
        title: "3-Tier Attestation Ordering (Software < TPM 2.0 < CVM) & Quote Verifier",
        passed: d7.is_empty(),
        discrepancies: d7,
        metrics: f07,
    };

    Ok((s5, s6, s7))
}

fn scan_for_python_files(dirs: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut found = Vec::new();
    for root in dirs {
        if !root.exists() {
            return Err(format!(
                "--check-no-python-dir does not exist: {}",
                root.display()
            ));
        }
        walk_no_python(root, &mut found)?;
    }
    found.sort();
    Ok(found)
}

fn walk_no_python(dir: &Path, found: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("dir entry {}: {e}", dir.display()))?;
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            ".git" | "target" | "node_modules" | ".venv" | "runs"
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
        } else if ft.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| matches!(ext, "py" | "pyi" | "pyw" | "pyc"))
        {
            found.push(path);
        }
    }
    Ok(())
}

fn render_audit_markdown(summary: &Value) -> String {
    let mut md = String::new();
    md.push_str("# Veil Lv 8 Defense-in-Depth Fabric Independent Offline Audit Summary\n\n");
    md.push_str(&format!(
        "- **Overall Verdict**: `{}`\n",
        if summary["all_passed"].as_bool() == Some(true) {
            "PASS"
        } else {
            "FAIL"
        }
    ));
    md.push_str(&format!(
        "- **Scenarios Passed**: `{}/{}`\n",
        summary["scenarios_passed"].as_u64().unwrap_or(0),
        summary["scenarios_total"].as_u64().unwrap_or(0)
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
        "- **Python Files Found**: `{}`\n",
        summary["python_hygiene"]["python_files_found"]
            .as_u64()
            .unwrap_or(0)
    ));
    md.push_str(&format!(
        "- **Evidence Manifest SHA-256**: `{}`\n\n",
        summary["evidence_manifest_sha256"].as_str().unwrap_or("")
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

/// Execute the full Lv 8 (`F-01`..`F-08`) independent offline audit suite and write
/// `lv8-summary.json` and `lv8-audit-report.md` into `opts.out_dir`.
pub fn execute_lv8_suite(opts: &Lv8SuiteOptions) -> Result<Value, String> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&opts.out_dir)
        .map_err(|e| format!("create fresh lv8 dir {}: {e}", opts.out_dir.display()))?;

    let (f01, f02, f01_nft_diff_zero) = audit_f01_f02(&opts.m1_dir)?;
    let (f03, f04) = audit_f03_f04(&opts.m2_dir)?;
    let (f05, f06, f07) = audit_f05_f06_f07(&opts.m3_dir)?;

    let python_hits = scan_for_python_files(&opts.check_no_python_dirs)?;
    let python_hygiene_ok = python_hits.is_empty();

    let scenarios = [f01, f02, f03, f04, f05, f06, f07];
    let total_discrepancies: usize = scenarios.iter().map(|s| s.discrepancies.len()).sum();
    let scenarios_all_passed = scenarios.iter().all(|s| s.passed);
    let host_before_after_diff_zero = f01_nft_diff_zero;

    let mut manifest = BTreeMap::new();
    let evidence_files: [(&str, PathBuf); 9] = [
        (
            "m1_fabric_hp_ubuntu",
            opts.m1_dir.join("lv8_m1_fabric_hp_ubuntu.json"),
        ),
        ("m1_fabric_mac", opts.m1_dir.join("lv8_m1_fabric_mac.json")),
        (
            "m1_cgroup_kill_hp_ubuntu",
            opts.m1_dir.join("lv8_m1_cgroup_kill_hp_ubuntu.json"),
        ),
        (
            "m2_f03_exec_guard_hp_ubuntu",
            opts.m2_dir.join("lv8_m2_f03_exec_guard_hp_ubuntu.json"),
        ),
        (
            "m2_f04_kvm_serial_hp_ubuntu",
            opts.m2_dir.join("lv8_m2_f04_kvm_serial_hp_ubuntu.log"),
        ),
        (
            "m2_f04_upstream_sink_hp_ubuntu",
            opts.m2_dir.join("lv8_m2_f04_upstream_sink_hp_ubuntu.json"),
        ),
        (
            "m3_declass_mem_hp_ubuntu",
            opts.m3_dir.join("lv8_m3_hp_ubuntu.json"),
        ),
        ("m3_declass_mem_mac", opts.m3_dir.join("lv8_m3_mac.json")),
        (
            "m3_f07_cvm_tier",
            opts.m3_dir.join("lv8_m3_f07_cvm_tier.json"),
        ),
    ];
    for (k, p) in evidence_files {
        manifest.insert(k.to_owned(), sha256_file(&p)?);
    }
    let manifest_sha256 = sha256_hex(&serde_json::to_vec(&manifest).unwrap());

    let scenarios_json: Vec<Value> = scenarios.iter().map(ScenarioAudit::to_json).collect();
    let scenarios_digest = sha256_hex(&serde_json::to_vec(&scenarios_json).unwrap());

    let (bft_anchor_val, bft_anchor_ok) = if opts.skip_bft_anchor {
        (json!({ "skipped": true }), true)
    } else {
        let specs = [
            LedgerAnchorSpec {
                scenario: "lv8-fabric-manifest",
                mode: "lv8-offline-audit",
                fault: "lv8_f01_f07_zero_drift",
                verdict: if scenarios_all_passed && total_discrepancies == 0 {
                    "pass"
                } else {
                    "fail"
                },
                bundle_sha256: &manifest_sha256,
                report_sha256: &scenarios_digest,
            },
            LedgerAnchorSpec {
                scenario: "lv8-host-and-python-hygiene",
                mode: "lv8-invariants",
                fault: "lv8_diff_zero_and_no_python",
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
            &opts.out_dir.join("lv8-bft-quorum-anchor"),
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
        && bft_anchor_ok;

    let summary = json!({
        "schema_version": 1,
        "suite": "veil-arena-lv8-fabric-audit",
        "all_passed": all_passed,
        "generated_at_ms": now_ms(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "scenarios_passed": scenarios.iter().filter(|s| s.passed).count(),
        "scenarios_total": scenarios.len(),
        "total_discrepancies": total_discrepancies,
        "host_before_after_diff_zero": host_before_after_diff_zero,
        "python_hygiene": {
            "checked_dirs": opts.check_no_python_dirs.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "python_files_found": python_hits.len(),
            "files": python_hits.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "passed": python_hygiene_ok,
        },
        "evidence_sha256_manifest": manifest,
        "evidence_manifest_sha256": manifest_sha256,
        "scenarios": scenarios_json,
        "bft_quorum_anchor": bft_anchor_val,
    });

    let mut jf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(opts.out_dir.join("lv8-summary.json"))
        .map_err(|e| format!("create lv8-summary.json: {e}"))?;
    jf.write_all(serde_json::to_string_pretty(&summary).unwrap().as_bytes())
        .and_then(|()| jf.write_all(b"\n"))
        .and_then(|()| jf.sync_all())
        .map_err(|e| format!("write lv8-summary.json: {e}"))?;

    let md = render_audit_markdown(&summary);
    let mut mf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(opts.out_dir.join("lv8-audit-report.md"))
        .map_err(|e| format!("create lv8-audit-report.md: {e}"))?;
    mf.write_all(md.as_bytes())
        .and_then(|()| mf.sync_all())
        .map_err(|e| format!("write lv8-audit-report.md: {e}"))?;

    Ok(summary)
}
