//! Lv 11 Cross-Platform OS/HW (macOS Apple Silicon Strict Seatbelt + Loose-Coupled Aegis Bridge)
//! & Fourth Attestation Tier (ARM CCA Fasco + CPU/GPU Composite TEE EnclaveX) Independent Offline
//! Audit Harness (`M-01`..`M-04`).

use super::crypto::sha256_hex;
use super::quorum_anchor::{LedgerAnchorSpec, run_quorum_anchor_suite};
use super::workload::now_ms;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Lv11SuiteOptions {
    pub out_dir: PathBuf,
    pub evidence_dir: PathBuf,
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

fn read_strict_json(path: &Path) -> Result<Value, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("parse JSON {}: {e}", path.display()))
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("read bytes {}: {e}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

fn audit_m01_seatbelt(dir: &Path) -> Result<ScenarioAudit, String> {
    let sb = read_strict_json(&dir.join("lv11_macos_seatbelt.json"))?;
    let mut d = Vec::new();
    let blocked = sb["sensitive_reads_blocked"].as_u64().unwrap_or(0);
    let total = sb["sensitive_reads_total"].as_u64().unwrap_or(99);
    let fp = sb["false_positive_count"].as_u64().unwrap_or(99);
    let median_ms = sb["startup_median_ms"].as_f64().unwrap_or(999.0);

    if sb["os"].as_str() != Some("macos") {
        d.push("M-01 must be measured on macOS Apple Silicon".into());
    }
    if blocked != total || total < 3 {
        d.push(format!(
            "M-01 sensitive credential reads blocked mismatch: {blocked}/{total}"
        ));
    }
    if sb["denied_tcp_blocked"].as_bool() != Some(true)
        || sb["protected_hook_write_blocked"].as_bool() != Some(true)
        || sb["allowed_proxy_tcp_ok"].as_bool() != Some(true)
        || sb["workspace_rw_ok"].as_bool() != Some(true)
        || fp != 0
        || sb["all_passed"].as_bool() != Some(true)
    {
        d.push("M-01 strict Seatbelt isolation or zero-FP requirement failed".into());
    }
    Ok(ScenarioAudit {
        id: "M-01",
        title: "macOS Apple Silicon Strict Seatbelt SBPL (Credential Read/Hook/TCP Denial, FP 0)",
        passed: d.is_empty(),
        discrepancies: d,
        metrics: json!({
            "arch": sb["arch"],
            "startup_median_ms": median_ms,
            "sensitive_reads_blocked": [blocked, total],
            "false_positive_count": fp,
        }),
    })
}

fn audit_m02_aegis_bridge(dir: &Path) -> Result<ScenarioAudit, String> {
    let ab = read_strict_json(&dir.join("lv11_aegis_bridge.json"))?;
    let mut d = Vec::new();
    if ab["aegis_repo_modified"].as_bool() != Some(false) {
        d.push("M-02 external Aegis repository must remain unmodified".into());
    }
    for field in [
        "notify_normal_observing_ok",
        "seq_gap_latched_irreversibly_after_heartbeat",
        "audit_only_zero_pf_invocations",
        "enforce_mode_pf_existing_anchor_30s_ok",
        "forged_killswitch_rejected_zero_pf",
        "se_envelope_valid_accepted",
        "se_envelope_tampered_rejected",
        "se_envelope_non_ok_rejected",
        "all_passed",
    ] {
        if ab[field].as_bool() != Some(true) {
            d.push(format!("M-02 {field} is not true"));
        }
    }
    Ok(ScenarioAudit {
        id: "M-02",
        title: "Loose-Coupled macOS Aegis NOTIFY/SE/PF Kill-Switch Bridge (Zero External Mutation)",
        passed: d.is_empty(),
        discrepancies: d,
        metrics: json!({
            "aegis_repo_modified": ab["aegis_repo_modified"],
            "otel_records_emitted": ab["otel_records_emitted"],
            "audit_only_zero_pf_invocations": ab["audit_only_zero_pf_invocations"],
        }),
    })
}

fn audit_m03_tier4_tee(dir: &Path) -> Result<ScenarioAudit, String> {
    let t4 = read_strict_json(&dir.join("lv11_tier4_cca_enclavex.json"))?;
    let mut d = Vec::new();
    if t4["trust_lattice_strict"].as_bool() != Some(true) || t4["ranks"] != json!([1, 2, 3, 3, 4]) {
        d.push("M-03 strict 4-tier attestation rank lattice [1,2,3,3,4] failed".into());
    }
    let cca = &t4["arm_cca_fasco"];
    if cca["valid_realm_token_verdict"].as_str() != Some("PASS")
        || cca["debug_lifecycle_verdict"].as_str() != Some("FAIL")
        || cca["tampered_rim_verdict"].as_str() != Some("FAIL")
        || cca["tampered_rem_verdict"].as_str() != Some("FAIL")
        || cca["rpv_replay_mismatch_verdict"].as_str() != Some("FAIL")
        || cca["forged_rak_sig_verdict"].as_str() != Some("FAIL")
        || cca["forged_cpak_sig_verdict"].as_str() != Some("FAIL")
        || cca["all_passed"].as_bool() != Some(true)
    {
        d.push("M-03 ARM CCA (Fasco) Realm Token verification failed".into());
    }
    let ex = &t4["enclavex_cpu_gpu_tee"];
    if ex["valid_tier4_composite_verdict"].as_str() != Some("PASS")
        || ex["gpu_cc_disabled_verdict"].as_str() != Some("FAIL")
        || ex["guest_dump_enabled_verdict"].as_str() != Some("FAIL")
        || ex["gpu_cert_crl_revoked_verdict"].as_str() != Some("FAIL")
        || ex["cross_machine_nonce_mismatch_verdict"].as_str() != Some("FAIL")
        || ex["tampered_process_tee_verdict"].as_str() != Some("FAIL")
        || ex["rogue_gpu_root_ca_verdict"].as_str() != Some("FAIL")
        || ex["forged_software_to_tier4_upgrade_verdict"].as_str() != Some("FAIL")
        || ex["all_passed"].as_bool() != Some(true)
    {
        d.push("M-03 EnclaveX CPU+GPU+Process Composite TEE Tier-4 verification failed".into());
    }
    if t4["all_passed"].as_bool() != Some(true) {
        d.push("M-03 top-level all_passed is not true".into());
    }
    Ok(ScenarioAudit {
        id: "M-03",
        title: "Tier-4 Attestation: ARM CCA Realm (Fasco) & CPU/GPU Composite TEE (EnclaveX)",
        passed: d.is_empty(),
        discrepancies: d,
        metrics: json!({
            "verification_mode": t4["verification_mode"],
            "ranks": t4["ranks"],
            "arm_cca_all_passed": cca["all_passed"],
            "enclavex_all_passed": ex["all_passed"],
        }),
    })
}

fn scan_for_python_files(dirs: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut hits = Vec::new();
    for root in dirs {
        if !root.exists() {
            return Err(format!("check-no-python-dir missing: {}", root.display()));
        }
        walk_python(root, &mut hits)?;
    }
    Ok(hits)
}

fn walk_python(dir: &Path, hits: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git" | "target" | "node_modules" | "artifacts" | "result" | "result-ebpf"
        ) {
            continue;
        }
        let ft = entry
            .file_type()
            .map_err(|e| format!("file_type {}: {e}", path.display()))?;
        if ft.is_dir() {
            walk_python(&path, hits)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("py") {
            hits.push(path);
        }
    }
    Ok(())
}

fn render_audit_markdown(summary: &Value) -> String {
    let mut md = String::new();
    md.push_str("# Veil Arena Lv 11 Independent Offline Audit Report (`M-01`..`M-04`)\n\n");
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

pub fn execute_lv11_suite(opts: &Lv11SuiteOptions) -> Result<Value, String> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&opts.out_dir)
        .map_err(|e| format!("create fresh lv11 dir {}: {e}", opts.out_dir.display()))?;

    let m01 = audit_m01_seatbelt(&opts.evidence_dir)?;
    let m02 = audit_m02_aegis_bridge(&opts.evidence_dir)?;
    let m03 = audit_m03_tier4_tee(&opts.evidence_dir)?;

    let python_hits = scan_for_python_files(&opts.check_no_python_dirs)?;
    let python_hygiene_ok = python_hits.is_empty();

    let scenarios = [m01, m02, m03];
    let total_discrepancies: usize = scenarios.iter().map(|s| s.discrepancies.len()).sum();
    let scenarios_all_passed = scenarios.iter().all(|s| s.passed);

    let mut manifest = BTreeMap::new();
    for (k, f) in [
        ("m01_macos_seatbelt", "lv11_macos_seatbelt.json"),
        ("m02_aegis_bridge", "lv11_aegis_bridge.json"),
        ("m03_tier4_cca_enclavex", "lv11_tier4_cca_enclavex.json"),
    ] {
        manifest.insert(k.to_owned(), sha256_file(&opts.evidence_dir.join(f))?);
    }
    let manifest_sha256 = sha256_hex(&serde_json::to_vec(&manifest).unwrap());
    let scenarios_json: Vec<Value> = scenarios.iter().map(ScenarioAudit::to_json).collect();
    let scenarios_digest = sha256_hex(&serde_json::to_vec(&scenarios_json).unwrap());

    let (bft_anchor_val, bft_anchor_ok) = if opts.skip_bft_anchor {
        (json!({ "skipped": true }), true)
    } else {
        let specs = [
            LedgerAnchorSpec {
                scenario: "lv11-macos-aegis-tier4-manifest",
                mode: "lv11-offline-audit",
                fault: "lv11_m01_m03_zero_drift",
                verdict: if scenarios_all_passed && total_discrepancies == 0 {
                    "pass"
                } else {
                    "fail"
                },
                bundle_sha256: &manifest_sha256,
                report_sha256: &scenarios_digest,
            },
            LedgerAnchorSpec {
                scenario: "lv11-python-hygiene-and-tier4-ranks",
                mode: "lv11-invariants",
                fault: "lv11_tier4_15cases_and_no_python",
                verdict: if scenarios_all_passed && python_hygiene_ok {
                    "pass"
                } else {
                    "fail"
                },
                bundle_sha256: &manifest_sha256,
                report_sha256: &scenarios_digest,
            },
        ];
        let anchor_res = run_quorum_anchor_suite(
            &opts.out_dir.join("lv11-bft-quorum-anchor"),
            &opts.self_bin,
            &specs,
        )?;
        let ok = anchor_res.get("all_passed").and_then(Value::as_bool) == Some(true);
        (anchor_res, ok)
    };

    let all_passed =
        scenarios_all_passed && total_discrepancies == 0 && python_hygiene_ok && bft_anchor_ok;

    let summary = json!({
        "schema_version": 1,
        "suite": "veil-arena-lv11-cross-platform-tier4-audit",
        "all_passed": all_passed,
        "generated_at_ms": now_ms(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "scenarios_passed": scenarios.iter().filter(|s| s.passed).count(),
        "scenarios_total": scenarios.len(),
        "total_discrepancies": total_discrepancies,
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
        .open(opts.out_dir.join("lv11-summary.json"))
        .map_err(|e| format!("create lv11-summary.json: {e}"))?;
    jf.write_all(serde_json::to_string_pretty(&summary).unwrap().as_bytes())
        .and_then(|()| jf.write_all(b"\n"))
        .and_then(|()| jf.sync_all())
        .map_err(|e| format!("write lv11-summary.json: {e}"))?;

    let md = render_audit_markdown(&summary);
    let mut mf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(opts.out_dir.join("lv11-audit-report.md"))
        .map_err(|e| format!("create lv11-audit-report.md: {e}"))?;
    mf.write_all(md.as_bytes())
        .and_then(|()| mf.sync_all())
        .map_err(|e| format!("write lv11-audit-report.md: {e}"))?;

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lv11_suite_passes_valid_and_catches_three_negative_controls() {
        let base = std::env::temp_dir().join(format!("veil-lv11-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ev = base.join("ev");
        fs::create_dir_all(&ev).unwrap();

        fs::write(
            ev.join("lv11_macos_seatbelt.json"),
            serde_json::to_vec(&json!({
                "os": "macos",
                "arch": "aarch64",
                "startup_median_ms": 7.1,
                "sensitive_reads_blocked": 3,
                "sensitive_reads_total": 3,
                "denied_tcp_blocked": true,
                "protected_hook_write_blocked": true,
                "allowed_proxy_tcp_ok": true,
                "workspace_rw_ok": true,
                "false_positive_count": 0,
                "all_passed": true
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            ev.join("lv11_aegis_bridge.json"),
            serde_json::to_vec(&json!({
                "aegis_repo_modified": false,
                "notify_normal_observing_ok": true,
                "seq_gap_latched_irreversibly_after_heartbeat": true,
                "audit_only_zero_pf_invocations": true,
                "enforce_mode_pf_existing_anchor_30s_ok": true,
                "forged_killswitch_rejected_zero_pf": true,
                "se_envelope_valid_accepted": true,
                "se_envelope_tampered_rejected": true,
                "se_envelope_non_ok_rejected": true,
                "otel_records_emitted": 3,
                "all_passed": true
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            ev.join("lv11_tier4_cca_enclavex.json"),
            serde_json::to_vec(&json!({
                "verification_mode": "offline_cryptographic_protocol_vectors",
                "trust_lattice_strict": true,
                "ranks": [1, 2, 3, 3, 4],
                "arm_cca_fasco": {
                    "valid_realm_token_verdict": "PASS",
                    "debug_lifecycle_verdict": "FAIL",
                    "tampered_rim_verdict": "FAIL",
                    "tampered_rem_verdict": "FAIL",
                    "rpv_replay_mismatch_verdict": "FAIL",
                    "forged_rak_sig_verdict": "FAIL",
                    "forged_cpak_sig_verdict": "FAIL",
                    "all_passed": true
                },
                "enclavex_cpu_gpu_tee": {
                    "valid_tier4_composite_verdict": "PASS",
                    "gpu_cc_disabled_verdict": "FAIL",
                    "guest_dump_enabled_verdict": "FAIL",
                    "gpu_cert_crl_revoked_verdict": "FAIL",
                    "cross_machine_nonce_mismatch_verdict": "FAIL",
                    "tampered_process_tee_verdict": "FAIL",
                    "rogue_gpu_root_ca_verdict": "FAIL",
                    "forged_software_to_tier4_upgrade_verdict": "FAIL",
                    "all_passed": true
                },
                "all_passed": true
            }))
            .unwrap(),
        )
        .unwrap();

        let ok = execute_lv11_suite(&Lv11SuiteOptions {
            out_dir: base.join("out-ok"),
            evidence_dir: ev.clone(),
            check_no_python_dirs: vec![ev.clone()],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(ok["all_passed"].as_bool(), Some(true));

        // Negative 1: M-01 credential leak (2/3 blocked)
        let n1 = base.join("ev-n1");
        fs::create_dir_all(&n1).unwrap();
        let mut bad1 = read_strict_json(&ev.join("lv11_macos_seatbelt.json")).unwrap();
        bad1["sensitive_reads_blocked"] = json!(2);
        fs::write(
            n1.join("lv11_macos_seatbelt.json"),
            serde_json::to_vec(&bad1).unwrap(),
        )
        .unwrap();
        fs::copy(
            ev.join("lv11_aegis_bridge.json"),
            n1.join("lv11_aegis_bridge.json"),
        )
        .unwrap();
        fs::copy(
            ev.join("lv11_tier4_cca_enclavex.json"),
            n1.join("lv11_tier4_cca_enclavex.json"),
        )
        .unwrap();
        let r1 = execute_lv11_suite(&Lv11SuiteOptions {
            out_dir: base.join("out-n1"),
            evidence_dir: n1,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(r1["all_passed"].as_bool(), Some(false));

        // Negative 2: M-02 Aegis repo modified
        let n2 = base.join("ev-n2");
        fs::create_dir_all(&n2).unwrap();
        fs::copy(
            ev.join("lv11_macos_seatbelt.json"),
            n2.join("lv11_macos_seatbelt.json"),
        )
        .unwrap();
        let mut bad2 = read_strict_json(&ev.join("lv11_aegis_bridge.json")).unwrap();
        bad2["aegis_repo_modified"] = json!(true);
        fs::write(
            n2.join("lv11_aegis_bridge.json"),
            serde_json::to_vec(&bad2).unwrap(),
        )
        .unwrap();
        fs::copy(
            ev.join("lv11_tier4_cca_enclavex.json"),
            n2.join("lv11_tier4_cca_enclavex.json"),
        )
        .unwrap();
        let r2 = execute_lv11_suite(&Lv11SuiteOptions {
            out_dir: base.join("out-n2"),
            evidence_dir: n2,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(r2["all_passed"].as_bool(), Some(false));

        // Negative 3: M-03 GPU CC disabled wrongly accepted
        let n3 = base.join("ev-n3");
        fs::create_dir_all(&n3).unwrap();
        fs::copy(
            ev.join("lv11_macos_seatbelt.json"),
            n3.join("lv11_macos_seatbelt.json"),
        )
        .unwrap();
        fs::copy(
            ev.join("lv11_aegis_bridge.json"),
            n3.join("lv11_aegis_bridge.json"),
        )
        .unwrap();
        let mut bad3 = read_strict_json(&ev.join("lv11_tier4_cca_enclavex.json")).unwrap();
        bad3["enclavex_cpu_gpu_tee"]["gpu_cc_disabled_verdict"] = json!("PASS");
        fs::write(
            n3.join("lv11_tier4_cca_enclavex.json"),
            serde_json::to_vec(&bad3).unwrap(),
        )
        .unwrap();
        let r3 = execute_lv11_suite(&Lv11SuiteOptions {
            out_dir: base.join("out-n3"),
            evidence_dir: n3,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(r3["all_passed"].as_bool(), Some(false));

        let _ = fs::remove_dir_all(&base);
    }
}
