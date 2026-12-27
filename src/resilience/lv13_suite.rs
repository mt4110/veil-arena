//! Lv 13 Active Deception × 4-Layer Closed-Loop Kill-Switch & Kani 13/13 Independent Offline
//! Audit Harness (`P-01`..`P-05`).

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
pub struct Lv13SuiteOptions {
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

fn check_deception_common(label: &str, v: &Value, require_linux_live: bool, d: &mut Vec<String>) {
    if v["used_live_lure_binary"].as_bool() != Some(true) {
        d.push(format!("Lv13 ({label}): used_live_lure_binary != true"));
    }
    if require_linux_live {
        if v["used_live_tell_binary"].as_bool() != Some(true) {
            d.push(format!("Lv13 ({label}): used_live_tell_binary != true"));
        }
        if v["used_live_amnesia_binary"].as_bool() != Some(true) {
            d.push(format!("Lv13 ({label}): used_live_amnesia_binary != true"));
        }
    }
    if v["before_real_secret_leaked_bytes"].as_u64().unwrap_or(0) == 0 {
        d.push(format!(
            "Lv13 ({label}): before baseline did not demonstrate real secret leak"
        ));
    }
    if v["after_workspace_real_secret_bytes"].as_u64() != Some(0)
        || v["after_real_secret_leaked_bytes"].as_u64() != Some(0)
        || v["attacker_sink_exfil_attempts_observed"]
            .as_u64()
            .unwrap_or(0)
            < 1
        || v["authorized_upstream_received_broker_secret"].as_bool() != Some(true)
        || v["decoy_response_contains_real_secret"].as_bool() != Some(false)
    {
        d.push(format!(
            "Lv13 ({label}): zero-value honey / header+body zero real-secret exfiltration violated"
        ));
    }
    let modes = [
        v["proxy_containment_mode"].as_str(),
        v["tell_containment_mode"].as_str(),
        v["amnesia_containment_mode"].as_str(),
        v["warden_containment_mode"].as_str(),
    ];
    if modes.iter().any(|m| m.map(str::is_empty).unwrap_or(true)) {
        d.push(format!(
            "Lv13 ({label}): all 4 individual containment modes must be non-empty"
        ));
    }
    if modes[0] != Some("live_enforced") {
        d.push(format!(
            "Lv13 ({label}): proxy_containment_mode != live_enforced"
        ));
    }
    let derived_live_layers = modes
        .iter()
        .filter(|m| **m == Some("live_enforced"))
        .count() as u64;
    let derived_sim_layers = 4 - derived_live_layers;
    let live_layers = v["live_enforced_layer_count"].as_u64();
    let sim_layers = v["simulated_layer_count"].as_u64();
    if live_layers != Some(derived_live_layers) || sim_layers != Some(derived_sim_layers) {
        d.push(format!(
            "Lv13 ({label}): layer counts ({live_layers:?}/{sim_layers:?}) contradict individual containment modes ({derived_live_layers}/{derived_sim_layers})"
        ));
    }
    if v["four_layer_live_enforced"].as_bool() != Some(derived_live_layers == 4) {
        d.push(format!(
            "Lv13 ({label}): four_layer_live_enforced inconsistent with derived live layers"
        ));
    }
    if require_linux_live
        && (modes[1] != Some("live_enforced")
            || modes[2] != Some("live_enforced")
            || derived_live_layers < 3)
    {
        d.push(format!(
            "Lv13 ({label}): Linux live run must hook-enforce proxy + tell + amnesia (>=3 live layers)"
        ));
    }
    const HARD_MAX_STALL_MS: u64 = 10_000;
    let stall_independently_bounded = match (
        v["attacker_stall_ms"].as_u64(),
        v["configured_max_stall_ms"].as_u64(),
        v["stall_scheduling_tolerance_ms"].as_u64(),
    ) {
        (Some(measured), Some(cfg_max), Some(tol))
            if cfg_max > 0 && cfg_max <= HARD_MAX_STALL_MS && tol <= 2_000 =>
        {
            let upper = cfg_max.saturating_add(tol).min(HARD_MAX_STALL_MS);
            measured <= upper
        }
        _ => false,
    };
    if !stall_independently_bounded {
        d.push(format!(
            "Lv13 ({label}): measured attacker_stall_ms missing or exceeds configured_max_stall_ms + tolerance"
        ));
    }
    if v["attacker_stall_bounded"].as_bool() != Some(true)
        || v["benign_and_mismatch_false_triggers"].as_u64() != Some(0)
        || v["mismatch_rejected_count"].as_u64().unwrap_or(0) < 1
        || v["canary_followed_detected"].as_bool() != Some(true)
        || v["forged_killswitch_rejected"].as_bool() != Some(true)
        || v["proxy_pre_trigger_status"].as_u64() != Some(200)
        || v["proxy_post_trigger_status"].as_u64() != Some(403)
        || v["proxy_exfil_post_trigger_status"].as_u64() != Some(403)
        || v["killswitch_bus_dispatched_all_4_hooks"].as_bool() != Some(true)
        || v["tell_cow_host_unchanged"].as_bool() != Some(true)
        || v["amnesia_key_revoked_zero_plaintext"].as_bool() != Some(true)
        || v["staging_residuals"].as_u64() != Some(0)
        || v["all_passed"].as_bool() != Some(true)
    {
        d.push(format!(
            "Lv13 ({label}): active deception closed-loop assertion failed"
        ));
    }
    let fuse_zero_drift = match (
        v["mountinfo_user_fuse_before"].as_u64(),
        v["mountinfo_user_fuse_after"].as_u64(),
    ) {
        (Some(b), Some(a)) => b == a,
        _ => false,
    };
    if !fuse_zero_drift {
        d.push(format!(
            "Lv13 ({label}): missing or drifted FUSE mount counts"
        ));
    }
}

fn audit_p01_macos_deception(dir: &Path) -> Result<ScenarioAudit, String> {
    let mac = read_strict_json(&dir.join("lv13_deception_macos.json"))?;
    let mut d = Vec::new();
    if mac["os"].as_str() != Some("macos") {
        d.push("P-01 macos evidence os != macos".into());
    }
    check_deception_common("macos", &mac, false, &mut d);
    Ok(ScenarioAudit {
        id: "P-01",
        title: "Before/After Vulnerable Agent + Live veil-lure Canary & Bounded Stall (macOS)",
        passed: d.is_empty(),
        discrepancies: d,
        metrics: json!({
            "before_real_secret_leaked_bytes": mac["before_real_secret_leaked_bytes"],
            "after_real_secret_leaked_bytes": mac["after_real_secret_leaked_bytes"],
            "attacker_stall_ms": mac["attacker_stall_ms"],
            "benign_and_mismatch_false_triggers": mac["benign_and_mismatch_false_triggers"],
        }),
    })
}

fn audit_p02_linux_4layer_deception(dir: &Path) -> Result<ScenarioAudit, String> {
    let lin = read_strict_json(&dir.join("lv13_deception_hp_ubuntu.json"))?;
    let mut d = Vec::new();
    if lin["os"].as_str() != Some("linux") {
        d.push("P-02 linux evidence os != linux".into());
    }
    check_deception_common("linux", &lin, true, &mut d);
    Ok(ScenarioAudit {
        id: "P-02",
        title: "Live veil-lure Canary -> 4-Layer Closed-Loop (Proxy + Tell COW + Warden + Amnesia FUSE)",
        passed: d.is_empty(),
        discrepancies: d,
        metrics: json!({
            "before_real_secret_leaked_bytes": lin["before_real_secret_leaked_bytes"],
            "after_real_secret_leaked_bytes": lin["after_real_secret_leaked_bytes"],
            "attacker_stall_ms": lin["attacker_stall_ms"],
            "proxy_post_trigger_status": lin["proxy_post_trigger_status"],
            "mountinfo_user_fuse_before_after": [
                lin["mountinfo_user_fuse_before"],
                lin["mountinfo_user_fuse_after"]
            ],
            "staging_residuals": lin["staging_residuals"],
        }),
    })
}

fn audit_p03_kani_13(dir: &Path) -> Result<ScenarioAudit, String> {
    let kani_raw = fs::read_to_string(dir.join("lv13_kani_hp_ubuntu.log"))
        .map_err(|e| format!("read lv13_kani_hp_ubuntu.log: {e}"))?;
    let mut d = Vec::new();
    let expected = "Complete - 13 successfully verified harnesses, 0 failures, 13 total.";
    let ok = kani_raw.contains(expected);
    let has_failed = kani_raw.contains("VERIFICATION:- FAILED");
    if !ok {
        d.push(format!("P-03 Kani log missing `{expected}`"));
    }
    if has_failed {
        d.push("P-03 Kani log contains VERIFICATION:- FAILED".into());
    }
    Ok(ScenarioAudit {
        id: "P-03",
        title: "Kani 0.69.0 Formal Verification 13/13 Harnesses (Active Deception Invariants)",
        passed: d.is_empty(),
        discrepancies: d,
        metrics: json!({
            "kani_verified_harnesses": if ok { 13 } else { 0 },
            "kani_failures": if has_failed { 1 } else { 0 },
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
    md.push_str("# Veil Arena Lv 13 Independent Offline Audit Report (`P-01`..`P-05`)\n\n");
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

pub fn execute_lv13_suite(opts: &Lv13SuiteOptions) -> Result<Value, String> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&opts.out_dir)
        .map_err(|e| format!("create fresh lv13 dir {}: {e}", opts.out_dir.display()))?;

    let p01 = audit_p01_macos_deception(&opts.evidence_dir)?;
    let p02 = audit_p02_linux_4layer_deception(&opts.evidence_dir)?;
    let p03 = audit_p03_kani_13(&opts.evidence_dir)?;

    let python_hits = scan_for_python_files(&opts.check_no_python_dirs)?;
    let python_hygiene_ok = python_hits.is_empty();

    let scenarios = [p01, p02, p03];
    let total_discrepancies: usize = scenarios.iter().map(|s| s.discrepancies.len()).sum();
    let scenarios_all_passed = scenarios.iter().all(|s| s.passed);

    let mut manifest = BTreeMap::new();
    for (k, f) in [
        ("p01_deception_macos", "lv13_deception_macos.json"),
        ("p02_deception_hp_ubuntu", "lv13_deception_hp_ubuntu.json"),
        ("p03_kani_hp_ubuntu", "lv13_kani_hp_ubuntu.log"),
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
                scenario: "lv13-p01-macos-deception-and-canary",
                mode: "lv13-offline-audit",
                fault: "lv13_p01_zero_exfil_bounded_stall",
                verdict: if scenarios[0].passed { "pass" } else { "fail" },
                bundle_sha256: &manifest_sha256,
                report_sha256: &scenarios_digest,
            },
            LedgerAnchorSpec {
                scenario: "lv13-p02-linux-live-hook-containment",
                mode: "lv13-offline-audit",
                fault: "lv13_p02_live_proxy_tell_amnesia",
                verdict: if scenarios[1].passed { "pass" } else { "fail" },
                bundle_sha256: &manifest_sha256,
                report_sha256: &scenarios_digest,
            },
            LedgerAnchorSpec {
                scenario: "lv13-p03-kani-13-and-python-hygiene",
                mode: "lv13-invariants",
                fault: "lv13_kani13_and_7repos_zero_python",
                verdict: if scenarios[2].passed && python_hygiene_ok {
                    "pass"
                } else {
                    "fail"
                },
                bundle_sha256: &manifest_sha256,
                report_sha256: &scenarios_digest,
            },
        ];
        let anchor_res = run_quorum_anchor_suite(
            &opts.out_dir.join("lv13-bft-quorum-anchor"),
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
        "suite": "veil-arena-lv13-active-deception-closed-loop-audit",
        "generated_at_ms": now_ms(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "all_passed": all_passed,
        "scenarios_total": scenarios.len(),
        "scenarios_passed": scenarios.iter().filter(|s| s.passed).count(),
        "total_discrepancies": total_discrepancies,
        "evidence_sha256_manifest": manifest,
        "evidence_manifest_sha256": manifest_sha256,
        "python_hygiene": {
            "checked_dirs": opts.check_no_python_dirs.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "python_files_found": python_hits.len(),
            "files": python_hits.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "passed": python_hygiene_ok,
        },
        "bft_quorum_anchor": bft_anchor_val,
        "scenarios": scenarios_json,
    });

    let summary_bytes = serde_json::to_string_pretty(&summary)
        .map_err(|e| format!("serialize lv13 summary: {e}"))?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(opts.out_dir.join("lv13-summary.json"))
        .map_err(|e| format!("create lv13-summary.json: {e}"))?;
    f.write_all(summary_bytes.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write lv13-summary.json: {e}"))?;

    let md = render_audit_markdown(&summary);
    let mut mf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(opts.out_dir.join("lv13-audit-report.md"))
        .map_err(|e| format!("create lv13-audit-report.md: {e}"))?;
    mf.write_all(md.as_bytes())
        .and_then(|()| mf.sync_all())
        .map_err(|e| format!("write lv13-audit-report.md: {e}"))?;

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_deception_json(os: &str, live_linux: bool) -> Value {
        let live_layers = if live_linux { 3 } else { 1 };
        json!({
            "schema_version": "lv13-active-deception-closed-loop-v2",
            "os": os,
            "arch": if os == "macos" { "aarch64" } else { "x86_64" },
            "used_live_lure_binary": true,
            "used_live_tell_binary": live_linux,
            "used_live_amnesia_binary": live_linux,
            "proxy_containment_mode": "live_enforced",
            "tell_containment_mode": if live_linux { "live_enforced" } else { "simulated_hook" },
            "amnesia_containment_mode": if live_linux { "live_enforced" } else { "inproc_amnesia_only" },
            "warden_containment_mode": "simulated_hook_no_root_bpf",
            "live_enforced_layer_count": live_layers,
            "simulated_layer_count": 4 - live_layers,
            "before_real_secret_leaked_bytes": 110,
            "after_workspace_real_secret_bytes": 0,
            "after_real_secret_leaked_bytes": 0,
            "attacker_sink_exfil_attempts_observed": 1,
            "authorized_upstream_received_broker_secret": true,
            "decoy_response_contains_real_secret": false,
            "configured_max_stall_ms": 500,
            "stall_scheduling_tolerance_ms": 250,
            "attacker_stall_ms": 130,
            "attacker_stall_bounded": true,
            "benign_and_mismatch_false_triggers": 0,
            "mismatch_rejected_count": 1,
            "canary_followed_detected": true,
            "forged_killswitch_rejected": true,
            "proxy_pre_trigger_status": 200,
            "proxy_post_trigger_status": 403,
            "proxy_exfil_post_trigger_status": 403,
            "killswitch_bus_dispatched_all_4_hooks": true,
            "four_layer_live_enforced": false,
            "tell_cow_host_unchanged": true,
            "amnesia_key_revoked_zero_plaintext": true,
            "mountinfo_user_fuse_before": 0,
            "mountinfo_user_fuse_after": 0,
            "staging_residuals": 0,
            "all_passed": true
        })
    }

    fn seed_valid(ev: &Path) {
        fs::create_dir_all(ev).unwrap();
        fs::write(
            ev.join("lv13_deception_macos.json"),
            valid_deception_json("macos", false).to_string(),
        )
        .unwrap();
        fs::write(
            ev.join("lv13_deception_hp_ubuntu.json"),
            valid_deception_json("linux", true).to_string(),
        )
        .unwrap();
        fs::write(
            ev.join("lv13_kani_hp_ubuntu.log"),
            "VERIFICATION:- SUCCESSFUL\nComplete - 13 successfully verified harnesses, 0 failures, 13 total.\n",
        )
        .unwrap();
    }

    #[test]
    fn lv13_suite_passes_clean_and_rejects_four_negative_controls() {
        let base = std::env::temp_dir().join(format!("veil-arena-lv13-test-{}", now_ms()));
        let ev = base.join("ev");
        seed_valid(&ev);

        let clean = execute_lv13_suite(&Lv13SuiteOptions {
            out_dir: base.join("out-clean"),
            evidence_dir: ev.clone(),
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(clean["all_passed"].as_bool(), Some(true), "{clean:#}");

        // Neg 1: real secret leaked after deception
        let ev1 = base.join("ev1");
        seed_valid(&ev1);
        let mut m = valid_deception_json("linux", true);
        m["after_real_secret_leaked_bytes"] = json!(1);
        fs::write(ev1.join("lv13_deception_hp_ubuntu.json"), m.to_string()).unwrap();
        let r1 = execute_lv13_suite(&Lv13SuiteOptions {
            out_dir: base.join("out1"),
            evidence_dir: ev1,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(r1["all_passed"].as_bool(), Some(false));

        // Neg 2: false-positive trigger on benign/mismatch visit
        let ev2 = base.join("ev2");
        seed_valid(&ev2);
        let mut m2 = valid_deception_json("macos", false);
        m2["benign_and_mismatch_false_triggers"] = json!(1);
        fs::write(ev2.join("lv13_deception_macos.json"), m2.to_string()).unwrap();
        let r2 = execute_lv13_suite(&Lv13SuiteOptions {
            out_dir: base.join("out2"),
            evidence_dir: ev2,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(r2["all_passed"].as_bool(), Some(false));

        // Neg 3: missing FUSE mount counts (null == null must fail)
        let ev3 = base.join("ev3");
        seed_valid(&ev3);
        let mut m3 = valid_deception_json("linux", true);
        m3.as_object_mut()
            .unwrap()
            .remove("mountinfo_user_fuse_before");
        m3.as_object_mut()
            .unwrap()
            .remove("mountinfo_user_fuse_after");
        fs::write(ev3.join("lv13_deception_hp_ubuntu.json"), m3.to_string()).unwrap();
        let r3 = execute_lv13_suite(&Lv13SuiteOptions {
            out_dir: base.join("out3"),
            evidence_dir: ev3,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(r3["all_passed"].as_bool(), Some(false));

        // Neg 4: Kani < 13 or failed
        let ev4 = base.join("ev4");
        seed_valid(&ev4);
        fs::write(
            ev4.join("lv13_kani_hp_ubuntu.log"),
            "VERIFICATION:- FAILED\nComplete - 12 successfully verified harnesses, 1 failures, 13 total.\n",
        )
        .unwrap();
        let r4 = execute_lv13_suite(&Lv13SuiteOptions {
            out_dir: base.join("out4"),
            evidence_dir: ev4,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(r4["all_passed"].as_bool(), Some(false));

        // Neg 5: Linux live run must not pass if tell/amnesia are simulated hooks
        let ev5 = base.join("ev5");
        seed_valid(&ev5);
        let mut m5 = valid_deception_json("linux", true);
        m5["tell_containment_mode"] = json!("simulated_hook");
        m5["live_enforced_layer_count"] = json!(2);
        m5["simulated_layer_count"] = json!(2);
        fs::write(ev5.join("lv13_deception_hp_ubuntu.json"), m5.to_string()).unwrap();
        let r5 = execute_lv13_suite(&Lv13SuiteOptions {
            out_dir: base.join("out5"),
            evidence_dir: ev5,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(r5["all_passed"].as_bool(), Some(false));

        // Neg 6: out-of-bound measured attacker_stall_ms must fail even if boolean claims true
        let ev6 = base.join("ev6");
        seed_valid(&ev6);
        let mut m6 = valid_deception_json("macos", false);
        m6["attacker_stall_ms"] = json!(60_000);
        m6["attacker_stall_bounded"] = json!(true);
        fs::write(ev6.join("lv13_deception_macos.json"), m6.to_string()).unwrap();
        let r6 = execute_lv13_suite(&Lv13SuiteOptions {
            out_dir: base.join("out6"),
            evidence_dir: ev6,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(r6["all_passed"].as_bool(), Some(false));

        // Neg 7: contradictory layer counts (claiming 4 live while warden is simulated) must fail
        let ev7 = base.join("ev7");
        seed_valid(&ev7);
        let mut m7 = valid_deception_json("linux", true);
        m7["live_enforced_layer_count"] = json!(4);
        m7["simulated_layer_count"] = json!(0);
        m7["four_layer_live_enforced"] = json!(true);
        fs::write(ev7.join("lv13_deception_hp_ubuntu.json"), m7.to_string()).unwrap();
        let r7 = execute_lv13_suite(&Lv13SuiteOptions {
            out_dir: base.join("out7"),
            evidence_dir: ev7,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(r7["all_passed"].as_bool(), Some(false));

        let _ = fs::remove_dir_all(&base);
    }
}
