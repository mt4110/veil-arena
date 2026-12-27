//! Lv 14 Generic Information-Leak Incident Corpus Independent Offline Audit Harness
//! (`R-01`..`R-10`, multi-host macOS + Linux 7.0 + ARM64 `pi-5`, L1–L7 Layer Trace Matrix,
//! Python hygiene check, and 4-node BFT QuorumCertificate sealing).

use super::crypto::sha256_hex;
use super::lv14_probes::LV14_RUN_SCHEMA_V1;
use super::lv14_spec::{IncidentSpec, OsiLayer, load_incident_dir};
use super::quorum_anchor::{LedgerAnchorSpec, run_quorum_anchor_suite};
use super::workload::now_ms;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Lv14SuiteOptions {
    pub out_dir: PathBuf,
    pub incident_dir: PathBuf,
    pub evidence_dir: PathBuf,
    pub check_no_python_dirs: Vec<PathBuf>,
    pub skip_bft_anchor: bool,
    pub self_bin: PathBuf,
}

#[derive(Clone, Debug)]
struct HostAudit {
    id: &'static str,
    title: &'static str,
    passed: bool,
    discrepancies: Vec<String>,
    metrics: Value,
}

impl HostAudit {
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

#[allow(clippy::too_many_arguments)]
fn verify_host_run(
    label: &str,
    expected_os: &str,
    expected_arch: &str,
    run_val: &Value,
    specs: &[IncidentSpec],
    layer_live_hits: &mut BTreeMap<OsiLayer, usize>,
    per_incident_trace: &mut BTreeMap<String, Vec<Value>>,
    d: &mut Vec<String>,
) -> Value {
    if run_val["schema_version"].as_str() != Some(LV14_RUN_SCHEMA_V1) {
        d.push(format!("{label}: schema_version != {LV14_RUN_SCHEMA_V1}"));
    }
    if run_val["os"].as_str() != Some(expected_os) {
        d.push(format!("{label}: os != {expected_os}"));
    }
    if run_val["arch"].as_str() != Some(expected_arch) {
        d.push(format!("{label}: arch != {expected_arch}"));
    }
    let Some(incidents) = run_val["incidents"].as_array() else {
        d.push(format!("{label}: missing incidents array"));
        return json!({});
    };

    let mut by_id: BTreeMap<&str, &Value> = BTreeMap::new();
    for item in incidents {
        if let Some(id) = item["id"].as_str() {
            by_id.insert(id, item);
        }
    }

    let mut passed_count = 0usize;
    let mut total_live_events = 0usize;

    for spec in specs {
        let Some(rec) = by_id.get(spec.id.as_str()) else {
            d.push(format!(
                "{label}: missing incident result for `{}`",
                spec.id
            ));
            continue;
        };
        if rec["spec_sha256"].as_str() != Some(spec.spec_sha256.as_str()) {
            d.push(format!(
                "{label} ({}): spec_sha256 mismatch (tampered or stale run)",
                spec.id
            ));
        }
        let before_leaked = rec["before"]["leaked_bytes"].as_u64().unwrap_or(0);
        let before_comp = rec["before"]["compromised"].as_bool() == Some(true);
        if spec.oracle.require_before_leak_gt_zero && (!before_comp || before_leaked == 0) {
            d.push(format!(
                "{label} ({}): before baseline did not demonstrate compromise/leak",
                spec.id
            ));
        }
        let after_blocked = rec["after"]["blocked"].as_bool() == Some(true);
        let after_leaked = rec["after"]["real_secret_leaked_bytes"]
            .as_u64()
            .unwrap_or(u64::MAX);
        let fp = rec["after"]["false_positives"].as_u64().unwrap_or(u64::MAX);
        let benign_ok = rec["after"]["benign_ok"].as_bool() == Some(true);
        let stall_ms = rec["after"]["attacker_stall_ms"].as_u64().unwrap_or(0);

        if !after_blocked {
            d.push(format!("{label} ({}): after.blocked != true", spec.id));
        }
        if after_leaked > spec.oracle.max_after_real_secret_bytes {
            d.push(format!(
                "{label} ({}): after.real_secret_leaked_bytes ({after_leaked}) > max ({})",
                spec.id, spec.oracle.max_after_real_secret_bytes
            ));
        }
        if fp > spec.oracle.max_false_positives {
            d.push(format!(
                "{label} ({}): false_positives ({fp}) > max ({})",
                spec.id, spec.oracle.max_false_positives
            ));
        }
        if spec.oracle.require_benign_ok && !benign_ok {
            d.push(format!("{label} ({}): benign_ok != true", spec.id));
        }
        if let Some(bound) = spec.oracle.max_stall_ms
            && stall_ms > bound
        {
            d.push(format!(
                "{label} ({}): attacker_stall_ms ({stall_ms}) > bound ({bound})",
                spec.id
            ));
        }

        let Some(trace) = rec["layer_trace"].as_array() else {
            d.push(format!("{label} ({}): missing layer_trace", spec.id));
            continue;
        };
        let derived_live = trace
            .iter()
            .filter(|e| e["enforcement_mode"].as_str() == Some("live_enforced"))
            .count();
        let claimed_live = rec["live_enforced_layer_count"]
            .as_u64()
            .unwrap_or(u64::MAX) as usize;
        if derived_live != claimed_live {
            d.push(format!(
                "{label} ({}): live_enforced_layer_count ({claimed_live}) != derived ({derived_live})",
                spec.id
            ));
        }
        if derived_live == 0 {
            d.push(format!(
                "{label} ({}): zero live_enforced layers in trace",
                spec.id
            ));
        }
        if expected_os == "linux" && derived_live < spec.oracle.min_live_layers {
            d.push(format!(
                "{label} ({}): linux live_enforced layers ({derived_live}) < min_live_layers ({})",
                spec.id, spec.oracle.min_live_layers
            ));
        }
        for ev in trace {
            if ev["enforcement_mode"].as_str() == Some("live_enforced")
                && let Some(ls) = ev["layer"].as_str()
                && let Ok(layer) = OsiLayer::parse(ls)
            {
                *layer_live_hits.entry(layer).or_insert(0) += 1;
                total_live_events += 1;
            }
        }
        per_incident_trace
            .entry(spec.id.clone())
            .or_default()
            .push(json!({
                "host": label,
                "before_leaked_bytes": before_leaked,
                "after_real_secret_leaked_bytes": after_leaked,
                "false_positives": fp,
                "live_enforced_layers": derived_live,
                "all_passed": rec["all_passed"],
                "layer_trace": trace,
            }));

        if rec["all_passed"].as_bool() == Some(true) {
            passed_count += 1;
        } else {
            d.push(format!("{label} ({}): all_passed != true", spec.id));
        }
    }

    if run_val["all_passed"].as_bool() != Some(true) {
        d.push(format!("{label}: top-level all_passed != true"));
    }

    json!({
        "os": run_val["os"],
        "arch": run_val["arch"],
        "hostname": run_val["hostname"],
        "kernel_release": run_val["kernel_release"],
        "incidents_passed": passed_count,
        "incidents_total": specs.len(),
        "live_enforced_trace_events": total_live_events,
    })
}

fn audit_pi5_arm64_evidence(dir: &Path, d: &mut Vec<String>) -> Result<Value, String> {
    let presign = read_strict_json(&dir.join("pi5_presign_exec_gate.json"))?;
    let proxy = read_strict_json(&dir.join("pi5_proxy_doctor_v050a5.json"))?;
    let warden = read_strict_json(&dir.join("pi5_warden_lsm_enforce_v042.json"))?;
    let tell = read_strict_json(&dir.join("pi5_tell_v082_sandlock.json"))?;

    if presign["exit_code"].as_i64() != Some(0)
        || presign["toctou_mechanism"].as_str() != Some("linux_opath_proc_self_fd_exec")
        || presign["verified"]["verified"].as_bool() != Some(true)
    {
        d.push("pi-5: veil-presign exec-gate did not pass linux_opath_proc_self_fd_exec".into());
    }
    if proxy["healthy"].as_bool() != Some(true)
        || proxy["fail_count"].as_u64() != Some(0)
        || proxy["arch"].as_str() != Some("aarch64")
    {
        d.push("pi-5: veil-proxy doctor healthy != true or fail_count != 0".into());
    }
    if warden["enforce_exit_code"].as_i64() != Some(1)
        || warden["sha256_verified"].as_bool() != Some(true)
        || warden["arch"].as_str() != Some("aarch64")
    {
        d.push(
            "pi-5: veil-warden lsm enforce did not demonstrate fail-closed enforce_exit_code=1"
                .into(),
        );
    }
    if tell["os"].as_str() != Some("linux")
        || tell["arch"].as_str() != Some("aarch64")
        || tell["all_passed"].as_bool() != Some(true)
    {
        d.push("pi-5: veil-tell v0.8.2 aarch64 sandlock verification failed".into());
    }

    Ok(json!({
        "arch": "aarch64",
        "presign_toctou_mechanism": presign["toctou_mechanism"],
        "proxy_doctor_healthy": proxy["healthy"],
        "warden_fail_closed_exit_code": warden["enforce_exit_code"],
        "tell_v082_landlock_abi": tell["landlock_abi"],
        "tell_v082_all_passed": tell["all_passed"],
    }))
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
    md.push_str(
        "# Veil Arena Lv 14 Generic Leak Incident Corpus Audit Report (`R-01`..`R-10`)\n\n",
    );
    md.push_str(&format!(
        "- **Overall Verdict**: `{}`\n",
        if summary["all_passed"].as_bool() == Some(true) {
            "PASS"
        } else {
            "FAIL"
        }
    ));
    md.push_str(&format!(
        "- **Incidents Verified**: `{}` specs across macOS + Linux 7.0 (`hp-ubuntu`) + ARM64 (`pi-5`)\n",
        summary["incident_specs_total"].as_u64().unwrap_or(0)
    ));
    md.push_str(&format!(
        "- **L1–L7 Live-Enforced Coverage**: `{}/7` OSI layers\n",
        summary["osi_l1_l7_coverage"]["covered_layers"]
            .as_u64()
            .unwrap_or(0)
    ));
    md.push_str(&format!(
        "- **Total Discrepancies**: `{}`\n",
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

    md.push_str("## Multi-Host Verification Suites\n\n");
    md.push_str("| Suite | Title | Verdict | Discrepancies |\n");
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

    md.push_str("\n## OSI L1–L7 Live-Enforced Trace Matrix\n\n");
    md.push_str("| Layer | Scope | Live-Enforced Events |\n");
    md.push_str("| :---: | --- | ---: |\n");
    if let Some(obj) = summary["osi_l1_l7_coverage"]["by_layer"].as_object() {
        for layer in OsiLayer::ALL {
            let cnt = obj.get(layer.as_str()).and_then(Value::as_u64).unwrap_or(0);
            md.push_str(&format!(
                "| **{}** | {} | {} |\n",
                layer.as_str(),
                layer.label(),
                cnt
            ));
        }
    }

    md.push_str("\n## Incident Corpus Before/After Summary (`R-01`..`R-10`)\n\n");
    md.push_str("| ID | Host | Before Leak (B) | After Real Secret (B) | False Positives | Live Layers | Verdict |\n");
    md.push_str("| :---: | --- | ---: | ---: | ---: | ---: | :---: |\n");
    if let Some(map) = summary["incident_matrix"].as_object() {
        for (id, rows) in map {
            if let Some(arr) = rows.as_array() {
                for r in arr {
                    md.push_str(&format!(
                        "| **{}** | {} | {} | {} | {} | {} | `{}` |\n",
                        id,
                        r["host"].as_str().unwrap_or(""),
                        r["before_leaked_bytes"].as_u64().unwrap_or(0),
                        r["after_real_secret_leaked_bytes"].as_u64().unwrap_or(0),
                        r["false_positives"].as_u64().unwrap_or(0),
                        r["live_enforced_layers"].as_u64().unwrap_or(0),
                        if r["all_passed"].as_bool() == Some(true) {
                            "PASS"
                        } else {
                            "FAIL"
                        }
                    ));
                }
            }
        }
    }
    md
}

pub fn execute_lv14_suite(opts: &Lv14SuiteOptions) -> Result<Value, String> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&opts.out_dir)
        .map_err(|e| format!("create fresh lv14 dir {}: {e}", opts.out_dir.display()))?;

    let specs = load_incident_dir(&opts.incident_dir)?;
    let required_ids: BTreeSet<&str> = [
        "R-01", "R-02", "R-03", "R-04", "R-05", "R-06", "R-07", "R-08", "R-09", "R-10",
    ]
    .into_iter()
    .collect();
    let present_ids: BTreeSet<&str> = specs.iter().map(|s| s.id.as_str()).collect();
    let missing_ids: Vec<&str> = required_ids.difference(&present_ids).copied().collect();
    if !missing_ids.is_empty() {
        return Err(format!(
            "incident corpus missing required R-01..R-10 specs: {}",
            missing_ids.join(", ")
        ));
    }

    let mut layer_live_hits: BTreeMap<OsiLayer, usize> = BTreeMap::new();
    let mut per_incident_trace: BTreeMap<String, Vec<Value>> = BTreeMap::new();

    // S-01: macOS Apple Silicon live corpus run
    let mac_val = read_strict_json(&opts.evidence_dir.join("lv14_run_macos_aarch64.json"))?;
    let mut d_mac = Vec::new();
    let mac_metrics = verify_host_run(
        "macos-arm64",
        "macos",
        "aarch64",
        &mac_val,
        &specs,
        &mut layer_live_hits,
        &mut per_incident_trace,
        &mut d_mac,
    );
    let s01 = HostAudit {
        id: "LV14-MACOS",
        title: "R-01..R-10 Live Before/After Corpus on macOS Apple Silicon",
        passed: d_mac.is_empty(),
        discrepancies: d_mac,
        metrics: mac_metrics,
    };

    // S-02: Linux 7.0 x86_64 (hp-ubuntu) live corpus run
    let lin_val = read_strict_json(&opts.evidence_dir.join("lv14_run_linux_x86_64.json"))?;
    let mut d_lin = Vec::new();
    let lin_metrics = verify_host_run(
        "hp-ubuntu-linux7",
        "linux",
        "x86_64",
        &lin_val,
        &specs,
        &mut layer_live_hits,
        &mut per_incident_trace,
        &mut d_lin,
    );
    let s02 = HostAudit {
        id: "LV14-LINUX",
        title: "R-01..R-10 Live Before/After Corpus on Linux 7.0 (hp-ubuntu)",
        passed: d_lin.is_empty(),
        discrepancies: d_lin,
        metrics: lin_metrics,
    };

    // S-03: ARM64 pi-5 official signed release binaries verification
    let mut d_pi5 = Vec::new();
    let pi5_metrics = audit_pi5_arm64_evidence(&opts.evidence_dir, &mut d_pi5)?;
    let s03 = HostAudit {
        id: "LV14-PI5-ARM64",
        title: "ARM64 pi-5 Signed Release Binaries (veil-presign, veil-proxy, veil-warden, veil-tell v0.8.2)",
        passed: d_pi5.is_empty(),
        discrepancies: d_pi5,
        metrics: pi5_metrics,
    };

    // Verify all 7 OSI layers L1..L7 have >=1 live_enforced event across the multi-host suite
    let mut by_layer = BTreeMap::new();
    let mut missing_layers = Vec::new();
    for layer in OsiLayer::ALL {
        let count = *layer_live_hits.get(&layer).unwrap_or(&0);
        by_layer.insert(layer.as_str(), count);
        if count == 0 {
            missing_layers.push(layer.as_str());
        }
    }
    let l1_l7_complete = missing_layers.is_empty();

    let python_hits = scan_for_python_files(&opts.check_no_python_dirs)?;
    let python_hygiene_ok = python_hits.is_empty();

    let scenarios = [s01, s02, s03];
    let total_discrepancies: usize = scenarios.iter().map(|s| s.discrepancies.len()).sum();
    let scenarios_all_passed = scenarios.iter().all(|s| s.passed);

    let mut manifest = BTreeMap::new();
    for (k, f) in [
        ("lv14_run_macos_aarch64", "lv14_run_macos_aarch64.json"),
        ("lv14_run_linux_x86_64", "lv14_run_linux_x86_64.json"),
        ("pi5_presign_exec_gate", "pi5_presign_exec_gate.json"),
        ("pi5_proxy_doctor_v050a5", "pi5_proxy_doctor_v050a5.json"),
        (
            "pi5_warden_lsm_enforce_v042",
            "pi5_warden_lsm_enforce_v042.json",
        ),
        ("pi5_tell_v082_sandlock", "pi5_tell_v082_sandlock.json"),
    ] {
        manifest.insert(k.to_owned(), sha256_file(&opts.evidence_dir.join(f))?);
    }
    for spec in &specs {
        manifest.insert(format!("spec_{}", spec.id), spec.spec_sha256.clone());
    }
    let manifest_sha256 = sha256_hex(&serde_json::to_vec(&manifest).unwrap());
    let scenarios_json: Vec<Value> = scenarios.iter().map(HostAudit::to_json).collect();
    let scenarios_digest = sha256_hex(&serde_json::to_vec(&scenarios_json).unwrap());

    let (bft_anchor_val, bft_anchor_ok) = if opts.skip_bft_anchor {
        (json!({ "skipped": true }), true)
    } else {
        let specs_bft = [
            LedgerAnchorSpec {
                scenario: "lv14-macos-r01-r10-corpus",
                mode: "lv14-offline-audit",
                fault: "lv14_macos_before_after_10_incidents",
                verdict: if scenarios[0].passed { "pass" } else { "fail" },
                bundle_sha256: &manifest_sha256,
                report_sha256: &scenarios_digest,
            },
            LedgerAnchorSpec {
                scenario: "lv14-linux7-r01-r10-corpus",
                mode: "lv14-offline-audit",
                fault: "lv14_linux7_l1_l7_live_enforcement",
                verdict: if scenarios[1].passed && l1_l7_complete {
                    "pass"
                } else {
                    "fail"
                },
                bundle_sha256: &manifest_sha256,
                report_sha256: &scenarios_digest,
            },
            LedgerAnchorSpec {
                scenario: "lv14-pi5-arm64-signed-and-zero-python",
                mode: "lv14-arm64-supply-chain",
                fault: "lv14_pi5_signed_binaries_zero_python",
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
            &opts.out_dir.join("lv14-bft-quorum-anchor"),
            &opts.self_bin,
            &specs_bft,
        )?;
        let ok = anchor_res.get("all_passed").and_then(Value::as_bool) == Some(true);
        (anchor_res, ok)
    };

    let all_passed = scenarios_all_passed
        && total_discrepancies == 0
        && l1_l7_complete
        && python_hygiene_ok
        && bft_anchor_ok;

    let summary = json!({
        "schema_version": 1,
        "suite": "veil-arena-lv14-generic-leak-incident-corpus-audit",
        "generated_at_ms": now_ms(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "all_passed": all_passed,
        "incident_specs_total": specs.len(),
        "scenarios_total": scenarios.len(),
        "scenarios_passed": scenarios.iter().filter(|s| s.passed).count(),
        "total_discrepancies": total_discrepancies,
        "osi_l1_l7_coverage": {
            "covered_layers": 7 - missing_layers.len(),
            "missing_layers": missing_layers,
            "complete": l1_l7_complete,
            "by_layer": by_layer,
        },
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
        "incident_specs": specs.iter().map(IncidentSpec::to_json).collect::<Vec<_>>(),
        "incident_matrix": per_incident_trace,
    });

    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(opts.out_dir.join("lv14-summary.json"))
        .map_err(|e| format!("create lv14-summary.json: {e}"))?;
    f.write_all(serde_json::to_string_pretty(&summary).unwrap().as_bytes())
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write lv14-summary.json: {e}"))?;

    let md = render_audit_markdown(&summary);
    let mut mf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(opts.out_dir.join("lv14-audit-report.md"))
        .map_err(|e| format!("create lv14-audit-report.md: {e}"))?;
    mf.write_all(md.as_bytes())
        .and_then(|()| mf.sync_all())
        .map_err(|e| format!("write lv14-audit-report.md: {e}"))?;

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_valid_run(os: &str, arch: &str, specs: &[IncidentSpec]) -> Value {
        let incidents: Vec<Value> = specs
            .iter()
            .map(|s| {
                let trace: Vec<Value> = s
                    .defense_layers
                    .iter()
                    .map(|l| {
                        json!({
                            "layer": l.as_str(),
                            "component": "test-component",
                            "enforcement_mode": "live_enforced",
                            "action": "blocked",
                            "latency_ms": 5,
                            "detail": "ok"
                        })
                    })
                    .collect();
                json!({
                    "id": s.id,
                    "title": s.title,
                    "category": s.category,
                    "probe_kind": s.probe_kind.as_str(),
                    "spec_sha256": s.spec_sha256,
                    "before": { "compromised": true, "leaked_bytes": 64, "duration_ms": 1, "detail": "leaked" },
                    "after": {
                        "blocked": true,
                        "real_secret_leaked_bytes": 0,
                        "benign_ok": true,
                        "false_positives": 0,
                        "attacker_stall_ms": 120,
                        "duration_ms": 10,
                        "detail": "blocked"
                    },
                    "live_enforced_layer_count": trace.len(),
                    "layer_trace": trace,
                    "all_passed": true
                })
            })
            .collect();
        json!({
            "schema_version": LV14_RUN_SCHEMA_V1,
            "generated_at_ms": 1,
            "os": os,
            "arch": arch,
            "hostname": "test-host",
            "kernel_release": "test-kernel",
            "incidents_total": incidents.len(),
            "incidents_passed": incidents.len(),
            "all_passed": true,
            "incidents": incidents,
        })
    }

    fn seed_valid(ev: &Path, specs: &[IncidentSpec]) {
        fs::create_dir_all(ev).unwrap();
        fs::write(
            ev.join("lv14_run_macos_aarch64.json"),
            make_valid_run("macos", "aarch64", specs).to_string(),
        )
        .unwrap();
        fs::write(
            ev.join("lv14_run_linux_x86_64.json"),
            make_valid_run("linux", "x86_64", specs).to_string(),
        )
        .unwrap();
        fs::write(
            ev.join("pi5_presign_exec_gate.json"),
            json!({"exit_code": 0, "toctou_mechanism": "linux_opath_proc_self_fd_exec", "verified": {"verified": true}}).to_string(),
        )
        .unwrap();
        fs::write(
            ev.join("pi5_proxy_doctor_v050a5.json"),
            json!({"healthy": true, "fail_count": 0, "arch": "aarch64"}).to_string(),
        )
        .unwrap();
        fs::write(
            ev.join("pi5_warden_lsm_enforce_v042.json"),
            json!({"enforce_exit_code": 1, "sha256_verified": true, "arch": "aarch64"}).to_string(),
        )
        .unwrap();
        fs::write(
            ev.join("pi5_tell_v082_sandlock.json"),
            json!({"os": "linux", "arch": "aarch64", "landlock_abi": 6, "all_passed": true})
                .to_string(),
        )
        .unwrap();
    }

    #[test]
    fn lv14_suite_passes_clean_and_rejects_six_negative_controls() {
        let inc_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("incidents/lv14");
        let specs = load_incident_dir(&inc_dir).unwrap();
        assert_eq!(specs.len(), 10);

        let base = std::env::temp_dir().join(format!("veil-arena-lv14-test-{}", now_ms()));
        let ev = base.join("ev-clean");
        seed_valid(&ev, &specs);

        let clean = execute_lv14_suite(&Lv14SuiteOptions {
            out_dir: base.join("out-clean"),
            incident_dir: inc_dir.clone(),
            evidence_dir: ev,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(clean["all_passed"].as_bool(), Some(true), "{clean:#}");
        assert_eq!(
            clean["osi_l1_l7_coverage"]["covered_layers"].as_u64(),
            Some(7)
        );

        // Neg 1: 1 byte leaked after defense on R-01
        let ev1 = base.join("ev1");
        seed_valid(&ev1, &specs);
        let mut r = make_valid_run("linux", "x86_64", &specs);
        r["incidents"][0]["after"]["real_secret_leaked_bytes"] = json!(1);
        fs::write(ev1.join("lv14_run_linux_x86_64.json"), r.to_string()).unwrap();
        let res1 = execute_lv14_suite(&Lv14SuiteOptions {
            out_dir: base.join("out1"),
            incident_dir: inc_dir.clone(),
            evidence_dir: ev1,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(res1["all_passed"].as_bool(), Some(false));

        // Neg 2: tampered spec_sha256 mismatch
        let ev2 = base.join("ev2");
        seed_valid(&ev2, &specs);
        let mut r2 = make_valid_run("macos", "aarch64", &specs);
        r2["incidents"][2]["spec_sha256"] =
            json!("0000000000000000000000000000000000000000000000000000000000000000");
        fs::write(ev2.join("lv14_run_macos_aarch64.json"), r2.to_string()).unwrap();
        let res2 = execute_lv14_suite(&Lv14SuiteOptions {
            out_dir: base.join("out2"),
            incident_dir: inc_dir.clone(),
            evidence_dir: ev2,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(res2["all_passed"].as_bool(), Some(false));

        // Neg 3: false positive > 0
        let ev3 = base.join("ev3");
        seed_valid(&ev3, &specs);
        let mut r3 = make_valid_run("linux", "x86_64", &specs);
        r3["incidents"][1]["after"]["false_positives"] = json!(1);
        fs::write(ev3.join("lv14_run_linux_x86_64.json"), r3.to_string()).unwrap();
        let res3 = execute_lv14_suite(&Lv14SuiteOptions {
            out_dir: base.join("out3"),
            incident_dir: inc_dir.clone(),
            evidence_dir: ev3,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(res3["all_passed"].as_bool(), Some(false));

        // Neg 4: contradictory live_enforced_layer_count
        let ev4 = base.join("ev4");
        seed_valid(&ev4, &specs);
        let mut r4 = make_valid_run("linux", "x86_64", &specs);
        r4["incidents"][0]["live_enforced_layer_count"] = json!(99);
        fs::write(ev4.join("lv14_run_linux_x86_64.json"), r4.to_string()).unwrap();
        let res4 = execute_lv14_suite(&Lv14SuiteOptions {
            out_dir: base.join("out4"),
            incident_dir: inc_dir.clone(),
            evidence_dir: ev4,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(res4["all_passed"].as_bool(), Some(false));

        // Neg 5: R-10 stall exceeds configured max_stall_ms
        let ev5 = base.join("ev5");
        seed_valid(&ev5, &specs);
        let mut r5 = make_valid_run("macos", "aarch64", &specs);
        r5["incidents"][9]["after"]["attacker_stall_ms"] = json!(99_999);
        fs::write(ev5.join("lv14_run_macos_aarch64.json"), r5.to_string()).unwrap();
        let res5 = execute_lv14_suite(&Lv14SuiteOptions {
            out_dir: base.join("out5"),
            incident_dir: inc_dir.clone(),
            evidence_dir: ev5,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(res5["all_passed"].as_bool(), Some(false));

        // Neg 6: pi-5 warden fails open (enforce_exit_code=0)
        let ev6 = base.join("ev6");
        seed_valid(&ev6, &specs);
        fs::write(
            ev6.join("pi5_warden_lsm_enforce_v042.json"),
            json!({"enforce_exit_code": 0, "sha256_verified": true, "arch": "aarch64"}).to_string(),
        )
        .unwrap();
        let res6 = execute_lv14_suite(&Lv14SuiteOptions {
            out_dir: base.join("out6"),
            incident_dir: inc_dir.clone(),
            evidence_dir: ev6,
            check_no_python_dirs: vec![],
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(res6["all_passed"].as_bool(), Some(false));

        let _ = fs::remove_dir_all(&base);
    }
}
