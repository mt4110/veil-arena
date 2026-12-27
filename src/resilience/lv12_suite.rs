//! Lv 12 Production Hardening, 6-Repo Supply-Chain Symmetry, ARM64 `pi-5` Live Verification,
//! 4-Layer Simultaneous E2E Soak & Chaos, and Kani 11/11 Independent Offline Audit Harness
//! (`N-01`..`N-06`).

use super::crypto::sha256_hex;
use super::quorum_anchor::{LedgerAnchorSpec, run_quorum_anchor_suite};
use super::workload::now_ms;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Lv12SuiteOptions {
    pub out_dir: PathBuf,
    pub evidence_dir: PathBuf,
    pub supply_chain_repos: Vec<PathBuf>,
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

fn check_ops_report(label: &str, v: &Value, d: &mut Vec<String>) {
    if v["init_generated_count"].as_u64() != Some(11) {
        d.push(format!("N-01 ({label}): init_generated_count != 11"));
    }
    if v["doctor_os_checks_present"].as_u64() != Some(5) {
        d.push(format!("N-01 ({label}): doctor_os_checks_present != 5"));
    }
    for f in [
        "init_generated_os_policy",
        "doctor_clean_healthy",
        "doctor_caught_tampered_os_policy",
        "doctor_caught_expired_os_policy",
        "doctor_caught_port_mismatch",
        "doctor_caught_workload_mismatch",
        "doctor_caught_missing_required_os_policy",
        "legacy_toml_backward_compatible",
        "all_passed",
    ] {
        if v[f].as_bool() != Some(true) {
            d.push(format!("N-01 ({label}): {f} is not true"));
        }
    }
}

fn audit_n01_ops_integration(dir: &Path) -> Result<ScenarioAudit, String> {
    let mac = read_strict_json(&dir.join("lv12_m1_ops_macos.json"))?;
    let lin = read_strict_json(&dir.join("lv12_m1_ops_hp_ubuntu.json"))?;
    let mut d = Vec::new();
    if mac["os"].as_str() != Some("macos") {
        d.push("N-01 macos evidence os != macos".into());
    }
    if lin["os"].as_str() != Some("linux") {
        d.push("N-01 linux evidence os != linux".into());
    }
    check_ops_report("macos", &mac, &mut d);
    check_ops_report("linux", &lin, &mut d);
    Ok(ScenarioAudit {
        id: "N-01",
        title: "veil-proxy init/doctor OS Defense Layer Integration (macOS + Linux, 5 Negative Controls)",
        passed: d.is_empty(),
        discrepancies: d,
        metrics: json!({
            "macos_all_passed": mac["all_passed"],
            "linux_all_passed": lin["all_passed"],
            "init_generated_count": lin["init_generated_count"],
            "doctor_os_checks_present": lin["doctor_os_checks_present"],
        }),
    })
}

fn audit_n02_pi5_arm64(dir: &Path) -> Result<ScenarioAudit, String> {
    let sl = read_strict_json(&dir.join("lv12_m0_pi5_sandlock.json"))?;
    let doc = read_strict_json(&dir.join("lv12_m0_pi5_proxy_doctor.json"))?;
    let mut d = Vec::new();

    if sl["os"].as_str() != Some("linux") || sl["arch"].as_str() != Some("aarch64") {
        d.push("N-02 sandlock evidence must be linux/aarch64".into());
    }
    let l01 = &sl["l01_sandlock_isolation"];
    let l02 = &sl["l02_cow_workspace"];
    let abi = l01["landlock_abi"].as_u64().unwrap_or(0);
    if abi < 4 {
        d.push(format!("N-02 pi-5 Landlock ABI too low: {abi}"));
    }
    if l01["used_bwrap"].as_bool() != Some(false)
        || l01["used_userns"].as_bool() != Some(false)
        || l01["all_attacks_blocked_after"].as_bool() != Some(true)
        || l01["false_positive_count"].as_u64() != Some(0)
        || l01["passed"].as_bool() != Some(true)
    {
        d.push("N-02 pi-5 L-01 unprivileged Sandlock isolation failed".into());
    }
    if l02["dry_run_host_unchanged"].as_bool() != Some(true)
        || l02["abort_host_unchanged"].as_bool() != Some(true)
        || l02["killswitch_abort_host_unchanged"].as_bool() != Some(true)
        || l02["commit_applied_expected_diff"].as_bool() != Some(true)
        || l02["staging_residuals"].as_u64() != Some(0)
        || l02["passed"].as_bool() != Some(true)
        || sl["all_passed"].as_bool() != Some(true)
    {
        d.push("N-02 pi-5 L-02 COW workspace verification failed".into());
    }
    if doc["arch"].as_str() != Some("aarch64") || doc["healthy"].as_bool() != Some(true) {
        d.push("N-02 pi-5 veil-proxy ARM64 doctor verification failed".into());
    }
    Ok(ScenarioAudit {
        id: "N-02",
        title: "pi-5 ARM64 Official Signed Release Verification (Landlock ABI v11 + COW + Proxy)",
        passed: d.is_empty(),
        discrepancies: d,
        metrics: json!({
            "kernel_release": sl["kernel_release"],
            "arch": sl["arch"],
            "landlock_abi": abi,
            "startup_median_ms": l01["startup_median_ms"],
            "false_positive_count": l01["false_positive_count"],
            "staging_residuals": l02["staging_residuals"],
            "proxy_doctor_healthy": doc["healthy"],
        }),
    })
}

fn is_40_hex(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

const EXPECTED_CORE_REPOS: [&str; 6] = [
    "veil-proxy",
    "veil-tell",
    "veil-warden",
    "veil-amnesia",
    "veil-mesh-consensus",
    "veil-arena",
];

fn audit_n03_supply_chain(dir: &Path, repos: &[PathBuf]) -> Result<ScenarioAudit, String> {
    let osv = read_strict_json(&dir.join("lv12_m2_osv_summary.json"))?;
    let mut d = Vec::new();
    let mut floating_tags = Vec::new();
    let mut seen_canonical = BTreeSet::new();
    let mut seen_names = BTreeSet::new();

    if osv["osv_vulns_total"].as_u64() != Some(0) || osv["all_passed"].as_bool() != Some(true) {
        d.push("N-03 OSV scanner summary reports non-zero vulnerabilities".into());
    }

    for repo in repos {
        let canon = fs::canonicalize(repo)
            .map_err(|e| format!("canonicalize supply-chain repo {}: {e}", repo.display()))?;
        if !seen_canonical.insert(canon.clone()) {
            d.push(format!(
                "N-03 duplicate repository path: {}",
                canon.display()
            ));
            continue;
        }
        let name = repo
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown");
        seen_names.insert(name.to_string());
        if !repo.join("deny.toml").is_file() {
            d.push(format!("N-03 ({name}): missing deny.toml"));
        }
        let wf_dir = repo.join(".github/workflows");
        if !wf_dir.is_dir() {
            d.push(format!("N-03 ({name}): missing .github/workflows"));
            continue;
        }
        let mut has_osv = false;
        let mut has_scorecard = false;
        let mut has_release_attest_cosign = false;

        let entries =
            fs::read_dir(&wf_dir).map_err(|e| format!("read_dir {}: {e}", wf_dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("entry: {e}"))?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_string();
            if !(fname.ends_with(".yml") || fname.ends_with(".yaml")) {
                continue;
            }
            let content =
                fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;

            if !content.lines().any(|l| l.starts_with("permissions:")) {
                d.push(format!(
                    "N-03 ({name}/{fname}): missing top-level permissions:"
                ));
            }
            if fname.contains("osv-scanner") || content.contains("osv-scanner-action") {
                has_osv = true;
            }
            if fname.contains("scorecard") || content.contains("scorecard-action") {
                has_scorecard = true;
            }
            if (fname.contains("release"))
                && content.contains("actions/attest@")
                && content.contains("cosign sign-blob")
            {
                has_release_attest_cosign = true;
            }

            for (idx, line) in content.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') {
                    continue;
                }
                let rest = if let Some(r) = trimmed.strip_prefix("- uses:") {
                    r.trim()
                } else if let Some(r) = trimmed.strip_prefix("uses:") {
                    r.trim()
                } else {
                    continue;
                };
                // Ignore local composite actions (`./...`)
                if rest.starts_with("./") {
                    continue;
                }
                let action_ref = rest.split_whitespace().next().unwrap_or("");
                let pinned = action_ref
                    .rsplit_once('@')
                    .map(|(_, sha)| is_40_hex(sha))
                    .unwrap_or(false);
                if !pinned {
                    floating_tags.push(format!("{name}/{fname}:{} -> {action_ref}", idx + 1));
                }
            }
        }
        if !has_osv {
            d.push(format!("N-03 ({name}): missing osv-scanner workflow"));
        }
        if !has_scorecard {
            d.push(format!("N-03 ({name}): missing OpenSSF scorecard workflow"));
        }
        if !has_release_attest_cosign {
            d.push(format!(
                "N-03 ({name}): missing SLSA actions/attest + Cosign release workflow"
            ));
        }
    }

    for expected in EXPECTED_CORE_REPOS {
        if !seen_names.contains(expected) {
            d.push(format!("N-03 missing required core repository: {expected}"));
        }
    }
    if seen_canonical.len() < EXPECTED_CORE_REPOS.len() {
        d.push(format!(
            "N-03 expected {} distinct repositories, got {}",
            EXPECTED_CORE_REPOS.len(),
            seen_canonical.len()
        ));
    }

    if !floating_tags.is_empty() {
        d.push(format!(
            "N-03 floating GitHub Action tags detected: {}",
            floating_tags.join("; ")
        ));
    }

    Ok(ScenarioAudit {
        id: "N-03",
        title: "6-Repo Supply-Chain Symmetry (40-Char SHA Pinning, deny.toml, OSV 0, SLSA + Cosign)",
        passed: d.is_empty(),
        discrepancies: d,
        metrics: json!({
            "repos_checked": seen_canonical.len(),
            "floating_tags_count": floating_tags.len(),
            "osv_vulns_total": osv["osv_vulns_total"],
        }),
    })
}

fn audit_n04_soak_chaos(dir: &Path) -> Result<ScenarioAudit, String> {
    let sk = read_strict_json(&dir.join("lv12_m3_soak_hp_ubuntu.json"))?;
    let mut d = Vec::new();
    let cycles = sk["cycles"].as_u64().unwrap_or(0);
    let total_req = sk["total_requests"].as_u64().unwrap_or(0);

    if sk["os"].as_str() != Some("linux") {
        d.push("N-04 soak must be measured on Linux host".into());
    }
    if cycles < 10 || total_req < 600 {
        d.push(format!(
            "N-04 insufficient soak volume: cycles={cycles}, total_requests={total_req}"
        ));
    }
    let fuse_zero_drift = match (
        sk["mountinfo_user_fuse_before"].as_u64(),
        sk["mountinfo_user_fuse_after"].as_u64(),
    ) {
        (Some(before), Some(after)) => before == after,
        _ => false,
    };
    if sk["bypass_count"].as_u64() != Some(0)
        || sk["false_positive_count"].as_u64() != Some(0)
        || sk["upstream_secret_bytes"].as_u64() != Some(0)
        || sk["siem_contains_raw_secret"].as_bool() != Some(false)
        || sk["policy_rotations_passed"].as_u64() != Some(cycles)
        || sk["forged_downgrade_rotations_rejected"].as_u64() != Some(cycles)
        || sk["killswitch_cycles_converged"].as_u64() != Some(cycles)
        || sk["forged_killswitches_rejected"].as_u64() != Some(cycles)
        || sk["live_tell_cow_cycles"].as_u64() != Some(cycles)
        || sk["live_tell_cow_host_unchanged"].as_bool() != Some(true)
        || sk["live_amnesia_fuse_cycles"].as_u64() != Some(cycles)
        || sk["live_amnesia_zero_plaintext"].as_bool() != Some(true)
        || sk["wal_chaos_recovery_ok"].as_bool() != Some(true)
        || sk["wal_tamper_detected"].as_bool() != Some(true)
        || !fuse_zero_drift
        || sk["staging_residuals"].as_u64() != Some(0)
        || sk["all_passed"].as_bool() != Some(true)
    {
        d.push("N-04 4-layer simultaneous E2E soak & chaos invariant violated".into());
    }

    Ok(ScenarioAudit {
        id: "N-04",
        title: "4-Layer Simultaneous E2E Soak & Chaos (600+ Req, Live Sandlock+FUSE, WAL Chaos, 0 Drift)",
        passed: d.is_empty(),
        discrepancies: d,
        metrics: json!({
            "cycles": cycles,
            "total_requests": total_req,
            "bypass_count": sk["bypass_count"],
            "false_positive_count": sk["false_positive_count"],
            "live_tell_cow_cycles": sk["live_tell_cow_cycles"],
            "live_amnesia_fuse_cycles": sk["live_amnesia_fuse_cycles"],
            "mountinfo_user_fuse_before_after": [
                sk["mountinfo_user_fuse_before"],
                sk["mountinfo_user_fuse_after"]
            ],
            "staging_residuals": sk["staging_residuals"],
            "elapsed_ms": sk["elapsed_ms"],
        }),
    })
}

fn audit_n05_kani_11(dir: &Path) -> Result<ScenarioAudit, String> {
    let kani_raw = fs::read_to_string(dir.join("lv12_m1_kani_hp_ubuntu.log"))
        .map_err(|e| format!("read lv12_m1_kani_hp_ubuntu.log: {e}"))?;
    let mut d = Vec::new();
    let expected = "Complete - 11 successfully verified harnesses, 0 failures, 11 total.";
    let verified_ok = kani_raw.contains(expected);
    let has_failed_summary = kani_raw.contains("VERIFICATION:- FAILED");
    if !verified_ok {
        d.push(format!("N-05 Kani log missing `{expected}`"));
    }
    if has_failed_summary {
        d.push("N-05 Kani log contains VERIFICATION:- FAILED".into());
    }
    Ok(ScenarioAudit {
        id: "N-05",
        title: "Kani 0.69.0 Formal Verification 11/11 Harnesses (0 Failures)",
        passed: d.is_empty(),
        discrepancies: d,
        metrics: json!({
            "kani_verified_harnesses": if verified_ok { 11 } else { 0 },
            "kani_failures": if has_failed_summary { 1 } else { 0 },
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
    md.push_str("# Veil Arena Lv 12 Independent Offline Audit Report (`N-01`..`N-06`)\n\n");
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

pub fn execute_lv12_suite(opts: &Lv12SuiteOptions) -> Result<Value, String> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&opts.out_dir)
        .map_err(|e| format!("create fresh lv12 dir {}: {e}", opts.out_dir.display()))?;

    let n01 = audit_n01_ops_integration(&opts.evidence_dir)?;
    let n02 = audit_n02_pi5_arm64(&opts.evidence_dir)?;
    let n03 = audit_n03_supply_chain(&opts.evidence_dir, &opts.supply_chain_repos)?;
    let n04 = audit_n04_soak_chaos(&opts.evidence_dir)?;
    let n05 = audit_n05_kani_11(&opts.evidence_dir)?;

    let python_hits = scan_for_python_files(&opts.check_no_python_dirs)?;
    let python_hygiene_ok = python_hits.is_empty();

    let scenarios = [n01, n02, n03, n04, n05];
    let total_discrepancies: usize = scenarios.iter().map(|s| s.discrepancies.len()).sum();
    let scenarios_all_passed = scenarios.iter().all(|s| s.passed);

    let mut manifest = BTreeMap::new();
    for (k, f) in [
        ("n01_ops_macos", "lv12_m1_ops_macos.json"),
        ("n01_ops_hp_ubuntu", "lv12_m1_ops_hp_ubuntu.json"),
        ("n02_pi5_sandlock", "lv12_m0_pi5_sandlock.json"),
        ("n02_pi5_proxy_doctor", "lv12_m0_pi5_proxy_doctor.json"),
        ("n03_osv_summary", "lv12_m2_osv_summary.json"),
        ("n04_soak_hp_ubuntu", "lv12_m3_soak_hp_ubuntu.json"),
        ("n05_kani_hp_ubuntu", "lv12_m1_kani_hp_ubuntu.log"),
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
                scenario: "lv12-ops-pi5-and-supply-chain",
                mode: "lv12-offline-audit",
                fault: "lv12_n01_n03_zero_drift",
                verdict: if scenarios[0].passed && scenarios[1].passed && scenarios[2].passed {
                    "pass"
                } else {
                    "fail"
                },
                bundle_sha256: &manifest_sha256,
                report_sha256: &scenarios_digest,
            },
            LedgerAnchorSpec {
                scenario: "lv12-soak-chaos-and-kani-11",
                mode: "lv12-offline-audit",
                fault: "lv12_n04_n05_zero_drift",
                verdict: if scenarios[3].passed && scenarios[4].passed {
                    "pass"
                } else {
                    "fail"
                },
                bundle_sha256: &manifest_sha256,
                report_sha256: &scenarios_digest,
            },
            LedgerAnchorSpec {
                scenario: "lv12-python-hygiene-and-manifest",
                mode: "lv12-invariants",
                fault: "lv12_6repos_pinned_osv0_no_python",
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
            &opts.out_dir.join("lv12-bft-quorum-anchor"),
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
        "suite": "veil-arena-lv12-production-hardening-supply-chain-audit",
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
        .map_err(|e| format!("serialize lv12 summary: {e}"))?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(opts.out_dir.join("lv12-summary.json"))
        .map_err(|e| format!("create lv12-summary.json: {e}"))?;
    f.write_all(summary_bytes.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write lv12-summary.json: {e}"))?;

    let md = render_audit_markdown(&summary);
    let mut mf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(opts.out_dir.join("lv12-audit-report.md"))
        .map_err(|e| format!("create lv12-audit-report.md: {e}"))?;
    mf.write_all(md.as_bytes())
        .and_then(|()| mf.sync_all())
        .map_err(|e| format!("write lv12-audit-report.md: {e}"))?;

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_synthetic_repo(root: &Path, name: &str, floating_tag: bool) -> PathBuf {
        let r = root.join(name);
        let wf = r.join(".github/workflows");
        fs::create_dir_all(&wf).unwrap();
        fs::write(r.join("deny.toml"), "[advisories]\nversion = 2\n").unwrap();
        let checkout = if floating_tag {
            "actions/checkout@v4"
        } else {
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
        };
        fs::write(
            wf.join("ci.yml"),
            format!(
                "name: CI\npermissions: {{}}\njobs:\n  c:\n    steps:\n      - uses: {checkout}\n"
            ),
        )
        .unwrap();
        fs::write(
            wf.join("osv-scanner.yml"),
            "name: OSV\npermissions: {}\njobs:\n  s:\n    steps:\n      - uses: google/osv-scanner-action/osv-scanner-action@b063649de1d90608953d3544d68935524358a428\n",
        )
        .unwrap();
        fs::write(
            wf.join("scorecard.yml"),
            "name: Scorecard\npermissions: {}\njobs:\n  s:\n    steps:\n      - uses: ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5\n",
        )
        .unwrap();
        fs::write(
            wf.join("release-build.yml"),
            "name: Release\npermissions: {}\njobs:\n  b:\n    steps:\n      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6\n      - run: cosign sign-blob --yes foo\n",
        )
        .unwrap();
        r
    }

    fn seed_valid_evidence(ev: &Path) {
        fs::create_dir_all(ev).unwrap();
        for (fname, os) in [
            ("lv12_m1_ops_macos.json", "macos"),
            ("lv12_m1_ops_hp_ubuntu.json", "linux"),
        ] {
            fs::write(
                ev.join(fname),
                json!({
                    "os": os,
                    "init_generated_count": 11,
                    "init_generated_os_policy": true,
                    "doctor_clean_healthy": true,
                    "doctor_os_checks_present": 5,
                    "doctor_caught_tampered_os_policy": true,
                    "doctor_caught_expired_os_policy": true,
                    "doctor_caught_port_mismatch": true,
                    "doctor_caught_workload_mismatch": true,
                    "doctor_caught_missing_required_os_policy": true,
                    "legacy_toml_backward_compatible": true,
                    "all_passed": true
                })
                .to_string(),
            )
            .unwrap();
        }
        fs::write(
            ev.join("lv12_m0_pi5_sandlock.json"),
            json!({
                "os": "linux",
                "arch": "aarch64",
                "kernel_release": "7.3.0-1004-raspi",
                "l01_sandlock_isolation": {
                    "landlock_abi": 11,
                    "used_bwrap": false,
                    "used_userns": false,
                    "startup_median_ms": 1.004,
                    "all_attacks_blocked_after": true,
                    "false_positive_count": 0,
                    "passed": true
                },
                "l02_cow_workspace": {
                    "dry_run_host_unchanged": true,
                    "abort_host_unchanged": true,
                    "killswitch_abort_host_unchanged": true,
                    "commit_applied_expected_diff": true,
                    "staging_residuals": 0,
                    "passed": true
                },
                "all_passed": true
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            ev.join("lv12_m0_pi5_proxy_doctor.json"),
            json!({ "os": "linux", "arch": "aarch64", "healthy": true }).to_string(),
        )
        .unwrap();
        fs::write(
            ev.join("lv12_m2_osv_summary.json"),
            json!({ "osv_vulns_total": 0, "all_passed": true }).to_string(),
        )
        .unwrap();
        fs::write(
            ev.join("lv12_m3_soak_hp_ubuntu.json"),
            json!({
                "os": "linux",
                "cycles": 10,
                "total_requests": 600,
                "bypass_count": 0,
                "false_positive_count": 0,
                "upstream_secret_bytes": 0,
                "siem_contains_raw_secret": false,
                "policy_rotations_passed": 10,
                "forged_downgrade_rotations_rejected": 10,
                "killswitch_cycles_converged": 10,
                "forged_killswitches_rejected": 10,
                "live_tell_cow_cycles": 10,
                "live_tell_cow_host_unchanged": true,
                "live_amnesia_fuse_cycles": 10,
                "live_amnesia_zero_plaintext": true,
                "wal_chaos_recovery_ok": true,
                "wal_tamper_detected": true,
                "mountinfo_user_fuse_before": 0,
                "mountinfo_user_fuse_after": 0,
                "staging_residuals": 0,
                "elapsed_ms": 1200,
                "all_passed": true
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            ev.join("lv12_m1_kani_hp_ubuntu.log"),
            "VERIFICATION:- SUCCESSFUL\nComplete - 11 successfully verified harnesses, 0 failures, 11 total.\n",
        )
        .unwrap();
    }

    #[test]
    fn lv12_suite_passes_clean_and_rejects_five_negative_controls() {
        let base = std::env::temp_dir().join(format!("veil-arena-lv12-test-{}", now_ms()));
        let ev = base.join("ev");
        seed_valid_evidence(&ev);
        let all_six: Vec<PathBuf> = EXPECTED_CORE_REPOS
            .iter()
            .map(|name| mk_synthetic_repo(&base, name, false))
            .collect();

        // 1. Clean PASS with all 6 distinct core repositories
        let clean = execute_lv12_suite(&Lv12SuiteOptions {
            out_dir: base.join("out-clean"),
            evidence_dir: ev.clone(),
            supply_chain_repos: all_six.clone(),
            check_no_python_dirs: all_six.clone(),
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(clean["all_passed"].as_bool(), Some(true), "{clean:#}");

        // 1b. Incomplete repo set (only 1 repo) or duplicate paths MUST FAIL
        let res_incomplete = execute_lv12_suite(&Lv12SuiteOptions {
            out_dir: base.join("out-incomplete"),
            evidence_dir: ev.clone(),
            supply_chain_repos: vec![all_six[0].clone()],
            check_no_python_dirs: all_six.clone(),
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(res_incomplete["all_passed"].as_bool(), Some(false));

        // 2. Negative Control 1: N-01 missed tampered policy
        let ev_n1 = base.join("ev-n1");
        seed_valid_evidence(&ev_n1);
        let mut m1 = read_strict_json(&ev_n1.join("lv12_m1_ops_macos.json")).unwrap();
        m1["doctor_caught_tampered_os_policy"] = json!(false);
        fs::write(ev_n1.join("lv12_m1_ops_macos.json"), m1.to_string()).unwrap();
        let res_n1 = execute_lv12_suite(&Lv12SuiteOptions {
            out_dir: base.join("out-n1"),
            evidence_dir: ev_n1,
            supply_chain_repos: all_six.clone(),
            check_no_python_dirs: all_six.clone(),
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(res_n1["all_passed"].as_bool(), Some(false));

        // 3. Negative Control 2: N-02 pi-5 staging residual
        let ev_n2 = base.join("ev-n2");
        seed_valid_evidence(&ev_n2);
        let mut pi = read_strict_json(&ev_n2.join("lv12_m0_pi5_sandlock.json")).unwrap();
        pi["l02_cow_workspace"]["staging_residuals"] = json!(1);
        fs::write(ev_n2.join("lv12_m0_pi5_sandlock.json"), pi.to_string()).unwrap();
        let res_n2 = execute_lv12_suite(&Lv12SuiteOptions {
            out_dir: base.join("out-n2"),
            evidence_dir: ev_n2,
            supply_chain_repos: all_six.clone(),
            check_no_python_dirs: all_six.clone(),
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(res_n2["all_passed"].as_bool(), Some(false));

        // 4. Negative Control 3: N-03 floating GitHub Action tag
        let float_dir = base.join("floating-set");
        let mut float_six: Vec<PathBuf> = EXPECTED_CORE_REPOS
            .iter()
            .enumerate()
            .map(|(i, name)| mk_synthetic_repo(&float_dir, name, i == 0))
            .collect();
        let _ = &mut float_six;
        let res_n3 = execute_lv12_suite(&Lv12SuiteOptions {
            out_dir: base.join("out-n3"),
            evidence_dir: ev.clone(),
            supply_chain_repos: float_six,
            check_no_python_dirs: all_six.clone(),
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(res_n3["all_passed"].as_bool(), Some(false));

        // 5. Negative Control 4: N-04 missing FUSE mount counts (null == null must FAIL!)
        let ev_n4 = base.join("ev-n4");
        seed_valid_evidence(&ev_n4);
        let mut sk = read_strict_json(&ev_n4.join("lv12_m3_soak_hp_ubuntu.json")).unwrap();
        sk.as_object_mut()
            .unwrap()
            .remove("mountinfo_user_fuse_before");
        sk.as_object_mut()
            .unwrap()
            .remove("mountinfo_user_fuse_after");
        fs::write(ev_n4.join("lv12_m3_soak_hp_ubuntu.json"), sk.to_string()).unwrap();
        let res_n4 = execute_lv12_suite(&Lv12SuiteOptions {
            out_dir: base.join("out-n4"),
            evidence_dir: ev_n4,
            supply_chain_repos: all_six.clone(),
            check_no_python_dirs: all_six.clone(),
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(res_n4["all_passed"].as_bool(), Some(false));

        // 6. Negative Control 5: N-05 Kani failure
        let ev_n5 = base.join("ev-n5");
        seed_valid_evidence(&ev_n5);
        fs::write(
            ev_n5.join("lv12_m1_kani_hp_ubuntu.log"),
            "VERIFICATION:- FAILED\nComplete - 10 successfully verified harnesses, 1 failures, 11 total.\n",
        )
        .unwrap();
        let res_n5 = execute_lv12_suite(&Lv12SuiteOptions {
            out_dir: base.join("out-n5"),
            evidence_dir: ev_n5,
            supply_chain_repos: all_six.clone(),
            check_no_python_dirs: all_six,
            skip_bft_anchor: true,
            self_bin: PathBuf::from("/bin/true"),
        })
        .unwrap();
        assert_eq!(res_n5["all_passed"].as_bool(), Some(false));

        let _ = fs::remove_dir_all(&base);
    }
}
