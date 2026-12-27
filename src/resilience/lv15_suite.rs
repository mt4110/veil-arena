//! Lv 15 Offline Provenance Parity, Binary-Hash Binding & Zero-Python Audit Suite.
//!
//! Runs deterministic positive controls plus all 5 mandatory fail-closed negative
//! controls (`NC-15-1` through `NC-15-5`) and seals an Ed25519-signed report.

use super::crypto::{canonical_json, generate_keypair, hex_encode, sha256_hex};
use super::proof_v1::{
    ArticleCaseSpec, ArticleMeta, ArticleStepSpec, ProofHostInfo, ProofStepResult,
    RunnerProvenance, render_proof_card, seal_proof_with_provenance, verify_proof_signature,
};
use super::provenance::{
    ReleaseSumsManifest, audit_zero_python_files, extract_cargo_toml_version,
    probe_binary_provenance, probe_current_runner_provenance, sha256_file_hex,
    verify_tag_cargo_parity,
};
use ed25519_dalek::Signer;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const LV15_SCHEMA_VERSION: &str = "veil-arena-lv15.v1";

#[derive(Debug, Clone)]
pub struct Lv15SuiteOptions {
    pub out_dir: PathBuf,
    pub workspace_root: Option<PathBuf>,
    pub audit_repos: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Lv15CheckResult {
    pub id: String,
    pub kind: String,
    pub passed: bool,
    pub detail: String,
}

impl Lv15CheckResult {
    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "kind": self.kind,
            "passed": self.passed,
            "detail": self.detail,
        })
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn run_negative_controls(scratch_dir: &Path) -> Result<Vec<Lv15CheckResult>, String> {
    fs::create_dir_all(scratch_dir).map_err(|e| format!("mkdir {}: {e}", scratch_dir.display()))?;
    let mut results = Vec::new();

    // NC-15-1: tag != Cargo.toml manifest mismatch must be rejected fail-closed
    let nc1_mismatch = verify_tag_cargo_parity("v0.16.0", "0.13.0");
    let nc1_match = verify_tag_cargo_parity("v0.17.0", "0.17.0");
    let nc1_passed = nc1_mismatch.is_err() && nc1_match.is_ok();
    results.push(Lv15CheckResult {
        id: "NC-15-1".into(),
        kind: "negative_control".into(),
        passed: nc1_passed,
        detail: format!(
            "tag!=Cargo.toml rejected={} ({}); matching tag accepted={}",
            nc1_mismatch.is_err(),
            nc1_mismatch.err().unwrap_or_default(),
            nc1_match.is_ok()
        ),
    });

    // Fixture binaries for NC-15-2 and NC-15-3
    let bin_good = scratch_dir.join("veil-mock-good");
    let bin_tampered = scratch_dir.join("veil-mock-good-tampered");
    let bin_unlisted = scratch_dir.join("veil-mock-unlisted");
    fs::write(&bin_good, b"#!/bin/sh\necho 'veil-mock-good 0.17.0'\n")
        .map_err(|e| format!("write fixture good: {e}"))?;
    fs::write(
        &bin_tampered,
        b"#!/bin/sh\necho 'veil-mock-good 0.13.0-stale'\n",
    )
    .map_err(|e| format!("write fixture tampered: {e}"))?;
    fs::write(&bin_unlisted, b"#!/bin/sh\necho 'unlisted 0.0.1'\n")
        .map_err(|e| format!("write fixture unlisted: {e}"))?;

    let good_sha = sha256_file_hex(&bin_good)?;
    let sums_path = scratch_dir.join("SHA256SUMS");
    fs::write(&sums_path, format!("{good_sha}  veil-mock-good\n"))
        .map_err(|e| format!("write fixture SHA256SUMS: {e}"))?;
    let manifest = ReleaseSumsManifest::load(&sums_path)?;

    // NC-15-2: binary SHA-256 mismatch (stale/swapped binary) must fail closed
    let swap_dir = scratch_dir.join("swapped");
    fs::create_dir_all(&swap_dir).map_err(|e| format!("mkdir swapped: {e}"))?;
    let swapped_bin = swap_dir.join("veil-mock-good");
    fs::copy(&bin_tampered, &swapped_bin).map_err(|e| format!("copy swapped: {e}"))?;
    let nc2_rejected = probe_binary_provenance(&swapped_bin, Some(&manifest));
    let nc2_good = probe_binary_provenance(&bin_good, Some(&manifest));
    let nc2_passed = nc2_rejected.is_err() && nc2_good.is_ok();
    results.push(Lv15CheckResult {
        id: "NC-15-2".into(),
        kind: "negative_control".into(),
        passed: nc2_passed,
        detail: format!(
            "mismatched binary sha256 rejected={} ({}); valid binary accepted={}",
            nc2_rejected.is_err(),
            nc2_rejected.err().unwrap_or_default(),
            nc2_good.is_ok()
        ),
    });

    // NC-15-3: binary unlisted in SHA256SUMS must fail closed
    let nc3_rejected = probe_binary_provenance(&bin_unlisted, Some(&manifest));
    let nc3_passed = nc3_rejected.is_err();
    results.push(Lv15CheckResult {
        id: "NC-15-3".into(),
        kind: "negative_control".into(),
        passed: nc3_passed,
        detail: format!(
            "unlisted binary rejected={} ({})",
            nc3_rejected.is_err(),
            nc3_rejected.err().unwrap_or_default()
        ),
    });

    // NC-15-4: 1-char tamper of tool_version or tool_binary_sha256 in VeilProof v1.1 must fail Ed25519 verify
    let spec_path = scratch_dir.join("nc15_4_case.toml");
    fs::write(&spec_path, "[article]\nid = \"NC-15-4\"\n")
        .map_err(|e| format!("write nc15_4_case.toml: {e}"))?;
    let spec = ArticleCaseSpec {
        article: ArticleMeta {
            id: "NC-15-4".into(),
            title: "Provenance Signature Tamper Test".into(),
            source_url: "https://example.invalid/nc-15-4".into(),
            published: "2026-12-28".into(),
            category: "provenance".into(),
            cve_or_class: "CWE-345".into(),
            mitre_tactics: vec!["TA0001".into()],
            summary: "Verifies Ed25519 signature covers tool_version and tool_binary_sha256."
                .into(),
        },
        out_of_scope: vec!["Synthetic negative control fixture.".into()],
        steps: vec![ArticleStepSpec {
            id: "S1".into(),
            name: "Provenance Binding".into(),
            barrier: "provenance_check".into(),
            osi_layer: "L7".into(),
            expected_tools: vec!["veil-mock-good".into()],
        }],
        source_path: spec_path,
    };
    let (runner_ver, runner_sha) = probe_current_runner_provenance("veil-arena-resilience", None)?;
    let step = ProofStepResult {
        step_id: "S1".into(),
        name: "Provenance Binding".into(),
        barrier: "provenance_check".into(),
        osi_layer: "L7".into(),
        tool: "veil-mock-good".into(),
        tool_binary_path: "veil-mock-good".into(),
        tool_version: "veil-mock-good 0.17.0 (commit abc1234)".into(),
        tool_binary_sha256: good_sha.clone(),
        passed: true,
        enforcement_mode: "live_enforced".into(),
        before_leaked_bytes: 64,
        after_leaked_bytes: 0,
        before_blast_radius: 1,
        after_blast_radius: 0,
        ttd_ms: Some(0.5),
        ttc_ms: Some(0.5),
        overhead_p50_ms: Some(0.5),
        benign_ok: true,
        false_positives: 0,
        detail: "verified binary provenance binding".into(),
        raw_evidence_sha256: sha256_hex(b"nc15-4"),
    };
    let sealed = seal_proof_with_provenance(
        now_unix_ms(),
        ProofHostInfo {
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            kernel: "fixture".into(),
        },
        RunnerProvenance {
            runner_version: runner_ver,
            runner_binary_sha256: runner_sha,
            release_tag_verified: true,
        },
        &spec,
        vec![step],
    )?;
    let orig_ok = verify_proof_signature(&sealed).is_ok();
    let card = render_proof_card(&sealed);
    let card_has_table = card.contains("## Binary Provenance")
        && card.contains(&good_sha[..16])
        && card.contains("veil-mock-good 0.17.0");

    let mut tampered_ver = sealed.clone();
    tampered_ver.steps[0].tool_version = "veil-mock-good 0.13.0 (commit abc1234)".into();
    let ver_tamper_rejected = verify_proof_signature(&tampered_ver).is_err();

    let mut tampered_sha = sealed.clone();
    tampered_sha.steps[0].tool_binary_sha256 = sha256_hex(b"tampered");
    let sha_tamper_rejected = verify_proof_signature(&tampered_sha).is_err();

    let nc4_passed = orig_ok && card_has_table && ver_tamper_rejected && sha_tamper_rejected;
    results.push(Lv15CheckResult {
        id: "NC-15-4".into(),
        kind: "negative_control".into(),
        passed: nc4_passed,
        detail: format!(
            "valid_sig={orig_ok}, proof_card_provenance={card_has_table}, tool_version_tamper_rejected={ver_tamper_rejected}, tool_sha256_tamper_rejected={sha_tamper_rejected}"
        ),
    });

    // NC-15-5: stray .py file detection must fail closed
    let py_dirty_dir = scratch_dir.join("repo-with-py");
    let py_clean_dir = scratch_dir.join("repo-zero-py");
    fs::create_dir_all(py_dirty_dir.join("scripts")).map_err(|e| format!("mkdir py_dirty: {e}"))?;
    fs::create_dir_all(py_clean_dir.join("src")).map_err(|e| format!("mkdir py_clean: {e}"))?;
    fs::write(py_dirty_dir.join("scripts/legacy.py"), "print('nope')\n")
        .map_err(|e| format!("write legacy.py: {e}"))?;
    fs::write(py_clean_dir.join("src/main.rs"), "fn main() {}\n")
        .map_err(|e| format!("write main.rs: {e}"))?;

    let nc5_dirty = audit_zero_python_files(&py_dirty_dir);
    let nc5_clean = audit_zero_python_files(&py_clean_dir);
    let nc5_passed = nc5_dirty.is_err() && nc5_clean.is_ok();
    results.push(Lv15CheckResult {
        id: "NC-15-5".into(),
        kind: "negative_control".into(),
        passed: nc5_passed,
        detail: format!(
            "stray .py rejected={} ({}); zero-py dir accepted={}",
            nc5_dirty.is_err(),
            nc5_dirty.err().unwrap_or_default(),
            nc5_clean.is_ok()
        ),
    });

    Ok(results)
}

fn audit_workspace_repo(repo_dir: &Path, repo_name: &str) -> Lv15CheckResult {
    if !repo_dir.is_dir() {
        return Lv15CheckResult {
            id: format!("REPO-{repo_name}"),
            kind: "workspace_audit".into(),
            passed: false,
            detail: format!("repository directory missing: {}", repo_dir.display()),
        };
    }

    let mut notes = Vec::new();
    let mut passed = true;

    // 1. Zero-Python check
    match audit_zero_python_files(repo_dir) {
        Ok(()) => notes.push("py=0".to_string()),
        Err(e) => {
            passed = false;
            notes.push(format!("py_FAIL({e})"));
        }
    }

    // 2. Cargo.toml version vs exact tag on HEAD (if HEAD is tagged with v*)
    let cargo_toml = repo_dir.join("Cargo.toml");
    if cargo_toml.is_file() {
        match fs::read_to_string(&cargo_toml)
            .map_err(|e| e.to_string())
            .and_then(|raw| extract_cargo_toml_version(&raw))
        {
            Ok(ver) => {
                notes.push(format!("cargo={ver}"));
                if let Ok(out) = Command::new("git")
                    .arg("-C")
                    .arg(repo_dir)
                    .args(["tag", "--points-at", "HEAD"])
                    .output()
                    && out.status.success()
                {
                    let tags: Vec<String> = String::from_utf8_lossy(&out.stdout)
                        .lines()
                        .map(str::trim)
                        .filter(|t| t.starts_with('v'))
                        .map(str::to_string)
                        .collect();
                    for tag in tags {
                        if let Err(e) = verify_tag_cargo_parity(&tag, &ver) {
                            passed = false;
                            notes.push(format!("tag_parity_FAIL({e})"));
                        } else {
                            notes.push(format!("tag_parity_ok({tag})"));
                        }
                    }
                }
            }
            Err(_) => {
                notes.push("cargo=workspace_virtual".to_string());
            }
        }
    }

    // 3. Check release workflow parity gate if release*.yml exists
    let wf_dir = repo_dir.join(".github/workflows");
    if wf_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&wf_dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with("release")
                && (fname.ends_with(".yml") || fname.ends_with(".yaml"))
                && let Ok(body) = fs::read_to_string(&p)
            {
                let has_gate = body.contains("GITHUB_REF_NAME") && body.contains("expected_tag");
                if has_gate {
                    notes.push(format!("{fname}:gate=ok"));
                } else {
                    passed = false;
                    notes.push(format!("{fname}:gate=MISSING"));
                }
            }
        }
    }

    Lv15CheckResult {
        id: format!("REPO-{repo_name}"),
        kind: "workspace_audit".into(),
        passed,
        detail: notes.join(", "),
    }
}

pub fn execute_lv15_suite(opts: &Lv15SuiteOptions) -> Result<Value, String> {
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("mkdir {}: {e}", opts.out_dir.display()))?;
    let _ = fs::remove_file(opts.out_dir.join("lv15-report.json"));
    let _ = fs::remove_file(opts.out_dir.join("lv15-summary.md"));

    let mut checks = Vec::new();

    // Positive control: runner binary self-provenance
    let (runner_ver, runner_sha) = probe_current_runner_provenance("veil-arena-resilience", None)?;
    let runner_ok = runner_ver.contains(env!("CARGO_PKG_VERSION")) && runner_sha.len() == 64;
    checks.push(Lv15CheckResult {
        id: "PC-15-RUNNER".into(),
        kind: "positive_control".into(),
        passed: runner_ok,
        detail: format!(
            "runner_version=`{runner_ver}`, sha256=`{}`",
            &runner_sha[..16]
        ),
    });

    // Mandatory 5 fail-closed negative controls (clean up scratch fixtures before workspace audit
    // so running with `--out` inside an audited repository never trips NC-15-5's own `.py` fixture).
    let scratch = opts.out_dir.join("nc-scratch");
    let nc_results = run_negative_controls(&scratch);
    let _ = fs::remove_dir_all(&scratch);
    checks.extend(nc_results?);

    // Optional workspace repository provenance & zero-Python audit
    if let Some(ws) = &opts.workspace_root {
        let repos = if opts.audit_repos.is_empty() {
            vec!["veil-arena".to_string()]
        } else {
            opts.audit_repos.clone()
        };
        for repo in repos {
            checks.push(audit_workspace_repo(&ws.join(&repo), &repo));
        }
    }

    let all_passed = !checks.is_empty() && checks.iter().all(|c| c.passed);
    let nc_total = checks
        .iter()
        .filter(|c| c.kind == "negative_control")
        .count();
    let nc_passed = checks
        .iter()
        .filter(|c| c.kind == "negative_control" && c.passed)
        .count();

    let unsigned = json!({
        "schema_version": LV15_SCHEMA_VERSION,
        "generated_at_ms": now_unix_ms(),
        "runner_version": &runner_ver,
        "runner_binary_sha256": &runner_sha,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "all_passed": all_passed,
        "checks_total": checks.len(),
        "checks_passed": checks.iter().filter(|c| c.passed).count(),
        "negative_controls_total": nc_total,
        "negative_controls_passed": nc_passed,
        "checks": checks.iter().map(Lv15CheckResult::to_json).collect::<Vec<_>>(),
    });
    let canonical = canonical_json(&unsigned);
    let report_sha256 = sha256_hex(canonical.as_bytes());
    let (sk, vk) = generate_keypair()?;
    let sig = sk.sign(format!("VEIL-LV15:{report_sha256}").as_bytes());

    let signed_report = json!({
        "schema_version": LV15_SCHEMA_VERSION,
        "generated_at_ms": unsigned["generated_at_ms"],
        "runner_version": &runner_ver,
        "runner_binary_sha256": &runner_sha,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "all_passed": all_passed,
        "checks_total": checks.len(),
        "checks_passed": checks.iter().filter(|c| c.passed).count(),
        "negative_controls_total": nc_total,
        "negative_controls_passed": nc_passed,
        "checks": checks.iter().map(Lv15CheckResult::to_json).collect::<Vec<_>>(),
        "report_sha256": report_sha256,
        "public_key_hex": hex_encode(vk.as_bytes()),
        "signature_hex": hex_encode(&sig.to_bytes()),
    });

    fs::write(
        opts.out_dir.join("lv15-report.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&signed_report).unwrap()
        ),
    )
    .map_err(|e| format!("write lv15-report.json: {e}"))?;

    let mut md = String::new();
    md.push_str("# Veil Lv 15 Provenance Parity & Zero-Python Audit\n\n");
    md.push_str(&format!(
        "- **Verdict**: `{}` ({}/{} checks, {}/{} negative controls)\n",
        if all_passed { "PASS" } else { "FAIL" },
        checks.iter().filter(|c| c.passed).count(),
        checks.len(),
        nc_passed,
        nc_total
    ));
    md.push_str(&format!(
        "- **Runner**: `{runner_ver}` (sha256: `{}`)\n",
        &runner_sha[..16]
    ));
    md.push_str(&format!("- **Report SHA-256**: `{report_sha256}`\n\n"));
    md.push_str("| Check | Kind | Verdict | Detail |\n| --- | --- | :---: | --- |\n");
    for c in &checks {
        md.push_str(&format!(
            "| `{}` | `{}` | `{}` | {} |\n",
            c.id,
            c.kind,
            if c.passed { "PASS" } else { "FAIL" },
            c.detail
        ));
    }
    fs::write(opts.out_dir.join("lv15-summary.md"), &md)
        .map_err(|e| format!("write lv15-summary.md: {e}"))?;

    Ok(signed_report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lv15_suite_all_five_negative_controls_pass() {
        let tmp = std::env::temp_dir().join(format!("veil-arena-lv15-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let report = execute_lv15_suite(&Lv15SuiteOptions {
            out_dir: tmp.clone(),
            workspace_root: None,
            audit_repos: Vec::new(),
        })
        .unwrap();
        assert_eq!(report["all_passed"].as_bool(), Some(true));
        assert_eq!(report["negative_controls_total"].as_u64(), Some(5));
        assert_eq!(report["negative_controls_passed"].as_u64(), Some(5));
        let _ = fs::remove_dir_all(&tmp);
    }
}
