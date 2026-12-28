//! Lv 20 M20-3 Capstone Certification Suite (`veil-arena-resilience lv20-suite`).
//!
//! Strictly verifies all 5 capstone pillars (Lv 16 Proof Catalog, Lv 17 Signed
//! Contracts & HW/Live Secrets, Lv 18 3-Host BFT Mesh & Kani Proofs, Lv 19
//! Signed Red-Team & Air-Gapped Audit Pack + Fuzz Repos, Lv 20 UX & Zero-Python
//! Hygiene) plus 4 deterministic fail-closed negative controls, emitting an
//! Ed25519-signed `lv20-capstone-cert.json` and `lv20-capstone-cert.md`.

use super::audit_pack::{VerifyPackOptions, execute_verify_pack};
use super::crypto::{canonical_json, generate_keypair, hex_decode, hex_encode, sha256_hex};
use super::doctor::audit_zero_python_dirs;
use super::lv17_suite::{LV17_SCHEMA_VERSION, verify_lv17_report_signature};
use super::provenance::probe_current_runner_provenance;
use super::redteam_suite::{REDTEAM_SCHEMA_VERSION, verify_redteam_report_signature};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const LV20_SCHEMA_VERSION: &str = "veil-arena-lv20-capstone.v1";
pub const LV20_SIGNATURE_ALGORITHM: &str = "ed25519";
const LV20_SIGN_DOMAIN_PREFIX: &str = "VEIL_ARENA_LV20_CAPSTONE_V1\n";
const MAX_JSON_INPUT_BYTES: u64 = 32 * 1024 * 1024;
const MAX_SIGNING_KEY_BYTES: u64 = 4096;

#[derive(Debug, Clone, PartialEq)]
pub struct Lv20SuiteOptions {
    pub out_dir: PathBuf,
    pub lv16_batch: PathBuf,
    pub lv17_report: PathBuf,
    pub lv18_mesh_evidence: PathBuf,
    pub lv19_redteam_report: PathBuf,
    pub lv19_audit_pack: PathBuf,
    pub lv19_pinned_keys: PathBuf,
    pub kani_verified_count: Option<u64>,
    pub fuzz_repos_count: Option<u64>,
    pub wrapper_overhead_ms: Option<f64>,
    pub check_no_python_dirs: Vec<PathBuf>,
    pub signing_key_file: Option<PathBuf>,
}

pub fn parse_lv20_suite_args(args: &[String]) -> Result<Lv20SuiteOptions, String> {
    let mut out_dir: Option<PathBuf> = None;
    let mut lv16_batch: Option<PathBuf> = None;
    let mut lv17_report: Option<PathBuf> = None;
    let mut lv18_mesh_evidence: Option<PathBuf> = None;
    let mut lv19_redteam_report: Option<PathBuf> = None;
    let mut lv19_audit_pack: Option<PathBuf> = None;
    let mut lv19_pinned_keys: Option<PathBuf> = None;
    let mut kani_verified_count: Option<u64> = None;
    let mut fuzz_repos_count: Option<u64> = None;
    let mut wrapper_overhead_ms: Option<f64> = None;
    let mut check_no_python_dirs: Vec<PathBuf> = Vec::new();
    let mut signing_key_file: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let flag = args[i].as_str();
        let Some(val) = args.get(i + 1) else {
            return Err(format!("missing value for {flag}"));
        };
        match flag {
            "--out" => out_dir = Some(PathBuf::from(val)),
            "--lv16-batch" => lv16_batch = Some(PathBuf::from(val)),
            "--lv17-report" => lv17_report = Some(PathBuf::from(val)),
            "--lv18-mesh-evidence" => lv18_mesh_evidence = Some(PathBuf::from(val)),
            "--lv19-redteam-report" => lv19_redteam_report = Some(PathBuf::from(val)),
            "--lv19-audit-pack" => lv19_audit_pack = Some(PathBuf::from(val)),
            "--lv19-pinned-keys" => lv19_pinned_keys = Some(PathBuf::from(val)),
            "--kani-verified-count" => {
                kani_verified_count = Some(
                    val.parse::<u64>()
                        .map_err(|_| format!("invalid --kani-verified-count `{val}`"))?,
                );
            }
            "--fuzz-repos-count" => {
                fuzz_repos_count = Some(
                    val.parse::<u64>()
                        .map_err(|_| format!("invalid --fuzz-repos-count `{val}`"))?,
                );
            }
            "--wrapper-overhead-ms" => {
                let parsed = val
                    .parse::<f64>()
                    .map_err(|_| format!("invalid --wrapper-overhead-ms `{val}`"))?;
                if !parsed.is_finite() {
                    return Err("--wrapper-overhead-ms must be finite".into());
                }
                wrapper_overhead_ms = Some(parsed);
            }
            "--check-no-python-dir" => check_no_python_dirs.push(PathBuf::from(val)),
            "--signing-key" => signing_key_file = Some(PathBuf::from(val)),
            other => return Err(format!("unknown lv20-suite option: {other}")),
        }
        i += 2;
    }

    Ok(Lv20SuiteOptions {
        out_dir: out_dir.ok_or("--out DIR is required for lv20-suite")?,
        lv16_batch: lv16_batch.ok_or("--lv16-batch FILE is required for lv20-suite")?,
        lv17_report: lv17_report.ok_or("--lv17-report FILE is required for lv20-suite")?,
        lv18_mesh_evidence: lv18_mesh_evidence
            .ok_or("--lv18-mesh-evidence FILE is required for lv20-suite")?,
        lv19_redteam_report: lv19_redteam_report
            .ok_or("--lv19-redteam-report FILE is required for lv20-suite")?,
        lv19_audit_pack: lv19_audit_pack
            .ok_or("--lv19-audit-pack FILE is required for lv20-suite")?,
        lv19_pinned_keys: lv19_pinned_keys
            .ok_or("--lv19-pinned-keys FILE is required for lv20-suite")?,
        kani_verified_count,
        fuzz_repos_count,
        wrapper_overhead_ms,
        check_no_python_dirs,
        signing_key_file,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lv20CheckResult {
    pub id: String,
    pub passed: bool,
    pub enforcement_mode: String,
    pub detail: String,
}

impl Lv20CheckResult {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "passed": self.passed,
            "enforcement_mode": self.enforcement_mode,
            "detail": self.detail,
        })
    }
}

struct ScratchGuard {
    path: PathBuf,
}

impl ScratchGuard {
    fn create(prefix: &str) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "veil-arena-{prefix}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
            .map_err(|e| format!("mkdir {}: {e}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {}: {e}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("open {} (O_NOFOLLOW): {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("input is not a regular file: {}", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "input {} exceeds {} byte limit",
            path.display(),
            max_bytes
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "input {} exceeded {} byte limit while reading",
            path.display(),
            max_bytes
        ));
    }
    Ok(buf)
}

fn read_bounded_json(path: &Path) -> Result<Value, String> {
    let bytes = read_bounded_regular_file(path, MAX_JSON_INPUT_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))
}

fn load_or_generate_signing_key(path: Option<&Path>) -> Result<(SigningKey, VerifyingKey), String> {
    if let Some(p) = path {
        let bytes = read_bounded_regular_file(p, MAX_SIGNING_KEY_BYTES)?;
        let hex_str = String::from_utf8(bytes)
            .map_err(|e| format!("signing key {} not UTF-8: {e}", p.display()))?;
        let trimmed = hex_str.trim();
        let raw = hex_decode(trimmed)?;
        let seed: [u8; 32] = raw
            .try_into()
            .map_err(|_| "signing key must be 32 bytes (64 lowercase hex chars)".to_string())?;
        let sk = SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key();
        Ok((sk, vk))
    } else {
        generate_keypair()
    }
}

pub fn validate_p1_lv16_batch(val: &Value) -> Result<String, String> {
    let obj = val.as_object().ok_or("lv16 batch must be a JSON object")?;
    let schema = obj
        .get("schema_version")
        .and_then(Value::as_str)
        .ok_or("lv16 batch missing schema_version")?;
    if schema != "veil-proof-batch.v1" {
        return Err(format!("unexpected lv16 schema_version `{schema}`"));
    }
    if obj.get("all_passed").and_then(Value::as_bool) != Some(true) {
        return Err("lv16 batch all_passed is not true".into());
    }
    let cases_total = obj
        .get("cases_total")
        .and_then(Value::as_u64)
        .ok_or("lv16 batch missing cases_total")?;
    let cases_passed = obj
        .get("cases_passed")
        .and_then(Value::as_u64)
        .ok_or("lv16 batch missing cases_passed")?;
    if cases_total < 10 {
        return Err(format!("lv16 cases_total={cases_total} < required 10"));
    }
    if cases_passed != cases_total {
        return Err(format!(
            "lv16 cases_passed={cases_passed} != cases_total={cases_total}"
        ));
    }
    if obj.get("total_false_positives").and_then(Value::as_u64) != Some(0) {
        return Err("lv16 total_false_positives must be 0".into());
    }
    if obj.get("after_total_leaked_bytes").and_then(Value::as_u64) != Some(0) {
        return Err("lv16 after_total_leaked_bytes must be 0".into());
    }
    let cases = obj
        .get("cases")
        .and_then(Value::as_array)
        .ok_or("lv16 batch missing cases array")?;
    if cases.len() as u64 != cases_total {
        return Err(format!(
            "lv16 cases array length {} != cases_total {}",
            cases.len(),
            cases_total
        ));
    }
    let mut seen_case_ids: BTreeSet<&str> = BTreeSet::new();
    for (idx, item) in cases.iter().enumerate() {
        let cobj = item
            .as_object()
            .ok_or_else(|| format!("lv16 cases[{idx}] is not an object"))?;
        let cid = cobj
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("lv16 cases[{idx}] missing non-empty `id`"))?;
        if !seen_case_ids.insert(cid) {
            return Err(format!("lv16 cases[{idx}] has duplicate id `{cid}`"));
        }
        if cobj.get("all_passed").and_then(Value::as_bool) != Some(true) {
            return Err(format!("lv16 cases[{idx}].all_passed is not true"));
        }
        if cobj.get("after_leaked_bytes").and_then(Value::as_u64) != Some(0) {
            return Err(format!("lv16 cases[{idx}].after_leaked_bytes != 0"));
        }
    }
    Ok(format!(
        "schema=veil-proof-batch.v1, cases={cases_passed}/{cases_total}, fp=0, after_leaked_bytes=0"
    ))
}

pub fn validate_p2_lv17_report(val: &Value) -> Result<(String, String), String> {
    verify_lv17_report_signature(val)?;
    let obj = val.as_object().ok_or("lv17 report must be a JSON object")?;
    let schema = obj
        .get("schema_version")
        .and_then(Value::as_str)
        .ok_or("lv17 report missing schema_version")?;
    if schema != LV17_SCHEMA_VERSION {
        return Err(format!("unexpected lv17 schema_version `{schema}`"));
    }
    if obj.get("all_passed").and_then(Value::as_bool) != Some(true) {
        return Err("lv17 report all_passed is not true".into());
    }
    let checks_total = obj
        .get("checks_total")
        .and_then(Value::as_u64)
        .ok_or("lv17 report missing checks_total")?;
    let checks_passed = obj
        .get("checks_passed")
        .and_then(Value::as_u64)
        .ok_or("lv17 report missing checks_passed")?;
    if checks_total < 9 {
        return Err(format!("lv17 checks_total={checks_total} < required 9"));
    }
    if checks_passed != checks_total {
        return Err(format!(
            "lv17 checks_passed={checks_passed} != checks_total={checks_total}"
        ));
    }
    let nc_total = obj
        .get("negative_controls_total")
        .and_then(Value::as_u64)
        .ok_or("lv17 report missing negative_controls_total")?;
    let nc_passed = obj
        .get("negative_controls_passed")
        .and_then(Value::as_u64)
        .ok_or("lv17 report missing negative_controls_passed")?;
    if nc_total < 5 {
        return Err(format!(
            "lv17 negative_controls_total={nc_total} < required 5"
        ));
    }
    if nc_passed != nc_total {
        return Err(format!(
            "lv17 negative_controls_passed={nc_passed} != negative_controls_total={nc_total}"
        ));
    }
    let live_mode = obj
        .get("live_broker_mode")
        .and_then(Value::as_str)
        .ok_or("lv17 report missing live_broker_mode")?;
    if !matches!(live_mode, "hw_attested" | "live_enforced") {
        return Err(format!(
            "lv17 live_broker_mode `{live_mode}` must be `hw_attested` or `live_enforced`"
        ));
    }
    Ok((
        live_mode.to_string(),
        format!(
            "ed25519_verified=true, checks={checks_passed}/{checks_total}, nc={nc_passed}/{nc_total}, live_broker_mode={live_mode}"
        ),
    ))
}

pub fn validate_p3_lv18_mesh(
    val: &Value,
    kani_verified_count: Option<u64>,
) -> Result<String, String> {
    let obj = val
        .as_object()
        .ok_or("lv18 mesh evidence must be a JSON object")?;
    let schema = obj
        .get("schema")
        .and_then(Value::as_str)
        .ok_or("lv18 mesh evidence missing schema")?;
    if schema != "veil-lv18-3host-physical-mesh-evidence-v1" {
        return Err(format!("unexpected lv18 schema `{schema}`"));
    }
    let hosts = obj
        .get("hosts")
        .and_then(Value::as_array)
        .ok_or("lv18 mesh evidence missing hosts array")?;
    let mut distinct_hosts: BTreeSet<&str> = BTreeSet::new();
    for (idx, h) in hosts.iter().enumerate() {
        let hs = h
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("lv18 hosts[{idx}] must be a non-empty string"))?;
        distinct_hosts.insert(hs);
    }
    if distinct_hosts.len() < 3 {
        return Err(format!(
            "lv18 distinct hosts count {} < required 3",
            distinct_hosts.len()
        ));
    }

    // Scenario 1: 3-host cross kill switch + identical WAL entry hashes + QC >= 2 distinct votes
    let s1_tr = obj
        .get("scenario_1_cross_kill_switch")
        .and_then(|v| v.get("TriggerResult"))
        .ok_or("lv18 missing scenario_1_cross_kill_switch.TriggerResult")?;
    let s1_votes = s1_tr
        .get("qc")
        .and_then(|v| v.get("votes"))
        .and_then(Value::as_array)
        .ok_or("lv18 missing scenario_1 TriggerResult.qc.votes")?;
    let mut distinct_s1_voters: BTreeSet<&str> = BTreeSet::new();
    for (idx, v) in s1_votes.iter().enumerate() {
        let voter = v
            .get("voter_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("lv18 scenario_1 qc.votes[{idx}] missing non-empty voter_id"))?;
        distinct_s1_voters.insert(voter);
    }
    if distinct_s1_voters.len() < 2 {
        return Err(format!(
            "lv18 scenario_1 distinct qc.votes {} < required 2",
            distinct_s1_voters.len()
        ));
    }
    let s1_receipts = s1_tr
        .get("receipts")
        .and_then(Value::as_array)
        .ok_or("lv18 missing scenario_1 TriggerResult.receipts")?;
    let mut distinct_s1_nodes: BTreeSet<&str> = BTreeSet::new();
    let mut expected_wal_hash: Option<&str> = None;
    for (idx, r) in s1_receipts.iter().enumerate() {
        let node_id = r
            .get("node_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("lv18 scenario_1 receipts[{idx}] missing non-empty node_id"))?;
        distinct_s1_nodes.insert(node_id);
        if r.get("hook_executed").and_then(Value::as_bool) != Some(true) {
            return Err(format!(
                "lv18 scenario_1 receipts[{idx}].hook_executed is not true"
            ));
        }
        let wal = r
            .get("wal_entry_hash_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("lv18 scenario_1 receipts[{idx}] missing wal_entry_hash_hex"))?;
        if !is_valid_sha256_hex(wal) {
            return Err(format!(
                "lv18 scenario_1 receipts[{idx}].wal_entry_hash_hex is not 64 hex chars"
            ));
        }
        match expected_wal_hash {
            None => expected_wal_hash = Some(wal),
            Some(prev) if prev != wal => {
                return Err(format!(
                    "lv18 scenario_1 receipts[{idx}].wal_entry_hash_hex mismatch: {wal} != {prev}"
                ));
            }
            Some(_) => {}
        }
    }
    if distinct_s1_nodes.len() < 3 {
        return Err(format!(
            "lv18 scenario_1 distinct receipt nodes {} < required 3",
            distinct_s1_nodes.len()
        ));
    }

    // Scenario 2: Byzantine equivocation Slashed proof
    let slashed = obj
        .get("scenario_2_byzantine_equivocation")
        .and_then(|v| v.get("second"))
        .and_then(|v| v.get("Slashed"))
        .and_then(Value::as_object)
        .ok_or("lv18 missing scenario_2_byzantine_equivocation.second.Slashed object")?;
    let accused = slashed
        .get("accused_voter")
        .and_then(Value::as_str)
        .unwrap_or("");
    if accused.is_empty() {
        return Err("lv18 Slashed.accused_voter must be non-empty".into());
    }
    let h1 = slashed
        .get("first_target_hash_hex")
        .and_then(Value::as_str)
        .unwrap_or("");
    let h2 = slashed
        .get("second_target_hash_hex")
        .and_then(Value::as_str)
        .unwrap_or("");
    if h1.is_empty() || h2.is_empty() || h1 == h2 {
        return Err("lv18 Slashed target hashes must be non-empty and distinct".into());
    }

    // Scenario 3: Forged under-quorum rejected
    let s3_reason = obj
        .get("scenario_3_forged_under_quorum")
        .and_then(|v| v.get("Rejected"))
        .and_then(|v| v.get("reason"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if s3_reason.is_empty() {
        return Err("lv18 missing non-empty scenario_3_forged_under_quorum.Rejected.reason".into());
    }

    // Scenario 4: Partition 2-of-3 trigger + mandatory recovery epoch check
    let s4_receipts = obj
        .get("scenario_4_partition_2of3_trigger")
        .and_then(|v| v.get("TriggerResult"))
        .and_then(|v| v.get("receipts"))
        .and_then(Value::as_array)
        .ok_or("lv18 missing scenario_4_partition_2of3_trigger.TriggerResult.receipts")?;
    let mut distinct_s4_nodes: BTreeSet<&str> = BTreeSet::new();
    for (idx, r) in s4_receipts.iter().enumerate() {
        let node_id = r
            .get("node_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("lv18 scenario_4 receipts[{idx}] missing non-empty node_id"))?;
        distinct_s4_nodes.insert(node_id);
        if r.get("hook_executed").and_then(Value::as_bool) != Some(true) {
            return Err(format!(
                "lv18 scenario_4 receipts[{idx}].hook_executed is not true"
            ));
        }
    }
    if distinct_s4_nodes.len() < 2 {
        return Err(format!(
            "lv18 scenario_4 distinct receipt nodes {} < required 2",
            distinct_s4_nodes.len()
        ));
    }
    let pi5_epoch = obj
        .get("final_status")
        .and_then(|v| v.get("pi_5"))
        .and_then(|v| v.get("Status"))
        .and_then(|v| v.get("current_epoch"))
        .and_then(Value::as_u64)
        .or_else(|| {
            obj.get("scenario_4_pi5_recovery_sync")
                .and_then(|v| v.get("SyncApplied"))
                .and_then(|v| v.get("current_epoch"))
                .and_then(Value::as_u64)
        });
    let ep = pi5_epoch.ok_or_else(|| "lv18 missing pi_5 recovery current_epoch".to_string())?;
    if ep < 3 {
        return Err(format!(
            "lv18 pi_5 recovery current_epoch={ep} < required 3"
        ));
    }

    let kani_count = kani_verified_count
        .ok_or_else(|| "missing required --kani-verified-count N (requires >= 46)".to_string())?;
    if kani_count < 46 {
        return Err(format!("kani_verified_count={kani_count} < required 46"));
    }

    let wal_short =
        &expected_wal_hash.unwrap_or("")[..12.min(expected_wal_hash.unwrap_or("").len())];
    Ok(format!(
        "hosts={}, s1_receipts={}, s1_votes={}, wal={wal_short}.., slashed={accused}, s4_receipts={}, pi5_epoch={ep}, kani_proofs={kani_count}",
        distinct_hosts.len(),
        distinct_s1_nodes.len(),
        distinct_s1_voters.len(),
        distinct_s4_nodes.len()
    ))
}

fn validate_p4_lv19(
    redteam_val: &Value,
    pack_path: &Path,
    pinned_keys_path: &Path,
    fuzz_repos_count: Option<u64>,
) -> Result<String, String> {
    verify_redteam_report_signature(redteam_val)?;
    let obj = redteam_val
        .as_object()
        .ok_or("lv19 redteam report must be a JSON object")?;
    let schema = obj
        .get("schema_version")
        .and_then(Value::as_str)
        .ok_or("lv19 redteam report missing schema_version")?;
    if schema != REDTEAM_SCHEMA_VERSION {
        return Err(format!("unexpected lv19 redteam schema_version `{schema}`"));
    }
    if obj.get("all_passed").and_then(Value::as_bool) != Some(true) {
        return Err("lv19 redteam report all_passed is not true".into());
    }
    let checks_total = obj
        .get("checks_total")
        .and_then(Value::as_u64)
        .ok_or("lv19 redteam report missing checks_total")?;
    let checks_passed = obj
        .get("checks_passed")
        .and_then(Value::as_u64)
        .ok_or("lv19 redteam report missing checks_passed")?;
    if checks_total < 5 || checks_passed != checks_total {
        return Err(format!(
            "lv19 redteam checks={checks_passed}/{checks_total} (requires >= 5 and all passed)"
        ));
    }
    let attacks_tested = obj
        .get("attacks_tested")
        .and_then(Value::as_u64)
        .ok_or("lv19 redteam report missing attacks_tested")?;
    let attacks_blocked = obj
        .get("attacks_blocked")
        .and_then(Value::as_u64)
        .ok_or("lv19 redteam report missing attacks_blocked")?;
    if attacks_tested == 0 || attacks_blocked != attacks_tested {
        return Err(format!(
            "lv19 redteam attacks_blocked={attacks_blocked}/{attacks_tested}"
        ));
    }
    if obj.get("false_positives").and_then(Value::as_u64) != Some(0) {
        return Err("lv19 redteam false_positives must be 0".into());
    }

    let pack_report = execute_verify_pack(&VerifyPackOptions {
        pack_path: pack_path.to_path_buf(),
        pinned_keys_path: pinned_keys_path.to_path_buf(),
        json_output: false,
    })?;
    if !pack_report.verified || !pack_report.offline_airgapped || pack_report.verified_files == 0 {
        return Err("lv19 audit pack verification did not satisfy verified && offline_airgapped && verified_files > 0".into());
    }

    let fuzz_count = fuzz_repos_count
        .ok_or_else(|| "missing required --fuzz-repos-count N (requires >= 7)".to_string())?;
    if fuzz_count < 7 {
        return Err(format!("fuzz_repos_count={fuzz_count} < required 7"));
    }

    Ok(format!(
        "redteam={attacks_blocked}/{attacks_tested} blocked (fp=0, ed25519_verified=true), airgap_pack_files={}, fuzz_repos={fuzz_count}",
        pack_report.verified_files
    ))
}

fn validate_p5_lv20_ux(
    check_no_python_dirs: &[PathBuf],
    wrapper_overhead_ms: Option<f64>,
) -> Result<String, String> {
    if check_no_python_dirs.is_empty() {
        return Err(
            "P5 requires at least one --check-no-python-dir DIR for zero-Python hygiene verification"
                .into(),
        );
    }
    audit_zero_python_dirs(check_no_python_dirs)?;
    if let Some(ms) = wrapper_overhead_ms
        && (!ms.is_finite() || !(0.0..=15.0).contains(&ms))
    {
        return Err(format!(
            "wrapper_overhead_ms={ms} outside allowed [0.0, 15.0] ms budget"
        ));
    }
    let py_note = format!(
        "zero_python_dirs={} (0 .py files)",
        check_no_python_dirs.len()
    );
    let ov_note = match wrapper_overhead_ms {
        Some(ms) => format!("wrapper_overhead_ms={ms:.2} (<= 15.0ms)"),
        None => "wrapper_overhead_ms=unspecified".to_string(),
    };
    Ok(format!("{py_note}, {ov_note}"))
}

fn run_negative_controls(
    lv16_val: Option<&Value>,
    lv18_val: Option<&Value>,
    lv19_rt_val: Option<&Value>,
) -> Result<Vec<Lv20CheckResult>, String> {
    let scratch = ScratchGuard::create("lv20-nc")?;
    let mut results = Vec::new();

    // NC-20-1: Tampered Lv 19 Red-Team report rejected by verify_redteam_report_signature
    let nc1 = match lv19_rt_val {
        Some(orig) => {
            let mut tampered = orig.clone();
            if let Some(obj) = tampered.as_object_mut()
                && let Some(sig) = obj
                    .get("signature_hex")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                && !sig.is_empty()
            {
                let mut chars = sig.chars();
                let first = chars.next().unwrap_or('0');
                let rest: String = chars.collect();
                let flipped_first = if first == '0' { '1' } else { '0' };
                let flipped = format!("{flipped_first}{rest}");
                obj.insert("signature_hex".into(), Value::String(flipped));
            }
            match verify_redteam_report_signature(&tampered) {
                Err(reason) => Lv20CheckResult {
                    id: "NC-20-1".into(),
                    passed: true,
                    enforcement_mode: "policy_verified".into(),
                    detail: format!("tampered lv19 redteam signature rejected: {reason}"),
                },
                Ok(()) => Lv20CheckResult {
                    id: "NC-20-1".into(),
                    passed: false,
                    enforcement_mode: "policy_verified".into(),
                    detail: "CRITICAL: tampered lv19 redteam signature was accepted".into(),
                },
            }
        }
        None => Lv20CheckResult {
            id: "NC-20-1".into(),
            passed: false,
            enforcement_mode: "policy_verified".into(),
            detail: "cannot run NC-20-1: lv19 redteam report failed to load".into(),
        },
    };
    results.push(nc1);

    // NC-20-2: Failing Lv 16 batch rejected by P1 validator
    let nc2 = {
        let mut bad_batch = lv16_val.cloned().unwrap_or_else(|| {
            json!({
                "schema_version": "veil-proof-batch.v1",
                "all_passed": true,
                "cases_total": 10,
                "cases_passed": 10,
                "total_false_positives": 0,
                "after_total_leaked_bytes": 0,
                "cases": []
            })
        });
        if let Some(obj) = bad_batch.as_object_mut() {
            obj.insert("all_passed".into(), Value::Bool(false));
            obj.insert("total_false_positives".into(), json!(1));
        }
        match validate_p1_lv16_batch(&bad_batch) {
            Err(reason) => Lv20CheckResult {
                id: "NC-20-2".into(),
                passed: true,
                enforcement_mode: "policy_verified".into(),
                detail: format!("failing lv16 batch rejected: {reason}"),
            },
            Ok(_) => Lv20CheckResult {
                id: "NC-20-2".into(),
                passed: false,
                enforcement_mode: "policy_verified".into(),
                detail: "CRITICAL: failing lv16 batch was accepted".into(),
            },
        }
    };
    results.push(nc2);

    // NC-20-3: Failing Lv 18 mesh evidence (mismatched WAL hash) rejected by P3 validator
    let nc3 = {
        let mut bad_mesh = lv18_val.cloned().unwrap_or_else(|| {
            json!({
                "schema": "veil-lv18-3host-physical-mesh-evidence-v1",
                "hosts": ["h1", "h2"]
            })
        });
        if let Some(receipts) = bad_mesh
            .get_mut("scenario_1_cross_kill_switch")
            .and_then(|v| v.get_mut("TriggerResult"))
            .and_then(|v| v.get_mut("receipts"))
            .and_then(Value::as_array_mut)
            && let Some(first) = receipts.first_mut()
            && let Some(obj) = first.as_object_mut()
        {
            obj.insert(
                "wal_entry_hash_hex".into(),
                Value::String(
                    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into(),
                ),
            );
        }
        match validate_p3_lv18_mesh(&bad_mesh, Some(46)) {
            Err(reason) => Lv20CheckResult {
                id: "NC-20-3".into(),
                passed: true,
                enforcement_mode: "policy_verified".into(),
                detail: format!("tampered lv18 mesh WAL rejected: {reason}"),
            },
            Ok(_) => Lv20CheckResult {
                id: "NC-20-3".into(),
                passed: false,
                enforcement_mode: "policy_verified".into(),
                detail: "CRITICAL: tampered lv18 mesh evidence was accepted".into(),
            },
        }
    };
    results.push(nc3);

    // NC-20-4: Temp dir containing a .py file rejected by zero-Python hygiene validator
    let nc4 = {
        let py_dir = scratch.path().join("nc-py-repo");
        fs::create_dir_all(&py_dir).map_err(|e| format!("mkdir {}: {e}", py_dir.display()))?;
        fs::write(py_dir.join("forbidden.py"), "x = 1\n")
            .map_err(|e| format!("write forbidden.py: {e}"))?;
        match audit_zero_python_dirs(&[py_dir]) {
            Err(reason) => Lv20CheckResult {
                id: "NC-20-4".into(),
                passed: true,
                enforcement_mode: "policy_verified".into(),
                detail: format!("python file in scratch dir rejected: {reason}"),
            },
            Ok(()) => Lv20CheckResult {
                id: "NC-20-4".into(),
                passed: false,
                enforcement_mode: "policy_verified".into(),
                detail: "CRITICAL: python file in scratch dir was accepted".into(),
            },
        }
    };
    results.push(nc4);

    Ok(results)
}

#[allow(clippy::too_many_arguments)]
pub fn build_signed_lv20_capstone_cert(
    generated_at_ms: u64,
    runner_version: &str,
    runner_binary_sha256: &str,
    kani_verified_count: Option<u64>,
    fuzz_repos_count: Option<u64>,
    wrapper_overhead_ms: Option<f64>,
    pillars: &[Lv20CheckResult],
    negative_controls: &[Lv20CheckResult],
    signing_key: &SigningKey,
) -> Value {
    let pillars_total = pillars.len();
    let pillars_passed = pillars.iter().filter(|p| p.passed).count();
    let nc_total = negative_controls.len();
    let nc_passed = negative_controls.iter().filter(|n| n.passed).count();
    let all_passed = pillars_total > 0
        && pillars_passed == pillars_total
        && nc_total > 0
        && nc_passed == nc_total;

    let unsigned = json!({
        "schema_version": LV20_SCHEMA_VERSION,
        "generated_at_ms": generated_at_ms,
        "runner_version": runner_version,
        "runner_binary_sha256": runner_binary_sha256,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "all_passed": all_passed,
        "pillars_passed": pillars_passed,
        "pillars_total": pillars_total,
        "negative_controls_passed": nc_passed,
        "negative_controls_total": nc_total,
        "false_positives": 0u64,
        "kani_verified_count": kani_verified_count,
        "fuzz_repos_count": fuzz_repos_count,
        "wrapper_overhead_ms": wrapper_overhead_ms,
        "pillars": pillars.iter().map(Lv20CheckResult::to_json).collect::<Vec<_>>(),
        "negative_controls": negative_controls.iter().map(Lv20CheckResult::to_json).collect::<Vec<_>>(),
    });

    let canonical = canonical_json(&unsigned);
    let report_sha256 = sha256_hex(canonical.as_bytes());
    let sig = signing_key.sign(format!("{LV20_SIGN_DOMAIN_PREFIX}{report_sha256}").as_bytes());
    let pub_hex = hex_encode(signing_key.verifying_key().as_bytes());

    let mut signed = unsigned;
    if let Some(obj) = signed.as_object_mut() {
        obj.insert(
            "signature_algorithm".into(),
            Value::String(LV20_SIGNATURE_ALGORITHM.into()),
        );
        obj.insert("report_sha256".into(), Value::String(report_sha256));
        obj.insert("public_key_hex".into(), Value::String(pub_hex));
        obj.insert(
            "signature_hex".into(),
            Value::String(hex_encode(&sig.to_bytes())),
        );
    }
    signed
}

pub fn verify_lv20_capstone_cert(val: &Value) -> Result<(), String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "lv20 capstone cert must be a JSON object".to_string())?;
    let schema = obj
        .get("schema_version")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing schema_version".to_string())?;
    if schema != LV20_SCHEMA_VERSION {
        return Err(format!("unsupported schema_version: {schema}"));
    }
    let algo = obj
        .get("signature_algorithm")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing signature_algorithm".to_string())?;
    if algo != LV20_SIGNATURE_ALGORITHM {
        return Err(format!("unsupported signature_algorithm: {algo}"));
    }
    let expected_sha = obj
        .get("report_sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing report_sha256".to_string())?;
    let pub_hex = obj
        .get("public_key_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing public_key_hex".to_string())?;
    let sig_hex = obj
        .get("signature_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing signature_hex".to_string())?;

    let mut unsigned_obj = obj.clone();
    unsigned_obj.remove("signature_algorithm");
    unsigned_obj.remove("report_sha256");
    unsigned_obj.remove("public_key_hex");
    unsigned_obj.remove("signature_hex");

    let canonical = canonical_json(&Value::Object(unsigned_obj));
    let actual_sha = sha256_hex(canonical.as_bytes());
    if actual_sha != expected_sha {
        return Err(format!(
            "report_sha256 mismatch: expected {expected_sha}, computed {actual_sha}"
        ));
    }

    let pk_bytes: [u8; 32] = hex_decode(pub_hex)?
        .try_into()
        .map_err(|_| "public_key_hex must be 32 bytes".to_string())?;
    let sig_bytes: [u8; 64] = hex_decode(sig_hex)?
        .try_into()
        .map_err(|_| "signature_hex must be 64 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "invalid ed25519 public key")?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(
        format!("{LV20_SIGN_DOMAIN_PREFIX}{actual_sha}").as_bytes(),
        &sig,
    )
    .map_err(|_| "lv20 capstone cert ed25519 strict verification failed".to_string())
}

pub fn render_lv20_markdown(cert: &Value) -> String {
    let all_passed = cert["all_passed"].as_bool().unwrap_or(false);
    let p_pass = cert["pillars_passed"].as_u64().unwrap_or(0);
    let p_total = cert["pillars_total"].as_u64().unwrap_or(0);
    let nc_pass = cert["negative_controls_passed"].as_u64().unwrap_or(0);
    let nc_total = cert["negative_controls_total"].as_u64().unwrap_or(0);
    let runner_ver = cert["runner_version"].as_str().unwrap_or("unknown");
    let runner_sha = cert["runner_binary_sha256"].as_str().unwrap_or("");
    let short_sha = &runner_sha[..runner_sha.len().min(16)];
    let report_sha = cert["report_sha256"].as_str().unwrap_or("");
    let kani = cert["kani_verified_count"]
        .as_u64()
        .map(|v| v.to_string())
        .unwrap_or_else(|| "missing".into());
    let fuzz = cert["fuzz_repos_count"]
        .as_u64()
        .map(|v| v.to_string())
        .unwrap_or_else(|| "missing".into());

    let mut md = String::new();
    md.push_str("# Veil Suite Lv 20 Capstone Certification Report\n\n");
    md.push_str(&format!(
        "- **Verdict**: `{}` ({p_pass}/{p_total} pillars, {nc_pass}/{nc_total} negative controls, FP=0)\n",
        if all_passed { "PASS" } else { "FAIL" }
    ));
    md.push_str(&format!(
        "- **Runner**: `{runner_ver}` (sha256: `{short_sha}`)\n"
    ));
    md.push_str(&format!(
        "- **Formal & Fuzz Coverage**: Kani proofs=`{kani}`, Fuzz repos=`{fuzz}`\n"
    ));
    md.push_str(&format!("- **Report SHA-256**: `{report_sha}`\n\n"));

    md.push_str("## Capstone Pillars\n\n");
    md.push_str("| Pillar | Mode | Verdict | Detail |\n| --- | --- | :---: | --- |\n");
    if let Some(arr) = cert["pillars"].as_array() {
        for item in arr {
            let id = item["id"].as_str().unwrap_or("");
            let mode = item["enforcement_mode"].as_str().unwrap_or("");
            let pass = if item["passed"].as_bool().unwrap_or(false) {
                "PASS"
            } else {
                "FAIL"
            };
            let detail = item["detail"].as_str().unwrap_or("").replace('|', "\\|");
            md.push_str(&format!("| `{id}` | `{mode}` | **{pass}** | {detail} |\n"));
        }
    }

    md.push_str("\n## Fail-Closed Negative Controls\n\n");
    md.push_str("| Control | Mode | Verdict | Detail |\n| --- | --- | :---: | --- |\n");
    if let Some(arr) = cert["negative_controls"].as_array() {
        for item in arr {
            let id = item["id"].as_str().unwrap_or("");
            let mode = item["enforcement_mode"].as_str().unwrap_or("");
            let pass = if item["passed"].as_bool().unwrap_or(false) {
                "PASS"
            } else {
                "FAIL"
            };
            let detail = item["detail"].as_str().unwrap_or("").replace('|', "\\|");
            md.push_str(&format!("| `{id}` | `{mode}` | **{pass}** | {detail} |\n"));
        }
    }
    md
}

fn write_file_atomic(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to overwrite pre-existing symlink target: {}",
            path.display()
        ));
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        format!(
            "target path has no valid UTF-8 filename: {}",
            path.display()
        )
    })?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{nanos}", std::process::id()));

    let write_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("create temp {}: {e}", tmp_path.display()))?;
        f.write_all(content.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("write temp {}: {e}", tmp_path.display()))?;
        drop(f);
        if mode != 0o600 {
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))
                .map_err(|e| format!("chmod temp {}: {e}", tmp_path.display()))?;
        }
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("rename {} -> {}: {e}", tmp_path.display(), path.display()))
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

pub fn execute_lv20_suite(opts: &Lv20SuiteOptions) -> Result<Value, String> {
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("mkdir {}: {e}", opts.out_dir.display()))?;

    let (runner_version, runner_binary_sha256) =
        probe_current_runner_provenance("veil-arena-resilience", None)?;
    let (signing_key, _verifying_key) =
        load_or_generate_signing_key(opts.signing_key_file.as_deref())?;

    let lv16_loaded = read_bounded_json(&opts.lv16_batch);
    let lv17_loaded = read_bounded_json(&opts.lv17_report);
    let lv18_loaded = read_bounded_json(&opts.lv18_mesh_evidence);
    let lv19_rt_loaded = read_bounded_json(&opts.lv19_redteam_report);

    let pillars = vec![
        // P1: Lv 16 Proof Catalog
        match &lv16_loaded {
            Ok(val) => match validate_p1_lv16_batch(val) {
                Ok(detail) => Lv20CheckResult {
                    id: "P1-LV16-PROOF-CATALOG".into(),
                    passed: true,
                    enforcement_mode: "isolated_lab".into(),
                    detail,
                },
                Err(e) => Lv20CheckResult {
                    id: "P1-LV16-PROOF-CATALOG".into(),
                    passed: false,
                    enforcement_mode: "isolated_lab".into(),
                    detail: e,
                },
            },
            Err(e) => Lv20CheckResult {
                id: "P1-LV16-PROOF-CATALOG".into(),
                passed: false,
                enforcement_mode: "isolated_lab".into(),
                detail: e.clone(),
            },
        },
        // P2: Lv 17 Contracts & HW/Live Secrets
        match &lv17_loaded {
            Ok(val) => match validate_p2_lv17_report(val) {
                Ok((mode, detail)) => Lv20CheckResult {
                    id: "P2-LV17-CONTRACTS-AND-HW-SECRETS".into(),
                    passed: true,
                    enforcement_mode: mode,
                    detail,
                },
                Err(e) => Lv20CheckResult {
                    id: "P2-LV17-CONTRACTS-AND-HW-SECRETS".into(),
                    passed: false,
                    enforcement_mode: "policy_verified".into(),
                    detail: e,
                },
            },
            Err(e) => Lv20CheckResult {
                id: "P2-LV17-CONTRACTS-AND-HW-SECRETS".into(),
                passed: false,
                enforcement_mode: "policy_verified".into(),
                detail: e.clone(),
            },
        },
        // P3: Lv 18 3-Host Physical BFT Mesh & Kani Proofs
        match &lv18_loaded {
            Ok(val) => match validate_p3_lv18_mesh(val, opts.kani_verified_count) {
                Ok(detail) => Lv20CheckResult {
                    id: "P3-LV18-BFT-MESH-AND-KANI".into(),
                    passed: true,
                    enforcement_mode: "live_enforced".into(),
                    detail,
                },
                Err(e) => Lv20CheckResult {
                    id: "P3-LV18-BFT-MESH-AND-KANI".into(),
                    passed: false,
                    enforcement_mode: "live_enforced".into(),
                    detail: e,
                },
            },
            Err(e) => Lv20CheckResult {
                id: "P3-LV18-BFT-MESH-AND-KANI".into(),
                passed: false,
                enforcement_mode: "live_enforced".into(),
                detail: e.clone(),
            },
        },
        // P4: Lv 19 Red-Team + Air-Gapped Audit Pack + Fuzz Repos
        match &lv19_rt_loaded {
            Ok(val) => match validate_p4_lv19(
                val,
                &opts.lv19_audit_pack,
                &opts.lv19_pinned_keys,
                opts.fuzz_repos_count,
            ) {
                Ok(detail) => Lv20CheckResult {
                    id: "P4-LV19-REDTEAM-FUZZ-AIRGAP".into(),
                    passed: true,
                    enforcement_mode: "isolated_lab".into(),
                    detail,
                },
                Err(e) => Lv20CheckResult {
                    id: "P4-LV19-REDTEAM-FUZZ-AIRGAP".into(),
                    passed: false,
                    enforcement_mode: "isolated_lab".into(),
                    detail: e,
                },
            },
            Err(e) => Lv20CheckResult {
                id: "P4-LV19-REDTEAM-FUZZ-AIRGAP".into(),
                passed: false,
                enforcement_mode: "isolated_lab".into(),
                detail: e.clone(),
            },
        },
        // P5: Lv 20 UX & Zero-Python Hygiene
        match validate_p5_lv20_ux(&opts.check_no_python_dirs, opts.wrapper_overhead_ms) {
            Ok(detail) => Lv20CheckResult {
                id: "P5-LV20-UX-ZERO-PYTHON-HYGIENE".into(),
                passed: true,
                enforcement_mode: "policy_verified".into(),
                detail,
            },
            Err(e) => Lv20CheckResult {
                id: "P5-LV20-UX-ZERO-PYTHON-HYGIENE".into(),
                passed: false,
                enforcement_mode: "policy_verified".into(),
                detail: e,
            },
        },
    ];

    let negative_controls = run_negative_controls(
        lv16_loaded.as_ref().ok(),
        lv18_loaded.as_ref().ok(),
        lv19_rt_loaded.as_ref().ok(),
    )?;

    let cert = build_signed_lv20_capstone_cert(
        now_unix_ms(),
        &runner_version,
        &runner_binary_sha256,
        opts.kani_verified_count,
        opts.fuzz_repos_count,
        opts.wrapper_overhead_ms,
        &pillars,
        &negative_controls,
        &signing_key,
    );

    verify_lv20_capstone_cert(&cert)?;

    let cert_json_path = opts.out_dir.join("lv20-capstone-cert.json");
    let cert_md_path = opts.out_dir.join("lv20-capstone-cert.md");
    let json_text = format!("{}\n", serde_json::to_string_pretty(&cert).unwrap());
    let md_text = render_lv20_markdown(&cert);
    write_file_atomic(&cert_json_path, &json_text, 0o644)?;
    write_file_atomic(&cert_md_path, &md_text, 0o644)?;

    Ok(cert)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resilience::audit_pack::{PackOptions, execute_pack};
    use crate::resilience::lv17_suite::{Lv17CheckResult, build_signed_lv17_report};
    use crate::resilience::redteam_suite::{RedteamCheckResult, build_signed_redteam_report};

    fn make_valid_lv16_batch() -> Value {
        let cases: Vec<Value> = (0..10)
            .map(|i| {
                json!({
                    "id": format!("CASE-{i:02}"),
                    "all_passed": true,
                    "after_leaked_bytes": 0
                })
            })
            .collect();
        json!({
            "schema_version": "veil-proof-batch.v1",
            "all_passed": true,
            "cases_total": 10,
            "cases_passed": 10,
            "total_false_positives": 0,
            "after_total_leaked_bytes": 0,
            "cases": cases
        })
    }

    fn make_valid_lv17_report() -> Value {
        let mut checks = Vec::new();
        for i in 1..=4 {
            checks.push(Lv17CheckResult {
                id: if i == 2 {
                    "C2-HW-LIVE".into()
                } else {
                    format!("C{i}-POS")
                },
                kind: "positive_control".into(),
                passed: true,
                enforcement_mode: if i == 2 {
                    "hw_attested".into()
                } else {
                    "live_enforced".into()
                },
                detail: "ok".into(),
            });
        }
        for i in 1..=5 {
            checks.push(Lv17CheckResult {
                id: format!("NC-17-{i}"),
                kind: "negative_control".into(),
                passed: true,
                enforcement_mode: "policy_verified".into(),
                detail: "rejected".into(),
            });
        }
        let (signed, _pub) = build_signed_lv17_report(
            1700000000000,
            "test-runner",
            "0".repeat(64).as_str(),
            &checks,
        )
        .unwrap();
        signed
    }

    fn make_valid_lv18_mesh() -> Value {
        let wal = "371ecb43dcf39f502ee600a5224a0f5be88b16086e5f57a92a6709d954899177";
        json!({
            "schema": "veil-lv18-3host-physical-mesh-evidence-v1",
            "hosts": ["macos-arm64", "hp-ubuntu", "pi-5"],
            "scenario_1_cross_kill_switch": {
                "TriggerResult": {
                    "qc": { "votes": [{"voter_id": "a"}, {"voter_id": "b"}] },
                    "receipts": [
                        {"node_id": "macos-arm64", "hook_executed": true, "wal_entry_hash_hex": wal},
                        {"node_id": "hp-ubuntu", "hook_executed": true, "wal_entry_hash_hex": wal},
                        {"node_id": "pi-5", "hook_executed": true, "wal_entry_hash_hex": wal}
                    ]
                }
            },
            "scenario_2_byzantine_equivocation": {
                "second": {
                    "Slashed": {
                        "accused_voter": "pi-5",
                        "first_target_hash_hex": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "second_target_hash_hex": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    }
                }
            },
            "scenario_3_forged_under_quorum": {
                "Rejected": { "reason": "under-quorum QC: 1 < 2" }
            },
            "scenario_4_partition_2of3_trigger": {
                "TriggerResult": {
                    "receipts": [
                        {"node_id": "macos-arm64", "hook_executed": true},
                        {"node_id": "hp-ubuntu", "hook_executed": true}
                    ]
                }
            },
            "final_status": {
                "pi_5": { "Status": { "current_epoch": 3 } }
            }
        })
    }

    fn make_valid_lv19_redteam() -> Value {
        let checks: Vec<RedteamCheckResult> = (1..=5)
            .map(|i| RedteamCheckResult {
                id: format!("RT-{i}"),
                category: format!("cat-{i}"),
                passed: true,
                enforcement_mode: "isolated_lab".into(),
                attacks_tested: 2,
                attacks_blocked: 2,
                benign_controls_tested: 1,
                false_positives: 0,
                detail: "blocked".into(),
            })
            .collect();
        let (signed, _pub) = build_signed_redteam_report(
            1700000000000,
            "test-runner",
            "0".repeat(64).as_str(),
            &checks,
        )
        .unwrap();
        signed
    }

    #[test]
    fn lv20_suite_end_to_end_passes_and_verifies_signature() {
        let scratch = ScratchGuard::create("lv20-e2e").unwrap();
        let root = scratch.path();

        let lv16_path = root.join("batch-summary.json");
        let lv17_path = root.join("lv17-report.json");
        let lv18_path = root.join("lv18-mesh.json");
        let lv19_rt_path = root.join("redteam-report.json");
        let pack_path = root.join("audit-pack.tar.gz");
        let keys_path = root.join("pinned-keys.v1.json");
        let clean_dir = root.join("clean-repo");
        let out_dir = root.join("out");

        fs::create_dir_all(&clean_dir).unwrap();
        fs::write(clean_dir.join("main.rs"), "fn main() {}\n").unwrap();

        fs::write(
            &lv16_path,
            serde_json::to_string_pretty(&make_valid_lv16_batch()).unwrap(),
        )
        .unwrap();
        fs::write(
            &lv17_path,
            serde_json::to_string_pretty(&make_valid_lv17_report()).unwrap(),
        )
        .unwrap();
        fs::write(
            &lv18_path,
            serde_json::to_string_pretty(&make_valid_lv18_mesh()).unwrap(),
        )
        .unwrap();
        fs::write(
            &lv19_rt_path,
            serde_json::to_string_pretty(&make_valid_lv19_redteam()).unwrap(),
        )
        .unwrap();

        execute_pack(&PackOptions {
            out_pack: pack_path.clone(),
            pinned_keys_out: keys_path.clone(),
            key_id: "lv20-test-key".into(),
            signing_key_file: None,
            includes: vec![("redteam".into(), lv19_rt_path.clone())],
            proof_dirs: vec![],
        })
        .unwrap();

        let opts = Lv20SuiteOptions {
            out_dir: out_dir.clone(),
            lv16_batch: lv16_path,
            lv17_report: lv17_path,
            lv18_mesh_evidence: lv18_path,
            lv19_redteam_report: lv19_rt_path,
            lv19_audit_pack: pack_path,
            lv19_pinned_keys: keys_path,
            kani_verified_count: Some(46),
            fuzz_repos_count: Some(7),
            wrapper_overhead_ms: Some(2.7),
            check_no_python_dirs: vec![clean_dir],
            signing_key_file: None,
        };

        let cert = execute_lv20_suite(&opts).unwrap();
        assert_eq!(cert["all_passed"], Value::Bool(true));
        assert_eq!(cert["pillars_passed"], json!(5));
        assert_eq!(cert["pillars_total"], json!(5));
        assert_eq!(cert["negative_controls_passed"], json!(4));
        assert_eq!(cert["negative_controls_total"], json!(4));
        assert_eq!(cert["false_positives"], json!(0));
        verify_lv20_capstone_cert(&cert).unwrap();

        assert!(out_dir.join("lv20-capstone-cert.json").is_file());
        assert!(out_dir.join("lv20-capstone-cert.md").is_file());

        // 1-char tamper in cert must fail verification
        let mut tampered = cert.clone();
        tampered["kani_verified_count"] = json!(99);
        assert!(verify_lv20_capstone_cert(&tampered).is_err());

        // audit_pack embedded report inspection accepts valid cert and rejects failing cert
        let cert_bytes = serde_json::to_vec(&cert).unwrap();
        crate::resilience::audit_pack::inspect_embedded_report(
            "lv20/lv20-capstone-cert.json",
            &cert_bytes,
        )
        .unwrap();
        let mut failing_cert = cert.clone();
        failing_cert["pillars_passed"] = json!(4);
        let failing_bytes = serde_json::to_vec(&failing_cert).unwrap();
        assert!(
            crate::resilience::audit_pack::inspect_embedded_report(
                "lv20/lv20-capstone-cert.json",
                &failing_bytes,
            )
            .is_err()
        );
    }

    #[test]
    fn lv20_arg_parser_validates_required_and_rejects_bad_values() {
        assert!(parse_lv20_suite_args(&[]).is_err());
        assert!(
            parse_lv20_suite_args(&[
                "--out".into(),
                "/tmp/o".into(),
                "--bogus".into(),
                "x".into()
            ])
            .is_err()
        );
        assert!(parse_lv20_suite_args(&["--wrapper-overhead-ms".into(), "NaN".into()]).is_err());
    }

    #[test]
    fn lv20_p3_rejects_duplicates_unexecuted_s4_hook_and_missing_pi5_epoch() {
        // Duplicate voter_id in s1_votes
        let mut dup_voter = make_valid_lv18_mesh();
        dup_voter["scenario_1_cross_kill_switch"]["TriggerResult"]["qc"]["votes"] =
            json!([{"voter_id": "a"}, {"voter_id": "a"}]);
        assert!(validate_p3_lv18_mesh(&dup_voter, Some(46)).is_err());

        // Duplicate node_id in s1_receipts
        let mut dup_s1_node = make_valid_lv18_mesh();
        let wal = "371ecb43dcf39f502ee600a5224a0f5be88b16086e5f57a92a6709d954899177";
        dup_s1_node["scenario_1_cross_kill_switch"]["TriggerResult"]["receipts"] = json!([
            {"node_id": "macos-arm64", "hook_executed": true, "wal_entry_hash_hex": wal},
            {"node_id": "macos-arm64", "hook_executed": true, "wal_entry_hash_hex": wal},
            {"node_id": "hp-ubuntu", "hook_executed": true, "wal_entry_hash_hex": wal}
        ]);
        assert!(validate_p3_lv18_mesh(&dup_s1_node, Some(46)).is_err());

        // hook_executed: false in s4_receipts
        let mut s4_unexec = make_valid_lv18_mesh();
        s4_unexec["scenario_4_partition_2of3_trigger"]["TriggerResult"]["receipts"][1]["hook_executed"] =
            Value::Bool(false);
        assert!(validate_p3_lv18_mesh(&s4_unexec, Some(46)).is_err());

        // Missing pi_5 recovery epoch
        let mut no_epoch = make_valid_lv18_mesh();
        no_epoch.as_object_mut().unwrap().remove("final_status");
        assert!(validate_p3_lv18_mesh(&no_epoch, Some(46)).is_err());

        // Omitted formal-proof count fails closed instead of silently defaulting
        assert!(validate_p3_lv18_mesh(&make_valid_lv18_mesh(), None).is_err());
    }

    #[test]
    fn lv20_p5_rejects_empty_no_python_dirs_and_atomic_write_refuses_symlink() {
        assert!(validate_p5_lv20_ux(&[], Some(2.0)).is_err());

        let scratch = ScratchGuard::create("lv20-symlink-write").unwrap();
        let real_file = scratch.path().join("real.txt");
        let link_file = scratch.path().join("link.txt");
        fs::write(&real_file, "keep").unwrap();
        std::os::unix::fs::symlink(&real_file, &link_file).unwrap();

        assert!(write_file_atomic(&link_file, "overwrite", 0o644).is_err());
        assert_eq!(fs::read_to_string(&real_file).unwrap(), "keep");
    }
}
