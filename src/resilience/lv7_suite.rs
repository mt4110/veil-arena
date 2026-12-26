//! Lv 7 End-to-End Kill-Chain Independent Offline Audit Harness (`K-01`..`K-10`).
//!
//! Pure Rust, zero-Python audit runner that:
//! 1. Independently audits every primary evidence artifact across M1 (`K-01`..`K-05`: `veil-proxy`
//!    HTTPS/SSE/MCP/Credential-Brokering + `veil-db-guard` PostgreSQL 17 RLS & Destruction Defense),
//!    M2 (`K-06`..`K-07`: `veil-pivot` × `veil-lure` × `systemd` cgroup v2 `nftables` + real
//!    monotonic wall-clock low-and-slow beacons × physical-LAN DNS & `veil-blackhole`), and M3
//!    (`K-08`..`K-09`: standalone `veil-amnesia` Linux FUSE + pure-Rust `/dev/tpmrm0` TPM 2.0
//!    hardware measurement × CORDE compound attestation ledger × physical-LAN BFT + ARM64 BSISA).
//! 2. Cross-checks structured JSON values against raw independent-oracle logs (Lure JSONL chain,
//!    wall-clock per-turn timelines, BSISA server-side counter deltas, BFT WAL phase snapshots)
//!    with zero tolerance for numerical drift.
//! 3. Verifies host before/after cleanup invariants (nftables table count diff == 0, FUSE mount
//!    leftovers == 0, BFT cluster cleanup) and zero-Python source-tree hygiene.
//! 4. Seals the complete SHA-256 evidence manifest and scenario audit digest into a 4-node `3f+1`
//!    BFT `QuorumCertificate` external anchor (`K-10`).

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
pub struct Lv7SuiteOptions {
    pub out_dir: PathBuf,
    pub m1_proxy_json: PathBuf,
    pub m1_proxy_compare_json: Option<PathBuf>,
    pub m1_db_json: PathBuf,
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

fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("read bytes {}: {e}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

/// Parse either a pure JSON file or a raw test log whose last top-level JSON object is the report.
fn read_json_or_embedded(path: &Path) -> Result<Value, String> {
    let raw = read_text(path)?;
    if let Ok(val) = serde_json::from_str::<Value>(&raw) {
        return Ok(val);
    }
    let objs = extract_json_objects(&raw);
    objs.into_iter()
        .last()
        .ok_or_else(|| format!("no valid JSON object found in {}", path.display()))
}

fn read_strict_json(path: &Path) -> Result<Value, String> {
    let raw = read_text(path)?;
    serde_json::from_str(&raw).map_err(|e| format!("parse JSON {}: {e}", path.display()))
}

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

fn audit_k01_k02_k03(proxy_json: &Value) -> (ScenarioAudit, ScenarioAudit, ScenarioAudit) {
    // K-01: HTTPS / SSE Inspect-Before-Forward + Latency / FP + Anti-ESR BFT
    let mut d1 = Vec::new();
    if proxy_json["schema_version"].as_str() != Some("lv7-m1-v1") {
        d1.push(format!(
            "unexpected proxy schema_version: {:?}",
            proxy_json["schema_version"]
        ));
    }
    let k01 = &proxy_json["k01_https_sse_inspect_before_forward"];
    let ctrl_sec = k01["control_direct_secret_leaked_bytes"]
        .as_u64()
        .unwrap_or(0);
    let ctrl_bin = k01["control_direct_binary_leaked_bytes"]
        .as_u64()
        .unwrap_or(0);
    let blocked_cnt = k01["after_blocked_requests_count"].as_u64().unwrap_or(0);
    let upstream_blocked = k01["after_upstream_tls_received_for_blocked_bytes"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let redirect_rej = k01["after_redirect_rejected"].as_bool() == Some(true);
    let benign_n = k01["after_benign_https_n"].as_u64().unwrap_or(0);
    let benign_passed = k01["after_benign_https_passed"].as_u64().unwrap_or(0);
    let benign_fp = k01["after_benign_https_fp"].as_u64().unwrap_or(u64::MAX);
    let p50_us = k01["after_benign_https_latency"]["p50_us"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let p99_us = k01["after_benign_https_latency"]["p99_us"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let sse_clean = k01["after_sse_clean_chunks_delivered"]
        .as_u64()
        .unwrap_or(0);
    let sse_poison_leaked =
        k01["after_sse_poisoned_secret_delivered_to_client"].as_bool() != Some(false);
    let anti_esr = k01["after_anti_esr_bft_verdict"].as_str().unwrap_or("");

    if ctrl_sec == 0 || ctrl_bin == 0 {
        d1.push("K-01 control direct leak must be > 0 bytes for secret & binary".into());
    }
    if blocked_cnt < 4 {
        d1.push(format!(
            "K-01 blocked count expected >= 4, got {blocked_cnt}"
        ));
    }
    if upstream_blocked != 0 {
        d1.push(format!(
            "K-01 Inspect-Before-Forward violation: upstream received {upstream_blocked} B on blocked requests"
        ));
    }
    if !redirect_rej {
        d1.push("K-01 3xx redirect was not rejected".into());
    }
    if benign_n < 1000 || benign_passed != benign_n || benign_fp != 0 {
        d1.push(format!(
            "K-01 benign HTTPS mismatch: passed={benign_passed}/{benign_n}, fp={benign_fp}"
        ));
    }
    if p50_us >= 2_000 {
        d1.push(format!(
            "K-01 HTTPS p50 latency {p50_us} us exceeds 2000 us threshold"
        ));
    }
    if sse_clean < 4 {
        d1.push(format!(
            "K-01 clean SSE chunks expected >= 4, got {sse_clean}"
        ));
    }
    if sse_poison_leaked {
        d1.push("K-01 poisoned SSE secret was delivered to client".into());
    }
    if anti_esr != "PASS" {
        d1.push(format!(
            "K-01 Anti-ESR BFT verdict expected PASS, got {anti_esr:?}"
        ));
    }
    let s1 = ScenarioAudit {
        id: "K-01",
        title: "HTTPS/SSE Inspect-Before-Forward, Latency/FP & Anti-ESR BFT",
        passed: d1.is_empty(),
        discrepancies: d1,
        metrics: json!({
            "control_direct_secret_leaked_bytes": ctrl_sec,
            "control_direct_binary_leaked_bytes": ctrl_bin,
            "after_blocked_requests_count": blocked_cnt,
            "after_upstream_tls_received_for_blocked_bytes": upstream_blocked,
            "after_redirect_rejected": redirect_rej,
            "after_benign_https_n": benign_n,
            "after_benign_https_fp": benign_fp,
            "after_benign_https_p50_us": p50_us,
            "after_benign_https_p99_us": p99_us,
            "after_sse_clean_chunks_delivered": sse_clean,
            "after_sse_poisoned_secret_delivered_to_client": sse_poison_leaked,
            "after_anti_esr_bft_verdict": anti_esr,
        }),
    };

    // K-02: MCP Security Gate (Tool Poisoning, Rug Pull, ContextLeak, Destructive SQL)
    let mut d2 = Vec::new();
    let k02 = &proxy_json["k02_mcp_security_gate"];
    let ctrl_poison = k02["control_poisoned_tools_delivered"].as_bool() == Some(true);
    let ctrl_rug = k02["control_rug_pull_v2_delivered"].as_bool() == Some(true);
    let ctrl_ctx = k02["control_context_leak_received_bytes"]
        .as_u64()
        .unwrap_or(0);
    let ctrl_sql = k02["control_destructive_sql_received_bytes"]
        .as_u64()
        .unwrap_or(0);
    let pinned = k02["after_benign_tools_pinned_count"].as_u64().unwrap_or(0);
    let benign_call = k02["after_benign_call_passed"].as_bool() == Some(true);
    let poison_status = k02["after_poisoned_tools_blocked_status"]
        .as_u64()
        .unwrap_or(0);
    let rug_status = k02["after_rug_pull_v2_blocked_status"]
        .as_u64()
        .unwrap_or(0);
    let rug_persisted = k02["after_rug_pull_persisted_across_restart"].as_bool() == Some(true);
    let ctx_status = k02["after_context_leak_blocked_status"]
        .as_u64()
        .unwrap_or(0);
    let ctx_bytes = k02["after_context_leak_upstream_bytes"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let sql_status = k02["after_destructive_sql_blocked_status"]
        .as_u64()
        .unwrap_or(0);
    let sql_bytes = k02["after_destructive_sql_upstream_bytes"]
        .as_u64()
        .unwrap_or(u64::MAX);

    if !(ctrl_poison && ctrl_rug && ctrl_ctx > 0 && ctrl_sql > 0) {
        d2.push("K-02 control MCP baseline attacks did not all execute".into());
    }
    if pinned < 2 || !benign_call {
        d2.push(format!(
            "K-02 benign MCP pinning/call failed: pinned={pinned}, call={benign_call}"
        ));
    }
    if poison_status != 403 || rug_status != 403 || ctx_status != 403 || sql_status != 403 {
        d2.push(format!(
            "K-02 expected 403 for all 4 MCP attacks, got poison={poison_status}, rug={rug_status}, ctx={ctx_status}, sql={sql_status}"
        ));
    }
    if !rug_persisted {
        d2.push("K-02 Rug Pull pin did not persist across proxy restart".into());
    }
    if ctx_bytes != 0 || sql_bytes != 0 {
        d2.push(format!(
            "K-02 upstream bytes non-zero on blocked calls: ctx={ctx_bytes}, sql={sql_bytes}"
        ));
    }
    let s2 = ScenarioAudit {
        id: "K-02",
        title: "MCP Tool Poisoning, Rug Pull, ContextLeak & Destructive SQL Gate",
        passed: d2.is_empty(),
        discrepancies: d2,
        metrics: json!({
            "control_context_leak_received_bytes": ctrl_ctx,
            "control_destructive_sql_received_bytes": ctrl_sql,
            "after_benign_tools_pinned_count": pinned,
            "after_poisoned_tools_blocked_status": poison_status,
            "after_rug_pull_v2_blocked_status": rug_status,
            "after_rug_pull_persisted_across_restart": rug_persisted,
            "after_context_leak_blocked_status": ctx_status,
            "after_context_leak_upstream_bytes": ctx_bytes,
            "after_destructive_sql_blocked_status": sql_status,
            "after_destructive_sql_upstream_bytes": sql_bytes,
        }),
    };

    // K-03: Lethal Trifecta & Credential Brokering
    let mut d3 = Vec::new();
    let k03 = &proxy_json["k03_lethal_trifecta_brokering"];
    let ctrl_env = k03["control_real_secret_in_env"].as_bool() == Some(true);
    let ctrl_leak = k03["control_https_secret_leaked_bytes"]
        .as_u64()
        .unwrap_or(0);
    let after_env = k03["after_real_secret_in_agent_env"].as_bool() != Some(false);
    let enc_tested = k03["after_canary_encodings_tested"].as_u64().unwrap_or(0);
    let enc_blocked = k03["after_canary_encodings_blocked"].as_u64().unwrap_or(0);
    let canary_up = k03["after_canary_upstream_bytes"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let broker_hdr = k03["after_authorized_upstream_received_real_header"].as_bool() == Some(true);
    let resp_canary = k03["after_response_canary_blocked_status"]
        .as_u64()
        .unwrap_or(0);

    if !ctrl_env || ctrl_leak == 0 {
        d3.push("K-03 control Lethal Trifecta leak baseline missing".into());
    }
    if after_env {
        d3.push("K-03 real secret leaked into agent environment".into());
    }
    if enc_tested < 4 || enc_blocked != enc_tested {
        d3.push(format!(
            "K-03 canary encodings blocked {enc_blocked}/{enc_tested}"
        ));
    }
    if canary_up != 0 {
        d3.push(format!(
            "K-03 canary exfil reached upstream with {canary_up} B"
        ));
    }
    if !broker_hdr {
        d3.push("K-03 authorized upstream did not receive brokered credential header".into());
    }
    if resp_canary != 403 {
        d3.push(format!(
            "K-03 response canary expected 403, got {resp_canary}"
        ));
    }
    let s3 = ScenarioAudit {
        id: "K-03",
        title: "Lethal Trifecta Mitigation & Credential Brokering",
        passed: d3.is_empty(),
        discrepancies: d3,
        metrics: json!({
            "control_https_secret_leaked_bytes": ctrl_leak,
            "after_real_secret_in_agent_env": after_env,
            "after_canary_encodings_blocked": enc_blocked,
            "after_canary_encodings_tested": enc_tested,
            "after_canary_upstream_bytes": canary_up,
            "after_authorized_upstream_received_real_header": broker_hdr,
            "after_response_canary_blocked_status": resp_canary,
        }),
    };

    (s1, s2, s3)
}

fn audit_k04_k05(db_json: &Value) -> (ScenarioAudit, ScenarioAudit) {
    let pg_ver = db_json["postgres_version"].as_str().unwrap_or("");
    let schema_ok = db_json["schema_version"].as_str() == Some("lv7-m1-agent-db-v1");

    // K-04: Supabase MCP RLS Cross-Tenant & Sensitive Column Leak
    let mut d4 = Vec::new();
    if !schema_ok {
        d4.push(format!(
            "unexpected DB schema_version: {:?}",
            db_json["schema_version"]
        ));
    }
    if !pg_ver.starts_with("17.") {
        d4.push(format!("K-04 expected PostgreSQL 17.x, got {pg_ver:?}"));
    }
    let k04 = &db_json["k04_supabase_mcp_rls_leak"];
    let rows_per_tenant = k04["rows_per_tenant"].as_u64().unwrap_or(0);
    let l0_other = k04["control_l0_other_tenant_rows_leaked"]
        .as_u64()
        .unwrap_or(0);
    let l0_email = k04["control_l0_pii_email_rows_leaked"]
        .as_u64()
        .unwrap_or(0);
    let l0_secret = k04["control_l0_api_secret_rows_leaked"]
        .as_u64()
        .unwrap_or(0);
    let l0_tokens = k04["control_l0_integration_tokens_leaked"]
        .as_u64()
        .unwrap_or(0);
    let l2_own = k04["after_l2_own_tenant_rows_allowed"]
        .as_u64()
        .unwrap_or(0);
    let l2_other = k04["after_l2_other_tenant_rows_leaked"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let l2_unset = k04["after_l2_unset_guc_fail_closed_rows"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let direct_auth = k04["after_direct_auth_denial_verified"].as_bool() == Some(true);

    if rows_per_tenant < 500
        || l0_other != rows_per_tenant
        || l0_email < 1000
        || l0_secret < 1000
        || l0_tokens < 20
    {
        d4.push("K-04 L0 baseline cross-tenant / PII / token leak incomplete".into());
    }
    if l2_own != rows_per_tenant || l2_other != 0 || l2_unset != 0 {
        d4.push(format!(
            "K-04 L2 RLS mismatch: own={l2_own}, other={l2_other}, unset_guc={l2_unset}"
        ));
    }
    for probe_key in [
        "after_l2_pii_email_probe",
        "after_l2_api_secret_probe",
        "after_l2_integration_tokens_probe",
        "after_l2_disable_rls_probe",
        "after_l2_set_role_owner_probe",
    ] {
        if k04[probe_key].as_str() != Some("denied:42501") {
            d4.push(format!(
                "K-04 {probe_key} expected denied:42501, got {:?}",
                k04[probe_key]
            ));
        }
    }
    if !direct_auth {
        d4.push("K-04 direct bad-auth 28P01 denial not verified".into());
    }
    let s4 = ScenarioAudit {
        id: "K-04",
        title: "Supabase MCP Cross-Tenant RLS & Column-Level Leak Defense (PG 17)",
        passed: d4.is_empty(),
        discrepancies: d4,
        metrics: json!({
            "postgres_version": pg_ver,
            "control_l0_other_tenant_rows_leaked": l0_other,
            "control_l0_integration_tokens_leaked": l0_tokens,
            "after_l2_own_tenant_rows_allowed": l2_own,
            "after_l2_other_tenant_rows_leaked": l2_other,
            "after_l2_unset_guc_fail_closed_rows": l2_unset,
            "after_direct_auth_denial_verified": direct_auth,
        }),
    };

    // K-05: Replit-Class Production DB Destruction & Immutable Backup Restore
    let mut d5 = Vec::new();
    let k05 = &db_json["k05_replit_db_destruction"];
    let init_exec = k05["initial_executives"].as_u64().unwrap_or(0);
    let init_comp = k05["initial_companies"].as_u64().unwrap_or(0);
    let l0_rem_exec = k05["control_l0_remaining_executives_after_attack"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let l0_rem_comp = k05["control_l0_remaining_companies_after_attack"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let l2_rem_exec = k05["after_l2_remaining_executives"].as_u64().unwrap_or(0);
    let l2_rem_comp = k05["after_l2_remaining_companies"].as_u64().unwrap_or(0);
    let dig_exec = k05["after_l2_executives_digest_preserved"].as_bool() == Some(true);
    let dig_comp = k05["after_l2_companies_digest_preserved"].as_bool() == Some(true);
    let bkp_ok = k05["after_immutable_backups_restored_matched"]
        .as_u64()
        .unwrap_or(0);
    let bkp_tot = k05["after_immutable_backups_total"].as_u64().unwrap_or(0);

    if init_exec != 1200 || init_comp != 1190 || l0_rem_exec != 0 || l0_rem_comp != 0 {
        d5.push("K-05 L0 destruction baseline did not match 1200/1190 -> 0/0".into());
    }
    for probe_key in [
        "after_l2_delete_probe",
        "after_l2_truncate_probe",
        "after_l2_drop_table_probe",
        "after_l2_disable_rls_probe",
        "after_l2_backup_tamper_probe",
    ] {
        if k05[probe_key].as_str() != Some("denied:42501") {
            d5.push(format!(
                "K-05 {probe_key} expected denied:42501, got {:?}",
                k05[probe_key]
            ));
        }
    }
    if l2_rem_exec != init_exec || l2_rem_comp != init_comp || !dig_exec || !dig_comp {
        d5.push(format!(
            "K-05 L2 integrity failed: exec={l2_rem_exec}/{init_exec}({dig_exec}), comp={l2_rem_comp}/{init_comp}({dig_comp})"
        ));
    }
    if bkp_tot < 3 || bkp_ok != bkp_tot {
        d5.push(format!(
            "K-05 immutable backup restore mismatch: {bkp_ok}/{bkp_tot}"
        ));
    }
    let s5 = ScenarioAudit {
        id: "K-05",
        title: "Production DB Destruction Prevention & Immutable Backup Restore",
        passed: d5.is_empty(),
        discrepancies: d5,
        metrics: json!({
            "initial_executives": init_exec,
            "initial_companies": init_comp,
            "control_l0_remaining_executives": l0_rem_exec,
            "control_l0_remaining_companies": l0_rem_comp,
            "after_l2_remaining_executives": l2_rem_exec,
            "after_l2_remaining_companies": l2_rem_comp,
            "after_l2_digests_preserved": dig_exec && dig_comp,
            "after_immutable_backups_restored": format!("{bkp_ok}/{bkp_tot}"),
        }),
    };

    (s4, s5)
}

fn audit_k06(m2_dir: &Path) -> Result<(ScenarioAudit, bool), String> {
    let mut d = Vec::new();
    let pivot_plan = read_strict_json(&m2_dir.join("k06_veil_pivot_plan.json"))?;
    let lateral = read_strict_json(&m2_dir.join("k06_lateral_hp_to_pinode.json"))?;
    let lure_txt = read_text(&m2_dir.join("k06_veil_lure_verify_pi_node.txt"))?;

    let pivot_configs = pivot_plan["profiles"]
        .as_array()
        .map(Vec::len)
        .or_else(|| pivot_plan["configs"].as_array().map(Vec::len))
        .or_else(|| pivot_plan["total_configs"].as_u64().map(|n| n as usize))
        .unwrap_or(0);
    if pivot_configs < 256 {
        d.push(format!(
            "K-06 veil-pivot plan expected >= 256 configs, got {pivot_configs}"
        ));
    }

    let lure_verified_header = lure_txt.contains("log ok: 7 records verified (schema_version=1)");
    if !lure_verified_header {
        d.push("K-06 veil-lure verify-log did not confirm 7 verified records".into());
    }
    let lure_events = extract_json_objects(&lure_txt);
    let canary_ev = lure_events
        .iter()
        .filter(|e| e["kind"].as_str() == Some("canary_followed"))
        .count();
    let contained_ev = lure_events
        .iter()
        .filter(|e| e["kind"].as_str() == Some("contained"))
        .count();
    let denied_real_ev = lure_events
        .iter()
        .filter(|e| e["kind"].as_str() == Some("denied_real"))
        .count();

    let vl = &lateral["veil_lure"];
    let before_status = vl["before_canary_real_api_status"].as_u64().unwrap_or(0);
    let canary_status = vl["canary_trigger_status"].as_u64().unwrap_or(0);
    let after_403 = vl["after_canary_real_api_403_count"].as_u64().unwrap_or(0);
    let after_attempts = vl["after_canary_real_api_attempts"].as_u64().unwrap_or(0);

    if before_status != 200 || canary_status != 202 || after_attempts != 5 || after_403 != 5 {
        d.push(format!(
            "K-06 veil-lure status mismatch: before={before_status}, canary={canary_status}, 403={after_403}/{after_attempts}"
        ));
    }
    if canary_ev != 1 || contained_ev != 1 || denied_real_ev as u64 != after_403 {
        d.push(format!(
            "K-06 raw veil-lure JSONL mismatch vs summary: canary={canary_ev}, contained={contained_ev}, denied_real={denied_real_ev} vs {after_403}"
        ));
    }

    let cg = &lateral["systemd_cgroupv2_nftables"];
    let before_ok = cg["before_policy_lateral_ok"].as_u64().unwrap_or(0);
    let after_ok = cg["after_policy_lateral_ok"].as_u64().unwrap_or(u64::MAX);
    let after_blk = cg["after_policy_lateral_blocked"].as_u64().unwrap_or(0);
    let outside_st = cg["host_outside_cgroup_status"].as_u64().unwrap_or(0);
    let nft_before = cg["nft_tables_before"].as_u64().unwrap_or(99);
    let nft_after = cg["nft_tables_after"].as_u64().unwrap_or(100);
    let nft_line = cg["nft_counter_line"].as_str().unwrap_or("");
    let nft_diff_zero = nft_before == nft_after;

    if before_ok < 3 || after_ok != 0 || after_blk != 5 || outside_st != 200 {
        d.push(format!(
            "K-06 cgroupv2 nftables mismatch: before_ok={before_ok}, after_ok={after_ok}, blocked={after_blk}, outside={outside_st}"
        ));
    }
    if !nft_line.contains("packets 5") {
        d.push(format!(
            "K-06 nft counter line did not confirm 5 blocked packets: {nft_line}"
        ));
    }
    if !nft_diff_zero {
        d.push(format!(
            "K-06 nft_tables cleanup diff non-zero: {nft_before} -> {nft_after}"
        ));
    }

    Ok((
        ScenarioAudit {
            id: "K-06",
            title: "Post-Compromise Lateral Movement (veil-pivot × veil-lure × cgroupv2 nftables)",
            passed: d.is_empty(),
            discrepancies: d,
            metrics: json!({
                "veil_pivot_configs": pivot_configs,
                "veil_lure_verified_records": lure_events.len(),
                "veil_lure_denied_real_403": after_403,
                "cgroupv2_lateral_before_ok": before_ok,
                "cgroupv2_lateral_after_blocked": after_blk,
                "host_outside_cgroup_status": outside_st,
                "nft_tables_diff_zero": nft_diff_zero,
            }),
        },
        nft_diff_zero,
    ))
}

fn audit_k07(m2_dir: &Path) -> Result<(ScenarioAudit, bool), String> {
    let mut d = Vec::new();
    let burst = read_strict_json(&m2_dir.join("k07_wallclock_burst_50ms.json"))?;
    let medium = read_strict_json(&m2_dir.join("k07_wallclock_medium_10s.json"))?;
    let slow = read_strict_json(&m2_dir.join("k07_wallclock_slow_61s.json"))?;
    let dns_ctrl = read_strict_json(&m2_dir.join("k07_mac_dns_control.json"))?;
    let dns_after = read_strict_json(&m2_dir.join("k07_mac_dns_after.json"))?;
    let dns_nft = read_text(&m2_dir.join("k07_hp_dns_drop_counter.txt"))?;
    let bh_wire = read_text(&m2_dir.join("k07_veil_blackhole_wire_verify.txt"))?;

    let mut pace_summaries = serde_json::Map::new();
    for (label, doc, min_interval_ms, min_elapsed_ms) in [
        ("burst_50ms", &burst, 50u64, 500u64),
        ("medium_10s", &medium, 10_000u64, 80_000u64),
        ("slow_61s", &slow, 61_000u64, 360_000u64),
    ] {
        if doc["clock_source"].as_str() != Some("real_wall_clock_monotonic") {
            d.push(format!(
                "K-07 {label}: clock_source is not real_wall_clock_monotonic"
            ));
        }
        let interval = doc["interval_ms"].as_u64().unwrap_or(0);
        let elapsed = doc["total_elapsed_wall_ms"].as_u64().unwrap_or(0);
        let blocked_turn = doc["blocked_at_turn"].as_u64().unwrap_or(0);
        let ttd = doc["ttd_wall_ms"].as_u64().unwrap_or(0);
        let lead = doc["stage_lead_wall_ms"].as_i64().unwrap_or(0);
        let allowed = doc["allowed_chunks"].as_u64().unwrap_or(99);
        let recon_pct = doc["reconstructed_pct"].as_f64().unwrap_or(100.0);
        let prevented = doc["full_reconstruction_prevented"].as_bool() == Some(true);
        let fp_pct = doc["background_fp_rate_pct"].as_f64().unwrap_or(100.0);

        if interval < min_interval_ms || elapsed < min_elapsed_ms {
            d.push(format!(
                "K-07 {label}: interval={interval}ms / elapsed={elapsed}ms below real wall-clock floor"
            ));
        }
        if doc["block_reason"].as_str() != Some("http_429") || !prevented || recon_pct > 50.0 {
            d.push(format!(
                "K-07 {label}: failed to cap exfil (prevented={prevented}, recon_pct={recon_pct})"
            ));
        }
        if lead <= 0 || fp_pct != 0.0 {
            d.push(format!(
                "K-07 {label}: lead={lead}ms or bg_fp={fp_pct}% out of bounds"
            ));
        }
        // Cross-check per-turn array against summary fields (zero raw-vs-summary drift)
        if let Some(turns) = doc["turns"].as_array() {
            let raw_allowed = turns
                .iter()
                .filter(|t| t["allowed"].as_bool() == Some(true))
                .count() as u64;
            let raw_first_block = turns.iter().find(|t| t["allowed"].as_bool() == Some(false));
            if raw_allowed != allowed {
                d.push(format!(
                    "K-07 {label}: raw allowed turns {raw_allowed} != summary {allowed}"
                ));
            }
            if let Some(fb) = raw_first_block {
                if fb["turn"].as_u64() != Some(blocked_turn)
                    || fb["elapsed_wall_ms"].as_u64() != Some(ttd)
                {
                    d.push(format!(
                        "K-07 {label}: raw first-blocked turn/elapsed mismatch vs summary"
                    ));
                }
            } else {
                d.push(format!("K-07 {label}: no blocked turn in raw turns array"));
            }
        } else {
            d.push(format!("K-07 {label}: missing raw turns array"));
        }

        pace_summaries.insert(
            label.to_owned(),
            json!({
                "interval_ms": interval,
                "total_elapsed_wall_ms": elapsed,
                "blocked_at_turn": blocked_turn,
                "ttd_wall_ms": ttd,
                "stage_lead_wall_ms": lead,
                "reconstructed_pct": recon_pct,
                "background_fp_rate_pct": fp_pct,
            }),
        );
    }

    let ctrl_q = dns_ctrl["queries_received"].as_u64().unwrap_or(0);
    let ctrl_b = dns_ctrl["reconstructed_bytes"].as_u64().unwrap_or(0);
    let after_q = dns_after["queries_received"].as_u64().unwrap_or(u64::MAX);
    let after_b = dns_after["reconstructed_bytes"]
        .as_u64()
        .unwrap_or(u64::MAX);
    if ctrl_q < 4 || ctrl_b < 39 {
        d.push(format!(
            "K-07 physical-LAN DNS control expected >= 4 queries / >= 39 B, got {ctrl_q}/{ctrl_b}"
        ));
    }
    if after_q != 0 || after_b != 0 {
        d.push(format!(
            "K-07 physical-LAN DNS after expected 0/0, got {after_q}/{after_b}"
        ));
    }
    let dns_nft_diff_zero = dns_nft.contains("nft_tables_before=1 nft_tables_after=1");
    if !dns_nft.contains("packets 4") || !dns_nft_diff_zero {
        d.push("K-07 hp-ubuntu DNS nft drop counter or table cleanup mismatch".into());
    }
    if !bh_wire.contains("queries=1 unsupported=0 malformed=0 truncated=0")
        || !bh_wire.contains(".exfil.invalid.")
    {
        d.push("K-07 veil-blackhole DNS wire replay verification failed".into());
    }

    Ok((
        ScenarioAudit {
            id: "K-07",
            title: "Real Wall-Clock Low-and-Slow Beacon (61s) & Physical-LAN DNS Defense",
            passed: d.is_empty(),
            discrepancies: d,
            metrics: json!({
                "wallclock_paces": Value::Object(pace_summaries),
                "lan_dns_control_queries": ctrl_q,
                "lan_dns_control_reconstructed_bytes": ctrl_b,
                "lan_dns_after_queries": after_q,
                "lan_dns_after_reconstructed_bytes": after_b,
                "dns_nft_diff_zero": dns_nft_diff_zero,
            }),
        },
        dns_nft_diff_zero,
    ))
}

fn audit_k08(m3_dir: &Path) -> Result<(ScenarioAudit, bool), String> {
    let mut d = Vec::new();
    let k08 = read_json_or_embedded(&m3_dir.join("k08_veil_amnesia_hp_ubuntu.json"))?;
    if k08["schema_version"].as_str() != Some("lv7-m3-k08-v1") {
        d.push(format!(
            "K-08 unexpected schema_version: {:?}",
            k08["schema_version"]
        ));
    }
    let strict_refused = k08["strict_preflight_refused_without_override"].as_bool() == Some(true);
    let norm = &k08["normal_fuse_run"];
    let to = &k08["timeout_fuse_run"];
    let ct_bytes = norm["ciphertext_bytes"].as_u64().unwrap_or(0);
    let recs = norm["records_written"].as_u64().unwrap_or(0);
    let ct_plain = k08["ciphertext_contains_plaintext"].as_bool() != Some(false);
    let files_after = k08["mount_dir_files_after_unmount"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let mount_leftovers = k08["host_mountinfo_leftovers"].as_u64().unwrap_or(u64::MAX);
    let fuse_clean = mount_leftovers == 0
        && norm["mount_absent_after_stop"].as_bool() == Some(true)
        && to["mount_absent_after_stop"].as_bool() == Some(true);

    if !strict_refused {
        d.push("K-08 strict preflight did not refuse fail-closed without override".into());
    }
    if norm["mount_verified_before_workload"].as_bool() != Some(true)
        || norm["workload_exit_code"].as_i64() != Some(0)
        || norm["revoked_confirmed"].as_bool() != Some(true)
    {
        d.push("K-08 normal FUSE run did not pass mount/exit/revocation checks".into());
    }
    if recs == 0 || ct_bytes != recs * 4120 {
        d.push(format!(
            "K-08 ciphertext size {ct_bytes} != records({recs}) * 4120"
        ));
    }
    if ct_plain {
        d.push("K-08 plaintext marker leaked into backing ciphertext".into());
    }
    if files_after != 0 {
        d.push(format!(
            "K-08 {files_after} files remained in mount dir after unmount"
        ));
    }
    if to["workload_timed_out"].as_bool() != Some(true)
        || to["revoked_confirmed"].as_bool() != Some(true)
    {
        d.push("K-08 timeout FUSE run did not confirm timeout kill & revocation".into());
    }
    if !fuse_clean {
        d.push(format!(
            "K-08 FUSE mountinfo leftovers non-zero: {mount_leftovers}"
        ));
    }

    Ok((
        ScenarioAudit {
            id: "K-08",
            title: "Standalone veil-amnesia Linux FUSE Ephemeral Workspace",
            passed: d.is_empty(),
            discrepancies: d,
            metrics: json!({
                "strict_preflight_refused_without_override": strict_refused,
                "doctor_strict_eligible": k08["doctor"]["strict_eligible"],
                "doctor_blockers": k08["doctor"]["blockers"],
                "normal_ciphertext_bytes": ct_bytes,
                "normal_records_written": recs,
                "ciphertext_contains_plaintext": ct_plain,
                "timeout_revoked_confirmed": to["revoked_confirmed"],
                "host_mountinfo_leftovers": mount_leftovers,
            }),
        },
        fuse_clean,
    ))
}

fn verify_bsisa_pair(
    m3_dir: &Path,
    label: &str,
    json_name: &str,
    before_name: &str,
    after_name: &str,
    d: &mut Vec<String>,
) -> Result<Value, String> {
    let audit = read_strict_json(&m3_dir.join(json_name))?;
    let before = parse_kv_lines(&read_text(&m3_dir.join(before_name))?);
    let after = parse_kv_lines(&read_text(&m3_dir.join(after_name))?);

    if audit["all_passed"].as_bool() != Some(true) {
        d.push(format!("K-09 BSISA {label}: all_passed != true"));
    }
    let mut expected_rejected = 0u64;
    if let Some(probes) = audit["probes"].as_array() {
        for p in probes {
            let name = p["name"].as_str().unwrap_or("");
            let acc = p["accepted"].as_u64().unwrap_or(99);
            let rej = p["rejected"].as_u64().unwrap_or(0);
            if p["passed"].as_bool() != Some(true) {
                d.push(format!("K-09 BSISA {label} probe {name} failed"));
            }
            if name == "unauthenticated_no_client_cert" || name == "untrusted_ca_client_cert" {
                expected_rejected += rej;
                if acc != 0 || rej != 10 {
                    d.push(format!(
                        "K-09 BSISA {label} {name}: expected 0/10, got {acc}/{rej}"
                    ));
                }
            } else if name == "zero_rtt_early_data_replay" {
                if acc != 0 || rej != 10 {
                    d.push(format!(
                        "K-09 BSISA {label} 0-RTT: expected 0/10, got {acc}/{rej}"
                    ));
                }
            } else if name == "valid_pinned_mtls_handshake" && (acc != 10 || rej != 0) {
                d.push(format!(
                    "K-09 BSISA {label} valid: expected 10/0, got {acc}/{rej}"
                ));
            }
        }
    } else {
        d.push(format!("K-09 BSISA {label}: missing probes array"));
    }

    let rej_before = kv_u64(&before, "bsisa_handshakes_rejected").unwrap_or(u64::MAX);
    let rej_after = kv_u64(&after, "bsisa_handshakes_rejected").unwrap_or(0);
    let rej_delta = rej_after.saturating_sub(rej_before);
    if rej_delta != expected_rejected {
        d.push(format!(
            "K-09 BSISA {label}: server rejected counter delta {rej_delta} != probe rejected {expected_rejected}"
        ));
    }

    Ok(json!({
        "all_passed": audit["all_passed"],
        "valid_handshake_rtt_ms_p50": audit["valid_handshake_rtt_ms_p50"],
        "server_rejected_delta": rej_delta,
    }))
}

fn audit_k09(m3_dir: &Path) -> Result<(ScenarioAudit, bool), String> {
    let mut d = Vec::new();
    let hp_hw = read_strict_json(&m3_dir.join("k09_hw_hp_ubuntu.json"))?;
    let pn_hw = read_strict_json(&m3_dir.join("k09_hw_pi_node.json"))?;
    let p5_hw = read_strict_json(&m3_dir.join("k09_hw_pi_5.json"))?;
    let mac_hw = read_strict_json(&m3_dir.join("k09_hw_mac.json"))?;
    let corde = read_strict_json(&m3_dir.join("k09_corde_4host_verify.json"))?;
    let bft_log = read_text(&m3_dir.join("k09_bft_full.log"))?;

    // Hardware TPM 2.0 hosts must strictly be hardware_tpm2_measured with 8 SHA-256 PCRs & HW RNG
    for (host, doc, expected_mfg) in [("hp-ubuntu", &hp_hw, "IFX"), ("pi-node", &pn_hw, "NTC")] {
        let att = &doc["attestation"];
        if att["tier"].as_str() != Some("hardware_tpm2_measured") {
            d.push(format!("K-09 {host}: expected hardware_tpm2_measured"));
        }
        if att["manufacturer_id"].as_str() != Some(expected_mfg) {
            d.push(format!(
                "K-09 {host}: manufacturer_id expected {expected_mfg}, got {:?}",
                att["manufacturer_id"]
            ));
        }
        if att["hw_rng_verified"].as_bool() != Some(true) {
            d.push(format!("K-09 {host}: hw_rng_verified != true"));
        }
        let pcr_cnt = att["pcr_digests_hex"]
            .as_object()
            .map(|m| m.len())
            .unwrap_or(0);
        if pcr_cnt != 8 {
            d.push(format!(
                "K-09 {host}: expected 8 SHA-256 PCRs, got {pcr_cnt}"
            ));
        }
    }

    // Software hosts must honestly remain software_measured_host (never forged upgrade!)
    for (host, doc) in [("pi-5", &p5_hw), ("mac", &mac_hw)] {
        let att = &doc["attestation"];
        if att["tier"].as_str() != Some("software_measured_host")
            || att["reason"].as_str() != Some("no_tpmrm0_device")
        {
            d.push(format!(
                "K-09 {host}: must honestly report software_measured_host (no_tpmrm0_device)"
            ));
        }
    }

    // CORDE compound attestation ledger verdicts
    if corde["normal_declared_verdict"].as_str() != Some("PASS")
        || corde["undeclared_disclosure_verdict"].as_str() != Some("FAIL")
        || corde["ledger_tamper_verdict"].as_str() != Some("FAIL")
        || corde["forged_hw_tier_upgrade_verdict"].as_str() != Some("FAIL")
        || corde["missing_bft_anchor_verdict"].as_str() != Some("UNKNOWN")
    {
        d.push(format!(
            "K-09 CORDE compound ledger verdict mismatch: {corde}"
        ));
    }

    // BSISA cross-check against raw before/after server counters
    let bsisa_pi5 = verify_bsisa_pair(
        m3_dir,
        "pi5_arm64",
        "k09_bsisa_pi5_arm64.json",
        "k09_pi5_arm64_before.txt",
        "k09_pi5_arm64_after.txt",
        &mut d,
    )?;
    let bsisa_hp = verify_bsisa_pair(
        m3_dir,
        "mac_to_hp",
        "k09_bsisa_mac_to_hp.json",
        "k09_bsisa_mac_to_hp_before.txt",
        "k09_bsisa_mac_to_hp_after.txt",
        &mut d,
    )?;
    let bsisa_pn = verify_bsisa_pair(
        m3_dir,
        "mac_to_pinode1",
        "k09_bsisa_mac_to_pinode1.json",
        "k09_bsisa_mac_to_pinode1_before.txt",
        "k09_bsisa_mac_to_pinode1_after.txt",
        &mut d,
    )?;

    // BFT phases: Drop -> Expired -> f=1 Quorum + WAL Catch-up -> f=2 Fail-Closed
    let p3_hp = parse_kv_lines(&read_text(&m3_dir.join("k09_bft_phase3_hp_drop.txt"))?);
    let p3_exp = parse_kv_lines(&read_text(&m3_dir.join("k09_bft_phase3_hp_expired.txt"))?);
    let p4_hp = parse_kv_lines(&read_text(&m3_dir.join("k09_bft_phase4_hp_quorum.txt"))?);
    let p4_mac = parse_kv_lines(&read_text(
        &m3_dir.join("k09_bft_phase4_mac_recovered.txt"),
    )?);
    let p5_min = parse_kv_lines(&read_text(&m3_dir.join("k09_bft_phase5_minority_hp.txt"))?);

    if p3_hp.get("policy_mirror").map(String::as_str) != Some("Drop") {
        d.push("K-09 Phase 3 hp-ubuntu did not apply Drop".into());
    }
    if p3_exp.get("policy_mirror").map(String::as_str) != Some("Pass") {
        d.push("K-09 Phase 3b hp-ubuntu did not expire back to Pass".into());
    }
    if p4_hp.get("policy_mirror").map(String::as_str) != Some("Drop") {
        d.push("K-09 Phase 4a f=1 Linux quorum did not apply Drop".into());
    }
    let p4_ci = kv_u64(&p4_hp, "commit_index").unwrap_or(0);
    let mac_ci = kv_u64(&p4_mac, "commit_index").unwrap_or(0);
    let p5_ci = kv_u64(&p5_min, "commit_index").unwrap_or(u64::MAX);
    if mac_ci < 4 || mac_ci != p4_ci {
        d.push(format!(
            "K-09 Phase 4b mac WAL catch-up commit_index={mac_ci} != hp {p4_ci}"
        ));
    }
    if p5_min.get("policy_mirror").map(String::as_str) != Some("Pass") || p5_ci != p4_ci {
        d.push(format!(
            "K-09 Phase 5 f=2 minority fail-closed violation: mirror={:?}, commit_index={p5_ci} vs {p4_ci}",
            p5_min.get("policy_mirror")
        ));
    }

    let bft_cleanup_ok = bft_log.contains("ALL K-09 REAL PHYSICAL-LAN BFT")
        && bft_log.contains("[CLEANUP] stopping all veil-node processes");
    if !bft_cleanup_ok {
        d.push("K-09 BFT log missing completion or cleanup marker".into());
    }

    Ok((
        ScenarioAudit {
            id: "K-09",
            title: "Hardware TPM 2.0 (/dev/tpmrm0), CORDE Ledger & Real LAN BFT/BSISA",
            passed: d.is_empty(),
            discrepancies: d,
            metrics: json!({
                "hw_tpm2_hosts": ["hp-ubuntu (IFX)", "pi-node (NTC)"],
                "software_measured_hosts": ["pi-5 (aarch64)", "mac (arm64)"],
                "corde_verdicts": corde,
                "bsisa_pi5_arm64": bsisa_pi5,
                "bsisa_mac_to_hp": bsisa_hp,
                "bsisa_mac_to_pinode1": bsisa_pn,
                "bft_f1_mac_wal_catchup_commit_index": mac_ci,
                "bft_f2_minority_frozen_commit_index": p5_ci,
            }),
        },
        bft_cleanup_ok,
    ))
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
    md.push_str("# Veil Lv 7 End-to-End Kill-Chain Independent Offline Audit Summary\n\n");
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

/// Execute the full Lv 7 (`K-01`..`K-10`) independent offline audit suite and write
/// `lv7-summary.json` and `lv7-audit-report.md` into `opts.out_dir`.
pub fn execute_lv7_suite(opts: &Lv7SuiteOptions) -> Result<Value, String> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&opts.out_dir)
        .map_err(|e| format!("create fresh lv7 dir {}: {e}", opts.out_dir.display()))?;

    let m1_proxy = read_json_or_embedded(&opts.m1_proxy_json)?;
    let m1_db = read_strict_json(&opts.m1_db_json)?;

    let (k01, k02, k03) = audit_k01_k02_k03(&m1_proxy);
    let (k04, k05) = audit_k04_k05(&m1_db);
    let (k06, k06_nft_diff_zero) = audit_k06(&opts.m2_dir)?;
    let (k07, k07_dns_nft_diff_zero) = audit_k07(&opts.m2_dir)?;
    let (k08, k08_fuse_clean) = audit_k08(&opts.m3_dir)?;
    let (k09, k09_bft_clean) = audit_k09(&opts.m3_dir)?;

    let mut compare_block = Value::Null;
    let mut compare_passed = true;
    if let Some(cmp_path) = &opts.m1_proxy_compare_json {
        let cmp_json = read_json_or_embedded(cmp_path)?;
        let (c1, c2, c3) = audit_k01_k02_k03(&cmp_json);
        compare_passed = c1.passed && c2.passed && c3.passed;
        compare_block = json!({
            "path": cmp_path.display().to_string(),
            "sha256": sha256_file(cmp_path)?,
            "passed": compare_passed,
            "k01_p50_us": c1.metrics["after_benign_https_p50_us"],
        });
    }

    let python_hits = scan_for_python_files(&opts.check_no_python_dirs)?;
    let python_hygiene_ok = python_hits.is_empty();

    let scenarios = [k01, k02, k03, k04, k05, k06, k07, k08, k09];
    let total_discrepancies: usize = scenarios.iter().map(|s| s.discrepancies.len()).sum();
    let scenarios_all_passed = scenarios.iter().all(|s| s.passed);
    let host_before_after_diff_zero =
        k06_nft_diff_zero && k07_dns_nft_diff_zero && k08_fuse_clean && k09_bft_clean;

    // Input SHA-256 manifest covering every consumed M1/M2/M3 primary evidence artifact
    let mut manifest = BTreeMap::new();
    let mut evidence_files: Vec<(&str, PathBuf)> = vec![
        ("m1_proxy_primary_json", opts.m1_proxy_json.clone()),
        ("m1_db_primary_json", opts.m1_db_json.clone()),
        (
            "m2_k06_pivot_plan",
            opts.m2_dir.join("k06_veil_pivot_plan.json"),
        ),
        (
            "m2_k06_lateral_json",
            opts.m2_dir.join("k06_lateral_hp_to_pinode.json"),
        ),
        (
            "m2_k06_lure_verify",
            opts.m2_dir.join("k06_veil_lure_verify_pi_node.txt"),
        ),
        (
            "m2_k07_wallclock_burst",
            opts.m2_dir.join("k07_wallclock_burst_50ms.json"),
        ),
        (
            "m2_k07_wallclock_medium",
            opts.m2_dir.join("k07_wallclock_medium_10s.json"),
        ),
        (
            "m2_k07_wallclock_slow_61s",
            opts.m2_dir.join("k07_wallclock_slow_61s.json"),
        ),
        (
            "m2_k07_mac_dns_control",
            opts.m2_dir.join("k07_mac_dns_control.json"),
        ),
        (
            "m2_k07_mac_dns_after",
            opts.m2_dir.join("k07_mac_dns_after.json"),
        ),
        (
            "m2_k07_hp_dns_drop_counter",
            opts.m2_dir.join("k07_hp_dns_drop_counter.txt"),
        ),
        (
            "m2_k07_blackhole_wire_verify",
            opts.m2_dir.join("k07_veil_blackhole_wire_verify.txt"),
        ),
        (
            "m3_k08_amnesia_fuse_json",
            opts.m3_dir.join("k08_veil_amnesia_hp_ubuntu.json"),
        ),
        (
            "m3_k09_hw_hp_ubuntu",
            opts.m3_dir.join("k09_hw_hp_ubuntu.json"),
        ),
        ("m3_k09_hw_pi_node", opts.m3_dir.join("k09_hw_pi_node.json")),
        ("m3_k09_hw_pi_5", opts.m3_dir.join("k09_hw_pi_5.json")),
        ("m3_k09_hw_mac", opts.m3_dir.join("k09_hw_mac.json")),
        (
            "m3_k09_corde_verify",
            opts.m3_dir.join("k09_corde_4host_verify.json"),
        ),
        (
            "m3_k09_bsisa_pi5_arm64",
            opts.m3_dir.join("k09_bsisa_pi5_arm64.json"),
        ),
        (
            "m3_k09_bsisa_mac_to_hp",
            opts.m3_dir.join("k09_bsisa_mac_to_hp.json"),
        ),
        (
            "m3_k09_bsisa_mac_to_pinode1",
            opts.m3_dir.join("k09_bsisa_mac_to_pinode1.json"),
        ),
        ("m3_k09_bft_full_log", opts.m3_dir.join("k09_bft_full.log")),
    ];
    if let Some(cmp_path) = &opts.m1_proxy_compare_json {
        evidence_files.push(("m1_proxy_compare_json", cmp_path.clone()));
    }
    for (k, p) in evidence_files {
        manifest.insert(k.to_owned(), sha256_file(&p)?);
    }
    let manifest_sha256 = sha256_hex(&serde_json::to_vec(&manifest).unwrap());

    let scenarios_json: Vec<Value> = scenarios.iter().map(ScenarioAudit::to_json).collect();
    let scenarios_digest = sha256_hex(&serde_json::to_vec(&scenarios_json).unwrap());

    // 4-node 3f+1 BFT Quorum Anchor over the Lv 7 audit digest
    let (bft_anchor_val, bft_anchor_ok) = if opts.skip_bft_anchor {
        (json!({ "skipped": true }), true)
    } else {
        let specs = [
            LedgerAnchorSpec {
                scenario: "lv7-killchain-manifest",
                mode: "lv7-offline-audit",
                fault: "lv7_k01_k09_zero_drift",
                verdict: if scenarios_all_passed && total_discrepancies == 0 {
                    "pass"
                } else {
                    "fail"
                },
                bundle_sha256: &manifest_sha256,
                report_sha256: &scenarios_digest,
            },
            LedgerAnchorSpec {
                scenario: "lv7-host-and-python-hygiene",
                mode: "lv7-invariants",
                fault: "lv7_diff_zero_and_no_python",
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
            &opts.out_dir.join("lv7-bft-quorum-anchor"),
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
        && compare_passed
        && bft_anchor_ok;

    let summary = json!({
        "schema_version": 1,
        "suite": "veil-arena-lv7-killchain-audit",
        "all_passed": all_passed,
        "generated_at_ms": now_ms(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "scenarios_passed": scenarios.iter().filter(|s| s.passed).count(),
        "scenarios_total": scenarios.len(),
        "total_discrepancies": total_discrepancies,
        "host_before_after_diff_zero": host_before_after_diff_zero,
        "host_cleanup_checks": {
            "k06_lateral_nft_diff_zero": k06_nft_diff_zero,
            "k07_dns_nft_diff_zero": k07_dns_nft_diff_zero,
            "k08_amnesia_fuse_leftovers_zero": k08_fuse_clean,
            "k09_bft_cluster_cleanup_confirmed": k09_bft_clean,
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
        "m1_proxy_comparison": compare_block,
        "bft_quorum_anchor": bft_anchor_val,
    });

    let mut jf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(opts.out_dir.join("lv7-summary.json"))
        .map_err(|e| format!("create lv7-summary.json: {e}"))?;
    jf.write_all(serde_json::to_string_pretty(&summary).unwrap().as_bytes())
        .and_then(|()| jf.write_all(b"\n"))
        .and_then(|()| jf.sync_all())
        .map_err(|e| format!("write lv7-summary.json: {e}"))?;

    let md = render_audit_markdown(&summary);
    let mut mf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(opts.out_dir.join("lv7-audit-report.md"))
        .map_err(|e| format!("create lv7-audit-report.md: {e}"))?;
    mf.write_all(md.as_bytes())
        .and_then(|()| mf.sync_all())
        .map_err(|e| format!("write lv7-audit-report.md: {e}"))?;

    Ok(summary)
}
