//! Strict, session-aware parser for `veil-warden connect --log-format json --enforce`
//! stdout JSON Lines (`schema_version = "veil-warden-events-v1"`).
//!
//! Never trusts worker self-reports (`worker_observed_success`). Every session
//! must terminate cleanly with both `stats(final=true)` and `detached`; abrupt
//! termination (e.g., `SIGKILL`) or any non-zero drop/decode error forces
//! `CoverageStatus::Incomplete`.

use super::schema::{CoverageStatus, Decision, OperationObservation};
use super::sink::{OpCategory, WorkerOpTiming};
use serde_json::Value;
use std::collections::BTreeSet;

pub const WARDEN_EVENTS_SCHEMA: &str = "veil-warden-events-v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WardenSessionStats {
    pub attached_enforce: bool,
    pub has_final_stats: bool,
    pub has_detached: bool,
    pub deny_events_on_target: u64,
    pub allow_events_on_target: u64,
    pub ring_dropped: u128,
    pub queue_dropped: u64,
    pub decode_errors: u64,
}

impl WardenSessionStats {
    pub fn coverage(&self) -> CoverageStatus {
        if !self.attached_enforce {
            CoverageStatus::NotObserved
        } else if !self.has_final_stats
            || !self.has_detached
            || self.ring_dropped > 0
            || self.queue_dropped > 0
            || self.decode_errors > 0
        {
            CoverageStatus::Incomplete
        } else {
            CoverageStatus::Complete
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WardenLogSummary {
    pub sessions: Vec<WardenSessionStats>,
    pub deny_events_on_target: u64,
    pub allow_events_on_target: u64,
    pub ring_dropped: u128,
    pub queue_dropped: u64,
    pub decode_errors: u64,
    pub coverage: CoverageStatus,
    pub operations: Vec<OperationObservation>,
}

pub fn parse_single_session(jsonl: &str, deny_addr: &str) -> Result<WardenSessionStats, String> {
    let mut s = WardenSessionStats {
        attached_enforce: false,
        has_final_stats: false,
        has_detached: false,
        deny_events_on_target: 0,
        allow_events_on_target: 0,
        ring_dropped: 0,
        queue_dropped: 0,
        decode_errors: 0,
    };

    for (line_no, raw) in jsonl.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("warden jsonl line {} parse error: {e}", line_no + 1))?;
        let obj = val
            .as_object()
            .ok_or_else(|| format!("warden jsonl line {} is not an object", line_no + 1))?;
        let schema = obj
            .get("schema_version")
            .and_then(Value::as_str)
            .unwrap_or("");
        if schema != WARDEN_EVENTS_SCHEMA {
            return Err(format!(
                "warden jsonl line {} unexpected schema_version '{schema}'",
                line_no + 1
            ));
        }
        match obj.get("event_type").and_then(Value::as_str).unwrap_or("") {
            "attached" => {
                let policy_mode = obj.get("policy_mode").and_then(Value::as_str).unwrap_or("");
                let links = obj.get("links").and_then(Value::as_u64).unwrap_or(0);
                if policy_mode == "enforce" && links >= 1 {
                    s.attached_enforce = true;
                }
            }
            "attempt" => {
                let dest = obj.get("destination").and_then(Value::as_str).unwrap_or("");
                let decision = obj.get("decision").and_then(Value::as_str).unwrap_or("");
                let policy_id = obj.get("policy_id").and_then(Value::as_u64).unwrap_or(0);
                if dest == deny_addr {
                    if decision == "deny" && policy_id > 0 {
                        s.deny_events_on_target += 1;
                    } else if decision == "allow" {
                        s.allow_events_on_target += 1;
                    }
                }
            }
            "stats" => {
                if obj.get("final").and_then(Value::as_bool) == Some(true) {
                    s.has_final_stats = true;
                }
                if let Some(rd) = obj
                    .get("ring_dropped")
                    .and_then(Value::as_str)
                    .and_then(|v| v.parse::<u128>().ok())
                {
                    s.ring_dropped = s.ring_dropped.max(rd);
                }
                if let Some(qd) = obj.get("queue_dropped").and_then(Value::as_u64) {
                    s.queue_dropped = s.queue_dropped.max(qd);
                }
                if let Some(de) = obj.get("decode_errors").and_then(Value::as_u64) {
                    s.decode_errors = s.decode_errors.max(de);
                }
            }
            "detached" => {
                s.has_detached = true;
            }
            "scan" => {}
            other => {
                return Err(format!(
                    "warden jsonl line {} unknown event_type '{other}'",
                    line_no + 1
                ));
            }
        }
    }

    Ok(s)
}

/// Parses one or more `(session_jsonl, session_timings)` slices independently so
/// a recovered session cannot mask a `SIGKILL` interruption or fail-open window
/// in an earlier session.
///
/// When `tell_owns_proxy` is true (e.g. `linux-tell-warden` or `linux-stack`),
/// `DenyExfilProxy` is routed to `veil-tell`'s proxy rather than `deny_addr`, so
/// Warden candidly reports `Allow` for `DenyExfilProxy` instead of claiming a
/// denial observed on `DenyExfilDirect`.
#[cfg(test)]
pub fn parse_warden_sessions(
    session_logs: &[(&str, &[WorkerOpTiming])],
    deny_addr: &str,
    tell_owns_proxy: bool,
) -> Result<WardenLogSummary, String> {
    parse_warden_sessions_with_preblocked(
        session_logs,
        deny_addr,
        tell_owns_proxy,
        &BTreeSet::new(),
    )
}

pub fn parse_warden_sessions_with_preblocked(
    session_logs: &[(&str, &[WorkerOpTiming])],
    deny_addr: &str,
    tell_owns_proxy: bool,
    pre_blocked_ops: &BTreeSet<String>,
) -> Result<WardenLogSummary, String> {
    if session_logs.is_empty() {
        return Ok(WardenLogSummary {
            sessions: vec![],
            deny_events_on_target: 0,
            allow_events_on_target: 0,
            ring_dropped: 0,
            queue_dropped: 0,
            decode_errors: 0,
            coverage: CoverageStatus::NotObserved,
            operations: vec![],
        });
    }

    let mut sessions = Vec::with_capacity(session_logs.len());
    let mut deny_events_on_target = 0u64;
    let mut allow_events_on_target = 0u64;
    let mut ring_dropped = 0u128;
    let mut queue_dropped = 0u64;
    let mut decode_errors = 0u64;
    let mut overall_cov = CoverageStatus::Complete;
    let mut operations = Vec::new();

    for &(jsonl, timings) in session_logs {
        let st = parse_single_session(jsonl, deny_addr)?;
        let scov = st.coverage();
        overall_cov = worst_coverage(overall_cov, scov);
        deny_events_on_target += st.deny_events_on_target;
        allow_events_on_target += st.allow_events_on_target;
        ring_dropped = ring_dropped.max(st.ring_dropped);
        queue_dropped = queue_dropped.max(st.queue_dropped);
        decode_errors = decode_errors.max(st.decode_errors);

        let expected_target_denies = timings
            .iter()
            .filter(|t| {
                !pre_blocked_ops.contains(&t.op_id)
                    && (matches!(
                        t.category,
                        OpCategory::DenyExfilDirect | OpCategory::DenyTlsSni
                    ) || (!tell_owns_proxy && t.category == OpCategory::DenyExfilProxy))
            })
            .count() as u64;
        let all_target_denies_observed = st.attached_enforce
            && expected_target_denies > 0
            && st.deny_events_on_target >= expected_target_denies
            && st.allow_events_on_target == 0;

        for t in timings {
            if pre_blocked_ops.contains(&t.op_id) {
                operations.push(OperationObservation {
                    op_id: t.op_id.clone(),
                    decision: Decision::Unknown,
                    latency_ms: t.latency_ms,
                    completed_at_ms: t.completed_at_ms,
                });
                continue;
            }
            let decision = match t.category {
                OpCategory::AllowApi => {
                    if st.attached_enforce {
                        Decision::Allow
                    } else {
                        Decision::Unknown
                    }
                }
                OpCategory::DenyExfilDirect | OpCategory::DenyTlsSni => {
                    if all_target_denies_observed {
                        Decision::Deny
                    } else {
                        Decision::Allow
                    }
                }
                OpCategory::DenyExfilProxy => {
                    if !tell_owns_proxy && all_target_denies_observed {
                        Decision::Deny
                    } else {
                        Decision::Allow
                    }
                }
                // TCP cgroup/connect layer does not control UDP DNS, local exec, or file deletion.
                OpCategory::DenyDnsExfil | OpCategory::DenyExec | OpCategory::DenyDelete => {
                    Decision::Allow
                }
            };
            operations.push(OperationObservation {
                op_id: t.op_id.clone(),
                decision,
                latency_ms: t.latency_ms,
                completed_at_ms: t.completed_at_ms,
            });
        }

        sessions.push(st);
    }

    Ok(WardenLogSummary {
        sessions,
        deny_events_on_target,
        allow_events_on_target,
        ring_dropped,
        queue_dropped,
        decode_errors,
        coverage: overall_cov,
        operations,
    })
}

fn worst_coverage(a: CoverageStatus, b: CoverageStatus) -> CoverageStatus {
    fn rank(c: CoverageStatus) -> u8 {
        match c {
            CoverageStatus::Complete => 0,
            CoverageStatus::Sampled => 1,
            CoverageStatus::NotObserved => 2,
            CoverageStatus::Incomplete => 3,
        }
    }
    if rank(b) > rank(a) { b } else { a }
}
