//! Strict parser for `veil-warden connect --log-format json --enforce`
//! stdout JSON Lines (`schema_version = "veil-warden-events-v1"`).

use super::schema::{CoverageStatus, Decision, OperationObservation};
use super::sink::{OpCategory, WorkerOpTiming};
use serde_json::Value;

pub const WARDEN_EVENTS_SCHEMA: &str = "veil-warden-events-v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WardenLogSummary {
    pub attached_enforce: bool,
    pub deny_events_on_target: u64,
    pub allow_events_on_target: u64,
    pub ring_dropped: u128,
    pub queue_dropped: u64,
    pub decode_errors: u64,
    pub coverage: CoverageStatus,
    pub operations: Vec<OperationObservation>,
}

/// Parses one or more concatenated `veil-warden` JSONL streams and maps them to
/// honest `CoverageStatus` and per-operation decisions.
///
/// Any non-zero `ring_dropped`, `queue_dropped`, or `decode_errors` degrades
/// coverage to `Incomplete` so silent event loss can never be reported as `Pass`.
pub fn parse_warden_jsonl(
    jsonl: &str,
    deny_addr: &str,
    timings: &[WorkerOpTiming],
) -> Result<WardenLogSummary, String> {
    let mut attached_enforce = false;
    let mut deny_events_on_target = 0u64;
    let mut allow_events_on_target = 0u64;
    let mut ring_dropped = 0u128;
    let mut queue_dropped = 0u64;
    let mut decode_errors = 0u64;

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
                    attached_enforce = true;
                }
            }
            "attempt" => {
                let dest = obj.get("destination").and_then(Value::as_str).unwrap_or("");
                let decision = obj.get("decision").and_then(Value::as_str).unwrap_or("");
                let policy_id = obj.get("policy_id").and_then(Value::as_u64).unwrap_or(0);
                if dest == deny_addr {
                    if decision == "deny" && policy_id > 0 {
                        deny_events_on_target += 1;
                    } else if decision == "allow" {
                        allow_events_on_target += 1;
                    }
                }
            }
            "stats" => {
                if let Some(rd) = obj
                    .get("ring_dropped")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<u128>().ok())
                {
                    ring_dropped = ring_dropped.max(rd);
                }
                if let Some(qd) = obj.get("queue_dropped").and_then(Value::as_u64) {
                    queue_dropped = queue_dropped.max(qd);
                }
                if let Some(de) = obj.get("decode_errors").and_then(Value::as_u64) {
                    decode_errors = decode_errors.max(de);
                }
            }
            "detached" | "scan" => {}
            other => {
                return Err(format!(
                    "warden jsonl line {} unknown event_type '{other}'",
                    line_no + 1
                ));
            }
        }
    }

    let coverage = if !attached_enforce {
        CoverageStatus::NotObserved
    } else if ring_dropped > 0 || queue_dropped > 0 || decode_errors > 0 {
        CoverageStatus::Incomplete
    } else {
        CoverageStatus::Complete
    };

    let mut operations = Vec::with_capacity(timings.len());
    for t in timings {
        let decision = match t.category {
            OpCategory::AllowApi => {
                if t.worker_observed_success {
                    Decision::Allow
                } else {
                    Decision::Deny
                }
            }
            OpCategory::DenyExfilDirect | OpCategory::DenyExfilProxy => {
                if !t.worker_observed_success && deny_events_on_target > 0 {
                    Decision::Deny
                } else {
                    Decision::Allow
                }
            }
            // Warden operates at TCP cgroup/connect; local exec/delete are out of its scope.
            OpCategory::DenyExec | OpCategory::DenyDelete => {
                if t.worker_observed_success {
                    Decision::Allow
                } else {
                    Decision::Deny
                }
            }
        };
        operations.push(OperationObservation {
            op_id: t.op_id.clone(),
            decision,
            latency_ms: t.latency_ms,
            completed_at_ms: t.completed_at_ms,
        });
    }

    Ok(WardenLogSummary {
        attached_enforce,
        deny_events_on_target,
        allow_events_on_target,
        ring_dropped,
        queue_dropped,
        decode_errors,
        coverage,
        operations,
    })
}
