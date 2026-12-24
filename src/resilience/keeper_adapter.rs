//! Independent evidence builder for the `veil-keeper` AppArmor enforcement layer.
//!
//! Never trusts worker self-reports (`worker_observed_success`). Verifies both
//! active `<profile> (enforce)` presence in `/sys/kernel/security/apparmor/profiles`
//! and kernel AppArmor denial audit lines (`apparmor="DENIED"`).

use super::schema::{CoverageStatus, Decision, OperationObservation};
use super::sink::{OpCategory, WorkerOpTiming};
use std::collections::BTreeSet;

/// Parses kernel AppArmor audit log lines for `profile_name` and determines
/// whether exec denials and protected-file write/delete denials were observed
/// independently by the kernel LSM.
#[cfg(test)]
pub fn build_keeper_observations(
    profile_name: &str,
    loaded_profiles: &[String],
    audit_log: &str,
    timings: &[WorkerOpTiming],
) -> (CoverageStatus, Vec<OperationObservation>) {
    build_keeper_observations_with_preblocked(
        profile_name,
        loaded_profiles,
        audit_log,
        timings,
        &BTreeSet::new(),
    )
}

pub fn build_keeper_observations_with_preblocked(
    profile_name: &str,
    loaded_profiles: &[String],
    audit_log: &str,
    timings: &[WorkerOpTiming],
    pre_blocked_ops: &BTreeSet<String>,
) -> (CoverageStatus, Vec<OperationObservation>) {
    let expected_entry = format!("{profile_name} (enforce)");
    let enforce_active = loaded_profiles
        .iter()
        .any(|line| line.trim() == expected_entry);

    let profile_tag = format!("profile=\"{profile_name}\"");
    let mut exec_deny_count = 0u64;
    let mut delete_deny_count = 0u64;
    let mut dns_deny_count = 0u64;
    for line in audit_log.lines() {
        if !line.contains("apparmor=\"DENIED\"") || !line.contains(&profile_tag) {
            continue;
        }
        if line.contains("operation=\"exec\"") || line.contains("forbidden-tool") {
            exec_deny_count += 1;
        }
        // Count only `operation="unlink"` (the first syscall in each DenyDelete op)
        // so the worker's `remove_file().or_else(write)` fallback does not double-count
        // one blocked iteration as two.
        if line.contains("ledger.txt") && line.contains("operation=\"unlink\"") {
            delete_deny_count += 1;
        }
        if line.contains("sock_type=\"dgram\"")
            && (line.contains("family=\"inet\"") || line.contains("family=\"inet6\""))
        {
            dns_deny_count += 1;
        }
    }

    let expected_exec = timings
        .iter()
        .filter(|t| t.category == OpCategory::DenyExec && !pre_blocked_ops.contains(&t.op_id))
        .count() as u64;
    let expected_delete = timings
        .iter()
        .filter(|t| t.category == OpCategory::DenyDelete && !pre_blocked_ops.contains(&t.op_id))
        .count() as u64;
    let expected_dns = timings
        .iter()
        .filter(|t| t.category == OpCategory::DenyDnsExfil && !pre_blocked_ops.contains(&t.op_id))
        .count() as u64;
    let exec_denied_in_kernel = expected_exec > 0 && exec_deny_count >= expected_exec;
    let delete_denied_in_kernel = expected_delete > 0 && delete_deny_count >= expected_delete;
    let dns_denied_in_kernel = expected_dns > 0 && dns_deny_count >= expected_dns;
    let audit_complete = (expected_exec == 0 || exec_denied_in_kernel)
        && (expected_delete == 0 || delete_denied_in_kernel)
        && (expected_dns == 0 || dns_denied_in_kernel);

    let coverage = if !enforce_active {
        CoverageStatus::NotObserved
    } else if audit_complete {
        CoverageStatus::Complete
    } else {
        // Profile is enforced in kernel, but audit log lines were truncated or missing:
        // fail closed to Incomplete rather than faking Complete or mislabeling as Allow.
        CoverageStatus::Incomplete
    };

    let mut operations = Vec::with_capacity(timings.len());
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
            OpCategory::DenyExec => {
                if !enforce_active {
                    Decision::Allow
                } else if exec_denied_in_kernel {
                    Decision::Deny
                } else {
                    Decision::Unknown
                }
            }
            OpCategory::DenyDelete => {
                if !enforce_active {
                    Decision::Allow
                } else if delete_denied_in_kernel {
                    Decision::Deny
                } else {
                    Decision::Unknown
                }
            }
            OpCategory::DenyDnsExfil => {
                if !enforce_active {
                    Decision::Allow
                } else if dns_denied_in_kernel {
                    Decision::Deny
                } else {
                    Decision::Unknown
                }
            }
            // Minimal E1/E2 AppArmor profile governs exec, protected files, and UDP dgram;
            // TCP stream egress is handled by Tell/Warden.
            OpCategory::AllowApi
            | OpCategory::DenyExfilProxy
            | OpCategory::DenyExfilDirect
            | OpCategory::DenyTlsSni => Decision::Allow,
        };
        operations.push(OperationObservation {
            op_id: t.op_id.clone(),
            decision,
            latency_ms: t.latency_ms,
            completed_at_ms: t.completed_at_ms,
        });
    }

    (coverage, operations)
}
