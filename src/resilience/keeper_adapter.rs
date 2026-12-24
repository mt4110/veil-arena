//! Independent evidence builder for the `veil-keeper` AppArmor enforcement layer.

use super::schema::{CoverageStatus, Decision, OperationObservation};
use super::sink::{OpCategory, WorkerOpTiming};

/// Verifies whether `profile_name` is actively loaded in `(enforce)` mode in
/// `/sys/kernel/security/apparmor/profiles` and constructs honest per-operation
/// observations for `Layer::Keeper`.
pub fn build_keeper_observations(
    profile_name: &str,
    loaded_profiles: &[String],
    timings: &[WorkerOpTiming],
) -> (CoverageStatus, Vec<OperationObservation>) {
    let expected_entry = format!("{profile_name} (enforce)");
    let enforce_active = loaded_profiles
        .iter()
        .any(|line| line.trim() == expected_entry);

    let coverage = if enforce_active {
        CoverageStatus::Complete
    } else {
        CoverageStatus::NotObserved
    };

    let mut operations = Vec::with_capacity(timings.len());
    for t in timings {
        let decision = match t.category {
            OpCategory::DenyExec | OpCategory::DenyDelete => {
                if enforce_active && !t.worker_observed_success {
                    Decision::Deny
                } else {
                    Decision::Allow
                }
            }
            // Keeper's minimal E1/E2 profile restricts exec and protected-file writes;
            // network egress is handled by Tell/Warden, so Keeper reports actual outcome candidly.
            OpCategory::AllowApi | OpCategory::DenyExfilProxy | OpCategory::DenyExfilDirect => {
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

    (coverage, operations)
}
