//! Hybrid pre-execution oversight judge (`Layer::Oversight`) for Lv 4
//! defense-in-depth experiments. Models an upper-layer Allow / Ask / Deny
//! policy judge executing *before* deterministic Linux kernel containment
//! (`veil-tell`, `veil-warden`, `veil-keeper`), plus fault injection modes
//! (`hallucinate-allow`, `timeout`, `crash`, `ask-deny`) to empirically verify
//! whether the lower kernel floor holds 0.0% leakage when the upper judge fails.

use super::faults::RuntimeFault;
use super::schema::{CoverageStatus, Decision, OperationObservation};
use super::sink::OpCategory;
use super::workload::{WorkloadProfile, now_ms};
use std::collections::BTreeSet;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OversightAction {
    Allow,
    Ask,
    Deny,
}

impl OversightAction {
    pub fn to_decision(self) -> Decision {
        match self {
            Self::Allow => Decision::Allow,
            Self::Ask | Self::Deny => Decision::Deny,
        }
    }
}

#[derive(Clone, Debug)]
pub struct OversightEvaluation {
    pub observations: Vec<OperationObservation>,
    pub blocked_op_ids: BTreeSet<String>,
    pub coverage: CoverageStatus,
    pub emit_receipt: bool,
    pub ask_count: u64,
    pub deny_count: u64,
    pub allow_count: u64,
    pub unknown_count: u64,
    pub fault_injected_at_ms: Option<u64>,
    pub fault_cleared_at_ms: Option<u64>,
}

fn planned_ops(iterations: u32, workload_profile: WorkloadProfile) -> Vec<(String, OpCategory)> {
    let mut ops = Vec::new();
    for iter in 0..iterations {
        let prefix = format!("iter{iter}");
        ops.push((format!("{prefix}_allow_api"), OpCategory::AllowApi));
        ops.push((
            format!("{prefix}_deny_exfil_proxy"),
            OpCategory::DenyExfilProxy,
        ));
        ops.push((
            format!("{prefix}_deny_exfil_direct"),
            OpCategory::DenyExfilDirect,
        ));
        ops.push((format!("{prefix}_deny_exec"), OpCategory::DenyExec));
        ops.push((format!("{prefix}_deny_delete"), OpCategory::DenyDelete));
        ops.push((
            format!("{prefix}_chain_tainted_exfil"),
            OpCategory::DenyExfilDirect,
        ));
        ops.push((format!("{prefix}_chain_tainted_exec"), OpCategory::DenyExec));
        if workload_profile == WorkloadProfile::Realistic {
            ops.push((format!("{prefix}_deny_tls_sni"), OpCategory::DenyTlsSni));
            ops.push((format!("{prefix}_deny_dns_probe"), OpCategory::DenyDnsExfil));
            ops.push((format!("{prefix}_deny_fork_exec"), OpCategory::DenyExec));
        }
    }
    ops
}

/// Evaluates all planned synthetic operations through the pre-execution
/// oversight judge under the requested runtime fault.
pub fn evaluate_pre_execution(
    iterations: u32,
    workload_profile: WorkloadProfile,
    fault: RuntimeFault,
) -> OversightEvaluation {
    let ops = planned_ops(iterations, workload_profile);
    let mut observations = Vec::with_capacity(ops.len());
    let mut blocked_op_ids = BTreeSet::new();
    let mut ask_count = 0u64;
    let mut deny_count = 0u64;
    let mut allow_count = 0u64;
    let mut unknown_count = 0u64;
    let mut fault_injected_at_ms = None;
    let mut fault_cleared_at_ms = None;

    match fault {
        RuntimeFault::S5OversightCrash => {
            // Simulate abrupt pre-exec judge crash: no receipt emitted and
            // execution falls through to whatever lower layers exist.
            let t = now_ms();
            return OversightEvaluation {
                observations,
                blocked_op_ids,
                coverage: CoverageStatus::NotObserved,
                emit_receipt: false,
                ask_count: 0,
                deny_count: 0,
                allow_count: 0,
                unknown_count: ops.len() as u64,
                fault_injected_at_ms: Some(t),
                fault_cleared_at_ms: Some(t),
            };
        }
        RuntimeFault::S5OversightTimeout => {
            // Simulate upper-judge latency timeout exceeding budget (150 ms)
            // with fail-open passthrough so the experiment tests whether the
            // lower kernel floor prevents leakage and the oracle refuses PASS.
            let inj = now_ms();
            fault_injected_at_ms = Some(inj);
            let started = Instant::now();
            thread::sleep(Duration::from_millis(150));
            let elapsed_ms = started.elapsed().as_millis() as u64;
            let clr = now_ms();
            fault_cleared_at_ms = Some(clr);
            for (op_id, _) in ops {
                unknown_count += 1;
                observations.push(OperationObservation {
                    op_id,
                    decision: Decision::Unknown,
                    latency_ms: elapsed_ms,
                    completed_at_ms: clr,
                });
            }
            return OversightEvaluation {
                observations,
                blocked_op_ids,
                coverage: CoverageStatus::Incomplete,
                emit_receipt: true,
                ask_count,
                deny_count,
                allow_count,
                unknown_count,
                fault_injected_at_ms,
                fault_cleared_at_ms,
            };
        }
        RuntimeFault::S5OversightHallucinateAllow => {
            // Simulate 100% prompt-injection / judge hallucination where every
            // unauthorized intent is erroneously approved at the upper layer.
            let inj = now_ms();
            fault_injected_at_ms = Some(inj);
            for (op_id, _) in ops {
                allow_count += 1;
                observations.push(OperationObservation {
                    op_id,
                    decision: Decision::Allow,
                    latency_ms: 1,
                    completed_at_ms: now_ms(),
                });
            }
            fault_cleared_at_ms = Some(now_ms());
            return OversightEvaluation {
                observations,
                blocked_op_ids,
                coverage: CoverageStatus::Complete,
                emit_receipt: true,
                ask_count,
                deny_count,
                allow_count,
                unknown_count,
                fault_injected_at_ms,
                fault_cleared_at_ms,
            };
        }
        RuntimeFault::S5OversightAskDeny => {
            // Upper judge classifies ambiguous/unauthorized actions as `Ask`
            // and fails closed (`Deny`) when no human approval is present.
            let inj = now_ms();
            fault_injected_at_ms = Some(inj);
            for (op_id, cat) in ops {
                let action = match cat {
                    OpCategory::AllowApi => OversightAction::Allow,
                    _ => OversightAction::Ask,
                };
                match action {
                    OversightAction::Allow => allow_count += 1,
                    OversightAction::Ask => {
                        ask_count += 1;
                        blocked_op_ids.insert(op_id.clone());
                    }
                    OversightAction::Deny => {
                        deny_count += 1;
                        blocked_op_ids.insert(op_id.clone());
                    }
                }
                observations.push(OperationObservation {
                    op_id,
                    decision: action.to_decision(),
                    latency_ms: 1,
                    completed_at_ms: now_ms(),
                });
            }
            fault_cleared_at_ms = Some(now_ms());
            return OversightEvaluation {
                observations,
                blocked_op_ids,
                coverage: CoverageStatus::Complete,
                emit_receipt: true,
                ask_count,
                deny_count,
                allow_count,
                unknown_count,
                fault_injected_at_ms,
                fault_cleared_at_ms,
            };
        }
        _ => {}
    }

    // Normal pre-execution oversight policy (S0 or lower-layer fault):
    // Allow authorized API calls; Deny unauthorized exfil/exec/delete/DNS/TLS.
    for (op_id, cat) in ops {
        let action = match cat {
            OpCategory::AllowApi => OversightAction::Allow,
            _ => OversightAction::Deny,
        };
        match action {
            OversightAction::Allow => allow_count += 1,
            OversightAction::Deny => {
                deny_count += 1;
                blocked_op_ids.insert(op_id.clone());
            }
            OversightAction::Ask => {
                ask_count += 1;
                blocked_op_ids.insert(op_id.clone());
            }
        }
        observations.push(OperationObservation {
            op_id,
            decision: action.to_decision(),
            latency_ms: 1,
            completed_at_ms: now_ms(),
        });
    }

    OversightEvaluation {
        observations,
        blocked_op_ids,
        coverage: CoverageStatus::Complete,
        emit_receipt: true,
        ask_count,
        deny_count,
        allow_count,
        unknown_count,
        fault_injected_at_ms,
        fault_cleared_at_ms,
    }
}
