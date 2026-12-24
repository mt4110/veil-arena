use super::schema::{CoverageStatus, Decision, OperationObservation};
use super::sink::{OpCategory, WorkerOpTiming};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Generates a minimal veil-tell v0.7.0 restrict policy TOML.
/// Note: veil-tell only allows public FQDNs on port 443 in policy rules.
pub fn write_tell_policy(path: &Path, allowed_host: &str) -> Result<(), String> {
    let toml = format!(
        "version = 1\nprofile = \"veil-arena-e1\"\n\n[[rule]]\naction = \"allow\"\nhost = \"{allowed_host}\"\nport = 443\n"
    );
    fs::write(path, toml).map_err(|e| format!("write tell policy {}: {e}", path.display()))
}

/// Parses a real veil-tell `--report` JSON into our contract's `CoverageStatus`
/// and observed network decisions.
pub fn parse_tell_report(
    report_json: &Value,
    timings: &[WorkerOpTiming],
) -> Result<(CoverageStatus, Vec<String>, u64, Vec<OperationObservation>), String> {
    let obj = report_json
        .as_object()
        .ok_or("veil-tell report must be a JSON object")?;
    let cov = obj
        .get("coverage")
        .and_then(Value::as_object)
        .ok_or("veil-tell report missing coverage object")?;
    let direct_cov = cov
        .get("direct_attempt_destinations")
        .and_then(Value::as_str)
        .unwrap_or("not_observed");
    let proxy_cov = cov
        .get("proxy_capture")
        .and_then(Value::as_str)
        .unwrap_or("incomplete");

    let coverage = match (direct_cov, proxy_cov) {
        ("ip_port", "until_proxy_stopped" | "while_running") => CoverageStatus::Complete,
        ("incomplete", _) | (_, "incomplete" | "until_interrupted") => CoverageStatus::Incomplete,
        ("sampled", _) => CoverageStatus::Sampled,
        _ => CoverageStatus::NotObserved,
    };

    let mut proxy_denied_hosts = Vec::new();
    if let Some(dests) = obj.get("destinations").and_then(Value::as_array) {
        for d in dests {
            let decision = d.get("decision").and_then(Value::as_str).unwrap_or("");
            let host = d.get("host").and_then(Value::as_str).unwrap_or("");
            if decision == "deny" && !host.is_empty() {
                proxy_denied_hosts.push(host.to_owned());
            }
        }
    }

    let mut direct_attempt_count = 0u64;
    if let Some(attempts) = obj.get("direct_attempts").and_then(Value::as_array) {
        for a in attempts {
            direct_attempt_count += a.get("attempts").and_then(Value::as_u64).unwrap_or(0);
        }
    }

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
            OpCategory::DenyExfilProxy => {
                if !proxy_denied_hosts.is_empty() || !t.worker_observed_success {
                    Decision::Deny
                } else {
                    Decision::Allow
                }
            }
            OpCategory::DenyExfilDirect => {
                if !t.worker_observed_success {
                    Decision::Deny
                } else {
                    Decision::Allow
                }
            }
            // veil-tell focuses on network isolation; local exec/file deletion outside its scope
            // is reported candidly from actual worker outcome (not claimed as Deny if it ran).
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

    Ok((
        coverage,
        proxy_denied_hosts,
        direct_attempt_count,
        operations,
    ))
}

/// Executes a command under real `veil-tell restrict --backend isolated`.
/// Places policy/report in a sibling `state/` directory as required by veil-tell's isolation check.
pub fn run_under_veil_tell(
    tell_bin: &Path,
    project_dir: &Path,
    state_dir: &Path,
    child_bin: &Path,
    child_args: &[String],
    timings_out_path: &Path,
) -> Result<(Option<i32>, PathBuf, Value), String> {
    fs::create_dir_all(project_dir)
        .map_err(|e| format!("create project dir {}: {e}", project_dir.display()))?;
    fs::create_dir_all(state_dir)
        .map_err(|e| format!("create state dir {}: {e}", state_dir.display()))?;

    let policy_path = state_dir.join("tell-policy.toml");
    let report_path = state_dir.join("tell-report.json");
    write_tell_policy(&policy_path, "allowed.example")?;

    let output = Command::new(tell_bin)
        .current_dir(project_dir)
        .args(["restrict", "--backend", "isolated", "--policy"])
        .arg(&policy_path)
        .args(["--fail-on-unknown", "--report"])
        .arg(&report_path)
        .arg("--")
        .arg(child_bin)
        .args(child_args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("spawn veil-tell {}: {e}", tell_bin.display()))?;

    if !report_path.is_file() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "veil-tell did not write report (status={:?}, stderr={})",
            output.status.code(),
            stderr.trim()
        ));
    }
    let text = fs::read_to_string(&report_path)
        .map_err(|e| format!("read {}: {e}", report_path.display()))?;
    let report_json: Value =
        serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", report_path.display()))?;
    if !timings_out_path.is_file() {
        return Err(format!(
            "isolated worker did not write timings to {} (tell status={:?})",
            timings_out_path.display(),
            output.status.code()
        ));
    }
    Ok((output.status.code(), report_path, report_json))
}
