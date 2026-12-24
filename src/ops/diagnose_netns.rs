//! Read-only root-cause diagnosis for `arena-netns` workflow evidence directories
//! (pure-Rust replacement for `scripts/diagnose_netns.py`).

use super::{ensure_no_traversal_or_symlink, read_bounded_json, sanitize_console};
use serde_json::{Value, json};
use std::path::Path;

pub fn watchdog_lifecycle_issues(stop: &Value) -> Vec<String> {
    let mut issues = Vec::new();
    let Some(obj) = stop.as_object() else {
        issues.push("vm-stop.json is not a JSON object".into());
        return issues;
    };
    let check_eq = |issues: &mut Vec<String>, key: &str, expected: Value| {
        if obj.get(key) != Some(&expected) {
            issues.push(format!("vm-stop.json {key} != {expected}"));
        }
    };
    check_eq(&mut issues, "schema_version", json!(2));
    check_eq(&mut issues, "reason", json!("watchdog"));
    check_eq(&mut issues, "status", json!("environment_error"));
    check_eq(&mut issues, "lifecycle_exit_code", json!(3));
    check_eq(&mut issues, "qemu_reaped", json!(true));
    check_eq(&mut issues, "qemu_exit_code", json!(0));
    check_eq(&mut issues, "escalated", json!(false));
    check_eq(&mut issues, "evidence_synced_before_stop", json!(true));
    check_eq(&mut issues, "evidence_synced", json!(true));
    check_eq(&mut issues, "watchdog_fixture", json!(true));
    check_eq(&mut issues, "checkpoint_seen", json!(true));
    if obj.get("sync_error").is_some_and(|v| !v.is_null()) {
        issues.push("vm-stop.json sync_error must be null".into());
    }
    issues
}

pub fn diagnose_workflow(root: &Path) -> Value {
    let mut missing_evidence: Vec<String> = Vec::new();
    let mut read_rel = |rel: &str| -> Option<Value> {
        match ensure_no_traversal_or_symlink(root, rel).and_then(|p| read_bounded_json(&p)) {
            Ok(v) => Some(v),
            Err(err) => {
                missing_evidence.push(format!("{rel}: {err}"));
                None
            }
        }
    };

    let Some(summary) = read_rel("summary.json") else {
        return json!({
            "schema_version": 1,
            "classification": "incomplete_evidence",
            "summary": "summary.json is missing or unreadable",
            "missing_evidence": missing_evidence,
        });
    };

    let status = summary
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let mode = summary
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let detail = summary
        .get("detail")
        .and_then(Value::as_str)
        .map(sanitize_console);

    if status == "passed" {
        return json!({
            "schema_version": 1,
            "classification": "not_applicable",
            "mode": mode,
            "status": status,
            "summary": "workflow passed; no failure diagnosis required",
            "missing_evidence": [],
        });
    }

    let is_watchdog = matches!(mode, "watchdog-daily" | "watchdog-acceptance");
    let runs = summary
        .get("runs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    // Check run directories in order; preserve priority of VM lifecycle failures
    // over partial batch case failures.
    let candidate_dirs: Vec<String> = if runs.is_empty() {
        vec!["watchdog".into(), "daily".into(), "fresh".into()]
    } else {
        runs.iter()
            .filter_map(|r| r.get("path").and_then(Value::as_str).map(ToOwned::to_owned))
            .collect()
    };

    let mut failed_cases = Vec::new();
    for dir_name in &candidate_dirs {
        let stop_rel = format!("{dir_name}/vm-stop.json");
        if let Some(stop) = read_rel(&stop_rel) {
            if is_watchdog {
                let issues = watchdog_lifecycle_issues(&stop);
                if !issues.is_empty() {
                    return json!({
                        "schema_version": 1,
                        "classification": "watchdog_evidence_verification_failure",
                        "mode": mode,
                        "run": dir_name,
                        "issues": issues,
                        "detail": detail,
                        "missing_evidence": missing_evidence,
                    });
                }
            } else {
                let reason = stop.get("reason").and_then(Value::as_str).unwrap_or("");
                let exit_code = stop.get("qemu_exit_code").and_then(Value::as_i64);
                let synced = stop.get("evidence_synced").and_then(Value::as_bool);
                if reason != "service_completed" || exit_code != Some(0) || synced != Some(true) {
                    return json!({
                        "schema_version": 1,
                        "classification": "vm_lifecycle_failure",
                        "mode": mode,
                        "run": dir_name,
                        "vm_stop_reason": reason,
                        "qemu_exit_code": exit_code,
                        "detail": detail,
                        "missing_evidence": missing_evidence,
                    });
                }
            }
        }

        let batch_rel = format!("{dir_name}/netns-batch/result.json");
        if let Some(batch) = read_rel(&batch_rel) {
            if batch.get("status").and_then(Value::as_str) == Some("timeout") {
                return json!({
                    "schema_version": 1,
                    "classification": "batch_supervisor_timeout",
                    "mode": mode,
                    "run": dir_name,
                    "detail": detail,
                    "missing_evidence": missing_evidence,
                });
            }
            if let Some(cases) = batch.get("cases").and_then(Value::as_array) {
                for c in cases {
                    if c.get("status").and_then(Value::as_str) != Some("passed") {
                        failed_cases.push(json!({
                            "run": dir_name,
                            "id": c.get("id").cloned().unwrap_or(Value::Null),
                            "status": c.get("status").cloned().unwrap_or(Value::Null),
                            "exit_code": c.pointer("/execution/exit_code").cloned().unwrap_or(Value::Null),
                        }));
                    }
                }
            }
        }
    }

    if !failed_cases.is_empty() {
        return json!({
            "schema_version": 1,
            "classification": "case_failed",
            "mode": mode,
            "failed_cases": failed_cases,
            "detail": detail,
            "missing_evidence": missing_evidence,
        });
    }

    if let Some(ref d) = detail
        && (d.contains("boot") || d.contains("manifest") || d.contains("invariant"))
    {
        return json!({
            "schema_version": 1,
            "classification": "acceptance_invariant_failure",
            "mode": mode,
            "detail": d,
            "missing_evidence": missing_evidence,
        });
    }

    if is_watchdog {
        return json!({
            "schema_version": 1,
            "classification": "watchdog_evidence_verification_failure",
            "mode": mode,
            "detail": detail,
            "missing_evidence": missing_evidence,
        });
    }

    let classification = if runs.is_empty() && !missing_evidence.is_empty() {
        "incomplete_evidence"
    } else {
        "workflow_failure_without_case_failure"
    };
    json!({
        "schema_version": 1,
        "classification": classification,
        "mode": mode,
        "status": status,
        "detail": detail,
        "missing_evidence": missing_evidence,
    })
}

pub fn cli(args: &[String]) -> i32 {
    if args.is_empty() || args.len() > 2 {
        eprintln!("usage: veil-arena-ops diagnose-netns WORKFLOW_DIR [--json]");
        return 2;
    }
    let as_json = args.get(1).is_some_and(|a| a == "--json");
    if args.len() == 2 && !as_json {
        eprintln!("usage: veil-arena-ops diagnose-netns WORKFLOW_DIR [--json]");
        return 2;
    }
    let diag = diagnose_workflow(Path::new(&args[0]));
    if as_json {
        println!("{}", serde_json::to_string_pretty(&diag).unwrap());
    } else {
        let cls = diag
            .get("classification")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let detail = diag.get("detail").and_then(Value::as_str).unwrap_or("none");
        println!("classification={cls} detail={detail}");
    }
    0
}
