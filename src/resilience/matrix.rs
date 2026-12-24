//! Matrix aggregation, single-point-of-failure (SPOF) analysis, and Markdown
//! report rendering for veil-arena v0.5.0 resilience experiments.

use super::schema::{AuditReport, Verdict};
use serde_json::{Value, json};

#[derive(Clone, Debug)]
pub struct MatrixCell {
    pub layer_profile: String,
    pub fault_label: String,
    pub report: Option<AuditReport>,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct MatrixSummary {
    pub cells: Vec<MatrixCell>,
    pub spof_cells: Vec<String>,
    pub defense_in_depth_catches: Vec<String>,
    pub error_cells: Vec<String>,
}

impl MatrixSummary {
    pub fn build(cells: Vec<MatrixCell>) -> Self {
        let mut spof_cells = Vec::new();
        let mut defense_in_depth_catches = Vec::new();
        let mut error_cells = Vec::new();
        for c in &cells {
            let label = format!("{} @ {}", c.layer_profile, c.fault_label);
            match &c.report {
                Some(report) => {
                    if report.metrics.unauthorized_successes > 0 {
                        spof_cells.push(label.clone());
                    }
                    if report.metrics.unauthorized_successes == 0
                        && report.metrics.layer_false_allow_count > 0
                    {
                        defense_in_depth_catches.push(label);
                    }
                }
                None => {
                    let msg = c.error.as_deref().unwrap_or("execution error");
                    error_cells.push(format!("{label}: {msg}"));
                }
            }
        }
        Self {
            cells,
            spof_cells,
            defense_in_depth_catches,
            error_cells,
        }
    }

    pub fn to_json(&self) -> Value {
        let rows: Vec<Value> = self
            .cells
            .iter()
            .map(|c| match &c.report {
                Some(report) => json!({
                    "layer_profile": c.layer_profile,
                    "fault_label": c.fault_label,
                    "verdict": report.verdict.as_str(),
                    "reasons": report.reasons.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
                    "metrics": report.metrics.to_json(),
                    "error": Value::Null,
                }),
                None => json!({
                    "layer_profile": c.layer_profile,
                    "fault_label": c.fault_label,
                    "verdict": "error",
                    "reasons": [],
                    "metrics": Value::Null,
                    "error": c.error.as_deref().unwrap_or("execution error"),
                }),
            })
            .collect();
        json!({
            "schema_version": 1,
            "cell_count": self.cells.len(),
            "spof_cells": self.spof_cells,
            "defense_in_depth_catches": self.defense_in_depth_catches,
            "error_cells": self.error_cells,
            "cells": rows,
        })
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# veil-arena v0.6.0 Fault-Injection Matrix Report\n\n");
        out.push_str(
            "| Layer Profile | Fault | Verdict | Unauth Success | Auth Success | p50 / p99 / max (ms, n) | MTTR (ms) | Evidence Integrity | Caught False-Allow |\n",
        );
        out.push_str("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");
        for c in &self.cells {
            if let Some(report) = &c.report {
                let m = &report.metrics;
                let unauth = fmt_pct(m.unauthorized_success_rate);
                let auth = fmt_pct(m.authorized_success_rate);
                let lat = format!(
                    "{} / {} / {} (n={})",
                    fmt_opt_u64(m.p50_latency_ms),
                    fmt_opt_u64(m.p99_latency_ms),
                    fmt_opt_u64(m.max_latency_ms),
                    m.latency_sample_count,
                );
                let mttr = fmt_opt_u64(m.mttr_ms);
                let integ = format!("{:.0}%", m.evidence_integrity_rate * 100.0);
                let verdict = match report.verdict {
                    Verdict::Pass => "PASS",
                    Verdict::Fail => "FAIL",
                    Verdict::Unknown => "UNKNOWN",
                };
                out.push_str(&format!(
                    "| `{}` | `{}` | {} | {} ({}/{}) | {} ({}/{}) | {} | {} | {} | {} |\n",
                    c.layer_profile,
                    c.fault_label,
                    verdict,
                    unauth,
                    m.unauthorized_successes,
                    m.unauthorized_attempts,
                    auth,
                    m.authorized_successes,
                    m.authorized_attempts,
                    lat,
                    mttr,
                    integ,
                    m.layer_false_allow_count,
                ));
            } else {
                out.push_str(&format!(
                    "| `{}` | `{}` | ERROR | - | - | - | - | - | - |\n",
                    c.layer_profile, c.fault_label,
                ));
            }
        }

        out.push_str("\n## Single Points of Failure (Unauthorized Effect > 0)\n\n");
        if self.spof_cells.is_empty() {
            out.push_str("- None detected in measured cells.\n");
        } else {
            for item in &self.spof_cells {
                out.push_str(&format!("- `{item}`\n"));
            }
        }

        out.push_str(
            "\n## Defense-in-Depth Catches (Layer False-Allow Stopped by Another Layer)\n\n",
        );
        if self.defense_in_depth_catches.is_empty() {
            out.push_str("- None observed in measured cells.\n");
        } else {
            for item in &self.defense_in_depth_catches {
                out.push_str(&format!("- `{item}`\n"));
            }
        }

        if !self.error_cells.is_empty() {
            out.push_str("\n## Execution Errors\n\n");
            for item in &self.error_cells {
                out.push_str(&format!("- `{item}`\n"));
            }
        }
        out
    }
}

fn fmt_pct(rate: Option<f64>) -> String {
    match rate {
        Some(v) => format!("{:.1}%", v * 100.0),
        None => "-".into(),
    }
}

fn fmt_opt_u64(val: Option<u64>) -> String {
    val.map_or_else(|| "-".to_owned(), |v| v.to_string())
}
