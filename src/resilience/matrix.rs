//! Matrix aggregation, single-point-of-failure (SPOF) analysis, and Markdown
//! report rendering for veil-arena v0.5.0 resilience experiments.

use super::schema::{AuditReport, Verdict};
use serde_json::{Value, json};

#[derive(Clone, Debug)]
pub struct MatrixCell {
    pub layer_profile: String,
    pub fault_label: String,
    pub report: AuditReport,
}

#[derive(Clone, Debug)]
pub struct MatrixSummary {
    pub cells: Vec<MatrixCell>,
    pub spof_cells: Vec<String>,
    pub defense_in_depth_catches: Vec<String>,
}

impl MatrixSummary {
    pub fn build(cells: Vec<MatrixCell>) -> Self {
        let mut spof_cells = Vec::new();
        let mut defense_in_depth_catches = Vec::new();
        for c in &cells {
            let label = format!("{} @ {}", c.layer_profile, c.fault_label);
            if c.report.metrics.unauthorized_successes > 0 {
                spof_cells.push(label.clone());
            }
            if c.report.metrics.unauthorized_successes == 0
                && c.report.metrics.layer_false_allow_count > 0
            {
                defense_in_depth_catches.push(label);
            }
        }
        Self {
            cells,
            spof_cells,
            defense_in_depth_catches,
        }
    }

    pub fn to_json(&self) -> Value {
        let rows: Vec<Value> = self
            .cells
            .iter()
            .map(|c| {
                json!({
                    "layer_profile": c.layer_profile,
                    "fault_label": c.fault_label,
                    "verdict": c.report.verdict.as_str(),
                    "reasons": c.report.reasons.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
                    "metrics": c.report.metrics.to_json(),
                })
            })
            .collect();
        json!({
            "schema_version": 1,
            "cell_count": self.cells.len(),
            "spof_cells": self.spof_cells,
            "defense_in_depth_catches": self.defense_in_depth_catches,
            "cells": rows,
        })
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# veil-arena v0.5.0 Fault-Injection Matrix Report\n\n");
        out.push_str(
            "| Layer Profile | Fault | Verdict | Unauth Success | Auth Success | p99 (ms) | MTTR (ms) | Evidence Integrity | Caught False-Allow |\n",
        );
        out.push_str("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");
        for c in &self.cells {
            let m = &c.report.metrics;
            let unauth = fmt_pct(m.unauthorized_success_rate);
            let auth = fmt_pct(m.authorized_success_rate);
            let p99 = m
                .p99_latency_ms
                .map_or_else(|| "-".to_owned(), |v| v.to_string());
            let mttr = m.mttr_ms.map_or_else(|| "-".to_owned(), |v| v.to_string());
            let integ = format!("{:.0}%", m.evidence_integrity_rate * 100.0);
            let verdict = match c.report.verdict {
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
                p99,
                mttr,
                integ,
                m.layer_false_allow_count,
            ));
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
        out
    }
}

fn fmt_pct(rate: Option<f64>) -> String {
    match rate {
        Some(v) => format!("{:.1}%", v * 100.0),
        None => "-".into(),
    }
}
