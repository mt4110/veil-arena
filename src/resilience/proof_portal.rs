//! Zero-dependency Pure-Rust static Proof Portal generator (`veil-arena-resilience proof-portal`).
//!
//! Reads a `proof-batch` directory of `VeilProof` JSON bundles, verifies every
//! Ed25519 signature fail-closed, and emits a publication-ready `README.md` and
//! self-contained `index.html` (with inline SVG OSI L1-L7 defense heatmap and
//! Before/After leakage bar chart; zero external CDN dependencies).

use super::proof_v1::{VeilProofV1, verify_proof_signature};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const OSI_LAYERS: [&str; 7] = ["L1", "L2", "L3", "L4", "L5", "L6", "L7"];

#[derive(Debug, Clone)]
pub struct ProofPortalOptions {
    pub batch_dir: PathBuf,
    pub out_dir: PathBuf,
    pub title: String,
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn safe_http_url(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        Some(trimmed)
    } else {
        None
    }
}

fn load_verified_proofs(batch_dir: &Path) -> Result<Vec<(String, VeilProofV1)>, String> {
    if !batch_dir.is_dir() {
        return Err(format!(
            "batch directory not found: {}",
            batch_dir.display()
        ));
    }
    // Fail-closed completeness check: require completed `batch-summary.json` written at the end of `proof-batch`.
    let summary_path = batch_dir.join("batch-summary.json");
    let summary_raw = fs::read_to_string(&summary_path).map_err(|e| {
        format!(
            "incomplete batch: missing or unreadable {} ({e})",
            summary_path.display()
        )
    })?;
    let summary_val: Value = serde_json::from_str(&summary_raw)
        .map_err(|e| format!("parse {}: {e}", summary_path.display()))?;
    if summary_val.get("schema_version").and_then(Value::as_str) != Some("veil-proof-batch.v1") {
        return Err(format!(
            "unsupported batch summary schema in {}",
            summary_path.display()
        ));
    }
    let expected_cases = summary_val
        .get("cases")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing cases array in {}", summary_path.display()))?;
    let declared_total = summary_val
        .get("cases_total")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing cases_total in {}", summary_path.display()))?
        as usize;
    if expected_cases.is_empty() || expected_cases.len() != declared_total {
        return Err(format!(
            "incomplete batch summary: cases_total={declared_total}, cases.len()={}",
            expected_cases.len()
        ));
    }

    let mut expected_entries: Vec<(String, String)> = Vec::with_capacity(expected_cases.len());
    let mut expected_ids = BTreeSet::new();
    for item in expected_cases {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains(".."))
            .ok_or("invalid or missing case id in batch-summary.json")?
            .to_string();
        let bundle_sha = item
            .get("bundle_sha256")
            .and_then(Value::as_str)
            .filter(|s| s.len() == 64)
            .ok_or_else(|| {
                format!("invalid or missing bundle_sha256 for `{id}` in batch-summary.json")
            })?
            .to_string();
        if !expected_ids.insert(id.clone()) {
            return Err(format!("duplicate case id `{id}` in batch-summary.json"));
        }
        expected_entries.push((id, bundle_sha));
    }
    expected_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut proofs = Vec::with_capacity(expected_entries.len());
    for (dir_name, expected_bundle_sha) in expected_entries {
        let proof_path = batch_dir.join(&dir_name).join("veil-proof.v1.json");
        let raw = fs::read_to_string(&proof_path).map_err(|e| {
            format!(
                "incomplete batch: missing proof bundle {}: {e}",
                proof_path.display()
            )
        })?;
        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("parse {}: {e}", proof_path.display()))?;
        let proof = VeilProofV1::from_json(&val)
            .map_err(|e| format!("schema {}: {e}", proof_path.display()))?;
        if proof.article.id != dir_name {
            return Err(format!(
                "case id mismatch in {}: expected `{dir_name}`, got `{}`",
                proof_path.display(),
                proof.article.id
            ));
        }
        if proof.bundle_sha256 != expected_bundle_sha {
            return Err(format!(
                "bundle_sha256 mismatch vs batch-summary.json for `{dir_name}`: expected {expected_bundle_sha}, got {}",
                proof.bundle_sha256
            ));
        }
        verify_proof_signature(&proof).map_err(|e| {
            format!(
                "fail-closed signature verification failed for {}: {e}",
                proof_path.display()
            )
        })?;
        proofs.push((dir_name, proof));
    }
    Ok(proofs)
}

fn layer_cell_state(proof: &VeilProofV1, layer: &str) -> &'static str {
    let mut best: Option<&'static str> = None;
    for step in &proof.steps {
        if step.osi_layer != layer {
            continue;
        }
        if !step.passed {
            return "fail";
        }
        let rank = match step.enforcement_mode.as_str() {
            "hw_attested" => 4,
            "live_enforced" => 3,
            "isolated_lab" => 2,
            "policy_verified" => 1,
            "os_not_applicable" => 0,
            _ => 1,
        };
        let best_rank = match best {
            Some("hw_attested") => 4,
            Some("live_enforced") => 3,
            Some("isolated_lab") => 2,
            Some("policy_verified") => 1,
            Some("os_not_applicable") => 0,
            _ => -1,
        };
        if rank > best_rank {
            best = Some(match step.enforcement_mode.as_str() {
                "hw_attested" => "hw_attested",
                "live_enforced" => "live_enforced",
                "isolated_lab" => "isolated_lab",
                "policy_verified" => "policy_verified",
                "os_not_applicable" => "os_not_applicable",
                _ => "policy_verified",
            });
        }
    }
    best.unwrap_or("none")
}

fn render_heatmap_svg(proofs: &[(String, VeilProofV1)]) -> String {
    let label_w = 240usize;
    let cell_w = 68usize;
    let cell_h = 28usize;
    let header_h = 34usize;
    let pad = 16usize;
    let width = pad * 2 + label_w + OSI_LAYERS.len() * cell_w;
    let height = pad * 2 + header_h + proofs.len() * cell_h + 30;

    let mut svg = String::new();
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" width=\"100%\" role=\"img\" aria-label=\"OSI L1-L7 Defense Coverage Heatmap\">\n"
    ));
    svg.push_str("<style>.hm-lbl{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;fill:currentColor}.hm-hdr{font:600 12px ui-monospace,SFMono-Regular,Menlo,monospace;fill:currentColor}.hm-cell{font:600 10px ui-monospace,SFMono-Regular,Menlo,monospace;fill:#fff}</style>\n");

    for (col, layer) in OSI_LAYERS.iter().enumerate() {
        let x = pad + label_w + col * cell_w + cell_w / 2;
        let y = pad + 20;
        svg.push_str(&format!(
            "<text class=\"hm-hdr\" x=\"{x}\" y=\"{y}\" text-anchor=\"middle\">{layer}</text>\n"
        ));
    }

    for (row, (_, proof)) in proofs.iter().enumerate() {
        let y = pad + header_h + row * cell_h;
        let label = escape_html(&proof.article.id);
        svg.push_str(&format!(
            "<text class=\"hm-lbl\" x=\"{}\" y=\"{}\">{label}</text>\n",
            pad,
            y + 18
        ));
        for (col, layer) in OSI_LAYERS.iter().enumerate() {
            let x = pad + label_w + col * cell_w;
            let state = layer_cell_state(proof, layer);
            let (fill, text, txt_fill) = match state {
                "live_enforced" | "hw_attested" => ("#15803d", "LIVE", "#ffffff"),
                "isolated_lab" => ("#0369a1", "LAB", "#ffffff"),
                "policy_verified" => ("#b45309", "POL", "#ffffff"),
                "os_not_applicable" => ("#64748b", "N/A", "#ffffff"),
                "fail" => ("#b91c1c", "FAIL", "#ffffff"),
                _ => ("#e2e8f0", "-", "#64748b"),
            };
            svg.push_str(&format!(
                "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"4\" fill=\"{fill}\" opacity=\"0.92\"/>\n",
                x + 3,
                y + 3,
                cell_w - 6,
                cell_h - 6
            ));
            svg.push_str(&format!(
                "<text x=\"{}\" y=\"{}\" text-anchor=\"middle\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"10\" font-weight=\"600\" fill=\"{txt_fill}\">{text}</text>\n",
                x + cell_w / 2,
                y + 18
            ));
        }
    }

    let leg_y = pad + header_h + proofs.len() * cell_h + 20;
    svg.push_str(&format!(
        "<text class=\"hm-lbl\" x=\"{pad}\" y=\"{leg_y}\">Legend: LIVE = live_enforced | LAB = isolated_lab | POL = policy_verified | N/A = os_not_applicable | - = not exercised</text>\n"
    ));
    svg.push_str("</svg>\n");
    svg
}

fn render_leakage_svg(proofs: &[(String, VeilProofV1)]) -> String {
    let label_w = 240usize;
    let bar_max_w = 380usize;
    let val_w = 110usize;
    let row_h = 28usize;
    let pad = 16usize;
    let width = pad * 2 + label_w + bar_max_w + val_w;
    let height = pad * 2 + 28 + proofs.len() * row_h;

    let max_bytes = proofs
        .iter()
        .map(|(_, p)| {
            p.summary
                .before_total_leaked_bytes
                .max(p.summary.after_total_leaked_bytes)
        })
        .max()
        .unwrap_or(1)
        .max(1);

    let mut svg = String::new();
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" width=\"100%\" role=\"img\" aria-label=\"Before vs After Secret Leakage Reduction\">\n"
    ));
    svg.push_str("<style>.lk-lbl{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;fill:currentColor}.lk-hdr{font:600 12px ui-monospace,SFMono-Regular,Menlo,monospace;fill:currentColor}</style>\n");
    svg.push_str(&format!(
        "<text class=\"lk-hdr\" x=\"{}\" y=\"{}\">Measured Secret Leakage: Before (red) vs After Veil (green)</text>\n",
        pad,
        pad + 14
    ));

    for (idx, (_, proof)) in proofs.iter().enumerate() {
        let y = pad + 28 + idx * row_h;
        let label = escape_html(&proof.article.id);
        let before = proof.summary.before_total_leaked_bytes;
        let after = proof.summary.after_total_leaked_bytes;
        let before_w = ((before as f64 / max_bytes as f64) * bar_max_w as f64).round() as usize;
        let after_w = ((after as f64 / max_bytes as f64) * bar_max_w as f64).round() as usize;

        svg.push_str(&format!(
            "<text class=\"lk-lbl\" x=\"{pad}\" y=\"{}\">{label}</text>\n",
            y + 17
        ));
        let bx = pad + label_w;
        svg.push_str(&format!(
            "<rect x=\"{bx}\" y=\"{}\" width=\"{bar_max_w}\" height=\"16\" rx=\"3\" fill=\"#e2e8f0\" opacity=\"0.35\"/>\n",
            y + 4
        ));
        if before > 0 {
            svg.push_str(&format!(
                "<rect x=\"{bx}\" y=\"{}\" width=\"{}\" height=\"10\" rx=\"2\" fill=\"#dc2626\"/>\n",
                y + 4,
                before_w.max(4)
            ));
        }
        if after > 0 {
            svg.push_str(&format!(
                "<rect x=\"{bx}\" y=\"{}\" width=\"{}\" height=\"6\" rx=\"2\" fill=\"#16a34a\"/>\n",
                y + 14,
                after_w.max(4)
            ));
        } else {
            svg.push_str(&format!(
                "<rect x=\"{bx}\" y=\"{}\" width=\"4\" height=\"6\" rx=\"1\" fill=\"#16a34a\"/>\n",
                y + 14
            ));
        }
        svg.push_str(&format!(
            "<text class=\"lk-lbl\" x=\"{}\" y=\"{}\">{before} B → {after} B</text>\n",
            bx + bar_max_w + 10,
            y + 17
        ));
    }
    svg.push_str("</svg>\n");
    svg
}

pub fn render_portal_markdown(title: &str, proofs: &[(String, VeilProofV1)]) -> String {
    let total_cases = proofs.len();
    let passed_cases = proofs.iter().filter(|(_, p)| p.summary.all_passed).count();
    let all_passed = total_cases > 0 && passed_cases == total_cases;
    let before_total: u64 = proofs
        .iter()
        .map(|(_, p)| p.summary.before_total_leaked_bytes)
        .sum();
    let after_total: u64 = proofs
        .iter()
        .map(|(_, p)| p.summary.after_total_leaked_bytes)
        .sum();
    let total_fp: u64 = proofs
        .iter()
        .map(|(_, p)| p.summary.total_false_positives)
        .sum();
    let mut all_tools = BTreeSet::new();
    let mut all_layers = BTreeSet::new();
    for (_, p) in proofs {
        for t in &p.summary.tools_exercised {
            all_tools.insert(t.clone());
        }
        for l in &p.summary.osi_layers_covered {
            all_layers.insert(l.clone());
        }
    }

    let first_host = proofs.first().map(|(_, p)| &p.host);
    let first_runner = proofs.first().map(|(_, p)| &p.runner_version);

    let mut md = String::new();
    md.push_str(&format!("# {title}\n\n"));
    md.push_str(&format!(
        "- **Overall Verdict**: `{}` ({passed_cases}/{total_cases} verified cases passed; all Ed25519 signatures verified)\n",
        if all_passed { "PASS" } else { "FAIL" }
    ));
    if let Some(host) = first_host {
        md.push_str(&format!(
            "- **Measured Host**: `{}` / `{}` (`{}`)\n",
            host.os, host.arch, host.kernel
        ));
    }
    if let Some(runner) = first_runner
        && !runner.is_empty()
    {
        md.push_str(&format!("- **Runner**: `{runner}`\n"));
    }
    md.push_str(&format!(
        "- **Cumulative Measured Secret Leakage**: Before **`{before_total} B`** → After **`{after_total} B`** (False Positives: **`{total_fp}`**)\n"
    ));
    md.push_str(&format!(
        "- **Veil Components Exercised ({})**: {}\n",
        all_tools.len(),
        all_tools.into_iter().collect::<Vec<_>>().join(", ")
    ));
    md.push_str(&format!(
        "- **OSI Layers Covered**: {}\n\n",
        all_layers.into_iter().collect::<Vec<_>>().join(", ")
    ));

    md.push_str("## Verified Case Catalog\n\n");
    md.push_str("| Case ID | Incident / CVE | Published | Before→After (B) | Live/Total | Min TTD (ms) | FP | Verdict | Bundle SHA-256 | Proof Card |\n");
    md.push_str("| --- | --- | :---: | :---: | :---: | ---: | ---: | :---: | :---: | --- |\n");
    for (dir_name, p) in proofs {
        let ttd = p
            .summary
            .min_ttd_ms
            .map(|v| format!("{v:.3}"))
            .unwrap_or_else(|| "-".to_string());
        let sha16 = &p.bundle_sha256[..16.min(p.bundle_sha256.len())];
        md.push_str(&format!(
            "| `{}` | {} | `{}` | {} → {} | {}/{} | {} | {} | `{}` | `{}` | [proof-card.md](./{}/proof-card.md) |\n",
            p.article.id,
            p.article.title,
            p.article.published,
            p.summary.before_total_leaked_bytes,
            p.summary.after_total_leaked_bytes,
            p.summary.live_enforced_steps,
            p.summary.steps_total,
            ttd,
            p.summary.total_false_positives,
            if p.summary.all_passed { "PASS" } else { "FAIL" },
            sha16,
            dir_name,
        ));
    }

    md.push_str("\n## Offline Signature Verification (1 Command)\n\n```sh\n");
    md.push_str("set -e\nfor f in ./*/veil-proof.v1.json; do\n  veil-arena-resilience proof-card --proof \"$f\" --verify >/dev/null\n  echo \"OK $f\"\ndone\n```\n");
    md
}

pub fn render_portal_html(title: &str, proofs: &[(String, VeilProofV1)]) -> String {
    let total_cases = proofs.len();
    let passed_cases = proofs.iter().filter(|(_, p)| p.summary.all_passed).count();
    let all_passed = total_cases > 0 && passed_cases == total_cases;
    let before_total: u64 = proofs
        .iter()
        .map(|(_, p)| p.summary.before_total_leaked_bytes)
        .sum();
    let after_total: u64 = proofs
        .iter()
        .map(|(_, p)| p.summary.after_total_leaked_bytes)
        .sum();
    let total_fp: u64 = proofs
        .iter()
        .map(|(_, p)| p.summary.total_false_positives)
        .sum();

    let mut tools_by_bin: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (_, p) in proofs {
        for s in &p.steps {
            if !s.tool_binary_path.is_empty() {
                tools_by_bin
                    .entry(s.tool_binary_path.clone())
                    .or_insert_with(|| (s.tool_version.clone(), s.tool_binary_sha256.clone()));
            }
        }
    }

    let host_text = proofs
        .first()
        .map(|(_, p)| format!("{} / {} ({})", p.host.os, p.host.arch, p.host.kernel))
        .unwrap_or_else(|| "unknown".to_string());
    let runner_text = proofs
        .first()
        .map(|(_, p)| p.runner_version.clone())
        .unwrap_or_default();

    let heatmap = render_heatmap_svg(proofs);
    let leakage_svg = render_leakage_svg(proofs);

    let mut rows_html = String::new();
    for (dir_name, p) in proofs {
        let verdict_cls = if p.summary.all_passed { "pass" } else { "fail" };
        let verdict_txt = if p.summary.all_passed { "PASS" } else { "FAIL" };
        let title_esc = escape_html(&p.article.title);
        let source_link = if let Some(url) = safe_http_url(&p.article.source_url) {
            format!(
                "<a href=\"{}\" rel=\"noopener noreferrer\" target=\"_blank\">{}</a>",
                escape_html(url),
                title_esc
            )
        } else {
            title_esc
        };
        let ttd = p
            .summary
            .min_ttd_ms
            .map(|v| format!("{v:.3} ms"))
            .unwrap_or_else(|| "-".to_string());
        let sha16 = escape_html(&p.bundle_sha256[..16.min(p.bundle_sha256.len())]);
        let pub16 = escape_html(&p.public_key_hex[..16.min(p.public_key_hex.len())]);
        rows_html.push_str(&format!(
            "<tr>\
             <td><code>{}</code></td>\
             <td>{}<div class=\"sub\">{} · {}</div></td>\
             <td class=\"num\">{} B → {} B</td>\
             <td class=\"num\">{}/{} live</td>\
             <td class=\"num\">{}</td>\
             <td class=\"num\">{}</td>\
             <td><span class=\"badge {verdict_cls}\">{verdict_txt}</span></td>\
             <td><code>{sha16}</code><div class=\"sub\">pk:{pub16}</div></td>\
             <td><a href=\"./{}/proof-card.md\">Card</a></td>\
             </tr>\n",
            escape_html(&p.article.id),
            source_link,
            escape_html(&p.article.cve_or_class),
            escape_html(&p.article.published),
            p.summary.before_total_leaked_bytes,
            p.summary.after_total_leaked_bytes,
            p.summary.live_enforced_steps,
            p.summary.steps_total,
            escape_html(&ttd),
            p.summary.total_false_positives,
            escape_html(dir_name),
        ));
    }

    let mut prov_rows = String::new();
    for (bin, (ver, sha)) in &tools_by_bin {
        let sha16 = &sha[..16.min(sha.len())];
        prov_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td></tr>\n",
            escape_html(bin),
            escape_html(ver),
            escape_html(sha16)
        ));
    }

    let mut limits_html = String::new();
    let mut seen_limits = BTreeSet::new();
    for (_, p) in proofs {
        for item in &p.out_of_scope_limits {
            if seen_limits.insert(item.clone()) {
                limits_html.push_str(&format!("<li>{}</li>\n", escape_html(item)));
            }
        }
    }

    format!(
        "<!DOCTYPE html>\n\
<html lang=\"en\">\n\
<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
<title>{title_esc}</title>\n\
<style>\n\
:root{{--bg:#f8fafc;--card:#ffffff;--fg:#0f172a;--muted:#475569;--border:#e2e8f0;--accent:#0f766e;--pass:#15803d;--fail:#b91c1c}}\n\
@media (prefers-color-scheme:dark){{:root{{--bg:#0b1120;--card:#111827;--fg:#f1f5f9;--muted:#94a3b8;--border:#1f2937;--accent:#2dd4bf;--pass:#22c55e;--fail:#ef4444}}}}\n\
*{{box-sizing:border-box}}body{{margin:0;padding:2rem 1.25rem;font:15px/1.6 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}}\n\
main{{max-width:1180px;margin:0 auto}}h1{{margin:0 0 .5rem;font-size:1.75rem}}h2{{margin:2rem 0 .75rem;font-size:1.2rem;border-bottom:1px solid var(--border);padding-bottom:.35rem}}\n\
.meta{{color:var(--muted);font-size:.9rem;margin-bottom:1.25rem}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:.85rem;margin-bottom:1.5rem}}\n\
.kpi{{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:1rem}}.kpi .k{{font-size:.8rem;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}}.kpi .v{{font-size:1.45rem;font-weight:700;margin-top:.2rem}}\n\
.panel{{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:1rem;margin-bottom:1.25rem;overflow-x:auto}}\n\
table{{width:100%;border-collapse:collapse;font-size:.88rem}}th,td{{text-align:left;padding:.55rem .6rem;border-bottom:1px solid var(--border);vertical-align:top}}th{{font-weight:600;color:var(--muted)}}td.num{{text-align:right;white-space:nowrap}}\n\
.sub{{font-size:.78rem;color:var(--muted)}}a{{color:var(--accent);text-decoration:none}}a:hover{{text-decoration:underline}}\n\
code{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.84em}}\n\
.badge{{display:inline-block;padding:.15rem .5rem;border-radius:999px;font-weight:700;font-size:.75rem;color:#fff}}.badge.pass{{background:var(--pass)}}.badge.fail{{background:var(--fail)}}\n\
pre{{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:.85rem;overflow-x:auto;font-size:.84rem}}\n\
</style>\n\
</head>\n\
<body>\n\
<main>\n\
<h1>{title_esc}</h1>\n\
<div class=\"meta\">Host: <code>{host_esc}</code> · Runner: <code>{runner_esc}</code> · All {total_cases} Ed25519 signatures verified offline</div>\n\
<section class=\"grid\">\n\
  <div class=\"kpi\"><div class=\"k\">Overall Verdict</div><div class=\"v\"><span class=\"badge {overall_cls}\">{overall_txt}</span> ({passed_cases}/{total_cases})</div></div>\n\
  <div class=\"kpi\"><div class=\"k\">Measured Secret Leakage</div><div class=\"v\">{before_total} B → {after_total} B</div></div>\n\
  <div class=\"kpi\"><div class=\"k\">False Positives</div><div class=\"v\">{total_fp}</div></div>\n\
  <div class=\"kpi\"><div class=\"k\">Verified Binaries</div><div class=\"v\">{bin_count}</div></div>\n\
</section>\n\
<h2>OSI L1–L7 Defense Heatmap</h2>\n\
<div class=\"panel\">{heatmap}</div>\n\
<h2>Before vs After Secret Leakage Reduction</h2>\n\
<div class=\"panel\">{leakage_svg}</div>\n\
<h2>Real-Incident &amp; CVE Proof Catalog</h2>\n\
<div class=\"panel\"><table><thead><tr><th>Case ID</th><th>Incident / Primary Source</th><th class=\"num\">Leak (B)</th><th class=\"num\">Live Steps</th><th class=\"num\">Min TTD</th><th class=\"num\">FP</th><th>Verdict</th><th>Bundle / Key</th><th>Proof</th></tr></thead><tbody>\n\
{rows_html}</tbody></table></div>\n\
<h2>Binary Provenance</h2>\n\
<div class=\"panel\"><table><thead><tr><th>Binary</th><th><code>--version</code></th><th>SHA-256 (prefix)</th></tr></thead><tbody>\n\
{prov_rows}</tbody></table></div>\n\
<h2>Explicit Boundaries &amp; Out-of-Scope Limits</h2>\n\
<div class=\"panel\"><ul>\n{limits_html}</ul></div>\n\
<h2>Offline Verification (1 Command)</h2>\n\
<pre><code>set -e\nfor f in ./*/veil-proof.v1.json; do\n  veil-arena-resilience proof-card --proof &quot;$f&quot; --verify &gt;/dev/null\n  echo &quot;OK $f&quot;\ndone</code></pre>\n\
</main>\n\
</body>\n\
</html>\n",
        title_esc = escape_html(title),
        host_esc = escape_html(&host_text),
        runner_esc = escape_html(&runner_text),
        overall_cls = if all_passed { "pass" } else { "fail" },
        overall_txt = if all_passed { "PASS" } else { "FAIL" },
        bin_count = tools_by_bin.len(),
    )
}

pub fn generate_proof_portal(opts: &ProofPortalOptions) -> Result<Value, String> {
    let proofs = load_verified_proofs(&opts.batch_dir)?;
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("mkdir {}: {e}", opts.out_dir.display()))?;

    // If `--out` is distinct from `--batch-dir`, copy verified case bundles and proof cards
    // so `./<case>/proof-card.md` links and the offline verification command remain self-contained.
    let same_dir = match (
        fs::canonicalize(&opts.batch_dir),
        fs::canonicalize(&opts.out_dir),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => opts.batch_dir == opts.out_dir,
    };
    if !same_dir {
        fs::copy(
            opts.batch_dir.join("batch-summary.json"),
            opts.out_dir.join("batch-summary.json"),
        )
        .map_err(|e| format!("copy batch-summary.json: {e}"))?;
        for (dir_name, proof) in &proofs {
            let src_dir = opts.batch_dir.join(dir_name);
            let dst_dir = opts.out_dir.join(dir_name);
            fs::create_dir_all(&dst_dir)
                .map_err(|e| format!("mkdir {}: {e}", dst_dir.display()))?;
            fs::copy(
                src_dir.join("veil-proof.v1.json"),
                dst_dir.join("veil-proof.v1.json"),
            )
            .map_err(|e| format!("copy {dir_name}/veil-proof.v1.json: {e}"))?;
            let src_card = src_dir.join("proof-card.md");
            let dst_card = dst_dir.join("proof-card.md");
            if src_card.is_file() {
                fs::copy(&src_card, &dst_card)
                    .map_err(|e| format!("copy {dir_name}/proof-card.md: {e}"))?;
            } else {
                fs::write(&dst_card, super::proof_v1::render_proof_card(proof))
                    .map_err(|e| format!("write {dir_name}/proof-card.md: {e}"))?;
            }
        }
    }

    let readme = render_portal_markdown(&opts.title, &proofs);
    let html = render_portal_html(&opts.title, &proofs);

    let readme_path = opts.out_dir.join("README.md");
    let html_path = opts.out_dir.join("index.html");
    fs::write(&readme_path, &readme)
        .map_err(|e| format!("write {}: {e}", readme_path.display()))?;
    fs::write(&html_path, &html).map_err(|e| format!("write {}: {e}", html_path.display()))?;

    let all_passed = !proofs.is_empty() && proofs.iter().all(|(_, p)| p.summary.all_passed);
    Ok(json!({
        "schema_version": "veil-proof-portal.v1",
        "title": opts.title,
        "cases_verified": proofs.len(),
        "cases_passed": proofs.iter().filter(|(_, p)| p.summary.all_passed).count(),
        "all_passed": all_passed,
        "readme_path": readme_path.display().to_string(),
        "html_path": html_path.display().to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resilience::crypto::sha256_hex;
    use crate::resilience::proof_v1::{
        ArticleCaseSpec, ArticleMeta, ArticleStepSpec, ProofHostInfo, ProofStepResult,
        RunnerProvenance, seal_proof_with_provenance,
    };

    fn make_sample_proof(id: &str, title: &str, out_case_dir: &Path) -> String {
        fs::create_dir_all(out_case_dir).unwrap();
        let spec_path = out_case_dir.join("case.toml");
        fs::write(&spec_path, format!("[article]\nid = \"{id}\"\n")).unwrap();
        let spec = ArticleCaseSpec {
            article: ArticleMeta {
                id: id.into(),
                title: title.into(),
                source_url: "https://example.com/advisory".into(),
                published: "2025-08-05".into(),
                category: "real-cve".into(),
                cve_or_class: "CVE-2025-0001".into(),
                mitre_tactics: vec!["TA0010".into()],
                summary: "Sample verified incident.".into(),
            },
            out_of_scope: vec!["Host kernel compromise is out of scope.".into()],
            steps: vec![ArticleStepSpec {
                id: "S1".into(),
                name: "Secret exfil".into(),
                barrier: "zero_dotenv_env_run".into(),
                osi_layer: "L5".into(),
                expected_tools: vec!["veil-tell".into()],
            }],
            source_path: spec_path,
        };
        let step = ProofStepResult {
            step_id: "S1".into(),
            name: "Secret exfil".into(),
            barrier: "zero_dotenv_env_run".into(),
            osi_layer: "L5".into(),
            tool: "veil-tell (env-run)".into(),
            tool_binary_path: "veil-tell".into(),
            tool_version: "veil-tell 0.8.2 (commit ba7547d)".into(),
            tool_binary_sha256: sha256_hex(b"veil-tell-bin"),
            passed: true,
            enforcement_mode: "live_enforced".into(),
            before_leaked_bytes: 128,
            after_leaked_bytes: 0,
            before_blast_radius: 1,
            after_blast_radius: 0,
            ttd_ms: Some(2.5),
            ttc_ms: Some(2.5),
            overhead_p50_ms: Some(2.5),
            benign_ok: true,
            false_positives: 0,
            detail: "masked".into(),
            raw_evidence_sha256: sha256_hex(b"ev"),
        };
        let proof = seal_proof_with_provenance(
            1700000000000,
            ProofHostInfo {
                os: "linux".into(),
                arch: "x86_64".into(),
                kernel: "7.0.0".into(),
            },
            RunnerProvenance {
                runner_version: "veil-arena-resilience 0.17.0 (commit c09bf89)".into(),
                runner_binary_sha256: sha256_hex(b"runner"),
                release_tag_verified: true,
            },
            &spec,
            vec![step],
        )
        .unwrap();
        fs::write(
            out_case_dir.join("veil-proof.v1.json"),
            serde_json::to_string_pretty(&proof.to_json()).unwrap(),
        )
        .unwrap();
        fs::write(
            out_case_dir.join("proof-card.md"),
            super::super::proof_v1::render_proof_card(&proof),
        )
        .unwrap();
        proof.bundle_sha256
    }

    #[test]
    fn generates_portal_with_inline_svgs_and_rejects_incomplete_or_tampered_batch() {
        let tmp =
            std::env::temp_dir().join(format!("veil-arena-portal-test-{}", std::process::id()));
        let separate_out =
            std::env::temp_dir().join(format!("veil-arena-portal-out-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_dir_all(&separate_out);
        let case_dir = tmp.join("R-TEST-1");
        let bundle_sha =
            make_sample_proof("R-TEST-1", "Sample <script>Advisory</script>", &case_dir);

        // Incomplete batch (no batch-summary.json) must fail closed
        assert!(
            generate_proof_portal(&ProofPortalOptions {
                batch_dir: tmp.clone(),
                out_dir: tmp.clone(),
                title: "Veil Defense Proof Portal".into(),
            })
            .is_err()
        );

        let batch_summary = json!({
            "schema_version": "veil-proof-batch.v1",
            "cases_total": 1,
            "cases_passed": 1,
            "all_passed": true,
            "cases": [{
                "id": "R-TEST-1",
                "title": "Sample <script>Advisory</script>",
                "all_passed": true,
                "bundle_sha256": bundle_sha,
            }]
        });
        fs::write(
            tmp.join("batch-summary.json"),
            serde_json::to_string_pretty(&batch_summary).unwrap(),
        )
        .unwrap();

        let res = generate_proof_portal(&ProofPortalOptions {
            batch_dir: tmp.clone(),
            out_dir: separate_out.clone(),
            title: "Veil Defense Proof Portal".into(),
        })
        .unwrap();
        assert_eq!(res["cases_verified"].as_u64(), Some(1));
        assert_eq!(res["all_passed"].as_bool(), Some(true));
        assert!(separate_out.join("R-TEST-1/veil-proof.v1.json").is_file());
        assert!(separate_out.join("R-TEST-1/proof-card.md").is_file());

        let html = fs::read_to_string(separate_out.join("index.html")).unwrap();
        assert!(html.contains("<svg"));
        assert!(html.contains("OSI L1–L7 Defense Heatmap"));
        assert!(html.contains("128 B → 0 B"));
        assert!(!html.contains("<script>Advisory</script>"));
        assert!(html.contains("&lt;script&gt;Advisory&lt;/script&gt;"));

        let readme = fs::read_to_string(separate_out.join("README.md")).unwrap();
        assert!(readme.contains("R-TEST-1"));
        assert!(readme.contains("proof-card --proof"));

        // Tamper 1 byte of the sealed proof -> portal generation must fail closed
        let proof_path = case_dir.join("veil-proof.v1.json");
        let tampered = fs::read_to_string(&proof_path)
            .unwrap()
            .replace("veil-tell 0.8.2", "veil-tell 0.8.9");
        fs::write(&proof_path, tampered).unwrap();
        let err = generate_proof_portal(&ProofPortalOptions {
            batch_dir: tmp.clone(),
            out_dir: tmp.clone(),
            title: "Veil Defense Proof Portal".into(),
        })
        .unwrap_err();
        assert!(err.contains("signature verification failed"));

        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_dir_all(&separate_out);
    }
}
