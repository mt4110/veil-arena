//! Unified `VeilProof v1` schema, zero-dependency article-case TOML parser,
//! cryptographic signing, and publication-ready Veil Defense Proof Card renderer.

use super::crypto::{canonical_json, generate_keypair, hex_encode, sha256_hex};
use ed25519_dalek::Signer;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const VEIL_PROOF_SCHEMA_VERSION_V1: &str = "veil-proof.v1";
pub const VEIL_PROOF_SCHEMA_VERSION: &str = "veil-proof.v1.1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArticleMeta {
    pub id: String,
    pub title: String,
    pub source_url: String,
    pub published: String,
    pub category: String,
    pub cve_or_class: String,
    pub mitre_tactics: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArticleStepSpec {
    pub id: String,
    pub name: String,
    pub barrier: String,
    pub osi_layer: String,
    pub expected_tools: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArticleCaseSpec {
    pub article: ArticleMeta,
    pub out_of_scope: Vec<String>,
    pub steps: Vec<ArticleStepSpec>,
    pub source_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct ProofHostInfo {
    pub os: String,
    pub arch: String,
    pub kernel: String,
}

#[derive(Debug, Clone)]
pub struct ProofStepResult {
    pub step_id: String,
    pub name: String,
    pub barrier: String,
    pub osi_layer: String,
    pub tool: String,
    pub tool_binary_path: String,
    pub tool_version: String,
    pub tool_binary_sha256: String,
    pub passed: bool,
    pub enforcement_mode: String,
    pub before_leaked_bytes: u64,
    pub after_leaked_bytes: u64,
    pub before_blast_radius: u64,
    pub after_blast_radius: u64,
    pub ttd_ms: Option<f64>,
    pub ttc_ms: Option<f64>,
    pub overhead_p50_ms: Option<f64>,
    pub benign_ok: bool,
    pub false_positives: u64,
    pub detail: String,
    pub raw_evidence_sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunnerProvenance {
    pub runner_version: String,
    pub runner_binary_sha256: String,
    pub release_tag_verified: bool,
}

#[derive(Debug, Clone)]
pub struct ProofSummary {
    pub all_passed: bool,
    pub steps_total: usize,
    pub steps_passed: usize,
    pub live_enforced_steps: usize,
    pub isolated_lab_steps: usize,
    pub policy_verified_steps: usize,
    pub os_not_applicable_steps: usize,
    pub before_total_leaked_bytes: u64,
    pub after_total_leaked_bytes: u64,
    pub min_ttd_ms: Option<f64>,
    pub total_false_positives: u64,
    pub tools_exercised: Vec<String>,
    pub osi_layers_covered: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VeilProofV1 {
    pub schema_version: String,
    pub generated_at_ms: u64,
    pub runner_version: String,
    pub runner_binary_sha256: String,
    pub release_tag_verified: bool,
    pub host: ProofHostInfo,
    pub article: ArticleMeta,
    pub summary: ProofSummary,
    pub steps: Vec<ProofStepResult>,
    pub out_of_scope_limits: Vec<String>,
    pub case_spec_sha256: String,
    pub bundle_sha256: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

impl ArticleMeta {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "title": self.title,
            "source_url": self.source_url,
            "published": self.published,
            "category": self.category,
            "cve_or_class": self.cve_or_class,
            "mitre_tactics": self.mitre_tactics,
            "summary": self.summary,
        })
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let s = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("missing article.{k}"))
        };
        let tactics = v
            .get("mitre_tactics")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            id: s("id")?,
            title: s("title")?,
            source_url: s("source_url")?,
            published: s("published")?,
            category: s("category")?,
            cve_or_class: s("cve_or_class")?,
            mitre_tactics: tactics,
            summary: s("summary")?,
        })
    }
}

impl ProofHostInfo {
    pub fn to_json(&self) -> Value {
        json!({ "os": self.os, "arch": self.arch, "kernel": self.kernel })
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let s = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("missing host.{k}"))
        };
        Ok(Self {
            os: s("os")?,
            arch: s("arch")?,
            kernel: s("kernel")?,
        })
    }
}

impl ProofStepResult {
    pub fn to_json_for_schema(&self, include_provenance: bool) -> Value {
        if include_provenance {
            json!({
                "step_id": self.step_id,
                "name": self.name,
                "barrier": self.barrier,
                "osi_layer": self.osi_layer,
                "tool": self.tool,
                "tool_binary_path": self.tool_binary_path,
                "tool_version": self.tool_version,
                "tool_binary_sha256": self.tool_binary_sha256,
                "passed": self.passed,
                "enforcement_mode": self.enforcement_mode,
                "before_leaked_bytes": self.before_leaked_bytes,
                "after_leaked_bytes": self.after_leaked_bytes,
                "before_blast_radius": self.before_blast_radius,
                "after_blast_radius": self.after_blast_radius,
                "ttd_ms": self.ttd_ms,
                "ttc_ms": self.ttc_ms,
                "overhead_p50_ms": self.overhead_p50_ms,
                "benign_ok": self.benign_ok,
                "false_positives": self.false_positives,
                "detail": self.detail,
                "raw_evidence_sha256": self.raw_evidence_sha256,
            })
        } else {
            json!({
                "step_id": self.step_id,
                "name": self.name,
                "barrier": self.barrier,
                "osi_layer": self.osi_layer,
                "tool": self.tool,
                "passed": self.passed,
                "enforcement_mode": self.enforcement_mode,
                "before_leaked_bytes": self.before_leaked_bytes,
                "after_leaked_bytes": self.after_leaked_bytes,
                "before_blast_radius": self.before_blast_radius,
                "after_blast_radius": self.after_blast_radius,
                "ttd_ms": self.ttd_ms,
                "ttc_ms": self.ttc_ms,
                "overhead_p50_ms": self.overhead_p50_ms,
                "benign_ok": self.benign_ok,
                "false_positives": self.false_positives,
                "detail": self.detail,
                "raw_evidence_sha256": self.raw_evidence_sha256,
            })
        }
    }

    pub fn from_json_for_schema(v: &Value, require_provenance: bool) -> Result<Self, String> {
        let s = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("missing step.{k}"))
        };
        let (tool_binary_path, tool_version, tool_binary_sha256) = if require_provenance {
            (
                s("tool_binary_path")?,
                s("tool_version")?,
                s("tool_binary_sha256")?,
            )
        } else {
            // Legacy v1.0 does not bind provenance into the signed payload; ignore unsigned claims.
            (String::new(), String::new(), String::new())
        };
        Ok(Self {
            step_id: s("step_id")?,
            name: s("name")?,
            barrier: s("barrier")?,
            osi_layer: s("osi_layer")?,
            tool: s("tool")?,
            tool_binary_path,
            tool_version,
            tool_binary_sha256,
            passed: v.get("passed").and_then(Value::as_bool).unwrap_or(false),
            enforcement_mode: s("enforcement_mode")?,
            before_leaked_bytes: v
                .get("before_leaked_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            after_leaked_bytes: v
                .get("after_leaked_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            before_blast_radius: v
                .get("before_blast_radius")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            after_blast_radius: v
                .get("after_blast_radius")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            ttd_ms: v.get("ttd_ms").and_then(Value::as_f64),
            ttc_ms: v.get("ttc_ms").and_then(Value::as_f64),
            overhead_p50_ms: v.get("overhead_p50_ms").and_then(Value::as_f64),
            benign_ok: v.get("benign_ok").and_then(Value::as_bool).unwrap_or(false),
            false_positives: v
                .get("false_positives")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            detail: s("detail")?,
            raw_evidence_sha256: s("raw_evidence_sha256")?,
        })
    }
}

impl ProofSummary {
    pub fn to_json(&self) -> Value {
        json!({
            "all_passed": self.all_passed,
            "steps_total": self.steps_total,
            "steps_passed": self.steps_passed,
            "live_enforced_steps": self.live_enforced_steps,
            "isolated_lab_steps": self.isolated_lab_steps,
            "policy_verified_steps": self.policy_verified_steps,
            "os_not_applicable_steps": self.os_not_applicable_steps,
            "before_total_leaked_bytes": self.before_total_leaked_bytes,
            "after_total_leaked_bytes": self.after_total_leaked_bytes,
            "min_ttd_ms": self.min_ttd_ms,
            "total_false_positives": self.total_false_positives,
            "tools_exercised": self.tools_exercised,
            "osi_layers_covered": self.osi_layers_covered,
        })
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let str_vec = |k: &str| -> Vec<String> {
            v.get(k)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        Ok(Self {
            all_passed: v
                .get("all_passed")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            steps_total: v.get("steps_total").and_then(Value::as_u64).unwrap_or(0) as usize,
            steps_passed: v.get("steps_passed").and_then(Value::as_u64).unwrap_or(0) as usize,
            live_enforced_steps: v
                .get("live_enforced_steps")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
            isolated_lab_steps: v
                .get("isolated_lab_steps")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
            policy_verified_steps: v
                .get("policy_verified_steps")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
            os_not_applicable_steps: v
                .get("os_not_applicable_steps")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
            before_total_leaked_bytes: v
                .get("before_total_leaked_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            after_total_leaked_bytes: v
                .get("after_total_leaked_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            min_ttd_ms: v.get("min_ttd_ms").and_then(Value::as_f64),
            total_false_positives: v
                .get("total_false_positives")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            tools_exercised: str_vec("tools_exercised"),
            osi_layers_covered: str_vec("osi_layers_covered"),
        })
    }
}

impl VeilProofV1 {
    pub fn has_provenance_schema(&self) -> bool {
        self.schema_version != VEIL_PROOF_SCHEMA_VERSION_V1
    }

    pub fn unsigned_json(&self) -> Value {
        let include_prov = self.has_provenance_schema();
        if include_prov {
            json!({
                "schema_version": self.schema_version,
                "generated_at_ms": self.generated_at_ms,
                "runner_version": self.runner_version,
                "runner_binary_sha256": self.runner_binary_sha256,
                "release_tag_verified": self.release_tag_verified,
                "host": self.host.to_json(),
                "article": self.article.to_json(),
                "summary": self.summary.to_json(),
                "steps": self.steps.iter().map(|s| s.to_json_for_schema(true)).collect::<Vec<_>>(),
                "out_of_scope_limits": self.out_of_scope_limits,
                "case_spec_sha256": self.case_spec_sha256,
            })
        } else {
            json!({
                "schema_version": self.schema_version,
                "generated_at_ms": self.generated_at_ms,
                "host": self.host.to_json(),
                "article": self.article.to_json(),
                "summary": self.summary.to_json(),
                "steps": self.steps.iter().map(|s| s.to_json_for_schema(false)).collect::<Vec<_>>(),
                "out_of_scope_limits": self.out_of_scope_limits,
                "case_spec_sha256": self.case_spec_sha256,
            })
        }
    }

    pub fn to_json(&self) -> Value {
        let include_prov = self.has_provenance_schema();
        if include_prov {
            json!({
                "schema_version": self.schema_version,
                "generated_at_ms": self.generated_at_ms,
                "runner_version": self.runner_version,
                "runner_binary_sha256": self.runner_binary_sha256,
                "release_tag_verified": self.release_tag_verified,
                "host": self.host.to_json(),
                "article": self.article.to_json(),
                "summary": self.summary.to_json(),
                "steps": self.steps.iter().map(|s| s.to_json_for_schema(true)).collect::<Vec<_>>(),
                "out_of_scope_limits": self.out_of_scope_limits,
                "case_spec_sha256": self.case_spec_sha256,
                "bundle_sha256": self.bundle_sha256,
                "public_key_hex": self.public_key_hex,
                "signature_hex": self.signature_hex,
            })
        } else {
            json!({
                "schema_version": self.schema_version,
                "generated_at_ms": self.generated_at_ms,
                "host": self.host.to_json(),
                "article": self.article.to_json(),
                "summary": self.summary.to_json(),
                "steps": self.steps.iter().map(|s| s.to_json_for_schema(false)).collect::<Vec<_>>(),
                "out_of_scope_limits": self.out_of_scope_limits,
                "case_spec_sha256": self.case_spec_sha256,
                "bundle_sha256": self.bundle_sha256,
                "public_key_hex": self.public_key_hex,
                "signature_hex": self.signature_hex,
            })
        }
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let s = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("missing {k}"))
        };
        let schema_version = s("schema_version")?;
        let require_prov = match schema_version.as_str() {
            VEIL_PROOF_SCHEMA_VERSION => true,
            VEIL_PROOF_SCHEMA_VERSION_V1 => false,
            other => return Err(format!("unsupported schema_version: `{other}`")),
        };
        let (runner_version, runner_binary_sha256, release_tag_verified) = if require_prov {
            (
                s("runner_version")?,
                s("runner_binary_sha256")?,
                v.get("release_tag_verified")
                    .and_then(Value::as_bool)
                    .ok_or("missing release_tag_verified")?,
            )
        } else {
            // Legacy v1.0 does not bind runner provenance into the signed payload; ignore unsigned claims.
            (String::new(), String::new(), false)
        };
        let steps_arr = v
            .get("steps")
            .and_then(Value::as_array)
            .ok_or("missing steps array")?;
        let mut steps = Vec::with_capacity(steps_arr.len());
        for item in steps_arr {
            steps.push(ProofStepResult::from_json_for_schema(item, require_prov)?);
        }
        let limits = v
            .get("out_of_scope_limits")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            schema_version,
            generated_at_ms: v
                .get("generated_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            runner_version,
            runner_binary_sha256,
            release_tag_verified,
            host: ProofHostInfo::from_json(v.get("host").ok_or("missing host")?)?,
            article: ArticleMeta::from_json(v.get("article").ok_or("missing article")?)?,
            summary: ProofSummary::from_json(v.get("summary").ok_or("missing summary")?)?,
            steps,
            out_of_scope_limits: limits,
            case_spec_sha256: s("case_spec_sha256")?,
            bundle_sha256: s("bundle_sha256")?,
            public_key_hex: s("public_key_hex")?,
            signature_hex: s("signature_hex")?,
        })
    }
}

fn unquote_toml_str(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        serde_json::from_str::<String>(trimmed)
            .map_err(|e| format!("invalid quoted string {trimmed}: {e}"))
    } else if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        Ok(trimmed[1..trimmed.len() - 1].to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn parse_string_list(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let inner = trimmed[1..trimmed.len() - 1].trim();
        if inner.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut in_quotes = false;
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                cur.push(ch);
                escaped = false;
                continue;
            }
            if ch == '\\' && in_quotes {
                cur.push(ch);
                escaped = true;
                continue;
            }
            if ch == '"' {
                in_quotes = !in_quotes;
                cur.push(ch);
                continue;
            }
            if ch == ',' && !in_quotes {
                let item = unquote_toml_str(&cur)?;
                if !item.is_empty() {
                    out.push(item);
                }
                cur.clear();
            } else {
                cur.push(ch);
            }
        }
        if !cur.trim().is_empty() {
            let item = unquote_toml_str(&cur)?;
            if !item.is_empty() {
                out.push(item);
            }
        }
        return Ok(out);
    }
    let single = unquote_toml_str(trimmed)?;
    Ok(single
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect())
}

fn strip_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_double {
            escaped = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '#' && !in_double && !in_single {
            return &line[..idx];
        }
    }
    line
}

pub fn parse_article_case_toml(raw: &str, source_path: &Path) -> Result<ArticleCaseSpec, String> {
    let mut article_map: BTreeMap<String, String> = BTreeMap::new();
    let mut out_of_scope: Vec<String> = Vec::new();
    let mut step_maps: Vec<BTreeMap<String, String>> = Vec::new();
    let mut section = String::new();
    let mut pending_key: Option<(String, String, usize)> = None;

    #[allow(clippy::too_many_arguments)]
    fn apply_kv(
        sec: &str,
        key: String,
        val: String,
        line_no: usize,
        source_path: &Path,
        article_map: &mut BTreeMap<String, String>,
        out_of_scope: &mut Vec<String>,
        step_maps: &mut [BTreeMap<String, String>],
    ) -> Result<(), String> {
        match sec {
            "article" => {
                article_map.insert(key, val);
                Ok(())
            }
            "limits" => {
                if key == "out_of_scope" {
                    out_of_scope.extend(parse_string_list(&val)?);
                } else if key == "item" {
                    out_of_scope.push(unquote_toml_str(&val)?);
                }
                Ok(())
            }
            "step" => {
                if let Some(last) = step_maps.last_mut() {
                    last.insert(key, val);
                }
                Ok(())
            }
            other => Err(format!(
                "{}:{}: unsupported section [{other}]",
                source_path.display(),
                line_no
            )),
        }
    }

    for (line_no, raw_line) in raw.lines().enumerate() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((k, mut buf, start_ln)) = pending_key.take() {
            buf.push(' ');
            buf.push_str(line);
            if buf.trim_end().ends_with(']') {
                apply_kv(
                    &section,
                    k,
                    buf,
                    start_ln,
                    source_path,
                    &mut article_map,
                    &mut out_of_scope,
                    &mut step_maps,
                )?;
            } else {
                pending_key = Some((k, buf, start_ln));
            }
            continue;
        }
        if line == "[[step]]" {
            section = "step".to_string();
            step_maps.push(BTreeMap::new());
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!(
                "{}:{}: expected key = value",
                source_path.display(),
                line_no + 1
            ));
        };
        let key = k.trim().to_string();
        let val = v.trim().to_string();
        if val.starts_with('[') && !val.ends_with(']') {
            pending_key = Some((key, val, line_no + 1));
            continue;
        }
        apply_kv(
            &section,
            key,
            val,
            line_no + 1,
            source_path,
            &mut article_map,
            &mut out_of_scope,
            &mut step_maps,
        )?;
    }
    if let Some((k, _, start_ln)) = pending_key {
        return Err(format!(
            "{}:{start_ln}: unterminated array for `{k}`",
            source_path.display()
        ));
    }

    let req = |map: &BTreeMap<String, String>, key: &str| -> Result<String, String> {
        let raw_v = map
            .get(key)
            .ok_or_else(|| format!("{}: missing required field `{key}`", source_path.display()))?;
        unquote_toml_str(raw_v)
    };

    let article = ArticleMeta {
        id: req(&article_map, "id")?,
        title: req(&article_map, "title")?,
        source_url: req(&article_map, "source_url")?,
        published: req(&article_map, "published")?,
        category: req(&article_map, "category")?,
        cve_or_class: req(&article_map, "cve_or_class")?,
        mitre_tactics: article_map
            .get("mitre_tactics")
            .map(|s| parse_string_list(s))
            .transpose()?
            .unwrap_or_default(),
        summary: req(&article_map, "summary")?,
    };

    if step_maps.is_empty() {
        return Err(format!(
            "{}: at least one [[step]] is required",
            source_path.display()
        ));
    }

    let mut steps = Vec::with_capacity(step_maps.len());
    for sm in &step_maps {
        steps.push(ArticleStepSpec {
            id: req(sm, "id")?,
            name: req(sm, "name")?,
            barrier: req(sm, "barrier")?,
            osi_layer: req(sm, "osi_layer")?,
            expected_tools: sm
                .get("expected_tools")
                .map(|s| parse_string_list(s))
                .transpose()?
                .unwrap_or_default(),
        });
    }

    Ok(ArticleCaseSpec {
        article,
        out_of_scope,
        steps,
        source_path: source_path.to_path_buf(),
    })
}

pub fn load_article_case_file(path: &Path) -> Result<ArticleCaseSpec, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    parse_article_case_toml(&raw, path)
}

pub fn load_article_cases_dir(dir: &Path) -> Result<Vec<ArticleCaseSpec>, String> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("read_dir {}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("toml"))
        .collect();
    paths.sort();
    let mut specs = Vec::with_capacity(paths.len());
    for p in paths {
        specs.push(load_article_case_file(&p)?);
    }
    if specs.is_empty() {
        return Err(format!("no .toml article cases found in {}", dir.display()));
    }
    Ok(specs)
}

pub fn summarize_steps(steps: &[ProofStepResult]) -> ProofSummary {
    let steps_total = steps.len();
    let steps_passed = steps.iter().filter(|s| s.passed).count();
    let live_enforced_steps = steps
        .iter()
        .filter(|s| s.passed && s.enforcement_mode == "live_enforced")
        .count();
    let isolated_lab_steps = steps
        .iter()
        .filter(|s| s.passed && s.enforcement_mode == "isolated_lab")
        .count();
    let policy_verified_steps = steps
        .iter()
        .filter(|s| s.passed && s.enforcement_mode == "policy_verified")
        .count();
    let os_not_applicable_steps = steps
        .iter()
        .filter(|s| s.enforcement_mode == "os_not_applicable")
        .count();
    let before_total_leaked_bytes: u64 = steps.iter().map(|s| s.before_leaked_bytes).sum();
    let after_total_leaked_bytes: u64 = steps.iter().map(|s| s.after_leaked_bytes).sum();
    let total_false_positives: u64 = steps.iter().map(|s| s.false_positives).sum();
    let min_ttd_ms = steps.iter().filter_map(|s| s.ttd_ms).reduce(f64::min);
    let tools_exercised: Vec<String> = steps
        .iter()
        .filter(|s| s.enforcement_mode != "os_not_applicable")
        .map(|s| s.tool.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let osi_layers_covered: Vec<String> = steps
        .iter()
        .filter(|s| s.passed && s.enforcement_mode != "os_not_applicable")
        .map(|s| s.osi_layer.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let all_passed = steps_total > 0
        && steps_passed == steps_total
        && live_enforced_steps > 0
        && after_total_leaked_bytes == 0
        && total_false_positives == 0;

    ProofSummary {
        all_passed,
        steps_total,
        steps_passed,
        live_enforced_steps,
        isolated_lab_steps,
        policy_verified_steps,
        os_not_applicable_steps,
        before_total_leaked_bytes,
        after_total_leaked_bytes,
        min_ttd_ms,
        total_false_positives,
        tools_exercised,
        osi_layers_covered,
    }
}

fn round_ms(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

#[cfg(test)]
pub fn seal_proof(
    generated_at_ms: u64,
    host: ProofHostInfo,
    spec: &ArticleCaseSpec,
    steps: Vec<ProofStepResult>,
) -> Result<VeilProofV1, String> {
    let runner_prov = RunnerProvenance {
        runner_version: super::provenance::version_string("veil-arena-resilience"),
        runner_binary_sha256: std::env::current_exe()
            .ok()
            .and_then(|p| super::provenance::sha256_file_hex(&p).ok())
            .unwrap_or_default(),
        release_tag_verified: false,
    };
    seal_proof_with_provenance(generated_at_ms, host, runner_prov, spec, steps)
}

pub fn seal_proof_with_provenance(
    generated_at_ms: u64,
    host: ProofHostInfo,
    runner: RunnerProvenance,
    spec: &ArticleCaseSpec,
    mut steps: Vec<ProofStepResult>,
) -> Result<VeilProofV1, String> {
    for s in &mut steps {
        s.ttd_ms = s.ttd_ms.map(round_ms);
        s.ttc_ms = s.ttc_ms.map(round_ms);
        s.overhead_p50_ms = s.overhead_p50_ms.map(round_ms);
    }
    let summary = summarize_steps(&steps);
    let spec_bytes = fs::read(&spec.source_path).unwrap_or_default();
    let case_spec_sha256 = sha256_hex(&spec_bytes);

    let unsigned_payload = json!({
        "schema_version": VEIL_PROOF_SCHEMA_VERSION,
        "generated_at_ms": generated_at_ms,
        "runner_version": &runner.runner_version,
        "runner_binary_sha256": &runner.runner_binary_sha256,
        "release_tag_verified": runner.release_tag_verified,
        "host": host.to_json(),
        "article": spec.article.to_json(),
        "summary": summary.to_json(),
        "steps": steps.iter().map(|s| s.to_json_for_schema(true)).collect::<Vec<_>>(),
        "out_of_scope_limits": &spec.out_of_scope,
        "case_spec_sha256": &case_spec_sha256,
    });
    let canonical = canonical_json(&unsigned_payload);
    let bundle_sha256 = sha256_hex(canonical.as_bytes());

    let (signing_key, verifying_key) = generate_keypair()?;
    let domain_msg = format!("VEIL-PROOF-V1:{bundle_sha256}");
    let sig = signing_key.sign(domain_msg.as_bytes());

    Ok(VeilProofV1 {
        schema_version: VEIL_PROOF_SCHEMA_VERSION.to_string(),
        generated_at_ms,
        runner_version: runner.runner_version,
        runner_binary_sha256: runner.runner_binary_sha256,
        release_tag_verified: runner.release_tag_verified,
        host,
        article: spec.article.clone(),
        summary,
        steps,
        out_of_scope_limits: spec.out_of_scope.clone(),
        case_spec_sha256,
        bundle_sha256,
        public_key_hex: hex_encode(verifying_key.as_bytes()),
        signature_hex: hex_encode(&sig.to_bytes()),
    })
}

fn sanitize_mermaid_label(raw: &str) -> String {
    raw.replace('"', "'")
        .replace('[', "(")
        .replace(']', ")")
        .replace(['<', '>'], "")
}

pub fn render_proof_card(proof: &VeilProofV1) -> String {
    let verdict = if proof.summary.all_passed {
        "PASS"
    } else {
        "FAIL"
    };
    let mut md = String::new();
    md.push_str(&format!(
        "# Veil Defense Proof Card — {} (`{}`)\n\n",
        proof.article.title, proof.article.id
    ));
    md.push_str(&format!("- **Overall Verdict**: `{verdict}`\n"));
    md.push_str(&format!(
        "- **Category / Class**: `{}` / `{}`\n",
        proof.article.category, proof.article.cve_or_class
    ));
    md.push_str(&format!(
        "- **Reference Article**: {} (published `{}`)\n",
        proof.article.source_url, proof.article.published
    ));
    if !proof.article.mitre_tactics.is_empty() {
        md.push_str(&format!(
            "- **MITRE ATT&CK Tactics**: {}\n",
            proof.article.mitre_tactics.join(", ")
        ));
    }
    md.push_str(&format!(
        "- **Measured Host**: `{}` / `{}` (`{}`)\n",
        proof.host.os, proof.host.arch, proof.host.kernel
    ));
    if !proof.runner_version.is_empty() {
        let runner_sha_short =
            &proof.runner_binary_sha256[..16.min(proof.runner_binary_sha256.len())];
        md.push_str(&format!(
            "- **Runner Version**: `{}` (sha256: `{}`, release_tag_verified: `{}`)\n",
            proof.runner_version,
            if runner_sha_short.is_empty() {
                "-"
            } else {
                runner_sha_short
            },
            proof.release_tag_verified
        ));
    }
    md.push_str(&format!(
        "- **Total Secret / Sensitive Leakage**: Before **`{} B`** → After **`{} B`** (False Positives: **`{}`**)\n",
        proof.summary.before_total_leaked_bytes,
        proof.summary.after_total_leaked_bytes,
        proof.summary.total_false_positives
    ));
    if let Some(ttd) = proof.summary.min_ttd_ms {
        md.push_str(&format!(
            "- **Fastest Detection (TTD)**: **`{ttd:.3} ms`**\n"
        ));
    }
    md.push_str(&format!(
        "- **Proof Modes**: `live_enforced={}`, `isolated_lab={}`, `policy_verified={}`, `os_not_applicable={}`\n",
        proof.summary.live_enforced_steps,
        proof.summary.isolated_lab_steps,
        proof.summary.policy_verified_steps,
        proof.summary.os_not_applicable_steps
    ));
    md.push_str(&format!(
        "- **Veil Components Exercised**: {}\n",
        proof.summary.tools_exercised.join(", ")
    ));
    md.push_str(&format!(
        "- **Bundle SHA-256**: `{}` (Ed25519 Signed)\n\n",
        proof.bundle_sha256
    ));

    md.push_str("## Scenario Summary\n\n");
    md.push_str(&format!("{}\n\n", proof.article.summary));

    md.push_str("## Defense Barrier Flow\n\n```mermaid\nflowchart LR\n");
    for (idx, step) in proof.steps.iter().enumerate() {
        let atk_id = format!("ATK{idx}");
        let bar_id = format!("BAR{idx}");
        let res_id = format!("RES{idx}");
        let outcome = if step.enforcement_mode == "os_not_applicable" {
            "OS N/A"
        } else if step.passed {
            "0 B Leaked / Blocked"
        } else {
            "FAILED"
        };
        md.push_str(&format!(
            "  {atk_id}[\"{}: {}\"] --> {bar_id}[\"{} ({})\"] --> {res_id}[\"{} ({})\"]\n",
            sanitize_mermaid_label(&step.step_id),
            sanitize_mermaid_label(&step.name),
            sanitize_mermaid_label(&step.tool),
            sanitize_mermaid_label(&step.osi_layer),
            outcome,
            sanitize_mermaid_label(&step.enforcement_mode),
        ));
    }
    md.push_str("```\n\n");

    md.push_str("## Quantitative Primary Evidence (Before vs After)\n\n");
    md.push_str("| Step | Attack Stage | OSI | Veil Component | Mode | Before Leak (B) | After Leak (B) | Blast Radius (B→A) | TTD (ms) | FP | Verdict |\n");
    md.push_str(
        "| :---: | --- | :---: | --- | :---: | ---: | ---: | :---: | ---: | ---: | :---: |\n",
    );
    for step in &proof.steps {
        let ttd_str = step
            .ttd_ms
            .map(|v| format!("{v:.3}"))
            .unwrap_or_else(|| "-".to_string());
        let st = if step.passed { "`PASS`" } else { "`FAIL`" };
        md.push_str(&format!(
            "| **{}** | {} | `{}` | `{}` | `{}` | {} | {} | {} → {} | {} | {} | {} |\n",
            step.step_id,
            step.name,
            step.osi_layer,
            step.tool,
            step.enforcement_mode,
            step.before_leaked_bytes,
            step.after_leaked_bytes,
            step.before_blast_radius,
            step.after_blast_radius,
            ttd_str,
            step.false_positives,
            st
        ));
    }

    md.push_str("\n## Binary Provenance\n\n");
    md.push_str("| Step | Veil Component | Binary | `--version` | Binary SHA-256 (prefix) |\n");
    md.push_str("| :---: | --- | --- | --- | :---: |\n");
    for step in &proof.steps {
        let bin = if step.tool_binary_path.is_empty() {
            "-"
        } else {
            step.tool_binary_path.as_str()
        };
        let ver = if step.tool_version.is_empty() {
            "-"
        } else {
            step.tool_version.as_str()
        };
        let sha_prefix = if step.tool_binary_sha256.is_empty() {
            "-"
        } else {
            &step.tool_binary_sha256[..16.min(step.tool_binary_sha256.len())]
        };
        md.push_str(&format!(
            "| **{}** | `{}` | `{}` | `{}` | `{}` |\n",
            step.step_id, step.tool, bin, ver, sha_prefix
        ));
    }

    md.push_str("\n## Step-by-Step Primary Evidence Details\n\n");
    for step in &proof.steps {
        md.push_str(&format!(
            "- **{} (`{}`)**: {} *(evidence sha256: `{}`)*\n",
            step.step_id,
            step.tool,
            step.detail,
            &step.raw_evidence_sha256[..16.min(step.raw_evidence_sha256.len())]
        ));
    }

    md.push_str("\n## Explicit Boundaries & Out-of-Scope Limits\n\n");
    if proof.out_of_scope_limits.is_empty() {
        md.push_str(
            "- Standard OS kernel integrity and trusted operator host assumptions apply.\n",
        );
    } else {
        for item in &proof.out_of_scope_limits {
            md.push_str(&format!("- {item}\n"));
        }
    }

    md.push_str("\n## Reproduce Locally (1 Command)\n\n```sh\n");
    md.push_str(&format!(
        "cargo run --locked --bin veil-arena-resilience -- proof-run \\\n  --case cases/articles/{}.toml \\\n  --workspace-root .. \\\n  --out /tmp/veil-proof-{}\n",
        proof.article.id,
        proof.article.id.to_lowercase()
    ));
    md.push_str("```\n");
    md
}

pub fn verify_proof_signature(proof: &VeilProofV1) -> Result<(), String> {
    let pub_bytes = super::crypto::hex_decode(&proof.public_key_hex)?;
    let sig_bytes = super::crypto::hex_decode(&proof.signature_hex)?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| "public_key_hex must be 32 bytes".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "signature_hex must be 64 bytes".to_string())?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| format!("invalid public key: {e}"))?;
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    let unsigned_payload = proof.unsigned_json();
    let recomputed = sha256_hex(canonical_json(&unsigned_payload).as_bytes());
    if recomputed != proof.bundle_sha256 {
        return Err(format!(
            "bundle_sha256 mismatch: expected {}, got {}",
            proof.bundle_sha256, recomputed
        ));
    }
    let domain_msg = format!("VEIL-PROOF-V1:{}", proof.bundle_sha256);
    use ed25519_dalek::Verifier;
    vk.verify(domain_msg.as_bytes(), &sig)
        .map_err(|e| format!("signature verification failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_article_case_seals_verifies_and_renders_proof_card() {
        let toml = r#"
[article]
id = "A-TEST"
title = "Test Incident"
source_url = "https://example.invalid/post"
published = "2026-01-01"
category = "api"
cve_or_class = "CWE-639"
mitre_tactics = ["TA0009", "TA0010"]
summary = "Synthetic incident test."

[limits]
out_of_scope = ["Physical host root compromise is outside scope."]

[[step]]
id = "S1"
name = "API IDOR scrape"
barrier = "api_idor_quota_guard"
osi_layer = "L7"
expected_tools = ["leak-fence"]
"#;
        let spec = parse_article_case_toml(toml, Path::new("test.toml")).unwrap();
        assert_eq!(spec.article.id, "A-TEST");
        assert_eq!(spec.steps.len(), 1);
        assert_eq!(spec.out_of_scope.len(), 1);

        let step = ProofStepResult {
            step_id: "S1".into(),
            name: "API IDOR scrape".into(),
            barrier: "api_idor_quota_guard".into(),
            osi_layer: "L7".into(),
            tool: "leak-fence".into(),
            tool_binary_path: "leak-fence".into(),
            tool_version: "leak-fence 0.1.2 (commit c942f7a)".into(),
            tool_binary_sha256: sha256_hex(b"mock-binary"),
            passed: true,
            enforcement_mode: "live_enforced".into(),
            before_leaked_bytes: 240,
            after_leaked_bytes: 0,
            before_blast_radius: 3,
            after_blast_radius: 0,
            ttd_ms: Some(0.42),
            ttc_ms: Some(0.42),
            overhead_p50_ms: Some(0.42),
            benign_ok: true,
            false_positives: 0,
            detail: "blocked IDOR, extra field, quota scrape".into(),
            raw_evidence_sha256: sha256_hex(b"{}"),
        };
        let proof = seal_proof(
            1700000000000,
            ProofHostInfo {
                os: "macos".into(),
                arch: "aarch64".into(),
                kernel: "test".into(),
            },
            &spec,
            vec![step],
        )
        .unwrap();
        assert_eq!(proof.schema_version, VEIL_PROOF_SCHEMA_VERSION);
        assert!(proof.summary.all_passed);
        verify_proof_signature(&proof).unwrap();
        let serialized = serde_json::to_string_pretty(&proof.to_json()).unwrap();
        let parsed_val: Value = serde_json::from_str(&serialized).unwrap();
        let roundtripped = VeilProofV1::from_json(&parsed_val).unwrap();
        verify_proof_signature(&roundtripped).unwrap();
        let card = render_proof_card(&roundtripped);
        assert!(card.contains("Veil Defense Proof Card"));
        assert!(card.contains("## Binary Provenance"));
        assert!(card.contains("leak-fence 0.1.2"));
        assert!(card.contains("flowchart LR"));
        assert!(card.contains("240"));

        // NC-15-4: 1-char tamper in tool_version must fail Ed25519 signature verification
        let mut tampered = roundtripped.clone();
        tampered.steps[0].tool_version = "leak-fence 0.1.3 (commit c942f7a)".into();
        assert!(verify_proof_signature(&tampered).is_err());
    }

    #[test]
    fn verifies_legacy_v1_0_proof_without_provenance_fields() {
        let legacy_unsigned = json!({
            "schema_version": VEIL_PROOF_SCHEMA_VERSION_V1,
            "generated_at_ms": 1700000000000u64,
            "host": { "os": "macos", "arch": "aarch64", "kernel": "24.0.0" },
            "article": {
                "id": "LEGACY-1",
                "title": "Legacy Proof",
                "source_url": "https://example.invalid/legacy",
                "published": "2026-01-01",
                "category": "api",
                "cve_or_class": "CWE-200",
                "mitre_tactics": ["TA0009"],
                "summary": "Legacy v1.0 proof without binary provenance."
            },
            "summary": {
                "all_passed": true,
                "steps_total": 1,
                "steps_passed": 1,
                "live_enforced_steps": 1,
                "isolated_lab_steps": 0,
                "policy_verified_steps": 0,
                "os_not_applicable_steps": 0,
                "before_total_leaked_bytes": 32,
                "after_total_leaked_bytes": 0,
                "min_ttd_ms": 1.0,
                "total_false_positives": 0,
                "tools_exercised": ["veil-tell"],
                "osi_layers_covered": ["L7"]
            },
            "steps": [{
                "step_id": "S1",
                "name": "Legacy Step",
                "barrier": "zero_dotenv_env_run",
                "osi_layer": "L7",
                "tool": "veil-tell",
                "passed": true,
                "enforcement_mode": "live_enforced",
                "before_leaked_bytes": 32,
                "after_leaked_bytes": 0,
                "before_blast_radius": 1,
                "after_blast_radius": 0,
                "ttd_ms": 1.0,
                "ttc_ms": 1.0,
                "overhead_p50_ms": 1.0,
                "benign_ok": true,
                "false_positives": 0,
                "detail": "ok",
                "raw_evidence_sha256": sha256_hex(b"legacy")
            }],
            "out_of_scope_limits": [],
            "case_spec_sha256": sha256_hex(b"spec")
        });
        let bundle_sha256 = sha256_hex(canonical_json(&legacy_unsigned).as_bytes());
        let (sk, vk) = generate_keypair().unwrap();
        let sig = sk.sign(format!("VEIL-PROOF-V1:{bundle_sha256}").as_bytes());
        let mut legacy_signed = legacy_unsigned;
        legacy_signed["bundle_sha256"] = json!(bundle_sha256);
        legacy_signed["public_key_hex"] = json!(hex_encode(vk.as_bytes()));
        legacy_signed["signature_hex"] = json!(hex_encode(&sig.to_bytes()));
        // Smuggled unsigned provenance claims on a legacy v1.0 proof must be ignored.
        legacy_signed["runner_version"] = json!("forged-runner 9.9.9");
        legacy_signed["release_tag_verified"] = json!(true);
        legacy_signed["steps"][0]["tool_version"] = json!("forged-tool 9.9.9");

        let parsed = VeilProofV1::from_json(&legacy_signed).unwrap();
        assert_eq!(parsed.schema_version, VEIL_PROOF_SCHEMA_VERSION_V1);
        assert!(parsed.runner_version.is_empty());
        assert!(!parsed.release_tag_verified);
        assert!(parsed.steps[0].tool_version.is_empty());
        verify_proof_signature(&parsed).unwrap();
        let card = render_proof_card(&parsed);
        assert!(!card.contains("forged-runner"));
        assert!(!card.contains("forged-tool"));
    }

    #[test]
    fn all_ten_real_cve_catalog_cases_parse_and_use_supported_barriers() {
        let cases_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("cases/articles");
        let specs = load_article_cases_dir(&cases_dir).unwrap();
        let real_specs: Vec<&ArticleCaseSpec> = specs
            .iter()
            .filter(|s| s.article.id.starts_with("R-"))
            .collect();
        assert_eq!(real_specs.len(), 10, "expected 10 real-CVE R-* cases");
        let supported = [
            "zero_dotenv_env_run",
            "api_idor_quota_guard",
            "honeytoken_exfil_trap",
            "secret_pii_scan_gate",
            "proxy_imds_ssrf_gate",
            "presign_exec_tamper_gate",
            "seatbelt_or_sandlock_isolation",
            "ai_deception_lure_stall",
            "db_privilege_rls_bench",
            "vpn_lateral_pivot_lab",
            "ai_speed_detection_pace",
            "amnesia_ephemeral_fuse",
            "warden_ebpf_lsm_enforce",
            "proxy_stealth_and_handoff_gate",
        ];
        let mut seen_ids = BTreeSet::new();
        for spec in real_specs {
            assert!(
                seen_ids.insert(spec.article.id.clone()),
                "duplicate case id: {}",
                spec.article.id
            );
            assert!(
                spec.article.source_url.starts_with("https://"),
                "non-https source_url in {}",
                spec.article.id
            );
            assert!(
                !spec.out_of_scope.is_empty(),
                "missing out_of_scope in {}",
                spec.article.id
            );
            for step in &spec.steps {
                assert!(
                    supported.contains(&step.barrier.as_str()),
                    "unsupported barrier {} in {}",
                    step.barrier,
                    spec.article.id
                );
            }
        }
    }
}
