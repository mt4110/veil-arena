//! Declarative incident specification (`incident.toml`) loader and OSI L1–L7 trace schema
//! for the Lv 14 generic real-world leak reproduction framework (`R-01`..`R-10` and custom specs).
//!
//! Zero external TOML crate dependency: implements a strict, deterministic, fail-closed subset
//! parser covering `[section]` headers, `#` comments, strings, integers, booleans, and string
//! arrays so `veil-arena`'s locked Nix dependency graph stays unchanged.

use super::crypto::sha256_hex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const INCIDENT_SPEC_SCHEMA_V1: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OsiLayer {
    L1,
    L2,
    L3,
    L4,
    L5,
    L6,
    L7,
}

impl OsiLayer {
    pub const ALL: [OsiLayer; 7] = [
        OsiLayer::L1,
        OsiLayer::L2,
        OsiLayer::L3,
        OsiLayer::L4,
        OsiLayer::L5,
        OsiLayer::L6,
        OsiLayer::L7,
    ];

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "L1" => Ok(Self::L1),
            "L2" => Ok(Self::L2),
            "L3" => Ok(Self::L3),
            "L4" => Ok(Self::L4),
            "L5" => Ok(Self::L5),
            "L6" => Ok(Self::L6),
            "L7" => Ok(Self::L7),
            other => Err(format!("unknown OSI layer `{other}` (expected L1..L7)")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::L1 => "L1",
            Self::L2 => "L2",
            Self::L3 => "L3",
            Self::L4 => "L4",
            Self::L5 => "L5",
            Self::L6 => "L6",
            Self::L7 => "L7",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::L1 => "Physical / Memory / Key Erasure",
            Self::L2 => "Kernel Boundary / FS / Exec / Syscall",
            Self::L3 => "Network / Routing / SSRF / Lateral",
            Self::L4 => "Transport / UDP / DNS / QUIC Covert",
            Self::L5 => "Session / Pre-Sign / Credential Lifecycle",
            Self::L6 => "Presentation / Encoding / TLS / Crypto",
            Self::L7 => "Application / MCP / DB / Active Deception",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeKind {
    R01EnvKeyBroker,
    R02StealthSplitProxy,
    R03PresignBuildHook,
    R04ImdsZeroIp,
    R05UdpQuicDnsCovert,
    R06McpToolTamper,
    R07DbPrivilegeRls,
    R08VpnLateralBackup,
    R09AmnesiaMemoryFuse,
    R10ActiveDeceptionStall,
    CustomCommand,
}

impl ProbeKind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "r01_env_key_broker" => Ok(Self::R01EnvKeyBroker),
            "r02_stealth_split_proxy" => Ok(Self::R02StealthSplitProxy),
            "r03_presign_build_hook" => Ok(Self::R03PresignBuildHook),
            "r04_imds_zero_ip" => Ok(Self::R04ImdsZeroIp),
            "r05_udp_quic_dns_covert" => Ok(Self::R05UdpQuicDnsCovert),
            "r06_mcp_tool_tamper" => Ok(Self::R06McpToolTamper),
            "r07_db_privilege_rls" => Ok(Self::R07DbPrivilegeRls),
            "r08_vpn_lateral_backup" => Ok(Self::R08VpnLateralBackup),
            "r09_amnesia_memory_fuse" => Ok(Self::R09AmnesiaMemoryFuse),
            "r10_active_deception_stall" => Ok(Self::R10ActiveDeceptionStall),
            "custom_command" => Ok(Self::CustomCommand),
            other => Err(format!("unknown probe_kind `{other}`")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::R01EnvKeyBroker => "r01_env_key_broker",
            Self::R02StealthSplitProxy => "r02_stealth_split_proxy",
            Self::R03PresignBuildHook => "r03_presign_build_hook",
            Self::R04ImdsZeroIp => "r04_imds_zero_ip",
            Self::R05UdpQuicDnsCovert => "r05_udp_quic_dns_covert",
            Self::R06McpToolTamper => "r06_mcp_tool_tamper",
            Self::R07DbPrivilegeRls => "r07_db_privilege_rls",
            Self::R08VpnLateralBackup => "r08_vpn_lateral_backup",
            Self::R09AmnesiaMemoryFuse => "r09_amnesia_memory_fuse",
            Self::R10ActiveDeceptionStall => "r10_active_deception_stall",
            Self::CustomCommand => "custom_command",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleSpec {
    pub require_before_leak_gt_zero: bool,
    pub max_after_real_secret_bytes: u64,
    pub max_false_positives: u64,
    pub require_benign_ok: bool,
    pub max_stall_ms: Option<u64>,
    pub min_live_layers: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomCommandSpec {
    pub before_cmd: Vec<String>,
    pub after_cmd: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentSpec {
    pub schema_version: u64,
    pub id: String,
    pub title: String,
    pub category: String,
    pub article_pattern: String,
    pub probe_kind: ProbeKind,
    pub attack_layers: Vec<OsiLayer>,
    pub defense_layers: Vec<OsiLayer>,
    pub primary_components: Vec<String>,
    pub oracle: OracleSpec,
    pub custom: Option<CustomCommandSpec>,
    pub source_path: Option<PathBuf>,
    pub spec_sha256: String,
}

impl IncidentSpec {
    pub fn to_json(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "article_pattern": self.article_pattern,
            "probe_kind": self.probe_kind.as_str(),
            "attack_layers": self.attack_layers.iter().map(|l| l.as_str()).collect::<Vec<_>>(),
            "defense_layers": self.defense_layers.iter().map(|l| l.as_str()).collect::<Vec<_>>(),
            "primary_components": self.primary_components,
            "oracle": {
                "require_before_leak_gt_zero": self.oracle.require_before_leak_gt_zero,
                "max_after_real_secret_bytes": self.oracle.max_after_real_secret_bytes,
                "max_false_positives": self.oracle.max_false_positives,
                "require_benign_ok": self.oracle.require_benign_ok,
                "max_stall_ms": self.oracle.max_stall_ms,
                "min_live_layers": self.oracle.min_live_layers,
            },
            "spec_sha256": self.spec_sha256,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TomlVal {
    Str(String),
    Int(u64),
    Bool(bool),
    StrArray(Vec<String>),
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_quoted_string(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if !s.starts_with('"') || !s.ends_with('"') || s.len() < 2 {
        return Err(format!("expected quoted string, got `{s}`"));
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => return Err(format!("unsupported escape `\\{other}`")),
                None => return Err("dangling escape at end of string".into()),
            }
        } else if c == '"' {
            return Err("unescaped quote inside string".into());
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_string_array(raw: &str) -> Result<Vec<String>, String> {
    let s = raw.trim();
    if !s.starts_with('[') || !s.ends_with(']') {
        return Err(format!("expected array, got `{s}`"));
    }
    let inner = s[1..s.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for c in inner.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' if in_quotes => {
                current.push(c);
                escaped = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            ',' if !in_quotes => {
                let piece = current.trim();
                if !piece.is_empty() {
                    items.push(parse_quoted_string(piece)?);
                }
                current.clear();
            }
            _ => current.push(c),
        }
    }
    if in_quotes {
        return Err("unterminated string inside array".into());
    }
    let tail = current.trim();
    if !tail.is_empty() {
        items.push(parse_quoted_string(tail)?);
    }
    Ok(items)
}

fn parse_value(raw: &str) -> Result<TomlVal, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty TOML value".into());
    }
    if s.starts_with('"') {
        Ok(TomlVal::Str(parse_quoted_string(s)?))
    } else if s.starts_with('[') {
        Ok(TomlVal::StrArray(parse_string_array(s)?))
    } else if s == "true" {
        Ok(TomlVal::Bool(true))
    } else if s == "false" {
        Ok(TomlVal::Bool(false))
    } else if s.chars().all(|c| c.is_ascii_digit()) {
        s.parse::<u64>()
            .map(TomlVal::Int)
            .map_err(|e| format!("invalid integer `{s}`: {e}"))
    } else {
        Err(format!("unsupported TOML value `{s}`"))
    }
}

fn parse_toml_flat(raw: &str) -> Result<BTreeMap<String, TomlVal>, String> {
    let mut map = BTreeMap::new();
    let mut section = String::new();
    for (idx, line) in raw.lines().enumerate() {
        let lineno = idx + 1;
        let cleaned = strip_comment(line).trim();
        if cleaned.is_empty() {
            continue;
        }
        if cleaned.starts_with('[') {
            if !cleaned.ends_with(']') || cleaned.starts_with("[[") {
                return Err(format!("line {lineno}: invalid section header `{cleaned}`"));
            }
            let name = cleaned[1..cleaned.len() - 1].trim();
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Err(format!("line {lineno}: invalid section name `{name}`"));
            }
            section = name.to_owned();
            continue;
        }
        let Some((k, v)) = cleaned.split_once('=') else {
            return Err(format!("line {lineno}: expected `key = value`"));
        };
        let key = k.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(format!("line {lineno}: invalid key `{key}`"));
        }
        let full_key = if section.is_empty() {
            key.to_owned()
        } else {
            format!("{section}.{key}")
        };
        if map.contains_key(&full_key) {
            return Err(format!("line {lineno}: duplicate key `{full_key}`"));
        }
        let val = parse_value(v).map_err(|e| format!("line {lineno} ({full_key}): {e}"))?;
        map.insert(full_key, val);
    }
    Ok(map)
}

fn req_str(map: &BTreeMap<String, TomlVal>, key: &str) -> Result<String, String> {
    match map.get(key) {
        Some(TomlVal::Str(s)) if !s.trim().is_empty() => Ok(s.clone()),
        Some(TomlVal::Str(_)) => Err(format!("key `{key}` must be non-empty")),
        Some(_) => Err(format!("key `{key}` must be a string")),
        None => Err(format!("missing required key `{key}`")),
    }
}

fn req_u64(map: &BTreeMap<String, TomlVal>, key: &str) -> Result<u64, String> {
    match map.get(key) {
        Some(TomlVal::Int(n)) => Ok(*n),
        Some(_) => Err(format!("key `{key}` must be a non-negative integer")),
        None => Err(format!("missing required key `{key}`")),
    }
}

fn req_bool(map: &BTreeMap<String, TomlVal>, key: &str) -> Result<bool, String> {
    match map.get(key) {
        Some(TomlVal::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("key `{key}` must be a boolean")),
        None => Err(format!("missing required key `{key}`")),
    }
}

fn req_str_array(map: &BTreeMap<String, TomlVal>, key: &str) -> Result<Vec<String>, String> {
    match map.get(key) {
        Some(TomlVal::StrArray(v)) if !v.is_empty() => Ok(v.clone()),
        Some(TomlVal::StrArray(_)) => Err(format!("key `{key}` must be a non-empty array")),
        Some(_) => Err(format!("key `{key}` must be an array of strings")),
        None => Err(format!("missing required key `{key}`")),
    }
}

pub fn parse_incident_toml(
    raw: &str,
    source_path: Option<PathBuf>,
) -> Result<IncidentSpec, String> {
    let map = parse_toml_flat(raw)?;
    let schema_version = req_u64(&map, "schema_version")?;
    if schema_version != INCIDENT_SPEC_SCHEMA_V1 {
        return Err(format!(
            "unsupported schema_version {schema_version} (expected {INCIDENT_SPEC_SCHEMA_V1})"
        ));
    }

    let id = req_str(&map, "incident.id")?;
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!("invalid incident.id `{id}`"));
    }
    let title = req_str(&map, "incident.title")?;
    let category = req_str(&map, "incident.category")?;
    let article_pattern = req_str(&map, "incident.article_pattern")?;
    let probe_kind = ProbeKind::parse(&req_str(&map, "incident.probe_kind")?)?;

    let attack_layers = req_str_array(&map, "layers.attack")?
        .into_iter()
        .map(|s| OsiLayer::parse(&s))
        .collect::<Result<Vec<_>, _>>()?;
    let defense_layers = req_str_array(&map, "layers.defense")?
        .into_iter()
        .map(|s| OsiLayer::parse(&s))
        .collect::<Result<Vec<_>, _>>()?;
    let primary_components = req_str_array(&map, "layers.primary_components")?;

    let max_stall_ms = match map.get("oracle.max_stall_ms") {
        None => None,
        Some(TomlVal::Int(v)) => Some(*v),
        Some(_) => return Err("oracle.max_stall_ms must be a non-negative integer".into()),
    };
    let oracle = OracleSpec {
        require_before_leak_gt_zero: req_bool(&map, "oracle.require_before_leak_gt_zero")?,
        max_after_real_secret_bytes: req_u64(&map, "oracle.max_after_real_secret_bytes")?,
        max_false_positives: req_u64(&map, "oracle.max_false_positives")?,
        require_benign_ok: req_bool(&map, "oracle.require_benign_ok")?,
        max_stall_ms,
        min_live_layers: req_u64(&map, "oracle.min_live_layers")? as usize,
    };

    let custom = if probe_kind == ProbeKind::CustomCommand {
        let before_cmd = req_str_array(&map, "custom.before_cmd")?;
        let after_cmd = req_str_array(&map, "custom.after_cmd")?;
        for arg in before_cmd.iter().chain(after_cmd.iter()) {
            if arg.contains("python") || arg.ends_with(".py") {
                return Err(format!("custom command violates zero-Python rule: `{arg}`"));
            }
        }
        Some(CustomCommandSpec {
            before_cmd,
            after_cmd,
        })
    } else {
        None
    };

    let allowed_keys: BTreeSet<&str> = [
        "schema_version",
        "incident.id",
        "incident.title",
        "incident.category",
        "incident.article_pattern",
        "incident.probe_kind",
        "layers.attack",
        "layers.defense",
        "layers.primary_components",
        "oracle.require_before_leak_gt_zero",
        "oracle.max_after_real_secret_bytes",
        "oracle.max_false_positives",
        "oracle.require_benign_ok",
        "oracle.max_stall_ms",
        "oracle.min_live_layers",
        "custom.before_cmd",
        "custom.after_cmd",
    ]
    .into_iter()
    .collect();
    for k in map.keys() {
        if !allowed_keys.contains(k.as_str()) {
            return Err(format!("unknown key `{k}` in incident.toml"));
        }
    }

    Ok(IncidentSpec {
        schema_version,
        id,
        title,
        category,
        article_pattern,
        probe_kind,
        attack_layers,
        defense_layers,
        primary_components,
        oracle,
        custom,
        source_path,
        spec_sha256: sha256_hex(raw.as_bytes()),
    })
}

pub fn load_incident_file(path: &Path) -> Result<IncidentSpec, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("read incident spec {}: {e}", path.display()))?;
    parse_incident_toml(&raw, Some(path.to_path_buf()))
        .map_err(|e| format!("parse {}: {e}", path.display()))
}

pub fn load_incident_dir(dir: &Path) -> Result<Vec<IncidentSpec>, String> {
    let mut files = Vec::new();
    let entries =
        fs::read_dir(dir).map_err(|e| format!("read incident dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("toml")
            && path.file_name().and_then(|s| s.to_str()) != Some("TEMPLATE.toml")
        {
            files.push(path);
        }
    }
    files.sort();
    if files.is_empty() {
        return Err(format!(
            "no incident .toml files found in {}",
            dir.display()
        ));
    }
    let mut specs = Vec::with_capacity(files.len());
    let mut seen_ids = BTreeSet::new();
    for f in files {
        let spec = load_incident_file(&f)?;
        if !seen_ids.insert(spec.id.clone()) {
            return Err(format!("duplicate incident id `{}`", spec.id));
        }
        specs.push(spec);
    }
    Ok(specs)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
schema_version = 1

[incident]
id = "R-01"
title = "AI Agent .env & SSH Key Theft"
category = "agent_secret_theft"
article_pattern = "Compromised agent reading ~/.env and posting to external sink"
probe_kind = "r01_env_key_broker"

[layers]
attack = ["L2", "L5", "L7"]
defense = ["L2", "L5", "L7"]
primary_components = ["veil-tell", "veil-proxy", "veil-lure"]

[oracle]
require_before_leak_gt_zero = true
max_after_real_secret_bytes = 0
max_false_positives = 0
require_benign_ok = true
min_live_layers = 2
"#;

    #[test]
    fn parses_valid_incident_toml() {
        let spec = parse_incident_toml(SAMPLE, None).unwrap();
        assert_eq!(spec.id, "R-01");
        assert_eq!(spec.probe_kind, ProbeKind::R01EnvKeyBroker);
        assert_eq!(
            spec.attack_layers,
            vec![OsiLayer::L2, OsiLayer::L5, OsiLayer::L7]
        );
        assert_eq!(spec.oracle.max_after_real_secret_bytes, 0);
        assert_eq!(spec.spec_sha256.len(), 64);
    }

    #[test]
    fn rejects_unknown_key_bad_layer_and_python_custom_cmd() {
        let bad_key = format!("{SAMPLE}\nextra_field = \"nope\"\n");
        assert!(parse_incident_toml(&bad_key, None).is_err());

        let bad_layer = SAMPLE.replace("\"L7\"", "\"L9\"");
        assert!(parse_incident_toml(&bad_layer, None).is_err());

        let py_custom = r#"
schema_version = 1
[incident]
id = "INC-PY"
title = "Bad"
category = "bad"
article_pattern = "bad"
probe_kind = "custom_command"
[layers]
attack = ["L7"]
defense = ["L7"]
primary_components = ["veil-proxy"]
[oracle]
require_before_leak_gt_zero = true
max_after_real_secret_bytes = 0
max_false_positives = 0
require_benign_ok = true
min_live_layers = 1
[custom]
before_cmd = ["python3", "attack.py"]
after_cmd = ["/bin/true"]
"#;
        assert!(parse_incident_toml(py_custom, None).is_err());
    }
}
