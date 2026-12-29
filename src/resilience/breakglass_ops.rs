//! Lv 64 — Audited, Cryptographically Signed, Auto-Expiring Break-Glass (`<= 900s` Hard Cap)
//! with Hash-Chained JSONL Audit Ledger (`veil-breakglass-grant.v1` / `veil-breakglass-audit.v1`).
//!
//! Safety boundaries:
//! - Pure Rust, zero new external dependencies, zero Python, zero `unsafe`.
//! - Hard TTL cap of 900 seconds (15 minutes): `0` and `> 900` are rejected fail-closed at both
//!   issuance and ledger evaluation.
//! - Single defense layer (`L1`..`L7`) and single narrow scope (`1..=64` ASCII `[a-z0-9._-]`,
//!   forbidding wildcards `*`/`?` and `"all"`).
//! - Zero secrets and zero host filesystem paths in reasons, grants, ledger entries, and JSON
//!   status/audit outputs so `veil-home-bridge` dashboards can safely expose Break-Glass state.
//! - Post-TTL automatic re-lock (`now_unix >= expires_at_unix`) and explicit signed `revoke`
//!   without mutating historical hash-chained audit entries.

use super::home_bridge::contains_local_path_leak;
use super::status_ops::{
    MAX_STATE_FILE_BYTES, contains_secret_like_token, decode_hex_fixed, encode_hex_lower,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const BREAKGLASS_GRANT_SCHEMA_V1: &str = "veil-breakglass-grant.v1";
pub const BREAKGLASS_AUDIT_SCHEMA_V1: &str = "veil-breakglass-audit.v1";
pub const BREAKGLASS_STATUS_SCHEMA_V1: &str = "veil-breakglass-status.v1";

pub const BREAKGLASS_GRANT_DOMAIN_V1: &[u8] = b"VEIL_BREAKGLASS_GRANT_V1\0";
pub const BREAKGLASS_AUDIT_DOMAIN_V1: &[u8] = b"VEIL_BREAKGLASS_AUDIT_V1\0";

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
pub const MAX_BREAKGLASS_TTL_SECS: u64 = 900;
pub const MIN_REASON_CHARS: usize = 8;
pub const MAX_REASON_CHARS: usize = 200;

static TMP_BG_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakGlassAction {
    Open,
    Revoke,
}

impl BreakGlassAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Revoke => "revoke",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "open" => Ok(Self::Open),
            "revoke" => Ok(Self::Revoke),
            other => Err(format!(
                "invalid breakglass action `{other}` (expected: open|revoke)"
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakGlassGrantV1 {
    pub schema_version: String,
    pub grant_id: String,
    pub layer: String,
    pub scope: String,
    pub reason: String,
    pub opened_at_unix: u64,
    pub ttl_secs: u64,
    pub expires_at_unix: u64,
    pub key_id: String,
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakGlassAuditEntryV1 {
    pub schema_version: String,
    pub seq: u64,
    pub prev_hash: String,
    pub entry_hash: String,
    pub action: BreakGlassAction,
    pub grant_id: String,
    pub layer: String,
    pub scope: String,
    pub reason: String,
    pub timestamp_unix: u64,
    pub expires_at_unix: u64,
    pub key_id: String,
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakGlassOpenRequest {
    pub grant_id: String,
    pub layer: String,
    pub scope: String,
    pub reason: String,
    pub ttl_secs: u64,
    pub now_unix: u64,
    pub key_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakGlassRevokeRequest {
    pub grant_id: String,
    pub reason: String,
    pub now_unix: u64,
    pub key_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveBreakGlassGrant {
    pub grant_id: String,
    pub layer: String,
    pub scope: String,
    pub reason: String,
    pub opened_at_unix: u64,
    pub expires_at_unix: u64,
    pub remaining_ttl_secs: u64,
    pub key_id: String,
}

impl ActiveBreakGlassGrant {
    pub fn to_json_value(&self) -> Value {
        json!({
            "grant_id": self.grant_id,
            "layer": self.layer,
            "scope": self.scope,
            "reason": self.reason,
            "opened_at_unix": self.opened_at_unix,
            "expires_at_unix": self.expires_at_unix,
            "remaining_ttl_secs": self.remaining_ttl_secs,
            "key_id": self.key_id,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakGlassStateReport {
    pub schema_version: String,
    pub evaluated_at_unix: u64,
    pub ledger_entries_verified: usize,
    pub chain_tip_hash: String,
    pub breakglass_engaged: bool,
    pub active_count: usize,
    pub expired_count: usize,
    pub revoked_count: usize,
    pub active_grants: Vec<ActiveBreakGlassGrant>,
}

impl BreakGlassStateReport {
    pub fn to_json_value(&self) -> Value {
        let active: Vec<Value> = self
            .active_grants
            .iter()
            .map(ActiveBreakGlassGrant::to_json_value)
            .collect();
        json!({
            "schema_version": self.schema_version,
            "evaluated_at_unix": self.evaluated_at_unix,
            "ledger_entries_verified": self.ledger_entries_verified,
            "chain_tip_hash": self.chain_tip_hash,
            "breakglass_engaged": self.breakglass_engaged,
            "active_count": self.active_count,
            "expired_count": self.expired_count,
            "revoked_count": self.revoked_count,
            "bridge_summary": self.to_bridge_summary_detail(),
            "active_grants": active,
        })
    }

    pub fn to_bridge_summary_detail(&self) -> String {
        format!(
            "breakglass_engaged={} active={} expired={} revoked={}",
            self.breakglass_engaged, self.active_count, self.expired_count, self.revoked_count
        )
    }
}

fn is_lower_hex_exact(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Detect host filesystem paths or path fragments (standalone `/path`, `~/path`, `../path`,
/// `./path`, Windows `C:\...` / backslashes, or `key=/path`) so Break-Glass reasons and JSON
/// outputs never leak local host filesystem topology.
pub fn contains_host_path_fragment(text: &str) -> bool {
    if contains_local_path_leak(text) || text.contains('\\') || text.contains("..") {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    if [
        "/usr/", "/bin/", "/sbin/", "/lib/", "/boot/", "/data/", "/nix/",
    ]
    .iter()
    .any(|p| lower.contains(p))
    {
        return true;
    }
    for token in text.split_whitespace() {
        let trimmed = token.trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')' | ',' | ';'));
        if trimmed.starts_with('/')
            || trimmed.starts_with("~/")
            || trimmed.starts_with("./")
            || trimmed.starts_with("../")
        {
            return true;
        }
        if trimmed.len() >= 3
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':'
            && trimmed.as_bytes()[2] == b'/'
        {
            return true;
        }
        if let Some((_, rhs)) = trimmed.split_once('=') {
            let rhs_clean = rhs.trim_matches(|c| matches!(c, '"' | '\''));
            if rhs_clean.starts_with('/')
                || rhs_clean.starts_with("~/")
                || rhs_clean.starts_with("./")
                || rhs_clean.starts_with("../")
            {
                return true;
            }
        }
        for rhs in trimmed.split(':').skip(1) {
            let rhs_clean = rhs.trim_start_matches(['"', '\'', '(', '[', '{']);
            if rhs_clean.starts_with('/')
                || rhs_clean.starts_with("~/")
                || rhs_clean.starts_with("./")
                || rhs_clean.starts_with("../")
            {
                return true;
            }
        }
    }
    false
}

fn validate_ascii_id(field: &str, val: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > 64
        || val.contains("..")
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid {field}: must be 1..=64 ASCII `[A-Za-z0-9._-]` without `..`"
        ));
    }
    if contains_secret_like_token(val) {
        return Err(format!("refusing {field} containing secret-like pattern"));
    }
    Ok(())
}

fn validate_single_layer(layer: &str) -> Result<(), String> {
    if !matches!(layer, "L1" | "L2" | "L3" | "L4" | "L5" | "L6" | "L7") {
        return Err(format!(
            "invalid breakglass layer `{layer}` (must be single layer L1..L7)"
        ));
    }
    Ok(())
}

fn validate_narrow_scope(scope: &str) -> Result<(), String> {
    if scope.is_empty()
        || scope.len() > 64
        || scope.contains("..")
        || scope.contains('*')
        || scope.contains('?')
        || scope == "all"
        || !scope.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        return Err(format!(
            "invalid breakglass scope `{scope}`: must be 1..=64 lowercase ASCII `[a-z0-9._-]`, non-wildcard, and not `all`"
        ));
    }
    if contains_secret_like_token(scope) {
        return Err("refusing breakglass scope containing secret-like pattern".to_owned());
    }
    Ok(())
}

fn validate_reason(reason: &str) -> Result<(), String> {
    if reason != reason.trim() {
        return Err("breakglass reason must not have leading or trailing whitespace".to_owned());
    }
    if reason.chars().any(char::is_control) {
        return Err("breakglass reason must not contain control characters".to_owned());
    }
    let char_count = reason.chars().count();
    if !(MIN_REASON_CHARS..=MAX_REASON_CHARS).contains(&char_count) {
        return Err(format!(
            "breakglass reason must be {MIN_REASON_CHARS}..={MAX_REASON_CHARS} printable chars (got {char_count})"
        ));
    }
    if contains_secret_like_token(reason) {
        return Err("refusing breakglass reason containing secret-like credential".to_owned());
    }
    if contains_host_path_fragment(reason) {
        return Err("refusing breakglass reason containing host filesystem path".to_owned());
    }
    Ok(())
}

fn validate_grant_fields(grant: &BreakGlassGrantV1) -> Result<(), String> {
    if grant.schema_version != BREAKGLASS_GRANT_SCHEMA_V1 {
        return Err(format!(
            "unsupported breakglass grant schema_version `{}`",
            grant.schema_version
        ));
    }
    validate_ascii_id("grant_id", &grant.grant_id)?;
    validate_single_layer(&grant.layer)?;
    validate_narrow_scope(&grant.scope)?;
    validate_reason(&grant.reason)?;
    validate_ascii_id("key_id", &grant.key_id)?;
    if grant.opened_at_unix == 0 {
        return Err("opened_at_unix must be > 0".to_owned());
    }
    if grant.ttl_secs == 0 || grant.ttl_secs > MAX_BREAKGLASS_TTL_SECS {
        return Err(format!(
            "breakglass ttl_secs={} violates strict 1..={MAX_BREAKGLASS_TTL_SECS}s (15-min) hard cap",
            grant.ttl_secs
        ));
    }
    let expected_exp = grant
        .opened_at_unix
        .checked_add(grant.ttl_secs)
        .ok_or_else(|| "breakglass expires_at_unix overflow".to_owned())?;
    if grant.expires_at_unix != expected_exp {
        return Err(format!(
            "breakglass expires_at_unix mismatch: expected {expected_exp}, got {}",
            grant.expires_at_unix
        ));
    }
    Ok(())
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

pub fn canonical_breakglass_grant_bytes(grant: &BreakGlassGrantV1) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(BREAKGLASS_GRANT_DOMAIN_V1);
    push_len_prefixed(&mut out, grant.schema_version.as_bytes());
    push_len_prefixed(&mut out, grant.grant_id.as_bytes());
    push_len_prefixed(&mut out, grant.layer.as_bytes());
    push_len_prefixed(&mut out, grant.scope.as_bytes());
    push_len_prefixed(&mut out, grant.reason.as_bytes());
    out.extend_from_slice(&grant.opened_at_unix.to_be_bytes());
    out.extend_from_slice(&grant.ttl_secs.to_be_bytes());
    out.extend_from_slice(&grant.expires_at_unix.to_be_bytes());
    push_len_prefixed(&mut out, grant.key_id.as_bytes());
    out
}

pub fn canonical_breakglass_audit_bytes(entry: &BreakGlassAuditEntryV1) -> Vec<u8> {
    let mut out = Vec::with_capacity(320);
    out.extend_from_slice(BREAKGLASS_AUDIT_DOMAIN_V1);
    push_len_prefixed(&mut out, entry.schema_version.as_bytes());
    out.extend_from_slice(&entry.seq.to_be_bytes());
    push_len_prefixed(&mut out, entry.prev_hash.as_bytes());
    push_len_prefixed(&mut out, entry.action.as_str().as_bytes());
    push_len_prefixed(&mut out, entry.grant_id.as_bytes());
    push_len_prefixed(&mut out, entry.layer.as_bytes());
    push_len_prefixed(&mut out, entry.scope.as_bytes());
    push_len_prefixed(&mut out, entry.reason.as_bytes());
    out.extend_from_slice(&entry.timestamp_unix.to_be_bytes());
    out.extend_from_slice(&entry.expires_at_unix.to_be_bytes());
    push_len_prefixed(&mut out, entry.key_id.as_bytes());
    out
}

pub fn compute_breakglass_audit_hash(entry: &BreakGlassAuditEntryV1) -> String {
    encode_hex_lower(&Sha256::digest(canonical_breakglass_audit_bytes(entry)))
}

impl BreakGlassGrantV1 {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "grant_id": self.grant_id,
            "layer": self.layer,
            "scope": self.scope,
            "reason": self.reason,
            "opened_at_unix": self.opened_at_unix,
            "ttl_secs": self.ttl_secs,
            "expires_at_unix": self.expires_at_unix,
            "key_id": self.key_id,
            "signature_hex": self.signature_hex,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "breakglass grant root must be a JSON object".to_owned())?;
        const ALLOWED: &[&str] = &[
            "schema_version",
            "grant_id",
            "layer",
            "scope",
            "reason",
            "opened_at_unix",
            "ttl_secs",
            "expires_at_unix",
            "key_id",
            "signature_hex",
        ];
        for k in obj.keys() {
            if !ALLOWED.contains(&k.as_str()) {
                return Err(format!("unexpected breakglass grant JSON field `{k}`"));
            }
        }
        let get_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("missing or non-string field `{k}`"))
        };
        let get_u64 = |k: &str| -> Result<u64, String> {
            obj.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("missing or non-u64 field `{k}`"))
        };
        Ok(Self {
            schema_version: get_str("schema_version")?,
            grant_id: get_str("grant_id")?,
            layer: get_str("layer")?,
            scope: get_str("scope")?,
            reason: get_str("reason")?,
            opened_at_unix: get_u64("opened_at_unix")?,
            ttl_secs: get_u64("ttl_secs")?,
            expires_at_unix: get_u64("expires_at_unix")?,
            key_id: get_str("key_id")?,
            signature_hex: get_str("signature_hex")?,
        })
    }
}

impl BreakGlassAuditEntryV1 {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "seq": self.seq,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "action": self.action.as_str(),
            "grant_id": self.grant_id,
            "layer": self.layer,
            "scope": self.scope,
            "reason": self.reason,
            "timestamp_unix": self.timestamp_unix,
            "expires_at_unix": self.expires_at_unix,
            "key_id": self.key_id,
            "signature_hex": self.signature_hex,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "breakglass audit entry must be a JSON object".to_owned())?;
        const ALLOWED: &[&str] = &[
            "schema_version",
            "seq",
            "prev_hash",
            "entry_hash",
            "action",
            "grant_id",
            "layer",
            "scope",
            "reason",
            "timestamp_unix",
            "expires_at_unix",
            "key_id",
            "signature_hex",
        ];
        for k in obj.keys() {
            if !ALLOWED.contains(&k.as_str()) {
                return Err(format!("unexpected breakglass audit JSON field `{k}`"));
            }
        }
        let get_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("missing or non-string field `{k}`"))
        };
        let get_u64 = |k: &str| -> Result<u64, String> {
            obj.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("missing or non-u64 field `{k}`"))
        };
        Ok(Self {
            schema_version: get_str("schema_version")?,
            seq: get_u64("seq")?,
            prev_hash: get_str("prev_hash")?,
            entry_hash: get_str("entry_hash")?,
            action: BreakGlassAction::parse_str(&get_str("action")?)?,
            grant_id: get_str("grant_id")?,
            layer: get_str("layer")?,
            scope: get_str("scope")?,
            reason: get_str("reason")?,
            timestamp_unix: get_u64("timestamp_unix")?,
            expires_at_unix: get_u64("expires_at_unix")?,
            key_id: get_str("key_id")?,
            signature_hex: get_str("signature_hex")?,
        })
    }
}

/// Verify a standalone signed `BreakGlassGrantV1` fail-closed at `now_unix` (enforcing `1..=900s`
/// TTL cap, signature validity, exact layer/scope match, and automatic post-TTL re-lock).
pub fn verify_breakglass_grant(
    grant: &BreakGlassGrantV1,
    verifying_key: &VerifyingKey,
    expected_layer: &str,
    expected_scope: &str,
    now_unix: u64,
) -> Result<(), String> {
    validate_grant_fields(grant)?;
    if grant.layer != expected_layer || grant.scope != expected_scope {
        return Err(format!(
            "breakglass layer/scope mismatch: grant={}:{} expected={expected_layer}:{expected_scope}",
            grant.layer, grant.scope
        ));
    }
    if now_unix < grant.opened_at_unix {
        return Err("breakglass grant timestamp is in the future".to_owned());
    }
    if now_unix >= grant.expires_at_unix {
        return Err("breakglass grant TTL expired (auto-relocked fail-closed)".to_owned());
    }
    if !is_lower_hex_exact(&grant.signature_hex, 128) {
        return Err("breakglass grant signature_hex must be 128 lowercase hex chars".to_owned());
    }
    let sig_bytes = decode_hex_fixed::<64>(&grant.signature_hex)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let canonical = canonical_breakglass_grant_bytes(grant);
    verifying_key
        .verify_strict(&canonical, &sig)
        .map_err(|_| "breakglass grant Ed25519 signature invalid".to_owned())
}

#[derive(Clone, Debug)]
struct TrackedGrant {
    grant_id: String,
    layer: String,
    scope: String,
    reason: String,
    opened_at_unix: u64,
    expires_at_unix: u64,
    key_id: String,
    revoked: bool,
}

/// Pure verification and state evaluation engine over a hash-chained Break-Glass audit ledger.
///
/// Verifies EVERY hash link, EVERY Ed25519 signature, strict monotonic `seq` (`1, 2, ...`),
/// non-decreasing timestamps, `ttl_secs <= 900`, single-layer/narrow-scope rules, zero secret/path
/// leakage, duplicate grant prevention, and no TTL extension or scope drift. Computes currently
/// active grants while automatically re-locking any expired (`now_unix >= expires_at_unix`) or
/// explicitly revoked grant.
pub fn evaluate_breakglass_state(
    ledger_entries: &[BreakGlassAuditEntryV1],
    verifying_key: &VerifyingKey,
    now_unix: u64,
) -> Result<BreakGlassStateReport, String> {
    evaluate_breakglass_state_with_pin(ledger_entries, verifying_key, now_unix, None, None)
}

/// Evaluate a hash-chained Break-Glass audit ledger with optional external sequence and/or
/// tip-hash pinning (`min_expected_seq`, `expected_tip_hash`) to detect ledger truncation attacks
/// (e.g., an attacker dropping a trailing `revoke` entry so a revoked grant appears active).
pub fn evaluate_breakglass_state_with_pin(
    ledger_entries: &[BreakGlassAuditEntryV1],
    verifying_key: &VerifyingKey,
    now_unix: u64,
    min_expected_seq: Option<u64>,
    expected_tip_hash: Option<&str>,
) -> Result<BreakGlassStateReport, String> {
    if let Some(exp_tip) = expected_tip_hash
        && !is_lower_hex_exact(exp_tip, 64)
    {
        return Err("expected_tip_hash must be 64 lowercase hex chars".to_owned());
    }

    let mut expected_prev = GENESIS_PREV_HASH.to_owned();
    let mut last_ts: u64 = 0;
    let mut grants: BTreeMap<String, TrackedGrant> = BTreeMap::new();
    let mut open_order: Vec<String> = Vec::new();

    for (idx, entry) in ledger_entries.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if entry.schema_version != BREAKGLASS_AUDIT_SCHEMA_V1 {
            return Err(format!(
                "entry seq={}: unsupported schema_version `{}`",
                expected_seq, entry.schema_version
            ));
        }
        if entry.seq != expected_seq {
            return Err(format!(
                "non-monotonic audit seq: expected {expected_seq}, got {}",
                entry.seq
            ));
        }
        if !is_lower_hex_exact(&entry.prev_hash, 64) || entry.prev_hash != expected_prev {
            return Err(format!(
                "hash chain break at seq={expected_seq}: expected prev_hash={expected_prev}, got {}",
                entry.prev_hash
            ));
        }
        if !is_lower_hex_exact(&entry.entry_hash, 64) {
            return Err(format!(
                "entry seq={expected_seq}: entry_hash must be 64 lowercase hex chars"
            ));
        }
        validate_ascii_id("grant_id", &entry.grant_id)?;
        validate_single_layer(&entry.layer)?;
        validate_narrow_scope(&entry.scope)?;
        validate_reason(&entry.reason)?;
        validate_ascii_id("key_id", &entry.key_id)?;

        if entry.timestamp_unix == 0 {
            return Err(format!(
                "entry seq={expected_seq}: timestamp_unix must be > 0"
            ));
        }
        if idx > 0 && entry.timestamp_unix < last_ts {
            return Err(format!(
                "timestamp rollback at seq={expected_seq}: {} < {last_ts}",
                entry.timestamp_unix
            ));
        }
        if entry.timestamp_unix > now_unix {
            return Err(format!(
                "entry seq={expected_seq}: timestamp {} is in the future (now={now_unix})",
                entry.timestamp_unix
            ));
        }
        last_ts = entry.timestamp_unix;

        let canonical = canonical_breakglass_audit_bytes(entry);
        let computed_hash = compute_breakglass_audit_hash(entry);
        if entry.entry_hash != computed_hash {
            return Err(format!(
                "audit entry tamper at seq={expected_seq}: expected hash {computed_hash}, got {}",
                entry.entry_hash
            ));
        }
        if !is_lower_hex_exact(&entry.signature_hex, 128) {
            return Err(format!(
                "entry seq={expected_seq}: missing or malformed 128-hex Ed25519 signature"
            ));
        }
        let sig_bytes = decode_hex_fixed::<64>(&entry.signature_hex)?;
        let sig = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify_strict(&canonical, &sig)
            .map_err(|_| format!("entry seq={expected_seq}: Ed25519 signature invalid"))?;

        match entry.action {
            BreakGlassAction::Open => {
                if grants.contains_key(&entry.grant_id) {
                    return Err(format!(
                        "duplicate breakglass open for grant_id `{}` at seq={expected_seq}",
                        entry.grant_id
                    ));
                }
                if entry.expires_at_unix <= entry.timestamp_unix {
                    return Err(format!(
                        "entry seq={expected_seq}: expires_at_unix must be > timestamp_unix"
                    ));
                }
                let ttl = entry.expires_at_unix - entry.timestamp_unix;
                if ttl > MAX_BREAKGLASS_TTL_SECS {
                    return Err(format!(
                        "entry seq={expected_seq}: breakglass TTL {ttl}s exceeds {MAX_BREAKGLASS_TTL_SECS}s hard cap"
                    ));
                }
                open_order.push(entry.grant_id.clone());
                grants.insert(
                    entry.grant_id.clone(),
                    TrackedGrant {
                        grant_id: entry.grant_id.clone(),
                        layer: entry.layer.clone(),
                        scope: entry.scope.clone(),
                        reason: entry.reason.clone(),
                        opened_at_unix: entry.timestamp_unix,
                        expires_at_unix: entry.expires_at_unix,
                        key_id: entry.key_id.clone(),
                        revoked: false,
                    },
                );
            }
            BreakGlassAction::Revoke => {
                let Some(tracked) = grants.get_mut(&entry.grant_id) else {
                    return Err(format!(
                        "entry seq={expected_seq}: revoke references unknown grant_id `{}`",
                        entry.grant_id
                    ));
                };
                if tracked.revoked {
                    return Err(format!(
                        "entry seq={expected_seq}: duplicate revoke for grant_id `{}`",
                        entry.grant_id
                    ));
                }
                if entry.layer != tracked.layer || entry.scope != tracked.scope {
                    return Err(format!(
                        "entry seq={expected_seq}: scope/layer drift on revoke for `{}`",
                        entry.grant_id
                    ));
                }
                if entry.expires_at_unix != tracked.expires_at_unix {
                    return Err(format!(
                        "entry seq={expected_seq}: illegal TTL/expiry mutation on revoke for `{}`",
                        entry.grant_id
                    ));
                }
                tracked.revoked = true;
            }
        }

        expected_prev.clone_from(&entry.entry_hash);
    }

    let mut active_grants = Vec::new();
    let mut expired_count = 0usize;
    let mut revoked_count = 0usize;

    for gid in &open_order {
        if let Some(g) = grants.get(gid) {
            if g.revoked {
                revoked_count += 1;
            } else if now_unix >= g.expires_at_unix {
                expired_count += 1;
            } else {
                active_grants.push(ActiveBreakGlassGrant {
                    grant_id: g.grant_id.clone(),
                    layer: g.layer.clone(),
                    scope: g.scope.clone(),
                    reason: g.reason.clone(),
                    opened_at_unix: g.opened_at_unix,
                    expires_at_unix: g.expires_at_unix,
                    remaining_ttl_secs: g.expires_at_unix - now_unix,
                    key_id: g.key_id.clone(),
                });
            }
        }
    }

    let actual_seq = ledger_entries.len() as u64;
    if let Some(min_seq) = min_expected_seq
        && actual_seq < min_seq
    {
        return Err(format!(
            "truncated breakglass ledger detected: actual_seq={actual_seq} < min_expected_seq={min_seq}"
        ));
    }
    if let Some(exp_tip) = expected_tip_hash
        && expected_prev != exp_tip
    {
        return Err(format!(
            "breakglass ledger tip hash mismatch: actual={expected_prev}, expected={exp_tip}"
        ));
    }

    Ok(BreakGlassStateReport {
        schema_version: BREAKGLASS_STATUS_SCHEMA_V1.to_owned(),
        evaluated_at_unix: now_unix,
        ledger_entries_verified: ledger_entries.len(),
        chain_tip_hash: expected_prev,
        breakglass_engaged: !active_grants.is_empty(),
        active_count: active_grants.len(),
        expired_count,
        revoked_count,
        active_grants,
    })
}

/// Load a hash-chained Break-Glass JSONL audit ledger from a regular non-symlink file, returning
/// an empty `Vec` if `allow_missing && NotFound`.
pub fn load_breakglass_ledger(
    path: &Path,
    allow_missing: bool,
) -> Result<Vec<BreakGlassAuditEntryV1>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if allow_missing && e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(e) => return Err(format!("stat breakglass ledger: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("refusing symlink or non-regular breakglass ledger".to_owned());
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("open breakglass ledger: {e}"))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat breakglass ledger: {e}"))?;
    if !fmeta.is_file() {
        return Err("refusing non-regular breakglass ledger".to_owned());
    }
    if fmeta.len() > MAX_STATE_FILE_BYTES {
        return Err(format!(
            "breakglass ledger exceeds {MAX_STATE_FILE_BYTES} B cap"
        ));
    }
    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    file.take(MAX_STATE_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read breakglass ledger: {e}"))?;
    if buf.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(format!(
            "breakglass ledger exceeds {MAX_STATE_FILE_BYTES} B cap"
        ));
    }
    let raw =
        String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 in breakglass ledger: {e}"))?;
    let mut entries = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            return Err(format!(
                "corrupt breakglass ledger: empty line at line {}",
                idx + 1
            ));
        }
        let val: Value = serde_json::from_str(line)
            .map_err(|e| format!("corrupt breakglass ledger JSON at line {}: {e}", idx + 1))?;
        let entry = BreakGlassAuditEntryV1::from_json_value(&val)
            .map_err(|e| format!("invalid breakglass entry at line {}: {e}", idx + 1))?;
        entries.push(entry);
    }
    Ok(entries)
}

fn write_ledger_atomic_0600(path: &Path, entries: &[BreakGlassAuditEntryV1]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pmeta =
        fs::symlink_metadata(parent).map_err(|e| format!("stat breakglass ledger parent: {e}"))?;
    if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
        return Err("refusing symlink or non-directory breakglass ledger parent".to_owned());
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err("refusing symlink or non-regular breakglass ledger".to_owned());
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "invalid breakglass ledger filename".to_owned())?;

    let mut payload = String::with_capacity(entries.len() * 384);
    for entry in entries {
        let line = serde_json::to_string(&entry.to_json_value())
            .map_err(|e| format!("serialize breakglass entry: {e}"))?;
        payload.push_str(&line);
        payload.push('\n');
    }

    let seq = TMP_BG_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(
        ".{name}.{}.{seq}.{nanos:x}.tmp",
        std::process::id()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("create temp breakglass ledger: {e}"))?;
    let res = (|| -> Result<(), String> {
        #[cfg(unix)]
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 temp breakglass ledger: {e}"))?;
        f.write_all(payload.as_bytes())
            .map_err(|e| format!("write temp breakglass ledger: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("sync temp breakglass ledger: {e}"))?;
        Ok(())
    })();
    drop(f);
    if let Err(err) = res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename temp breakglass ledger: {err}"));
    }
    Ok(())
}

/// Issue a signed `BreakGlassGrantV1` (`1..=900s` TTL) and atomically append a signed,
/// hash-chained `open` entry to `ledger_path` (`0600`).
pub fn open_breakglass(
    ledger_path: &Path,
    req: BreakGlassOpenRequest,
    signing_key: &SigningKey,
) -> Result<(BreakGlassGrantV1, BreakGlassAuditEntryV1), String> {
    if req.ttl_secs == 0 || req.ttl_secs > MAX_BREAKGLASS_TTL_SECS {
        return Err(format!(
            "breakglass ttl_secs={} violates strict 1..={MAX_BREAKGLASS_TTL_SECS}s (15-min) hard cap",
            req.ttl_secs
        ));
    }
    let expires_at_unix = req
        .now_unix
        .checked_add(req.ttl_secs)
        .ok_or_else(|| "breakglass expires_at_unix overflow".to_owned())?;

    let mut grant = BreakGlassGrantV1 {
        schema_version: BREAKGLASS_GRANT_SCHEMA_V1.to_owned(),
        grant_id: req.grant_id,
        layer: req.layer,
        scope: req.scope,
        reason: req.reason,
        opened_at_unix: req.now_unix,
        ttl_secs: req.ttl_secs,
        expires_at_unix,
        key_id: req.key_id,
        signature_hex: String::new(),
    };
    validate_grant_fields(&grant)?;

    let vk = signing_key.verifying_key();
    let mut entries = load_breakglass_ledger(ledger_path, true)?;
    let prior_state = evaluate_breakglass_state(&entries, &vk, req.now_unix)?;

    let grant_canonical = canonical_breakglass_grant_bytes(&grant);
    let grant_sig = signing_key.sign(&grant_canonical);
    grant.signature_hex = encode_hex_lower(&grant_sig.to_bytes());

    let seq = (entries.len() as u64) + 1;
    let mut audit_entry = BreakGlassAuditEntryV1 {
        schema_version: BREAKGLASS_AUDIT_SCHEMA_V1.to_owned(),
        seq,
        prev_hash: prior_state.chain_tip_hash,
        entry_hash: String::new(),
        action: BreakGlassAction::Open,
        grant_id: grant.grant_id.clone(),
        layer: grant.layer.clone(),
        scope: grant.scope.clone(),
        reason: grant.reason.clone(),
        timestamp_unix: grant.opened_at_unix,
        expires_at_unix: grant.expires_at_unix,
        key_id: grant.key_id.clone(),
        signature_hex: String::new(),
    };
    let audit_canonical = canonical_breakglass_audit_bytes(&audit_entry);
    audit_entry.entry_hash = encode_hex_lower(&Sha256::digest(&audit_canonical));
    let audit_sig = signing_key.sign(&audit_canonical);
    audit_entry.signature_hex = encode_hex_lower(&audit_sig.to_bytes());

    entries.push(audit_entry.clone());
    // Re-verify complete chain including new entry BEFORE touching disk.
    evaluate_breakglass_state(&entries, &vk, req.now_unix)?;
    write_ledger_atomic_0600(ledger_path, &entries)?;

    Ok((grant, audit_entry))
}

/// Explicitly revoke an existing Break-Glass `grant_id` by atomically appending a signed,
/// hash-chained `revoke` entry to `ledger_path` (`0600`).
pub fn revoke_breakglass(
    ledger_path: &Path,
    req: BreakGlassRevokeRequest,
    signing_key: &SigningKey,
) -> Result<BreakGlassAuditEntryV1, String> {
    validate_ascii_id("grant_id", &req.grant_id)?;
    validate_reason(&req.reason)?;
    validate_ascii_id("key_id", &req.key_id)?;
    if req.now_unix == 0 {
        return Err("now_unix must be > 0".to_owned());
    }

    let vk = signing_key.verifying_key();
    let mut entries = load_breakglass_ledger(ledger_path, false)?;
    let prior_state = evaluate_breakglass_state(&entries, &vk, req.now_unix)?;

    let open_entry = entries
        .iter()
        .find(|e| e.action == BreakGlassAction::Open && e.grant_id == req.grant_id)
        .cloned()
        .ok_or_else(|| {
            format!(
                "cannot revoke unknown breakglass grant_id `{}`",
                req.grant_id
            )
        })?;

    let seq = (entries.len() as u64) + 1;
    let mut audit_entry = BreakGlassAuditEntryV1 {
        schema_version: BREAKGLASS_AUDIT_SCHEMA_V1.to_owned(),
        seq,
        prev_hash: prior_state.chain_tip_hash,
        entry_hash: String::new(),
        action: BreakGlassAction::Revoke,
        grant_id: req.grant_id,
        layer: open_entry.layer,
        scope: open_entry.scope,
        reason: req.reason,
        timestamp_unix: req.now_unix,
        expires_at_unix: open_entry.expires_at_unix,
        key_id: req.key_id,
        signature_hex: String::new(),
    };
    let audit_canonical = canonical_breakglass_audit_bytes(&audit_entry);
    audit_entry.entry_hash = encode_hex_lower(&Sha256::digest(&audit_canonical));
    let audit_sig = signing_key.sign(&audit_canonical);
    audit_entry.signature_hex = encode_hex_lower(&audit_sig.to_bytes());

    entries.push(audit_entry.clone());
    evaluate_breakglass_state(&entries, &vk, req.now_unix)?;
    write_ledger_atomic_0600(ledger_path, &entries)?;

    Ok(audit_entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breakglass_enforces_900s_cap_auto_relock_revoke_tamper_and_zero_leakage() {
        let now = 1_800_000_000u64;
        let sk = SigningKey::from_bytes(&[23u8; 32]);
        let vk = sk.verifying_key();
        let wrong_vk = SigningKey::from_bytes(&[99u8; 32]).verifying_key();

        let base = std::env::temp_dir().join(format!("veil-breakglass-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let ledger = base.join("breakglass-audit.jsonl");

        // 1. Reject TTL = 0 and TTL > 900s (strict 15-minute hard cap).
        for bad_ttl in [0u64, 901, 1800, 3600] {
            assert!(
                open_breakglass(
                    &ledger,
                    BreakGlassOpenRequest {
                        grant_id: "bg-ttl".into(),
                        layer: "L4".into(),
                        scope: "proxy.egress.hotfix".into(),
                        reason: "emergency upstream maintenance window".into(),
                        ttl_secs: bad_ttl,
                        now_unix: now,
                        key_id: "hub-breakglass-k1".into(),
                    },
                    &sk,
                )
                .is_err(),
                "TTL {bad_ttl}s must be rejected"
            );
        }

        // 2. Reject invalid layers, wildcard/`all`/uppercase scopes, short/secret/path reasons.
        for bad_layer in ["L0", "L8", "L1,L2", "*", "all", "l4"] {
            assert!(
                open_breakglass(
                    &ledger,
                    BreakGlassOpenRequest {
                        grant_id: "bg-layer".into(),
                        layer: bad_layer.into(),
                        scope: "proxy.egress".into(),
                        reason: "emergency upstream maintenance window".into(),
                        ttl_secs: 300,
                        now_unix: now,
                        key_id: "hub-k1".into(),
                    },
                    &sk,
                )
                .is_err()
            );
        }

        for bad_scope in [
            "",
            "*",
            "proxy.*",
            "proxy.?",
            "all",
            "ALL",
            "Proxy.Upper",
            "sql:colon",
            "path/slash",
            "two..dots",
        ] {
            assert!(
                open_breakglass(
                    &ledger,
                    BreakGlassOpenRequest {
                        grant_id: "bg-scope".into(),
                        layer: "L5".into(),
                        scope: bad_scope.into(),
                        reason: "emergency database incident triage".into(),
                        ttl_secs: 300,
                        now_unix: now,
                        key_id: "hub-k1".into(),
                    },
                    &sk,
                )
                .is_err(),
                "scope `{bad_scope}` must be rejected"
            );
        }

        for bad_reason in [
            "short",
            "contains\nnewline injection",
            "leaking sk-live-secret1234567890 token",
            "leaking ghp_1234567890abcdef token",
            "leaking password=supersecret value",
            "leaking /Users/alice/.local/state/veil",
            "leaking /etc/veil/proxy.json config",
            "leaking file=/var/lib/veil/db.sqlite",
            "leaking ~/keys/id_ed25519 path",
            "leaking ../relative/traversal",
            "leaking C:\\Users\\admin\\secret",
        ] {
            assert!(
                open_breakglass(
                    &ledger,
                    BreakGlassOpenRequest {
                        grant_id: "bg-reason".into(),
                        layer: "L5".into(),
                        scope: "db.orders.readonly".into(),
                        reason: bad_reason.into(),
                        ttl_secs: 300,
                        now_unix: now,
                        key_id: "hub-k1".into(),
                    },
                    &sk,
                )
                .is_err(),
                "reason `{bad_reason}` must be rejected"
            );
        }
        assert!(!ledger.exists(), "rejected opens must not create ledger");

        // 3. Valid 900s Break-Glass open -> active during TTL -> automatic post-TTL re-lock.
        let (g1, e1) = open_breakglass(
            &ledger,
            BreakGlassOpenRequest {
                grant_id: "bg-2026-001".into(),
                layer: "L4".into(),
                scope: "proxy.egress.hotfix".into(),
                reason: "emergency upstream cert rotation triage".into(),
                ttl_secs: 900,
                now_unix: now,
                key_id: "hub-k1".into(),
            },
            &sk,
        )
        .expect("open g1");
        assert_eq!(e1.seq, 1);
        assert_eq!(e1.prev_hash, GENESIS_PREV_HASH);

        // Standalone grant verification + wrong key / unsigned rejection + post-TTL auto-relock.
        assert!(verify_breakglass_grant(&g1, &vk, "L4", "proxy.egress.hotfix", now + 300).is_ok());
        assert!(
            verify_breakglass_grant(&g1, &wrong_vk, "L4", "proxy.egress.hotfix", now + 300)
                .is_err()
        );
        let mut unsigned_grant = g1.clone();
        unsigned_grant.signature_hex.clear();
        assert!(
            verify_breakglass_grant(&unsigned_grant, &vk, "L4", "proxy.egress.hotfix", now + 300)
                .is_err()
        );
        assert!(
            verify_breakglass_grant(&g1, &vk, "L4", "proxy.egress.hotfix", now + 900).is_err(),
            "must auto-relock at exact expires_at_unix"
        );

        // Duplicate grant_id rejected fail-closed.
        assert!(
            open_breakglass(
                &ledger,
                BreakGlassOpenRequest {
                    grant_id: "bg-2026-001".into(),
                    layer: "L4".into(),
                    scope: "proxy.egress.hotfix".into(),
                    reason: "attempting replay or ttl extension".into(),
                    ttl_secs: 300,
                    now_unix: now + 10,
                    key_id: "hub-k1".into(),
                },
                &sk,
            )
            .is_err()
        );

        // Open a second grant (`bg-2026-002`, TTL 600s) and revoke it explicitly at `now + 120`.
        let (_g2, e2) = open_breakglass(
            &ledger,
            BreakGlassOpenRequest {
                grant_id: "bg-2026-002".into(),
                layer: "L5".into(),
                scope: "db.orders.readonly".into(),
                reason: "incident read verification for billing".into(),
                ttl_secs: 600,
                now_unix: now + 30,
                key_id: "hub-k1".into(),
            },
            &sk,
        )
        .expect("open g2");
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);

        let entries_mid = load_breakglass_ledger(&ledger, false).unwrap();
        let st_mid = evaluate_breakglass_state(&entries_mid, &vk, now + 100).unwrap();
        assert_eq!(st_mid.active_count, 2);
        assert!(st_mid.breakglass_engaged);

        let e3 = revoke_breakglass(
            &ledger,
            BreakGlassRevokeRequest {
                grant_id: "bg-2026-002".into(),
                reason: "incident resolved revoking early".into(),
                now_unix: now + 120,
                key_id: "hub-k1".into(),
            },
            &sk,
        )
        .expect("revoke g2");
        assert_eq!(e3.seq, 3);
        assert_eq!(e3.prev_hash, e2.entry_hash);

        // Duplicate revoke and unknown revoke rejected.
        assert!(
            revoke_breakglass(
                &ledger,
                BreakGlassRevokeRequest {
                    grant_id: "bg-2026-002".into(),
                    reason: "duplicate revoke attempt".into(),
                    now_unix: now + 125,
                    key_id: "hub-k1".into(),
                },
                &sk,
            )
            .is_err()
        );
        assert!(
            revoke_breakglass(
                &ledger,
                BreakGlassRevokeRequest {
                    grant_id: "bg-nonexistent".into(),
                    reason: "unknown grant revoke attempt".into(),
                    now_unix: now + 125,
                    key_id: "hub-k1".into(),
                },
                &sk,
            )
            .is_err()
        );

        let entries = load_breakglass_ledger(&ledger, false).unwrap();
        // At `now + 200`: g1 is active (remaining 700s), g2 is revoked.
        let st_200 = evaluate_breakglass_state(&entries, &vk, now + 200).unwrap();
        assert_eq!(st_200.active_count, 1);
        assert_eq!(st_200.revoked_count, 1);
        assert_eq!(st_200.expired_count, 0);
        assert_eq!(st_200.active_grants[0].grant_id, "bg-2026-001");
        assert_eq!(st_200.active_grants[0].remaining_ttl_secs, 700);

        // Zero secrets and zero host paths in serialized status, grant, and audit JSON!
        for json_blob in [
            serde_json::to_string(&st_200.to_json_value()).unwrap(),
            serde_json::to_string(&g1.to_json_value()).unwrap(),
            serde_json::to_string(&e3.to_json_value()).unwrap(),
            st_200.to_bridge_summary_detail(),
        ] {
            assert!(!contains_secret_like_token(&json_blob));
            assert!(!contains_host_path_fragment(&json_blob));
        }

        // At `now + 900`: g1 automatically re-locks! 0 active grants, breakglass_engaged == false.
        let st_900 = evaluate_breakglass_state(&entries, &vk, now + 900).unwrap();
        assert_eq!(st_900.active_count, 0);
        assert_eq!(st_900.expired_count, 1);
        assert_eq!(st_900.revoked_count, 1);
        assert!(!st_900.breakglass_engaged);

        // 4. 1-byte tamper, broken hash link, wrong key, unsigned entry, and TTL/scope drift fail closed!
        assert!(evaluate_breakglass_state(&entries, &wrong_vk, now + 900).is_err());

        let mut tampered_reason = entries.clone();
        tampered_reason[0].reason = "emergency upstream cert rotation triagX".to_owned();
        assert!(evaluate_breakglass_state(&tampered_reason, &vk, now + 900).is_err());

        let mut tampered_chain = entries.clone();
        tampered_chain[1].prev_hash = "f".repeat(64);
        assert!(evaluate_breakglass_state(&tampered_chain, &vk, now + 900).is_err());

        let mut unsigned_entries = entries.clone();
        unsigned_entries[2].signature_hex = String::new();
        assert!(evaluate_breakglass_state(&unsigned_entries, &vk, now + 900).is_err());

        // Even if an attacker possesses the signing key and signs a forged revoke mutating expires_at_unix or scope:
        let mut forged_drift = entries[2].clone();
        forged_drift.expires_at_unix += 600;
        let drift_bytes = canonical_breakglass_audit_bytes(&forged_drift);
        forged_drift.entry_hash = encode_hex_lower(&Sha256::digest(&drift_bytes));
        forged_drift.signature_hex = encode_hex_lower(&sk.sign(&drift_bytes).to_bytes());
        let mut drift_chain = entries.clone();
        drift_chain[2] = forged_drift;
        assert!(
            evaluate_breakglass_state(&drift_chain, &vk, now + 900).is_err(),
            "TTL mutation on revoke must fail closed even with valid signature"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r1_14_breakglass_pin_detects_truncated_revoke_and_colon_rhs_host_paths_rejected() {
        // 1. Colon-prefixed host paths (`src:/custom/secret`, `file:~/secret`) must be rejected!
        for colon_path_reason in [
            "triage reading src:/custom/secret config",
            "triage reading key:~/custom/id_ed25519 file",
            "triage reading nested:tag:/custom/data/db",
            "triage reading cfg:./local/override",
        ] {
            assert!(
                contains_host_path_fragment(colon_path_reason),
                "`{colon_path_reason}` must be detected as host path fragment"
            );
        }
        assert!(!contains_host_path_fragment(
            "incident triage for scope sql:orders:readonly"
        ));

        // 2. Pinning `min_expected_seq` and `expected_tip_hash` catches truncated ledger hiding a `revoke`.
        let now = 1_800_000_000u64;
        let sk = SigningKey::from_bytes(&[41u8; 32]);
        let vk = sk.verifying_key();
        let base = std::env::temp_dir().join(format!("veil-bg-pin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let ledger = base.join("bg-pin.jsonl");

        // Reject colon-path reason in open_breakglass as well.
        assert!(
            open_breakglass(
                &ledger,
                BreakGlassOpenRequest {
                    grant_id: "bg-colon-path".into(),
                    layer: "L5".into(),
                    scope: "db.orders".into(),
                    reason: "reading src:/custom/secret during outage".into(),
                    ttl_secs: 300,
                    now_unix: now,
                    key_id: "hub-k1".into(),
                },
                &sk,
            )
            .is_err()
        );

        open_breakglass(
            &ledger,
            BreakGlassOpenRequest {
                grant_id: "bg-trunc-1".into(),
                layer: "L4".into(),
                scope: "proxy.hotfix".into(),
                reason: "emergency upstream failover check".into(),
                ttl_secs: 600,
                now_unix: now,
                key_id: "hub-k1".into(),
            },
            &sk,
        )
        .unwrap();
        let rev_entry = revoke_breakglass(
            &ledger,
            BreakGlassRevokeRequest {
                grant_id: "bg-trunc-1".into(),
                reason: "failover check finished revoking".into(),
                now_unix: now + 30,
                key_id: "hub-k1".into(),
            },
            &sk,
        )
        .unwrap();

        let full_entries = load_breakglass_ledger(&ledger, false).unwrap();
        assert_eq!(full_entries.len(), 2);

        // Full ledger passes with min_expected_seq = Some(2) and expected_tip_hash = Some(&rev_entry.entry_hash).
        let pinned_ok = evaluate_breakglass_state_with_pin(
            &full_entries,
            &vk,
            now + 60,
            Some(2),
            Some(&rev_entry.entry_hash),
        )
        .unwrap();
        assert_eq!(pinned_ok.active_count, 0);
        assert_eq!(pinned_ok.revoked_count, 1);

        // Truncated ledger (only seq=1 `open`, dropping seq=2 `revoke`) MUST be rejected by min_expected_seq OR expected_tip_hash!
        let truncated = &full_entries[..1];
        assert!(
            evaluate_breakglass_state_with_pin(truncated, &vk, now + 60, Some(2), None).is_err(),
            "min_expected_seq=2 must reject truncated 1-entry ledger"
        );
        assert!(
            evaluate_breakglass_state_with_pin(
                truncated,
                &vk,
                now + 60,
                None,
                Some(&rev_entry.entry_hash),
            )
            .is_err(),
            "expected_tip_hash must reject truncated 1-entry ledger"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
