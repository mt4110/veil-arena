//! Lv 66 — Cryptographic Disaster Recovery Bundle & Cross-Host Lost-Device Revocation Drill
//! (`veil-dr-bundle.v1` / `veil-dr-drill-report.v1`).
//!
//! Safety boundaries:
//! - Pure Rust, zero external crate additions, zero Python, zero `unsafe`.
//! - Zero plaintext secrets (`secret_leaked_bytes == 0`) and zero local host paths inside recovery
//!   bundles and drill reports (enforced fail-closed via `contains_secret_like_token`,
//!   `contains_local_path_leak`, and `contains_host_path_fragment`).
//! - Canonical Ed25519 signature over `VEIL_DR_BUNDLE_V1\0`: 1-byte tamper anywhere in the bundle
//!   is rejected fail-closed before touching target state.
//! - Restores trust bundle at `trust_bundle_epoch + 1` with `lost_key_id` & `lost_device_id`
//!   cryptographically revoked, registers replacement device key, verifies policy & audit chain tip
//!   continuity (`audit_entries_lost == 0`), proves envelopes signed by the lost key are 100%
//!   rejected (including key-ID spoofing attempts), proves envelopes signed by the replacement key
//!   are 100% accepted, and measures wall-clock RTO (`rto_ms`) and RPO (`rpo_secs`).

use super::ab_deploy_ops::is_protected_host_deploy_path;
use super::breakglass_ops::{
    BREAKGLASS_AUDIT_SCHEMA_V1, BreakGlassAuditEntryV1, GENESIS_PREV_HASH,
    canonical_breakglass_audit_bytes, compute_breakglass_audit_hash, contains_host_path_fragment,
};
use super::home_bridge::contains_local_path_leak;
use super::status_ops::{
    MAX_STATE_FILE_BYTES, contains_secret_like_token, decode_hex_fixed, encode_hex_lower,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const DR_BUNDLE_SCHEMA_V1: &str = "veil-dr-bundle.v1";
pub const DR_BUNDLE_DOMAIN_V1: &[u8] = b"VEIL_DR_BUNDLE_V1\0";
pub const DR_DRILL_REPORT_SCHEMA_V1: &str = "veil-dr-drill-report.v1";
pub const DR_ENVELOPE_DOMAIN_V1: &[u8] = b"VEIL_DR_DEVICE_ENVELOPE_V1\0";
pub const DR_RESTORED_TRUST_SNAPSHOT_SCHEMA_V1: &str = "veil-dr-restored-trust-snapshot.v1";
pub const DR_RESTORED_TRUST_SNAPSHOT_DOMAIN_V1: &[u8] = b"VEIL_DR_RESTORED_TRUST_SNAPSHOT_V1\0";

pub const AUDIT_VERIFICATION_MODE_LEDGER_VERIFIED: &str = "ledger_verified";
pub const AUDIT_VERIFICATION_MODE_ANCHOR_ONLY: &str = "anchor_only";

/// Maximum `target_host_id` length so `format!("{target_host_id}-device")` never exceeds 64 chars.
pub const MAX_TARGET_HOST_ID_LEN: usize = 57;

const DEFAULT_REPLACEMENT_KEY_TTL_SECS: u64 = 90 * 86_400;

static TMP_DR_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrRecoveryBundleV1 {
    pub schema_version: String,
    pub bundle_id: String,
    pub created_at_unix: u64,
    pub source_host_id: String,
    pub policy_sha256: String,
    pub audit_chain_tip_sha256: String,
    pub audit_chain_seq: u64,
    pub trust_bundle_epoch: u64,
    pub lost_device_id: String,
    pub lost_key_id: String,
    pub lost_public_key_hex: String,
    pub authority_key_id: String,
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrBundleCreateRequest {
    pub bundle_id: String,
    pub created_at_unix: u64,
    pub source_host_id: String,
    pub policy_sha256: String,
    pub audit_chain_tip_sha256: String,
    pub audit_chain_seq: u64,
    pub trust_bundle_epoch: u64,
    pub lost_device_id: String,
    pub lost_key_id: String,
    pub lost_public_key_hex: String,
    pub authority_key_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrRestoredTrustSnapshotV1 {
    pub schema_version: String,
    pub source_bundle_id: String,
    pub source_bundle_signature_hex: String,
    pub authority_key_id: String,
    pub bundle_epoch: u64,
    pub updated_at_unix: u64,
    pub active_key_id: String,
    pub active_device_id: String,
    pub active_public_key_hex: String,
    pub active_not_before_unix: u64,
    pub active_not_after_unix: u64,
    pub revoked_key_id: String,
    pub revoked_device_id: String,
    pub revoked_public_key_hex: String,
    pub revoked_at_unix: u64,
    pub revocation_reason: String,
    pub signer_key_id: String,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrDrillReportV1 {
    pub schema_version: String,
    pub bundle_id: String,
    pub source_host_id: String,
    pub target_host_id: String,
    pub verified_at_unix: u64,
    pub restored_trust_epoch: u64,
    pub revoked_device_id: String,
    pub revoked_key_id: String,
    pub replacement_key_id: String,
    pub policy_sha256: String,
    pub audit_chain_tip_sha256: String,
    pub audit_chain_seq: u64,
    pub audit_entries_lost: u64,
    pub audit_verification_mode: String,
    pub restored_ok: bool,
    pub lost_key_rejected: bool,
    pub new_key_accepted: bool,
    pub audit_chain_intact: bool,
    pub secret_leaked_bytes: usize,
    pub rpo_secs: u64,
    pub rto_ms: u64,
}

fn is_lower_hex_exact(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_dr_id(field: &str, val: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > 64
        || val.contains("..")
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid {field} `{val}` (expected 1..=64 ASCII [A-Za-z0-9._-] without `..`)"
        ));
    }
    if contains_secret_like_token(val) {
        return Err(format!("refusing {field} containing secret-like token"));
    }
    if contains_local_path_leak(val) || contains_host_path_fragment(val) {
        return Err(format!("refusing {field} containing host filesystem path"));
    }
    Ok(())
}

fn validate_target_host_id(val: &str) -> Result<(), String> {
    validate_dr_id("target_host_id", val)?;
    if val.len() > MAX_TARGET_HOST_ID_LEN {
        return Err(format!(
            "invalid target_host_id `{val}`: length {} exceeds {MAX_TARGET_HOST_ID_LEN} chars (must leave room for `-device` suffix within 64-char limit)",
            val.len()
        ));
    }
    Ok(())
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

pub fn canonical_dr_bundle_bytes(bundle: &DrRecoveryBundleV1) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(DR_BUNDLE_DOMAIN_V1);
    push_len_prefixed(&mut out, bundle.schema_version.as_bytes());
    out.extend_from_slice(&bundle.created_at_unix.to_be_bytes());
    push_len_prefixed(&mut out, bundle.bundle_id.as_bytes());
    push_len_prefixed(&mut out, bundle.source_host_id.as_bytes());
    push_len_prefixed(&mut out, bundle.policy_sha256.as_bytes());
    push_len_prefixed(&mut out, bundle.audit_chain_tip_sha256.as_bytes());
    out.extend_from_slice(&bundle.audit_chain_seq.to_be_bytes());
    out.extend_from_slice(&bundle.trust_bundle_epoch.to_be_bytes());
    push_len_prefixed(&mut out, bundle.lost_device_id.as_bytes());
    push_len_prefixed(&mut out, bundle.lost_key_id.as_bytes());
    push_len_prefixed(&mut out, bundle.lost_public_key_hex.as_bytes());
    push_len_prefixed(&mut out, bundle.authority_key_id.as_bytes());
    out
}

pub fn validate_dr_bundle_fields(bundle: &DrRecoveryBundleV1) -> Result<VerifyingKey, String> {
    if bundle.schema_version != DR_BUNDLE_SCHEMA_V1 {
        return Err(format!(
            "unsupported DR bundle schema_version `{}`",
            bundle.schema_version
        ));
    }
    if bundle.created_at_unix == 0 {
        return Err("created_at_unix must be > 0".to_owned());
    }
    if bundle.trust_bundle_epoch == 0 {
        return Err("trust_bundle_epoch must be >= 1".to_owned());
    }
    validate_dr_id("bundle_id", &bundle.bundle_id)?;
    validate_dr_id("source_host_id", &bundle.source_host_id)?;
    validate_dr_id("lost_device_id", &bundle.lost_device_id)?;
    validate_dr_id("lost_key_id", &bundle.lost_key_id)?;
    validate_dr_id("authority_key_id", &bundle.authority_key_id)?;

    if !is_lower_hex_exact(&bundle.policy_sha256, 64) {
        return Err("policy_sha256 must be 64 lowercase hex characters".to_owned());
    }
    if !is_lower_hex_exact(&bundle.audit_chain_tip_sha256, 64) {
        return Err("audit_chain_tip_sha256 must be 64 lowercase hex characters".to_owned());
    }
    if !is_lower_hex_exact(&bundle.lost_public_key_hex, 64) {
        return Err("lost_public_key_hex must be 64 lowercase hex characters".to_owned());
    }
    let lost_pk_bytes = decode_hex_fixed::<32>(&bundle.lost_public_key_hex)?;
    let lost_vk = VerifyingKey::from_bytes(&lost_pk_bytes)
        .map_err(|_| "lost_public_key_hex is not a valid Ed25519 public key".to_owned())?;
    Ok(lost_vk)
}

pub fn verify_dr_bundle(
    bundle: &DrRecoveryBundleV1,
    authority_public_key: &VerifyingKey,
) -> Result<VerifyingKey, String> {
    let lost_vk = validate_dr_bundle_fields(bundle)?;
    if !is_lower_hex_exact(&bundle.signature_hex, 128) {
        return Err("signature_hex must be 128 lowercase hex characters".to_owned());
    }
    let sig_bytes = decode_hex_fixed::<64>(&bundle.signature_hex)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let canonical = canonical_dr_bundle_bytes(bundle);
    authority_public_key
        .verify_strict(&canonical, &sig)
        .map_err(|_| "DR bundle Ed25519 authority signature verification failed".to_owned())?;
    Ok(lost_vk)
}

impl DrRecoveryBundleV1 {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "bundle_id": self.bundle_id,
            "created_at_unix": self.created_at_unix,
            "source_host_id": self.source_host_id,
            "policy_sha256": self.policy_sha256,
            "audit_chain_tip_sha256": self.audit_chain_tip_sha256,
            "audit_chain_seq": self.audit_chain_seq,
            "trust_bundle_epoch": self.trust_bundle_epoch,
            "lost_device_id": self.lost_device_id,
            "lost_key_id": self.lost_key_id,
            "lost_public_key_hex": self.lost_public_key_hex,
            "authority_key_id": self.authority_key_id,
            "signature_hex": self.signature_hex,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "DR bundle root must be a JSON object".to_owned())?;
        const ALLOWED: &[&str] = &[
            "schema_version",
            "bundle_id",
            "created_at_unix",
            "source_host_id",
            "policy_sha256",
            "audit_chain_tip_sha256",
            "audit_chain_seq",
            "trust_bundle_epoch",
            "lost_device_id",
            "lost_key_id",
            "lost_public_key_hex",
            "authority_key_id",
            "signature_hex",
        ];
        for k in obj.keys() {
            if !ALLOWED.contains(&k.as_str()) {
                return Err(format!("unexpected DR bundle JSON field `{k}`"));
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
            bundle_id: get_str("bundle_id")?,
            created_at_unix: get_u64("created_at_unix")?,
            source_host_id: get_str("source_host_id")?,
            policy_sha256: get_str("policy_sha256")?,
            audit_chain_tip_sha256: get_str("audit_chain_tip_sha256")?,
            audit_chain_seq: get_u64("audit_chain_seq")?,
            trust_bundle_epoch: get_u64("trust_bundle_epoch")?,
            lost_device_id: get_str("lost_device_id")?,
            lost_key_id: get_str("lost_key_id")?,
            lost_public_key_hex: get_str("lost_public_key_hex")?,
            authority_key_id: get_str("authority_key_id")?,
            signature_hex: get_str("signature_hex")?,
        })
    }
}

pub fn canonical_restored_trust_snapshot_bytes(snap: &DrRestoredTrustSnapshotV1) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(DR_RESTORED_TRUST_SNAPSHOT_DOMAIN_V1);
    push_len_prefixed(&mut out, snap.schema_version.as_bytes());
    push_len_prefixed(&mut out, snap.source_bundle_id.as_bytes());
    push_len_prefixed(&mut out, snap.source_bundle_signature_hex.as_bytes());
    push_len_prefixed(&mut out, snap.authority_key_id.as_bytes());
    out.extend_from_slice(&snap.bundle_epoch.to_be_bytes());
    out.extend_from_slice(&snap.updated_at_unix.to_be_bytes());
    push_len_prefixed(&mut out, snap.active_key_id.as_bytes());
    push_len_prefixed(&mut out, snap.active_device_id.as_bytes());
    push_len_prefixed(&mut out, snap.active_public_key_hex.as_bytes());
    out.extend_from_slice(&snap.active_not_before_unix.to_be_bytes());
    out.extend_from_slice(&snap.active_not_after_unix.to_be_bytes());
    push_len_prefixed(&mut out, snap.revoked_key_id.as_bytes());
    push_len_prefixed(&mut out, snap.revoked_device_id.as_bytes());
    push_len_prefixed(&mut out, snap.revoked_public_key_hex.as_bytes());
    out.extend_from_slice(&snap.revoked_at_unix.to_be_bytes());
    push_len_prefixed(&mut out, snap.revocation_reason.as_bytes());
    push_len_prefixed(&mut out, snap.signer_key_id.as_bytes());
    push_len_prefixed(&mut out, snap.signer_public_key_hex.as_bytes());
    out
}

pub fn verify_dr_restored_trust_snapshot(
    snap: &DrRestoredTrustSnapshotV1,
    expected_signer_vk: Option<&VerifyingKey>,
) -> Result<(), String> {
    if snap.schema_version != DR_RESTORED_TRUST_SNAPSHOT_SCHEMA_V1 {
        return Err(format!(
            "unsupported restored trust snapshot schema_version `{}`",
            snap.schema_version
        ));
    }
    if snap.bundle_epoch < 2 {
        return Err("restored trust snapshot bundle_epoch must be >= 2".to_owned());
    }
    if snap.updated_at_unix == 0 {
        return Err("restored trust snapshot updated_at_unix must be > 0".to_owned());
    }
    for (field, val) in [
        ("source_bundle_id", &snap.source_bundle_id),
        ("authority_key_id", &snap.authority_key_id),
        ("active_key_id", &snap.active_key_id),
        ("active_device_id", &snap.active_device_id),
        ("revoked_key_id", &snap.revoked_key_id),
        ("revoked_device_id", &snap.revoked_device_id),
        ("revocation_reason", &snap.revocation_reason),
        ("signer_key_id", &snap.signer_key_id),
    ] {
        validate_dr_id(field, val)?;
    }
    if !is_lower_hex_exact(&snap.source_bundle_signature_hex, 128) {
        return Err("source_bundle_signature_hex must be 128 lowercase hex chars".to_owned());
    }
    if !is_lower_hex_exact(&snap.active_public_key_hex, 64)
        || !is_lower_hex_exact(&snap.revoked_public_key_hex, 64)
        || !is_lower_hex_exact(&snap.signer_public_key_hex, 64)
    {
        return Err(
            "restored trust snapshot public key fields must be 64 lowercase hex chars".to_owned(),
        );
    }
    if snap.active_key_id == snap.revoked_key_id
        || snap.active_device_id == snap.revoked_device_id
        || snap.active_public_key_hex == snap.revoked_public_key_hex
    {
        return Err("restored trust snapshot active key/device collides with revoked".to_owned());
    }
    if snap.signer_key_id != snap.active_key_id
        || snap.signer_public_key_hex != snap.active_public_key_hex
    {
        return Err("restored trust snapshot signer must match active replacement key".to_owned());
    }
    if snap.active_not_after_unix <= snap.active_not_before_unix {
        return Err("restored trust snapshot active key validity window invalid".to_owned());
    }
    if !is_lower_hex_exact(&snap.signature_hex, 128) {
        return Err("restored trust snapshot signature_hex must be 128 lowercase hex".to_owned());
    }
    let pk_bytes = decode_hex_fixed::<32>(&snap.signer_public_key_hex)?;
    let signer_vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| "invalid signer_public_key_hex in restored trust snapshot".to_owned())?;
    if let Some(exp_vk) = expected_signer_vk
        && exp_vk.as_bytes() != signer_vk.as_bytes()
    {
        return Err("restored trust snapshot signer public key mismatch".to_owned());
    }
    let sig_bytes = decode_hex_fixed::<64>(&snap.signature_hex)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let canonical = canonical_restored_trust_snapshot_bytes(snap);
    signer_vk
        .verify_strict(&canonical, &sig)
        .map_err(|_| "restored trust snapshot Ed25519 signature verification failed".to_owned())
}

impl DrRestoredTrustSnapshotV1 {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "source_bundle_id": self.source_bundle_id,
            "source_bundle_signature_hex": self.source_bundle_signature_hex,
            "authority_key_id": self.authority_key_id,
            "bundle_epoch": self.bundle_epoch,
            "updated_at_unix": self.updated_at_unix,
            "active_keys": [
                {
                    "key_id": self.active_key_id,
                    "device_id": self.active_device_id,
                    "public_key_hex": self.active_public_key_hex,
                    "not_before_unix": self.active_not_before_unix,
                    "not_after_unix": self.active_not_after_unix
                }
            ],
            "revocations": [
                {
                    "key_id": self.revoked_key_id,
                    "device_id": self.revoked_device_id,
                    "public_key_hex": self.revoked_public_key_hex,
                    "revoked_at_unix": self.revoked_at_unix,
                    "reason": self.revocation_reason
                }
            ],
            "signer_key_id": self.signer_key_id,
            "signer_public_key_hex": self.signer_public_key_hex,
            "signature_hex": self.signature_hex,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "restored trust snapshot root must be a JSON object".to_owned())?;
        const ALLOWED: &[&str] = &[
            "schema_version",
            "source_bundle_id",
            "source_bundle_signature_hex",
            "authority_key_id",
            "bundle_epoch",
            "updated_at_unix",
            "active_keys",
            "revocations",
            "signer_key_id",
            "signer_public_key_hex",
            "signature_hex",
        ];
        for k in obj.keys() {
            if !ALLOWED.contains(&k.as_str()) {
                return Err(format!(
                    "unexpected restored trust snapshot JSON field `{k}`"
                ));
            }
        }
        let get_str = |m: &Map<String, Value>, k: &str| -> Result<String, String> {
            m.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("missing or non-string field `{k}`"))
        };
        let get_u64 = |m: &Map<String, Value>, k: &str| -> Result<u64, String> {
            m.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("missing or non-u64 field `{k}`"))
        };

        let active_arr = obj
            .get("active_keys")
            .and_then(Value::as_array)
            .ok_or_else(|| "missing `active_keys` array".to_owned())?;
        if active_arr.len() != 1 {
            return Err("expected exactly 1 active replacement key in DR snapshot".to_owned());
        }
        let act_obj = active_arr[0]
            .as_object()
            .ok_or_else(|| "active_keys[0] must be an object".to_owned())?;
        for k in act_obj.keys() {
            if !matches!(
                k.as_str(),
                "key_id" | "device_id" | "public_key_hex" | "not_before_unix" | "not_after_unix"
            ) {
                return Err(format!("unexpected active_keys[0] field `{k}`"));
            }
        }

        let rev_arr = obj
            .get("revocations")
            .and_then(Value::as_array)
            .ok_or_else(|| "missing `revocations` array".to_owned())?;
        if rev_arr.len() != 1 {
            return Err("expected exactly 1 revocation in DR snapshot".to_owned());
        }
        let rev_obj = rev_arr[0]
            .as_object()
            .ok_or_else(|| "revocations[0] must be an object".to_owned())?;
        for k in rev_obj.keys() {
            if !matches!(
                k.as_str(),
                "key_id" | "device_id" | "public_key_hex" | "revoked_at_unix" | "reason"
            ) {
                return Err(format!("unexpected revocations[0] field `{k}`"));
            }
        }

        Ok(Self {
            schema_version: get_str(obj, "schema_version")?,
            source_bundle_id: get_str(obj, "source_bundle_id")?,
            source_bundle_signature_hex: get_str(obj, "source_bundle_signature_hex")?,
            authority_key_id: get_str(obj, "authority_key_id")?,
            bundle_epoch: get_u64(obj, "bundle_epoch")?,
            updated_at_unix: get_u64(obj, "updated_at_unix")?,
            active_key_id: get_str(act_obj, "key_id")?,
            active_device_id: get_str(act_obj, "device_id")?,
            active_public_key_hex: get_str(act_obj, "public_key_hex")?,
            active_not_before_unix: get_u64(act_obj, "not_before_unix")?,
            active_not_after_unix: get_u64(act_obj, "not_after_unix")?,
            revoked_key_id: get_str(rev_obj, "key_id")?,
            revoked_device_id: get_str(rev_obj, "device_id")?,
            revoked_public_key_hex: get_str(rev_obj, "public_key_hex")?,
            revoked_at_unix: get_u64(rev_obj, "revoked_at_unix")?,
            revocation_reason: get_str(rev_obj, "reason")?,
            signer_key_id: get_str(obj, "signer_key_id")?,
            signer_public_key_hex: get_str(obj, "signer_public_key_hex")?,
            signature_hex: get_str(obj, "signature_hex")?,
        })
    }
}

impl DrDrillReportV1 {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "bundle_id": self.bundle_id,
            "source_host_id": self.source_host_id,
            "target_host_id": self.target_host_id,
            "verified_at_unix": self.verified_at_unix,
            "restored_trust_epoch": self.restored_trust_epoch,
            "revoked_device_id": self.revoked_device_id,
            "revoked_key_id": self.revoked_key_id,
            "replacement_key_id": self.replacement_key_id,
            "policy_sha256": self.policy_sha256,
            "audit_chain_tip_sha256": self.audit_chain_tip_sha256,
            "audit_chain_seq": self.audit_chain_seq,
            "audit_entries_lost": self.audit_entries_lost,
            "audit_verification_mode": self.audit_verification_mode,
            "restored_ok": self.restored_ok,
            "lost_key_rejected": self.lost_key_rejected,
            "new_key_accepted": self.new_key_accepted,
            "audit_chain_intact": self.audit_chain_intact,
            "secret_leaked_bytes": self.secret_leaked_bytes,
            "rpo_secs": self.rpo_secs,
            "rto_ms": self.rto_ms,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "DR drill report root must be a JSON object".to_owned())?;
        const ALLOWED: &[&str] = &[
            "schema_version",
            "bundle_id",
            "source_host_id",
            "target_host_id",
            "verified_at_unix",
            "restored_trust_epoch",
            "revoked_device_id",
            "revoked_key_id",
            "replacement_key_id",
            "policy_sha256",
            "audit_chain_tip_sha256",
            "audit_chain_seq",
            "audit_entries_lost",
            "audit_verification_mode",
            "restored_ok",
            "lost_key_rejected",
            "new_key_accepted",
            "audit_chain_intact",
            "secret_leaked_bytes",
            "rpo_secs",
            "rto_ms",
        ];
        for k in obj.keys() {
            if !ALLOWED.contains(&k.as_str()) {
                return Err(format!("unexpected DR drill report field `{k}`"));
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
        let get_bool = |k: &str| -> Result<bool, String> {
            obj.get(k)
                .and_then(Value::as_bool)
                .ok_or_else(|| format!("missing or non-bool field `{k}`"))
        };
        let schema_version = get_str("schema_version")?;
        if schema_version != DR_DRILL_REPORT_SCHEMA_V1 {
            return Err(format!(
                "unsupported DR drill report schema_version `{schema_version}`"
            ));
        }
        let bundle_id = get_str("bundle_id")?;
        let source_host_id = get_str("source_host_id")?;
        let target_host_id = get_str("target_host_id")?;
        let revoked_device_id = get_str("revoked_device_id")?;
        let revoked_key_id = get_str("revoked_key_id")?;
        let replacement_key_id = get_str("replacement_key_id")?;
        validate_target_host_id(&target_host_id)?;
        for (name, val) in [
            ("bundle_id", &bundle_id),
            ("source_host_id", &source_host_id),
            ("revoked_device_id", &revoked_device_id),
            ("revoked_key_id", &revoked_key_id),
            ("replacement_key_id", &replacement_key_id),
        ] {
            validate_dr_id(name, val)?;
        }
        let audit_verification_mode = match obj.get("audit_verification_mode") {
            Some(val) => {
                let s = val
                    .as_str()
                    .ok_or_else(|| "field `audit_verification_mode` must be a string".to_owned())?;
                if !matches!(
                    s,
                    AUDIT_VERIFICATION_MODE_LEDGER_VERIFIED | AUDIT_VERIFICATION_MODE_ANCHOR_ONLY
                ) {
                    return Err(format!(
                        "invalid audit_verification_mode `{s}` (expected `ledger_verified` or `anchor_only`)"
                    ));
                }
                s.to_owned()
            }
            None => AUDIT_VERIFICATION_MODE_ANCHOR_ONLY.to_owned(),
        };
        let policy_sha256 = get_str("policy_sha256")?;
        let audit_chain_tip_sha256 = get_str("audit_chain_tip_sha256")?;
        if !is_lower_hex_exact(&policy_sha256, 64)
            || !is_lower_hex_exact(&audit_chain_tip_sha256, 64)
        {
            return Err("DR drill report sha256 fields must be 64 lowercase hex chars".to_owned());
        }
        let secret_leaked_bytes = usize::try_from(get_u64("secret_leaked_bytes")?)
            .map_err(|_| "secret_leaked_bytes overflow".to_owned())?;
        if secret_leaked_bytes != 0 {
            return Err("DR drill report indicates non-zero secret_leaked_bytes".to_owned());
        }

        Ok(Self {
            schema_version,
            bundle_id,
            source_host_id,
            target_host_id,
            verified_at_unix: get_u64("verified_at_unix")?,
            restored_trust_epoch: get_u64("restored_trust_epoch")?,
            revoked_device_id,
            revoked_key_id,
            replacement_key_id,
            policy_sha256,
            audit_chain_tip_sha256,
            audit_chain_seq: get_u64("audit_chain_seq")?,
            audit_entries_lost: get_u64("audit_entries_lost")?,
            audit_verification_mode,
            restored_ok: get_bool("restored_ok")?,
            lost_key_rejected: get_bool("lost_key_rejected")?,
            new_key_accepted: get_bool("new_key_accepted")?,
            audit_chain_intact: get_bool("audit_chain_intact")?,
            secret_leaked_bytes,
            rpo_secs: get_u64("rpo_secs")?,
            rto_ms: get_u64("rto_ms")?,
        })
    }
}

fn next_dr_suffix() -> String {
    let seq = TMP_DR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}.{}.{nanos:x}", std::process::id(), seq)
}

fn is_macos_system_dir_alias(prefix: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        if prefix == Path::new("/tmp") {
            return fs::read_link(prefix).is_ok_and(|t| t == Path::new("private/tmp"));
        }
        if prefix == Path::new("/var") {
            return fs::read_link(prefix).is_ok_and(|t| t == Path::new("private/var"));
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = prefix;
    false
}

fn validate_existing_dr_ancestor_chain(dir: &Path) -> Result<(), String> {
    let mut existing_ancestor = dir.to_path_buf();
    loop {
        match fs::symlink_metadata(&existing_ancestor) {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = existing_ancestor.parent() {
                    if parent.as_os_str().is_empty() {
                        existing_ancestor = PathBuf::from(".");
                        break;
                    }
                    existing_ancestor = parent.to_path_buf();
                } else {
                    return Err(format!(
                        "unable to locate existing ancestor for DR path {}",
                        dir.display()
                    ));
                }
            }
            Err(e) => {
                return Err(format!(
                    "stat DR ancestor {} of {}: {e}",
                    existing_ancestor.display(),
                    dir.display()
                ));
            }
        }
    }
    let mut prefix = PathBuf::new();
    for comp in existing_ancestor.components() {
        prefix.push(comp.as_os_str());
        let pmeta = fs::symlink_metadata(&prefix)
            .map_err(|e| format!("stat DR path component {}: {e}", prefix.display()))?;
        if pmeta.file_type().is_symlink() && !is_macos_system_dir_alias(&prefix) {
            return Err(format!(
                "refusing symlink component {} in DR path {}",
                prefix.display(),
                dir.display()
            ));
        }
        if !pmeta.is_dir() && !is_macos_system_dir_alias(&prefix) {
            return Err(format!(
                "refusing non-directory component {} in DR path {}",
                prefix.display(),
                dir.display()
            ));
        }
    }
    let ancestor_canon = fs::canonicalize(&existing_ancestor).map_err(|e| {
        format!(
            "canonicalize DR ancestor {}: {e}",
            existing_ancestor.display()
        )
    })?;
    if is_protected_host_deploy_path(&ancestor_canon) {
        return Err(format!(
            "refusing canonicalized protected host ancestor directory {}",
            ancestor_canon.display()
        ));
    }
    Ok(())
}

fn ensure_safe_dr_dir(dir: &Path) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Err("DR state directory path must not be empty".to_owned());
    }
    if dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "refusing DR directory containing `..`: {}",
            dir.display()
        ));
    }
    if is_protected_host_deploy_path(dir) {
        return Err(format!(
            "refusing protected host directory for DR drill: {}",
            dir.display()
        ));
    }
    validate_existing_dr_ancestor_chain(dir)?;
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| format!("create DR state dir {}: {e}", dir.display()))?;
    }
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("stat DR state dir {}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "refusing symlink or non-directory DR path {}",
            dir.display()
        ));
    }
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 {}: {e}", dir.display()))?;
    let canon = fs::canonicalize(dir)
        .map_err(|e| format!("canonicalize DR state dir {}: {e}", dir.display()))?;
    if is_protected_host_deploy_path(&canon) {
        return Err(format!(
            "refusing canonicalized protected host directory {}",
            canon.display()
        ));
    }
    Ok(())
}

pub fn write_dr_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if path.components().any(|c| matches!(c, Component::ParentDir))
        || is_protected_host_deploy_path(path)
    {
        return Err(format!(
            "refusing protected or traversal output path {}",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    validate_existing_dr_ancestor_chain(parent)?;
    if !parent.exists() {
        ensure_safe_dr_dir(parent)?;
    }
    let pmeta = fs::symlink_metadata(parent)
        .map_err(|e| format!("stat parent {}: {e}", parent.display()))?;
    if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
        return Err(format!(
            "refusing symlink or non-directory parent {}",
            parent.display()
        ));
    }
    if is_protected_host_deploy_path(parent) {
        return Err(format!(
            "refusing protected host output parent {}",
            parent.display()
        ));
    }
    if let Ok(existing) = fs::symlink_metadata(path)
        && (existing.file_type().is_symlink() || !existing.is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular file {}",
            path.display()
        ));
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid output filename {}", path.display()))?;
    let tmp = parent.join(format!(".{fname}.{}.tmp", next_dr_suffix()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("create temp {}: {e}", tmp.display()))?;
    let res = (|| -> Result<(), String> {
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 {}: {e}", tmp.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename -> {}: {err}", path.display()));
    }
    Ok(())
}

fn read_regular_utf8_strict(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing symlink or non-regular file {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !fmeta.is_file() || fmeta.len() > max_bytes {
        return Err(format!(
            "file {} invalid or exceeds size limit",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "file {} exceeds {max_bytes} B limit",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
}

/// Build, sign, verify zero-secret/zero-path hygiene, and atomically write (`0600`) a
/// `DrRecoveryBundleV1`.
pub fn create_dr_bundle(
    req: DrBundleCreateRequest,
    authority_signing_key: &SigningKey,
    out_path: &Path,
) -> Result<DrRecoveryBundleV1, String> {
    let mut bundle = DrRecoveryBundleV1 {
        schema_version: DR_BUNDLE_SCHEMA_V1.to_owned(),
        bundle_id: req.bundle_id,
        created_at_unix: req.created_at_unix,
        source_host_id: req.source_host_id,
        policy_sha256: req.policy_sha256.to_ascii_lowercase(),
        audit_chain_tip_sha256: req.audit_chain_tip_sha256.to_ascii_lowercase(),
        audit_chain_seq: req.audit_chain_seq,
        trust_bundle_epoch: req.trust_bundle_epoch,
        lost_device_id: req.lost_device_id,
        lost_key_id: req.lost_key_id,
        lost_public_key_hex: req.lost_public_key_hex.to_ascii_lowercase(),
        authority_key_id: req.authority_key_id,
        signature_hex: String::new(),
    };
    validate_dr_bundle_fields(&bundle)?;
    let canonical = canonical_dr_bundle_bytes(&bundle);
    let sig = authority_signing_key.sign(&canonical);
    bundle.signature_hex = encode_hex_lower(&sig.to_bytes());

    let auth_vk = authority_signing_key.verifying_key();
    verify_dr_bundle(&bundle, &auth_vk)?;

    let serialized = serde_json::to_string_pretty(&bundle.to_json_value())
        .map_err(|e| format!("serialize DR bundle: {e}"))?;
    if contains_secret_like_token(&serialized) || contains_local_path_leak(&serialized) {
        return Err("refusing DR bundle containing secret-like or local path token".to_owned());
    }
    write_dr_atomic_0600(out_path, format!("{serialized}\n").as_bytes())?;
    Ok(bundle)
}

#[derive(Clone, Debug)]
struct RestoredDeviceTrustState {
    bundle_epoch: u64,
    policy_sha256: String,
    audit_chain_tip_sha256: String,
    active_keys: BTreeMap<String, (String, VerifyingKey, u64, u64)>,
    revoked_key_ids: Vec<String>,
    revoked_device_ids: Vec<String>,
    revoked_pubkeys: Vec<[u8; 32]>,
}

fn canonical_device_envelope_bytes(
    epoch: u64,
    policy_sha256: &str,
    audit_tip_sha256: &str,
    key_id: &str,
    device_id: &str,
    timestamp_unix: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(DR_ENVELOPE_DOMAIN_V1);
    out.extend_from_slice(&epoch.to_be_bytes());
    push_len_prefixed(&mut out, policy_sha256.as_bytes());
    push_len_prefixed(&mut out, audit_tip_sha256.as_bytes());
    push_len_prefixed(&mut out, key_id.as_bytes());
    push_len_prefixed(&mut out, device_id.as_bytes());
    out.extend_from_slice(&timestamp_unix.to_be_bytes());
    out
}

fn verify_envelope_against_restored_trust(
    trust: &RestoredDeviceTrustState,
    key_id: &str,
    device_id: &str,
    timestamp_unix: u64,
    signer_pubkey: &VerifyingKey,
    sig: &Signature,
) -> Result<(), String> {
    if trust.revoked_key_ids.iter().any(|k| k == key_id) {
        return Err(format!("revoked key_id `{key_id}` rejected"));
    }
    if trust.revoked_device_ids.iter().any(|d| d == device_id) {
        return Err(format!("revoked device_id `{device_id}` rejected"));
    }
    if trust
        .revoked_pubkeys
        .iter()
        .any(|pk| pk == signer_pubkey.as_bytes())
    {
        return Err("revoked Ed25519 public key rejected".to_owned());
    }
    let Some((registered_device, registered_vk, not_before, not_after)) =
        trust.active_keys.get(key_id)
    else {
        return Err(format!("unknown key_id `{key_id}`"));
    };
    if registered_device != device_id {
        return Err("device_id mismatch for registered key_id".to_owned());
    }
    if registered_vk.as_bytes() != signer_pubkey.as_bytes() {
        return Err("public key mismatch for registered key_id".to_owned());
    }
    if timestamp_unix < *not_before || timestamp_unix >= *not_after {
        return Err("device key outside validity window".to_owned());
    }
    let msg = canonical_device_envelope_bytes(
        trust.bundle_epoch,
        &trust.policy_sha256,
        &trust.audit_chain_tip_sha256,
        key_id,
        device_id,
        timestamp_unix,
    );
    registered_vk
        .verify_strict(&msg, sig)
        .map_err(|_| "device envelope Ed25519 signature invalid".to_owned())
}

fn sort_json_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, val) in sorted {
                out.insert(k.clone(), sort_json_value(val));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

fn canonical_json_str(v: &Value) -> String {
    serde_json::to_string(&sort_json_value(v)).expect("serialize canonical JSON")
}

/// Read and cryptographically verify a hash-chained JSONL audit ledger on disk, supporting both
/// `veil-breakglass-audit.v1` and `veil-arena-ledger-v1` WORM JSONL formats.
/// Returns the ordered list of verified entry hashes (`1..=N`).
fn verify_dr_audit_ledger_entries(
    ledger_path: &Path,
    authority_public_key: &VerifyingKey,
) -> Result<Vec<String>, String> {
    if ledger_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "refusing audit ledger path containing `..`: {}",
            ledger_path.display()
        ));
    }
    let raw = read_regular_utf8_strict(ledger_path, MAX_STATE_FILE_BYTES)?;
    if contains_secret_like_token(&raw) {
        return Err("refusing audit ledger containing secret-like token".to_owned());
    }
    if raw.is_empty() {
        return Ok(Vec::new());
    }

    let mut parsed_lines: Vec<Value> = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            return Err(format!(
                "corrupt audit ledger: empty line at line {}",
                idx + 1
            ));
        }
        let val: Value = serde_json::from_str(line)
            .map_err(|e| format!("corrupt audit ledger JSON at line {}: {e}", idx + 1))?;
        parsed_lines.push(val);
    }
    if parsed_lines.is_empty() {
        return Ok(Vec::new());
    }

    let is_breakglass_schema = parsed_lines[0]
        .get("schema_version")
        .and_then(Value::as_str)
        == Some(BREAKGLASS_AUDIT_SCHEMA_V1);

    let mut entry_hashes = Vec::with_capacity(parsed_lines.len());
    if is_breakglass_schema {
        let mut expected_prev = GENESIS_PREV_HASH.to_owned();
        for (idx, val) in parsed_lines.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            let entry = BreakGlassAuditEntryV1::from_json_value(val)
                .map_err(|e| format!("invalid audit entry at seq={expected_seq}: {e}"))?;
            if entry.schema_version != BREAKGLASS_AUDIT_SCHEMA_V1 {
                return Err(format!(
                    "audit entry seq={expected_seq}: unexpected schema_version `{}`",
                    entry.schema_version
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
                    "audit hash chain break at seq={expected_seq}: expected prev_hash={expected_prev}, got {}",
                    entry.prev_hash
                ));
            }
            let computed = compute_breakglass_audit_hash(&entry);
            if entry.entry_hash != computed {
                return Err(format!(
                    "audit entry tamper at seq={expected_seq}: expected {computed}, got {}",
                    entry.entry_hash
                ));
            }
            if !is_lower_hex_exact(&entry.signature_hex, 128) {
                return Err(format!(
                    "audit entry seq={expected_seq}: invalid signature_hex"
                ));
            }
            let sig_bytes = decode_hex_fixed::<64>(&entry.signature_hex)?;
            let sig = Signature::from_bytes(&sig_bytes);
            let canonical = canonical_breakglass_audit_bytes(&entry);
            authority_public_key
                .verify_strict(&canonical, &sig)
                .map_err(|_| {
                    format!("audit entry seq={expected_seq}: Ed25519 signature invalid")
                })?;
            expected_prev.clone_from(&entry.entry_hash);
            entry_hashes.push(entry.entry_hash);
        }
        return Ok(entry_hashes);
    }

    // WORM ledger format (`veil-arena-ledger-v1`)
    let mut expected_prev: Option<String> = None;
    for (idx, val) in parsed_lines.iter().enumerate() {
        let obj = val
            .as_object()
            .ok_or_else(|| format!("audit ledger line {} must be a JSON object", idx + 1))?;
        let alg = obj
            .get("algorithm")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("audit ledger line {} missing `algorithm`", idx + 1))?;
        if alg != "ed25519" {
            return Err(format!(
                "audit ledger line {} unsupported algorithm `{alg}`",
                idx + 1
            ));
        }
        let pk_hex = obj
            .get("public_key_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("audit ledger line {} missing `public_key_hex`", idx + 1))?;
        let sig_hex = obj
            .get("signature_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("audit ledger line {} missing `signature_hex`", idx + 1))?;
        let entry_sha = obj
            .get("entry_sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("audit ledger line {} missing `entry_sha256`", idx + 1))?;
        if !is_lower_hex_exact(pk_hex, 64)
            || !is_lower_hex_exact(sig_hex, 128)
            || !is_lower_hex_exact(entry_sha, 64)
        {
            return Err(format!("audit ledger line {} malformed hex field", idx + 1));
        }
        let payload = obj
            .get("payload")
            .ok_or_else(|| format!("audit ledger line {} missing `payload`", idx + 1))?;
        let pobj = payload
            .as_object()
            .ok_or_else(|| format!("audit ledger line {} `payload` must be object", idx + 1))?;
        if pobj.get("schema_version").and_then(Value::as_u64) != Some(1) {
            return Err(format!(
                "audit ledger line {} unsupported payload schema_version",
                idx + 1
            ));
        }
        let entry_index = pobj
            .get("entry_index")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("audit ledger line {} missing `entry_index`", idx + 1))?;
        if entry_index != idx as u64 {
            return Err(format!(
                "audit ledger line {} sequence gap: expected index {idx}, got {entry_index}",
                idx + 1
            ));
        }
        let prev_sha = match pobj.get("prev_entry_sha256") {
            Some(Value::Null) => None,
            Some(Value::String(s)) if is_lower_hex_exact(s, 64) => Some(s.clone()),
            _ => {
                return Err(format!(
                    "audit ledger line {} invalid `prev_entry_sha256`",
                    idx + 1
                ));
            }
        };
        if prev_sha != expected_prev {
            return Err(format!("audit ledger line {} chain_hash_mismatch", idx + 1));
        }
        let recomputed_entry_sha = encode_hex_lower(&Sha256::digest(
            canonical_json_str(&json!({
                "algorithm": alg,
                "public_key_hex": pk_hex,
                "signature_hex": sig_hex,
                "payload": payload,
            }))
            .as_bytes(),
        ));
        if entry_sha != recomputed_entry_sha {
            return Err(format!(
                "audit ledger line {} entry_sha256 tamper mismatch",
                idx + 1
            ));
        }
        let pk_bytes = decode_hex_fixed::<32>(pk_hex)?;
        let vk = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|_| format!("audit ledger line {} invalid Ed25519 public key", idx + 1))?;
        if vk.as_bytes() != authority_public_key.as_bytes() {
            return Err(
                "WORM audit ledger entry signed by untrusted/non-authority public key".to_owned(),
            );
        }
        let sig_bytes = decode_hex_fixed::<64>(sig_hex)?;
        let sig = Signature::from_bytes(&sig_bytes);
        let payload_canon = canonical_json_str(payload);
        let mut signing_msg = Vec::with_capacity(21 + payload_canon.len());
        signing_msg.extend_from_slice(b"veil-arena-ledger-v1\n");
        signing_msg.extend_from_slice(payload_canon.as_bytes());
        vk.verify_strict(&signing_msg, &sig).map_err(|_| {
            format!(
                "audit ledger line {} Ed25519 signature verification failed",
                idx + 1
            )
        })?;
        expected_prev = Some(entry_sha.to_owned());
        entry_hashes.push(entry_sha.to_owned());
    }
    Ok(entry_hashes)
}

/// Execute a full cryptographic Disaster Recovery drill onto `target_state_dir` for `target_host_id`:
/// - Verifies `bundle_path` authority signature & zero-secret/zero-path hygiene fail-closed.
/// - Advances trust epoch (`restored_epoch = trust_bundle_epoch + 1`), revokes `lost_key_id`,
///   `lost_device_id`, and `lost_public_key_hex`, registers `new_device_key_id`, and emits a
///   signed `veil-dr-restored-trust-snapshot.v1` (`dr-restored-trust-snapshot.json`).
/// - When `audit_ledger_path` is `Some(path)`, reads and verifies the hash-chained audit ledger
///   entries & tip hash (`audit_verification_mode = "ledger_verified"`), computing real
///   `audit_entries_lost`; when `None`, clearly reports `audit_verification_mode = "anchor_only"`.
/// - Verifies envelopes signed by `lost_device_signing_key_for_rejection_probe` are 100% rejected
///   (both under `lost_key_id` and under key-ID spoofing as `new_device_key_id`), while envelopes
///   signed by `new_device_signing_key` are 100% accepted.
/// - Audits all restored state files to guarantee `secret_leaked_bytes == 0`, and measures RPO & RTO.
#[allow(clippy::too_many_arguments)]
pub fn execute_dr_drill(
    bundle_path: &Path,
    authority_public_key: &VerifyingKey,
    target_host_id: &str,
    target_state_dir: &Path,
    new_device_key_id: &str,
    new_device_signing_key: &SigningKey,
    lost_device_signing_key_for_rejection_probe: &SigningKey,
    now_unix: u64,
    audit_ledger_path: Option<&Path>,
) -> Result<DrDrillReportV1, String> {
    let drill_start = Instant::now();
    validate_target_host_id(target_host_id)?;
    validate_dr_id("new_device_key_id", new_device_key_id)?;
    if now_unix == 0 {
        return Err("now_unix must be > 0".to_owned());
    }

    let raw_bundle = read_regular_utf8_strict(bundle_path, MAX_STATE_FILE_BYTES)?;
    if contains_secret_like_token(&raw_bundle) || contains_local_path_leak(&raw_bundle) {
        return Err("refusing DR bundle containing secret-like or local path leak".to_owned());
    }
    let val: Value =
        serde_json::from_str(&raw_bundle).map_err(|e| format!("parse DR bundle JSON: {e}"))?;
    let bundle = DrRecoveryBundleV1::from_json_value(&val)?;
    let lost_vk = verify_dr_bundle(&bundle, authority_public_key)?;

    if now_unix < bundle.created_at_unix {
        return Err(format!(
            "DR bundle created_at_unix {} is in the future (now={now_unix})",
            bundle.created_at_unix
        ));
    }
    if new_device_key_id == bundle.lost_key_id {
        return Err(
            "replacement new_device_key_id must differ from revoked lost_key_id".to_owned(),
        );
    }

    let new_device_id = format!("{target_host_id}-device");
    validate_dr_id("new_device_id", &new_device_id)?;
    if new_device_id == bundle.lost_device_id {
        return Err("target replacement device_id collides with lost_device_id".to_owned());
    }

    let probe_lost_vk = lost_device_signing_key_for_rejection_probe.verifying_key();
    if probe_lost_vk.as_bytes() != lost_vk.as_bytes() {
        return Err(
            "lost_device_signing_key_for_rejection_probe does not match bundle.lost_public_key_hex"
                .to_owned(),
        );
    }
    let new_vk = new_device_signing_key.verifying_key();
    if new_vk.as_bytes() == lost_vk.as_bytes() {
        return Err(
            "replacement device signing key must differ from revoked lost device key".to_owned(),
        );
    }

    let (audit_verification_mode, audit_entries_lost, ledger_tip_verified_ok) =
        if let Some(ledger_path) = audit_ledger_path {
            let entry_hashes = verify_dr_audit_ledger_entries(ledger_path, authority_public_key)?;
            let actual_seq = entry_hashes.len() as u64;
            let (lost, tip_ok) = if bundle.audit_chain_seq == 0 {
                (0u64, bundle.audit_chain_tip_sha256 == GENESIS_PREV_HASH)
            } else if actual_seq < bundle.audit_chain_seq {
                (bundle.audit_chain_seq - actual_seq, false)
            } else {
                let hash_at_anchor = &entry_hashes[(bundle.audit_chain_seq - 1) as usize];
                (0u64, hash_at_anchor == &bundle.audit_chain_tip_sha256)
            };
            (
                AUDIT_VERIFICATION_MODE_LEDGER_VERIFIED.to_owned(),
                lost,
                tip_ok,
            )
        } else {
            (AUDIT_VERIFICATION_MODE_ANCHOR_ONLY.to_owned(), 0u64, true)
        };

    ensure_safe_dr_dir(target_state_dir)?;
    let restored_epoch = bundle
        .trust_bundle_epoch
        .checked_add(1)
        .ok_or_else(|| "trust_bundle_epoch overflow".to_owned())?;
    let not_after_unix = now_unix
        .checked_add(DEFAULT_REPLACEMENT_KEY_TTL_SECS)
        .ok_or_else(|| "not_after_unix overflow".to_owned())?;
    let new_pk_hex = encode_hex_lower(new_vk.as_bytes());

    // Write L6 Spotlight exclusion marker, signed `veil-dr-restored-trust-snapshot.v1`, and policy/audit anchors.
    write_dr_atomic_0600(&target_state_dir.join(".metadata_never_index"), b"")?;

    let mut trust_snapshot = DrRestoredTrustSnapshotV1 {
        schema_version: DR_RESTORED_TRUST_SNAPSHOT_SCHEMA_V1.to_owned(),
        source_bundle_id: bundle.bundle_id.clone(),
        source_bundle_signature_hex: bundle.signature_hex.clone(),
        authority_key_id: bundle.authority_key_id.clone(),
        bundle_epoch: restored_epoch,
        updated_at_unix: now_unix,
        active_key_id: new_device_key_id.to_owned(),
        active_device_id: new_device_id.clone(),
        active_public_key_hex: new_pk_hex.clone(),
        active_not_before_unix: now_unix,
        active_not_after_unix: not_after_unix,
        revoked_key_id: bundle.lost_key_id.clone(),
        revoked_device_id: bundle.lost_device_id.clone(),
        revoked_public_key_hex: bundle.lost_public_key_hex.clone(),
        revoked_at_unix: now_unix,
        revocation_reason: "dr_lost_device_revocation".to_owned(),
        signer_key_id: new_device_key_id.to_owned(),
        signer_public_key_hex: new_pk_hex,
        signature_hex: String::new(),
    };
    let snap_canonical = canonical_restored_trust_snapshot_bytes(&trust_snapshot);
    let snap_sig = new_device_signing_key.sign(&snap_canonical);
    trust_snapshot.signature_hex = encode_hex_lower(&snap_sig.to_bytes());
    verify_dr_restored_trust_snapshot(&trust_snapshot, Some(&new_vk))?;

    let trust_snapshot_json = serde_json::to_string_pretty(&trust_snapshot.to_json_value())
        .map_err(|e| format!("serialize dr-restored-trust-snapshot.json: {e}"))?;
    write_dr_atomic_0600(
        &target_state_dir.join("dr-restored-trust-snapshot.json"),
        format!("{trust_snapshot_json}\n").as_bytes(),
    )?;

    let anchors_json = serde_json::to_string_pretty(&json!({
        "schema_version": "veil-dr-restored-anchors.v1",
        "bundle_id": bundle.bundle_id,
        "source_host_id": bundle.source_host_id,
        "target_host_id": target_host_id,
        "restored_at_unix": now_unix,
        "policy_sha256": bundle.policy_sha256,
        "audit_chain_tip_sha256": bundle.audit_chain_tip_sha256,
        "audit_chain_seq": bundle.audit_chain_seq,
        "audit_entries_lost": audit_entries_lost,
        "audit_verification_mode": audit_verification_mode,
    }))
    .map_err(|e| format!("serialize dr-restored-anchors.json: {e}"))?;
    write_dr_atomic_0600(
        &target_state_dir.join("dr-restored-anchors.json"),
        format!("{anchors_json}\n").as_bytes(),
    )?;

    // Reload restored files from disk and cryptographically verify persisted signature & anchors.
    let disk_trust_val: Value = serde_json::from_str(&read_regular_utf8_strict(
        &target_state_dir.join("dr-restored-trust-snapshot.json"),
        MAX_STATE_FILE_BYTES,
    )?)
    .map_err(|e| format!("reload dr-restored-trust-snapshot.json: {e}"))?;
    let reloaded_trust = DrRestoredTrustSnapshotV1::from_json_value(&disk_trust_val)?;
    verify_dr_restored_trust_snapshot(&reloaded_trust, Some(&new_vk))?;

    let disk_anchors: Value = serde_json::from_str(&read_regular_utf8_strict(
        &target_state_dir.join("dr-restored-anchors.json"),
        MAX_STATE_FILE_BYTES,
    )?)
    .map_err(|e| format!("reload dr-restored-anchors.json: {e}"))?;

    let anchors_persisted_ok = disk_anchors.get("policy_sha256").and_then(Value::as_str)
        == Some(bundle.policy_sha256.as_str())
        && disk_anchors
            .get("audit_chain_tip_sha256")
            .and_then(Value::as_str)
            == Some(bundle.audit_chain_tip_sha256.as_str())
        && disk_anchors.get("audit_chain_seq").and_then(Value::as_u64)
            == Some(bundle.audit_chain_seq)
        && reloaded_trust.bundle_epoch == restored_epoch;
    let audit_chain_intact =
        anchors_persisted_ok && ledger_tip_verified_ok && audit_entries_lost == 0;

    let mut active_keys = BTreeMap::new();
    active_keys.insert(
        new_device_key_id.to_owned(),
        (new_device_id.clone(), new_vk, now_unix, not_after_unix),
    );
    let restored_trust = RestoredDeviceTrustState {
        bundle_epoch: restored_epoch,
        policy_sha256: bundle.policy_sha256.clone(),
        audit_chain_tip_sha256: bundle.audit_chain_tip_sha256.clone(),
        active_keys,
        revoked_key_ids: vec![bundle.lost_key_id.clone()],
        revoked_device_ids: vec![bundle.lost_device_id.clone()],
        revoked_pubkeys: vec![lost_vk.to_bytes()],
    };

    // Probe 1: Envelope signed by lost device key under its original `lost_key_id` -> MUST FAIL.
    let lost_msg = canonical_device_envelope_bytes(
        restored_epoch,
        &bundle.policy_sha256,
        &bundle.audit_chain_tip_sha256,
        &bundle.lost_key_id,
        &bundle.lost_device_id,
        now_unix,
    );
    let lost_sig = lost_device_signing_key_for_rejection_probe.sign(&lost_msg);
    let rejected_direct = verify_envelope_against_restored_trust(
        &restored_trust,
        &bundle.lost_key_id,
        &bundle.lost_device_id,
        now_unix,
        &probe_lost_vk,
        &lost_sig,
    )
    .is_err();

    // Probe 2: Envelope signed by lost device key spoofing `new_device_key_id` -> MUST FAIL.
    let spoof_msg = canonical_device_envelope_bytes(
        restored_epoch,
        &bundle.policy_sha256,
        &bundle.audit_chain_tip_sha256,
        new_device_key_id,
        &new_device_id,
        now_unix,
    );
    let spoof_sig = lost_device_signing_key_for_rejection_probe.sign(&spoof_msg);
    let rejected_spoof = verify_envelope_against_restored_trust(
        &restored_trust,
        new_device_key_id,
        &new_device_id,
        now_unix,
        &probe_lost_vk,
        &spoof_sig,
    )
    .is_err();

    let lost_key_rejected = rejected_direct && rejected_spoof;

    // Probe 3: Envelope signed by new replacement device key -> MUST SUCCEED.
    let new_sig = new_device_signing_key.sign(&spoof_msg);
    let new_key_accepted = verify_envelope_against_restored_trust(
        &restored_trust,
        new_device_key_id,
        &new_device_id,
        now_unix,
        &new_vk,
        &new_sig,
    )
    .is_ok();

    // Scan restored artifacts to guarantee 0 bytes of secret material or private key seeds on disk.
    let new_seed_hex = encode_hex_lower(&new_device_signing_key.to_bytes());
    let lost_seed_hex = encode_hex_lower(&lost_device_signing_key_for_rejection_probe.to_bytes());
    let mut secret_leaked_bytes = 0usize;
    for fname in [
        "dr-restored-trust-snapshot.json",
        "dr-restored-anchors.json",
    ] {
        let content =
            read_regular_utf8_strict(&target_state_dir.join(fname), MAX_STATE_FILE_BYTES)?;
        if contains_secret_like_token(&content)
            || contains_local_path_leak(&content)
            || content.contains(&new_seed_hex)
            || content.contains(&lost_seed_hex)
        {
            secret_leaked_bytes += content.len();
        }
    }

    let rpo_secs = now_unix.saturating_sub(bundle.created_at_unix);
    let rto_ms = u64::try_from(drill_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let restored_ok = audit_chain_intact
        && audit_entries_lost == 0
        && lost_key_rejected
        && new_key_accepted
        && secret_leaked_bytes == 0;

    let report = DrDrillReportV1 {
        schema_version: DR_DRILL_REPORT_SCHEMA_V1.to_owned(),
        bundle_id: bundle.bundle_id,
        source_host_id: bundle.source_host_id,
        target_host_id: target_host_id.to_owned(),
        verified_at_unix: now_unix,
        restored_trust_epoch: restored_epoch,
        revoked_device_id: bundle.lost_device_id,
        revoked_key_id: bundle.lost_key_id,
        replacement_key_id: new_device_key_id.to_owned(),
        policy_sha256: bundle.policy_sha256,
        audit_chain_tip_sha256: bundle.audit_chain_tip_sha256,
        audit_chain_seq: bundle.audit_chain_seq,
        audit_entries_lost,
        audit_verification_mode,
        restored_ok,
        lost_key_rejected,
        new_key_accepted,
        audit_chain_intact,
        secret_leaked_bytes,
        rpo_secs,
        rto_ms,
    };

    let report_json = serde_json::to_string_pretty(&report.to_json_value())
        .map_err(|e| format!("serialize dr-drill-report.json: {e}"))?;
    if contains_secret_like_token(&report_json) || contains_local_path_leak(&report_json) {
        return Err(
            "refusing DR drill report containing secret-like or local path leak".to_owned(),
        );
    }
    write_dr_atomic_0600(
        &target_state_dir.join("dr-drill-report.json"),
        format!("{report_json}\n").as_bytes(),
    )?;

    if !restored_ok {
        return Err(format!(
            "DR drill failed post-restoration security invariants (audit_chain_intact={audit_chain_intact}, audit_entries_lost={audit_entries_lost})"
        ));
    }
    Ok(report)
}

// ============================================================================
// Lv 73 — Offline Recovery Kit (Paper/Hex 2-of-2 XOR + Optional Passphrase KDF
//         + Authority Ed25519 Signature)
// ============================================================================

pub const DR_OFFLINE_RECOVERY_KIT_SCHEMA_V1: &str = "veil-dr-offline-recovery-kit.v1";
pub const DR_OFFLINE_RECOVERY_KIT_DOMAIN_V1: &[u8] = b"VEIL_DR_OFFLINE_RECOVERY_KIT_V1\0";
pub const DR_OFFLINE_KDF_DOMAIN_V1: &[u8] = b"VEIL_DR_OFFLINE_KDF_V1\0";
pub const DR_OFFLINE_KDF_ITERATIONS_V1: u32 = 100_000;
pub const MAX_DR_OFFLINE_KDF_ITERATIONS: u32 = 5_000_000;
pub const DR_OFFLINE_RECOVERY_CHALLENGE_DOMAIN_V1: &[u8] =
    b"VEIL_DR_OFFLINE_RECOVERY_CHALLENGE_V1\0";
pub const DR_OFFLINE_RECOVERY_TRUST_MARKER_SCHEMA_V1: &str =
    "veil-dr-offline-recovery-trust-marker.v1";
pub const DR_OFFLINE_RECOVERY_TRUST_MARKER_DOMAIN_V1: &[u8] =
    b"VEIL_DR_OFFLINE_RECOVERY_TRUST_MARKER_V1\0";
pub const DR_OFFLINE_RECOVERY_REPORT_SCHEMA_V1: &str = "veil-dr-offline-recovery-verify-report.v1";

const MAX_SHARE_FILE_BYTES: u64 = 1024;
const MAX_PASSPHRASE_BYTES: usize = 512;

fn zeroize_slice(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn zeroize_string(s: &mut String) {
    // SAFETY-free: replace backing bytes via Vec<u8> conversion.
    let mut bytes = std::mem::take(s).into_bytes();
    zeroize_slice(&mut bytes);
}

fn random_bytes_urandom<const N: usize>() -> Result<[u8; N], String> {
    let mut file = fs::File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    let mut buf = [0u8; N];
    file.read_exact(&mut buf)
        .map_err(|e| format!("read /dev/urandom: {e}"))?;
    Ok(buf)
}

/// 100,000-iteration domain-separated SHA-256 KDF:
/// `H_0 = SHA256("VEIL_DR_OFFLINE_KDF_V1\0" || salt(16B) || passphrase)`
/// `H_i = SHA256("VEIL_DR_OFFLINE_KDF_V1\0" || salt(16B) || H_{i-1} || i.to_be_bytes())` for `i = 1..iterations`.
pub fn stretch_offline_recovery_passphrase(
    salt: &[u8; 16],
    passphrase: &[u8],
    iterations: u32,
) -> Result<[u8; 32], String> {
    if passphrase.is_empty() || passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(format!(
            "passphrase length must be in 1..={MAX_PASSPHRASE_BYTES} bytes"
        ));
    }
    if !(DR_OFFLINE_KDF_ITERATIONS_V1..=MAX_DR_OFFLINE_KDF_ITERATIONS).contains(&iterations) {
        return Err(format!(
            "kdf_iterations must be in {DR_OFFLINE_KDF_ITERATIONS_V1}..={MAX_DR_OFFLINE_KDF_ITERATIONS} (got {iterations})"
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(DR_OFFLINE_KDF_DOMAIN_V1);
    hasher.update(salt);
    hasher.update(passphrase);
    let mut state: [u8; 32] = hasher.finalize().into();

    for iter in 1..iterations {
        let mut h = Sha256::new();
        h.update(DR_OFFLINE_KDF_DOMAIN_V1);
        h.update(salt);
        h.update(state);
        h.update(iter.to_be_bytes());
        state = h.finalize().into();
    }
    Ok(state)
}

fn derive_recovery_seed(
    share_a: &[u8; 32],
    share_b: &[u8; 32],
    passphrase_and_kdf: Option<(&[u8], &[u8; 16], u32)>,
) -> Result<[u8; 32], String> {
    let mut raw_secret = [0u8; 32];
    for i in 0..32 {
        raw_secret[i] = share_a[i] ^ share_b[i];
    }
    let mut seed = raw_secret;
    if let Some((passphrase, salt, iterations)) = passphrase_and_kdf {
        let mut kdf_mask = stretch_offline_recovery_passphrase(salt, passphrase, iterations)?;
        for i in 0..32 {
            seed[i] ^= kdf_mask[i];
        }
        zeroize_slice(&mut kdf_mask);
    }
    zeroize_slice(&mut raw_secret);
    Ok(seed)
}

fn read_share_file_0600_strict(path: &Path) -> Result<[u8; 32], String> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "refusing share path containing `..`: {}",
            path.display()
        ));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing symlink or non-regular share file {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("open share {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat share {}: {e}", path.display()))?;
    if !fmeta.is_file() || fmeta.len() > MAX_SHARE_FILE_BYTES {
        return Err(format!(
            "share file {} invalid or exceeds {MAX_SHARE_FILE_BYTES} B limit",
            path.display()
        ));
    }
    #[cfg(unix)]
    if (fmeta.permissions().mode() & 0o777) != 0o600 {
        return Err(format!(
            "share file {} must have 0600 permissions (got {:04o})",
            path.display(),
            fmeta.permissions().mode() & 0o777
        ));
    }
    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    file.take(MAX_SHARE_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read share {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_SHARE_FILE_BYTES {
        zeroize_slice(&mut buf);
        return Err(format!(
            "share file {} exceeds {MAX_SHARE_FILE_BYTES} B limit",
            path.display()
        ));
    }
    let decoded = std::str::from_utf8(&buf)
        .map_err(|e| format!("invalid UTF-8 in share file: {e}"))
        .and_then(|s| decode_hex_fixed::<32>(s.trim()));
    zeroize_slice(&mut buf);
    decoded
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrOfflineRecoveryManifestV1 {
    pub schema_version: String,
    pub kit_id: String,
    pub recovery_public_key_hex: String,
    pub share_a_sha256: String,
    pub share_b_sha256: String,
    pub passphrase_required: bool,
    pub kdf_salt_hex: String,
    pub kdf_iterations: u32,
    pub authority_key_id: String,
    pub created_at_unix: u64,
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrOfflineRecoveryVerifyReportV1 {
    pub schema_version: String,
    pub kit_id: String,
    pub authority_key_id: String,
    pub recovery_public_key_hex: String,
    pub passphrase_required: bool,
    pub kdf_iterations: u32,
    pub verified_at_unix: u64,
    pub authority_signature_valid: bool,
    pub shares_hash_valid: bool,
    pub key_reconstruction_valid: bool,
    pub live_challenge_verified: bool,
    pub trust_marker_written: bool,
    pub secret_leaked_bytes: usize,
    pub verified_ok: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrOfflineRecoveryTrustMarkerV1 {
    pub schema_version: String,
    pub kit_id: String,
    pub authority_key_id: String,
    pub recovery_public_key_hex: String,
    pub verified_at_unix: u64,
    pub challenge_signature_hex: String,
    pub marker_signature_hex: String,
}

pub fn canonical_offline_recovery_manifest_bytes(m: &DrOfflineRecoveryManifestV1) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(DR_OFFLINE_RECOVERY_KIT_DOMAIN_V1);
    push_len_prefixed(&mut out, m.schema_version.as_bytes());
    push_len_prefixed(&mut out, m.kit_id.as_bytes());
    push_len_prefixed(&mut out, m.recovery_public_key_hex.as_bytes());
    push_len_prefixed(&mut out, m.share_a_sha256.as_bytes());
    push_len_prefixed(&mut out, m.share_b_sha256.as_bytes());
    out.push(u8::from(m.passphrase_required));
    push_len_prefixed(&mut out, m.kdf_salt_hex.as_bytes());
    out.extend_from_slice(&m.kdf_iterations.to_be_bytes());
    push_len_prefixed(&mut out, m.authority_key_id.as_bytes());
    out.extend_from_slice(&m.created_at_unix.to_be_bytes());
    out
}

pub fn canonical_offline_recovery_trust_marker_bytes(
    marker: &DrOfflineRecoveryTrustMarkerV1,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(384);
    out.extend_from_slice(DR_OFFLINE_RECOVERY_TRUST_MARKER_DOMAIN_V1);
    push_len_prefixed(&mut out, marker.schema_version.as_bytes());
    push_len_prefixed(&mut out, marker.kit_id.as_bytes());
    push_len_prefixed(&mut out, marker.authority_key_id.as_bytes());
    push_len_prefixed(&mut out, marker.recovery_public_key_hex.as_bytes());
    out.extend_from_slice(&marker.verified_at_unix.to_be_bytes());
    push_len_prefixed(&mut out, marker.challenge_signature_hex.as_bytes());
    out
}

pub fn validate_offline_recovery_manifest_fields(
    m: &DrOfflineRecoveryManifestV1,
) -> Result<VerifyingKey, String> {
    if m.schema_version != DR_OFFLINE_RECOVERY_KIT_SCHEMA_V1 {
        return Err(format!(
            "unsupported offline recovery kit schema_version `{}`",
            m.schema_version
        ));
    }
    validate_dr_id("kit_id", &m.kit_id)?;
    validate_dr_id("authority_key_id", &m.authority_key_id)?;
    if m.created_at_unix == 0 {
        return Err("created_at_unix must be > 0".to_owned());
    }
    if !is_lower_hex_exact(&m.recovery_public_key_hex, 64) {
        return Err("recovery_public_key_hex must be 64 lowercase hex chars".to_owned());
    }
    if !is_lower_hex_exact(&m.share_a_sha256, 64) || !is_lower_hex_exact(&m.share_b_sha256, 64) {
        return Err("share_a_sha256 and share_b_sha256 must be 64 lowercase hex chars".to_owned());
    }
    if m.share_a_sha256 == m.share_b_sha256 {
        return Err("share_a_sha256 and share_b_sha256 must be distinct".to_owned());
    }
    if m.passphrase_required {
        if !is_lower_hex_exact(&m.kdf_salt_hex, 32) {
            return Err("kdf_salt_hex must be 32 lowercase hex chars (16 bytes)".to_owned());
        }
        if !(DR_OFFLINE_KDF_ITERATIONS_V1..=MAX_DR_OFFLINE_KDF_ITERATIONS)
            .contains(&m.kdf_iterations)
        {
            return Err(format!(
                "kdf_iterations must be in {DR_OFFLINE_KDF_ITERATIONS_V1}..={MAX_DR_OFFLINE_KDF_ITERATIONS} when passphrase_required=true (got {})",
                m.kdf_iterations
            ));
        }
    } else if !m.kdf_salt_hex.is_empty() || m.kdf_iterations != 0 {
        return Err(
            "kdf_salt_hex must be empty and kdf_iterations == 0 when passphrase_required=false"
                .to_owned(),
        );
    }
    let pk_bytes = decode_hex_fixed::<32>(&m.recovery_public_key_hex)?;
    VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| "recovery_public_key_hex is not a valid Ed25519 public key".to_owned())
}

pub fn verify_offline_recovery_manifest_signature(
    m: &DrOfflineRecoveryManifestV1,
    authority_public_key: &VerifyingKey,
) -> Result<VerifyingKey, String> {
    let recovery_vk = validate_offline_recovery_manifest_fields(m)?;
    if !is_lower_hex_exact(&m.signature_hex, 128) {
        return Err("signature_hex must be 128 lowercase hex chars".to_owned());
    }
    let sig_bytes = decode_hex_fixed::<64>(&m.signature_hex)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let canonical = canonical_offline_recovery_manifest_bytes(m);
    authority_public_key
        .verify_strict(&canonical, &sig)
        .map_err(|_| "offline recovery kit Authority Ed25519 signature invalid".to_owned())?;
    Ok(recovery_vk)
}

impl DrOfflineRecoveryManifestV1 {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "kit_id": self.kit_id,
            "recovery_public_key_hex": self.recovery_public_key_hex,
            "share_a_sha256": self.share_a_sha256,
            "share_b_sha256": self.share_b_sha256,
            "passphrase_required": self.passphrase_required,
            "kdf_salt_hex": self.kdf_salt_hex,
            "kdf_iterations": self.kdf_iterations,
            "authority_key_id": self.authority_key_id,
            "created_at_unix": self.created_at_unix,
            "signature_hex": self.signature_hex,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "offline recovery manifest root must be a JSON object".to_owned())?;
        const ALLOWED: &[&str] = &[
            "schema_version",
            "kit_id",
            "recovery_public_key_hex",
            "share_a_sha256",
            "share_b_sha256",
            "passphrase_required",
            "kdf_salt_hex",
            "kdf_iterations",
            "authority_key_id",
            "created_at_unix",
            "signature_hex",
        ];
        for k in obj.keys() {
            if !ALLOWED.contains(&k.as_str()) {
                return Err(format!("unexpected offline recovery manifest field `{k}`"));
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
        let passphrase_required = obj
            .get("passphrase_required")
            .and_then(Value::as_bool)
            .ok_or_else(|| "missing or non-bool field `passphrase_required`".to_owned())?;
        let kdf_iterations = u32::try_from(get_u64("kdf_iterations")?)
            .map_err(|_| "kdf_iterations out of u32 range".to_owned())?;
        Ok(Self {
            schema_version: get_str("schema_version")?,
            kit_id: get_str("kit_id")?,
            recovery_public_key_hex: get_str("recovery_public_key_hex")?,
            share_a_sha256: get_str("share_a_sha256")?,
            share_b_sha256: get_str("share_b_sha256")?,
            passphrase_required,
            kdf_salt_hex: get_str("kdf_salt_hex")?,
            kdf_iterations,
            authority_key_id: get_str("authority_key_id")?,
            created_at_unix: get_u64("created_at_unix")?,
            signature_hex: get_str("signature_hex")?,
        })
    }
}

impl DrOfflineRecoveryTrustMarkerV1 {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "kit_id": self.kit_id,
            "authority_key_id": self.authority_key_id,
            "recovery_public_key_hex": self.recovery_public_key_hex,
            "verified_at_unix": self.verified_at_unix,
            "challenge_signature_hex": self.challenge_signature_hex,
            "marker_signature_hex": self.marker_signature_hex,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "trust marker root must be JSON object".to_owned())?;
        const ALLOWED: &[&str] = &[
            "schema_version",
            "kit_id",
            "authority_key_id",
            "recovery_public_key_hex",
            "verified_at_unix",
            "challenge_signature_hex",
            "marker_signature_hex",
        ];
        for k in obj.keys() {
            if !ALLOWED.contains(&k.as_str()) {
                return Err(format!("unexpected trust marker JSON field `{k}`"));
            }
        }
        let get_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("missing string `{k}`"))
        };
        let verified_at_unix = obj
            .get("verified_at_unix")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing u64 `verified_at_unix`".to_owned())?;
        Ok(Self {
            schema_version: get_str("schema_version")?,
            kit_id: get_str("kit_id")?,
            authority_key_id: get_str("authority_key_id")?,
            recovery_public_key_hex: get_str("recovery_public_key_hex")?,
            verified_at_unix,
            challenge_signature_hex: get_str("challenge_signature_hex")?,
            marker_signature_hex: get_str("marker_signature_hex")?,
        })
    }
}

impl DrOfflineRecoveryVerifyReportV1 {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "kit_id": self.kit_id,
            "authority_key_id": self.authority_key_id,
            "recovery_public_key_hex": self.recovery_public_key_hex,
            "passphrase_required": self.passphrase_required,
            "kdf_iterations": self.kdf_iterations,
            "verified_at_unix": self.verified_at_unix,
            "authority_signature_valid": self.authority_signature_valid,
            "shares_hash_valid": self.shares_hash_valid,
            "key_reconstruction_valid": self.key_reconstruction_valid,
            "live_challenge_verified": self.live_challenge_verified,
            "trust_marker_written": self.trust_marker_written,
            "secret_leaked_bytes": self.secret_leaked_bytes,
            "verified_ok": self.verified_ok,
        })
    }
}

fn check_zero_secret_and_path_leak(
    text: &str,
    forbidden_hexes: &[&str],
    passphrase_opt: Option<&str>,
) -> usize {
    let mut leaked = 0usize;
    if contains_secret_like_token(text) || contains_local_path_leak(text) {
        leaked += text.len();
    }
    for hex in forbidden_hexes {
        if !hex.is_empty() && text.contains(hex) {
            leaked += hex.len();
        }
    }
    if let Some(p) = passphrase_opt
        && p.len() >= 4
        && text.contains(p)
    {
        leaked += p.len();
    }
    leaked
}

/// Create a 2-of-2 XOR offline recovery kit with optional 100,000-iteration SHA-256 passphrase KDF
/// and Authority Ed25519 signature. Share files and manifest are written atomically (`0600` +
/// `O_NOFOLLOW`), and all secret bytes are zeroized in memory before returning.
#[allow(clippy::too_many_arguments)]
pub fn create_offline_recovery_kit(
    kit_id: &str,
    authority_key_id: &str,
    authority_signing_key: &SigningKey,
    share_a_out: &Path,
    share_b_out: &Path,
    manifest_out: &Path,
    passphrase: Option<&str>,
    created_at_unix: u64,
) -> Result<DrOfflineRecoveryManifestV1, String> {
    validate_dr_id("kit_id", kit_id)?;
    validate_dr_id("authority_key_id", authority_key_id)?;
    if created_at_unix == 0 {
        return Err("created_at_unix must be > 0".to_owned());
    }
    if share_a_out == share_b_out || share_a_out == manifest_out || share_b_out == manifest_out {
        return Err(
            "share_a_out, share_b_out, and manifest_out must be distinct file paths".to_owned(),
        );
    }

    let mut share_a = random_bytes_urandom::<32>()?;
    let mut share_b = random_bytes_urandom::<32>()?;
    if share_a == share_b {
        share_b[0] ^= 0xff;
    }

    let (passphrase_required, kdf_salt_opt, kdf_salt_hex, kdf_iterations) = match passphrase {
        Some(p) => {
            if p.is_empty() || p.len() > MAX_PASSPHRASE_BYTES {
                zeroize_slice(&mut share_a);
                zeroize_slice(&mut share_b);
                return Err(format!(
                    "passphrase length must be in 1..={MAX_PASSPHRASE_BYTES} bytes"
                ));
            }
            let salt = random_bytes_urandom::<16>()?;
            (
                true,
                Some(salt),
                encode_hex_lower(&salt),
                DR_OFFLINE_KDF_ITERATIONS_V1,
            )
        }
        None => (false, None, String::new(), 0),
    };

    let share_a_sha256 = encode_hex_lower(&Sha256::digest(share_a));
    let share_b_sha256 = encode_hex_lower(&Sha256::digest(share_b));

    let kdf_input = match (passphrase, kdf_salt_opt.as_ref()) {
        (Some(p), Some(s)) => Some((p.as_bytes(), s, kdf_iterations)),
        _ => None,
    };
    let mut seed = match derive_recovery_seed(&share_a, &share_b, kdf_input) {
        Ok(s) => s,
        Err(e) => {
            zeroize_slice(&mut share_a);
            zeroize_slice(&mut share_b);
            return Err(e);
        }
    };
    let recovery_sk = SigningKey::from_bytes(&seed);
    let recovery_vk = recovery_sk.verifying_key();
    let recovery_public_key_hex = encode_hex_lower(recovery_vk.as_bytes());

    let mut manifest = DrOfflineRecoveryManifestV1 {
        schema_version: DR_OFFLINE_RECOVERY_KIT_SCHEMA_V1.to_owned(),
        kit_id: kit_id.to_owned(),
        recovery_public_key_hex,
        share_a_sha256,
        share_b_sha256,
        passphrase_required,
        kdf_salt_hex,
        kdf_iterations,
        authority_key_id: authority_key_id.to_owned(),
        created_at_unix,
        signature_hex: String::new(),
    };
    let canonical = canonical_offline_recovery_manifest_bytes(&manifest);
    let sig = authority_signing_key.sign(&canonical);
    manifest.signature_hex = encode_hex_lower(&sig.to_bytes());

    let auth_vk = authority_signing_key.verifying_key();
    verify_offline_recovery_manifest_signature(&manifest, &auth_vk)?;

    let mut share_a_hex = encode_hex_lower(&share_a);
    let mut share_b_hex = encode_hex_lower(&share_b);
    let mut seed_hex = encode_hex_lower(&seed);
    let mut raw_secret = [0u8; 32];
    for i in 0..32 {
        raw_secret[i] = share_a[i] ^ share_b[i];
    }
    let mut raw_secret_hex = encode_hex_lower(&raw_secret);

    let serialized_manifest = serde_json::to_string_pretty(&manifest.to_json_value())
        .map_err(|e| format!("serialize offline recovery manifest: {e}"))?;
    let leaked = check_zero_secret_and_path_leak(
        &serialized_manifest,
        &[&share_a_hex, &share_b_hex, &raw_secret_hex, &seed_hex],
        passphrase,
    );

    let mut share_a_content = format!("{share_a_hex}\n");
    let mut share_b_content = format!("{share_b_hex}\n");

    let write_res = if leaked > 0 {
        Err("refusing offline recovery manifest containing secret or host path leak".to_owned())
    } else {
        write_dr_atomic_0600(share_a_out, share_a_content.as_bytes())
            .and_then(|()| write_dr_atomic_0600(share_b_out, share_b_content.as_bytes()))
            .and_then(|()| {
                write_dr_atomic_0600(manifest_out, format!("{serialized_manifest}\n").as_bytes())
            })
    };

    zeroize_slice(&mut share_a);
    zeroize_slice(&mut share_b);
    zeroize_slice(&mut raw_secret);
    zeroize_slice(&mut seed);
    zeroize_string(&mut share_a_hex);
    zeroize_string(&mut share_b_hex);
    zeroize_string(&mut raw_secret_hex);
    zeroize_string(&mut seed_hex);
    zeroize_string(&mut share_a_content);
    zeroize_string(&mut share_b_content);

    write_res?;
    Ok(manifest)
}

/// Verify an offline recovery kit end-to-end:
/// 1. Verify Authority Ed25519 signature over canonical manifest bytes.
/// 2. Load `share_a` & `share_b` (`0600` + `O_NOFOLLOW`), verify distinctness & SHA-256 digests.
/// 3. Reconstruct recovery Ed25519 `SigningKey` (+ optional 100k SHA-256 KDF passphrase), verify
///    derived `VerifyingKey` matches `recovery_public_key_hex`.
/// 4. Perform live challenge sign + strict verify with the recovered key.
/// 5. Optionally write a signed recovery-ready trust marker to `target_state_dir` (checking
///    protected host paths fail-closed).
/// 6. Verify `secret_leaked_bytes == 0` in all outputs and zeroize all secrets in memory.
#[allow(clippy::too_many_arguments)]
pub fn verify_offline_recovery_kit(
    manifest_path: &Path,
    authority_public_key: &VerifyingKey,
    share_a_path: &Path,
    share_b_path: &Path,
    passphrase: Option<&str>,
    target_state_dir: Option<&Path>,
    now_unix: u64,
) -> Result<DrOfflineRecoveryVerifyReportV1, String> {
    if now_unix == 0 {
        return Err("now_unix must be > 0".to_owned());
    }
    let manifest_raw = read_regular_utf8_strict(manifest_path, MAX_STATE_FILE_BYTES)?;
    let manifest_val: Value = serde_json::from_str(&manifest_raw)
        .map_err(|e| format!("parse offline recovery manifest JSON: {e}"))?;
    let manifest = DrOfflineRecoveryManifestV1::from_json_value(&manifest_val)?;
    let expected_vk = verify_offline_recovery_manifest_signature(&manifest, authority_public_key)?;

    if manifest.passphrase_required {
        match passphrase {
            Some(p) if !p.is_empty() => {}
            _ => {
                return Err(
                    "offline recovery kit requires a passphrase, but none was provided".to_owned(),
                );
            }
        }
    } else if let Some(p) = passphrase
        && !p.is_empty()
    {
        return Err(
            "offline recovery kit does not use a passphrase, refusing unexpected passphrase"
                .to_owned(),
        );
    }

    let mut share_a = read_share_file_0600_strict(share_a_path)?;
    let mut share_b = match read_share_file_0600_strict(share_b_path) {
        Ok(b) => b,
        Err(e) => {
            zeroize_slice(&mut share_a);
            return Err(e);
        }
    };

    let mut raw_secret = [0u8; 32];
    let mut seed = [0u8; 32];
    let mut share_a_hex = encode_hex_lower(&share_a);
    let mut share_b_hex = encode_hex_lower(&share_b);
    let mut raw_secret_hex = String::new();
    let mut seed_hex = String::new();

    let result = (|| -> Result<DrOfflineRecoveryVerifyReportV1, String> {
        if share_a == share_b {
            return Err(
                "refusing identical share_a and share_b (2-of-2 requires distinct shares)"
                    .to_owned(),
            );
        }
        let actual_a_sha = encode_hex_lower(&Sha256::digest(share_a));
        let actual_b_sha = encode_hex_lower(&Sha256::digest(share_b));
        if actual_a_sha != manifest.share_a_sha256 {
            return Err("share_a SHA-256 digest mismatch against signed manifest".to_owned());
        }
        if actual_b_sha != manifest.share_b_sha256 {
            return Err("share_b SHA-256 digest mismatch against signed manifest".to_owned());
        }

        for i in 0..32 {
            raw_secret[i] = share_a[i] ^ share_b[i];
        }
        raw_secret_hex = encode_hex_lower(&raw_secret);

        let salt_opt = if manifest.passphrase_required {
            Some(decode_hex_fixed::<16>(&manifest.kdf_salt_hex)?)
        } else {
            None
        };
        let kdf_in = match (passphrase, salt_opt.as_ref()) {
            (Some(p), Some(s)) => Some((p.as_bytes(), s, manifest.kdf_iterations)),
            _ => None,
        };
        seed = derive_recovery_seed(&share_a, &share_b, kdf_in)?;
        seed_hex = encode_hex_lower(&seed);

        let recovered_sk = SigningKey::from_bytes(&seed);
        let derived_vk = recovered_sk.verifying_key();
        if derived_vk.as_bytes() != expected_vk.as_bytes() {
            return Err(
                "reconstructed recovery key does not match signed manifest recovery_public_key_hex (wrong passphrase or share)"
                    .to_owned(),
            );
        }

        // Live challenge sign + strict verify with recovered key.
        let mut challenge = Vec::with_capacity(192);
        challenge.extend_from_slice(DR_OFFLINE_RECOVERY_CHALLENGE_DOMAIN_V1);
        push_len_prefixed(&mut challenge, manifest.kit_id.as_bytes());
        push_len_prefixed(&mut challenge, manifest.recovery_public_key_hex.as_bytes());
        challenge.extend_from_slice(&now_unix.to_be_bytes());
        let challenge_sig = recovered_sk.sign(&challenge);
        derived_vk
            .verify_strict(&challenge, &challenge_sig)
            .map_err(|_| "live challenge verification with recovered key failed".to_owned())?;

        let mut secret_leaked_bytes = 0usize;
        let mut trust_marker_written = false;
        let forbidden = [
            share_a_hex.as_str(),
            share_b_hex.as_str(),
            raw_secret_hex.as_str(),
            seed_hex.as_str(),
        ];

        if let Some(dir) = target_state_dir {
            ensure_safe_dr_dir(dir)?;
            let mut marker = DrOfflineRecoveryTrustMarkerV1 {
                schema_version: DR_OFFLINE_RECOVERY_TRUST_MARKER_SCHEMA_V1.to_owned(),
                kit_id: manifest.kit_id.clone(),
                authority_key_id: manifest.authority_key_id.clone(),
                recovery_public_key_hex: manifest.recovery_public_key_hex.clone(),
                verified_at_unix: now_unix,
                challenge_signature_hex: encode_hex_lower(&challenge_sig.to_bytes()),
                marker_signature_hex: String::new(),
            };
            let marker_canon = canonical_offline_recovery_trust_marker_bytes(&marker);
            let marker_sig = recovered_sk.sign(&marker_canon);
            marker.marker_signature_hex = encode_hex_lower(&marker_sig.to_bytes());
            let marker_json = serde_json::to_string_pretty(&marker.to_json_value())
                .map_err(|e| format!("serialize trust marker: {e}"))?;
            secret_leaked_bytes +=
                check_zero_secret_and_path_leak(&marker_json, &forbidden, passphrase);
            if secret_leaked_bytes > 0 {
                return Err("refusing trust marker containing secret or host path leak".to_owned());
            }
            let marker_path = dir.join("dr-offline-recovery-trust-marker.json");
            write_dr_atomic_0600(&marker_path, format!("{marker_json}\n").as_bytes())?;

            // Reload and strictly verify persisted trust marker signature.
            let reloaded_raw = read_regular_utf8_strict(&marker_path, MAX_STATE_FILE_BYTES)?;
            let reloaded_val: Value = serde_json::from_str(&reloaded_raw)
                .map_err(|e| format!("reload trust marker JSON: {e}"))?;
            let reloaded = DrOfflineRecoveryTrustMarkerV1::from_json_value(&reloaded_val)?;
            let sig_bytes = decode_hex_fixed::<64>(&reloaded.marker_signature_hex)?;
            let reloaded_sig = Signature::from_bytes(&sig_bytes);
            derived_vk
                .verify_strict(
                    &canonical_offline_recovery_trust_marker_bytes(&reloaded),
                    &reloaded_sig,
                )
                .map_err(|_| "persisted trust marker signature verification failed".to_owned())?;
            trust_marker_written = true;
        }

        let report = DrOfflineRecoveryVerifyReportV1 {
            schema_version: DR_OFFLINE_RECOVERY_REPORT_SCHEMA_V1.to_owned(),
            kit_id: manifest.kit_id.clone(),
            authority_key_id: manifest.authority_key_id.clone(),
            recovery_public_key_hex: manifest.recovery_public_key_hex.clone(),
            passphrase_required: manifest.passphrase_required,
            kdf_iterations: manifest.kdf_iterations,
            verified_at_unix: now_unix,
            authority_signature_valid: true,
            shares_hash_valid: true,
            key_reconstruction_valid: true,
            live_challenge_verified: true,
            trust_marker_written,
            secret_leaked_bytes,
            verified_ok: secret_leaked_bytes == 0,
        };
        let report_json = serde_json::to_string_pretty(&report.to_json_value())
            .map_err(|e| format!("serialize offline recovery verify report: {e}"))?;
        let report_leaks = check_zero_secret_and_path_leak(&report_json, &forbidden, passphrase);
        if report_leaks > 0 {
            return Err("refusing verify report containing secret or host path leak".to_owned());
        }
        Ok(report)
    })();

    zeroize_slice(&mut share_a);
    zeroize_slice(&mut share_b);
    zeroize_slice(&mut raw_secret);
    zeroize_slice(&mut seed);
    zeroize_string(&mut share_a_hex);
    zeroize_string(&mut share_b_hex);
    zeroize_string(&mut raw_secret_hex);
    zeroize_string(&mut seed_hex);

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dr_bundle_creation_tamper_secret_path_rejection_and_cross_host_drill() {
        let base = std::env::temp_dir().join(format!("veil-dr-ops-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let now = 1_800_000_000u64;
        let auth_sk = SigningKey::from_bytes(&[21u8; 32]);
        let auth_vk = auth_sk.verifying_key();
        let lost_sk = SigningKey::from_bytes(&[22u8; 32]);
        let lost_pk_hex = encode_hex_lower(lost_sk.verifying_key().as_bytes());
        let new_sk = SigningKey::from_bytes(&[23u8; 32]);

        let bundle_path = base.join("dr-bundle.json");
        let base_req = DrBundleCreateRequest {
            bundle_id: "dr-20261229-01".to_owned(),
            created_at_unix: now,
            source_host_id: "mac-mini-hub".to_owned(),
            policy_sha256: "a".repeat(64),
            audit_chain_tip_sha256: "b".repeat(64),
            audit_chain_seq: 42,
            trust_bundle_epoch: 7,
            lost_device_id: "macbook-field-1".to_owned(),
            lost_key_id: "mb-key-7".to_owned(),
            lost_public_key_hex: lost_pk_hex.clone(),
            authority_key_id: "hub-root-1".to_owned(),
        };

        // 1. Reject secret-like tokens and local filesystem paths in bundle fields.
        let mut secret_req = base_req.clone();
        secret_req.bundle_id = "sk-live-secret1234567890".to_owned();
        assert!(create_dr_bundle(secret_req, &auth_sk, &bundle_path).is_err());

        let mut path_req = base_req.clone();
        path_req.source_host_id = "/Users/alice/hub".to_owned();
        assert!(create_dr_bundle(path_req, &auth_sk, &bundle_path).is_err());

        // 2. Create clean signed DR bundle (`0600`, 0 secrets, 0 paths).
        let bundle = create_dr_bundle(base_req, &auth_sk, &bundle_path).unwrap();
        #[cfg(unix)]
        assert_eq!(
            fs::symlink_metadata(&bundle_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let raw = fs::read_to_string(&bundle_path).unwrap();
        assert!(!contains_secret_like_token(&raw));
        assert!(!contains_local_path_leak(&raw));
        assert!(verify_dr_bundle(&bundle, &auth_vk).is_ok());

        // 3. 1-byte tamper anywhere in bundle JSON must fail closed during drill.
        let tampered_path = base.join("dr-bundle-tampered.json");
        let tampered_raw = raw.replacen("\"audit_chain_seq\": 42", "\"audit_chain_seq\": 43", 1);
        write_dr_atomic_0600(&tampered_path, tampered_raw.as_bytes()).unwrap();
        let target_dir_tampered = base.join("restored-tampered");
        assert!(
            execute_dr_drill(
                &tampered_path,
                &auth_vk,
                "linux-dr-standby",
                &target_dir_tampered,
                "standby-key-8",
                &new_sk,
                &lost_sk,
                now + 15,
                None,
            )
            .is_err()
        );

        // 4. Reusing lost key ID or lost signing key as replacement must fail closed.
        let target_dir_reuse = base.join("restored-reuse");
        assert!(
            execute_dr_drill(
                &bundle_path,
                &auth_vk,
                "linux-dr-standby",
                &target_dir_reuse,
                "mb-key-7",
                &new_sk,
                &lost_sk,
                now + 15,
                None,
            )
            .is_err()
        );
        assert!(
            execute_dr_drill(
                &bundle_path,
                &auth_vk,
                "linux-dr-standby",
                &target_dir_reuse,
                "standby-key-8",
                &lost_sk,
                &lost_sk,
                now + 15,
                None,
            )
            .is_err()
        );

        // 5. Full cross-host DR drill succeeds: lost key 100% rejected, new key 100% accepted,
        // audit chain intact, 0 entries lost, 0 secret bytes leaked, RPO/RTO measured.
        let target_dir = base.join("restored-standby");
        let report = execute_dr_drill(
            &bundle_path,
            &auth_vk,
            "linux-dr-standby",
            &target_dir,
            "standby-key-8",
            &new_sk,
            &lost_sk,
            now + 15,
            None,
        )
        .unwrap();
        assert!(report.restored_ok);
        assert!(report.lost_key_rejected);
        assert!(report.new_key_accepted);
        assert!(report.audit_chain_intact);
        assert_eq!(report.audit_entries_lost, 0);
        assert_eq!(
            report.audit_verification_mode,
            AUDIT_VERIFICATION_MODE_ANCHOR_ONLY
        );
        assert_eq!(report.secret_leaked_bytes, 0);
        assert_eq!(report.restored_trust_epoch, 8);
        assert_eq!(report.rpo_secs, 15);
        assert!(report.rto_ms < 10_000);

        let parsed_rep = DrDrillReportV1::from_json_value(&report.to_json_value()).unwrap();
        assert_eq!(parsed_rep, report);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r1_11_rejects_zero_epoch_bounds_58_char_host_id_signs_restored_trust_snapshot_and_verifies_real_ledger()
     {
        use super::super::breakglass_ops::{
            BreakGlassOpenRequest, BreakGlassRevokeRequest, open_breakglass, revoke_breakglass,
        };

        let base = std::env::temp_dir().join(format!("veil-dr-r1-11-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let now = 1_800_000_000u64;
        let auth_sk = SigningKey::from_bytes(&[51u8; 32]);
        let auth_vk = auth_sk.verifying_key();
        let lost_sk = SigningKey::from_bytes(&[52u8; 32]);
        let lost_pk_hex = encode_hex_lower(lost_sk.verifying_key().as_bytes());
        let new_sk = SigningKey::from_bytes(&[53u8; 32]);
        let new_vk = new_sk.verifying_key();

        // 1. Build a real 2-entry hash-chained audit ledger (`open` + `revoke`) signed by `auth_sk`.
        let full_ledger = base.join("audit-full.jsonl");
        let (_, e1) = open_breakglass(
            &full_ledger,
            BreakGlassOpenRequest {
                grant_id: "bg-dr-1".into(),
                layer: "L4".into(),
                scope: "proxy.failover".into(),
                reason: "pre-incident maintenance window".into(),
                ttl_secs: 300,
                now_unix: now - 120,
                key_id: "hub-root-1".into(),
            },
            &auth_sk,
        )
        .unwrap();
        let e2 = revoke_breakglass(
            &full_ledger,
            BreakGlassRevokeRequest {
                grant_id: "bg-dr-1".into(),
                reason: "maintenance completed cleanly".into(),
                now_unix: now - 60,
                key_id: "hub-root-1".into(),
            },
            &auth_sk,
        )
        .unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);

        // 2. Reject `trust_bundle_epoch == 0` fail-closed.
        let epoch0_out = base.join("bundle-epoch0.json");
        let base_req = DrBundleCreateRequest {
            bundle_id: "dr-r1-11-01".to_owned(),
            created_at_unix: now,
            source_host_id: "mac-mini-hub".to_owned(),
            policy_sha256: "a".repeat(64),
            audit_chain_tip_sha256: e2.entry_hash.clone(),
            audit_chain_seq: 2,
            trust_bundle_epoch: 0,
            lost_device_id: "lost-mb-1".to_owned(),
            lost_key_id: "lost-k1".to_owned(),
            lost_public_key_hex: lost_pk_hex,
            authority_key_id: "hub-root-1".to_owned(),
        };
        assert!(
            create_dr_bundle(base_req.clone(), &auth_sk, &epoch0_out).is_err(),
            "trust_bundle_epoch == 0 must be rejected"
        );
        assert!(!epoch0_out.exists());

        let mut valid_req = base_req;
        valid_req.trust_bundle_epoch = 1;
        let bundle_path = base.join("bundle-valid.json");
        create_dr_bundle(valid_req, &auth_sk, &bundle_path).unwrap();

        // 3. 58-char `target_host_id` rejected BEFORE touching `target_state_dir`, while 57-char succeeds.
        let host_58 = "h".repeat(58);
        let dir_58 = base.join("dir-58-should-not-exist");
        assert!(
            execute_dr_drill(
                &bundle_path,
                &auth_vk,
                &host_58,
                &dir_58,
                "standby-k2",
                &new_sk,
                &lost_sk,
                now + 10,
                Some(&full_ledger),
            )
            .is_err(),
            "58-char target_host_id must fail closed"
        );
        assert!(
            !dir_58.exists(),
            "rejected 58-char target_host_id must not create target_state_dir"
        );

        // 4. Real ledger verification (`ledger_verified`) + 57-char `target_host_id` + signed restored trust snapshot!
        let host_57 = "h".repeat(57);
        let dir_57 = base.join("restored-57");
        let rep_ok = execute_dr_drill(
            &bundle_path,
            &auth_vk,
            &host_57,
            &dir_57,
            "standby-k2",
            &new_sk,
            &lost_sk,
            now + 10,
            Some(&full_ledger),
        )
        .expect("57-char target_host_id + real ledger verification must succeed");
        assert_eq!(
            rep_ok.audit_verification_mode,
            AUDIT_VERIFICATION_MODE_LEDGER_VERIFIED
        );
        assert_eq!(rep_ok.audit_entries_lost, 0);
        assert!(rep_ok.audit_chain_intact && rep_ok.restored_ok);

        // Unsigned `trust-bundle.json` must NOT exist; signed `dr-restored-trust-snapshot.json` MUST exist and verify!
        assert!(!dir_57.join("trust-bundle.json").exists());
        let snap_raw = fs::read_to_string(dir_57.join("dr-restored-trust-snapshot.json")).unwrap();
        let snap_val: Value = serde_json::from_str(&snap_raw).unwrap();
        assert_eq!(
            snap_val["schema_version"],
            json!(DR_RESTORED_TRUST_SNAPSHOT_SCHEMA_V1)
        );
        let parsed_snap = DrRestoredTrustSnapshotV1::from_json_value(&snap_val).unwrap();
        assert_eq!(parsed_snap.active_device_id.len(), 64);
        assert!(verify_dr_restored_trust_snapshot(&parsed_snap, Some(&new_vk)).is_ok());

        // 1-byte tamper in `dr-restored-trust-snapshot.json` must fail signature verification!
        let mut tampered_snap = parsed_snap;
        tampered_snap.bundle_epoch += 1;
        assert!(verify_dr_restored_trust_snapshot(&tampered_snap, Some(&new_vk)).is_err());

        // 5. Truncated audit ledger (only 1 entry instead of expected seq=2) computes `audit_entries_lost == 1` and fails closed!
        let full_raw = fs::read_to_string(&full_ledger).unwrap();
        let first_line = full_raw.lines().next().unwrap();
        let trunc_ledger = base.join("audit-truncated.jsonl");
        write_dr_atomic_0600(&trunc_ledger, format!("{first_line}\n").as_bytes()).unwrap();

        let dir_trunc = base.join("restored-trunc");
        let trunc_res = execute_dr_drill(
            &bundle_path,
            &auth_vk,
            "linux-dr-standby",
            &dir_trunc,
            "standby-k2",
            &new_sk,
            &lost_sk,
            now + 10,
            Some(&trunc_ledger),
        );
        assert!(
            trunc_res.is_err(),
            "truncated ledger missing entries must fail closed"
        );
        let persisted_trunc_rep: Value = serde_json::from_str(
            &fs::read_to_string(dir_trunc.join("dr-drill-report.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            persisted_trunc_rep["audit_verification_mode"],
            json!(AUDIT_VERIFICATION_MODE_LEDGER_VERIFIED)
        );
        assert_eq!(persisted_trunc_rep["audit_entries_lost"], json!(1));
        assert_eq!(persisted_trunc_rep["audit_chain_intact"], json!(false));
        assert_eq!(persisted_trunc_rep["restored_ok"], json!(false));

        // 6. Tampered audit ledger fails closed immediately before writing target state.
        let tampered_ledger = base.join("audit-tampered.jsonl");
        let tampered_ledger_raw =
            full_raw.replacen("maintenance completed cleanly", "maintenance tampered!", 1);
        write_dr_atomic_0600(&tampered_ledger, tampered_ledger_raw.as_bytes()).unwrap();
        let dir_bad_ledger = base.join("restored-bad-ledger");
        assert!(
            execute_dr_drill(
                &bundle_path,
                &auth_vk,
                "linux-dr-standby",
                &dir_bad_ledger,
                "standby-k2",
                &new_sk,
                &lost_sk,
                now + 10,
                Some(&tampered_ledger),
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r2b_01_worm_ledger_rejects_untrusted_rogue_key_and_r2b_06_rejects_nested_symlink_ancestor() {
        let base = std::env::temp_dir().join(format!("veil-dr-r2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let now = 1_800_000_000u64;
        let auth_sk = SigningKey::from_bytes(&[61u8; 32]);
        let auth_vk = auth_sk.verifying_key();
        let rogue_sk = SigningKey::from_bytes(&[62u8; 32]);
        let lost_sk = SigningKey::from_bytes(&[63u8; 32]);
        let lost_pk_hex = encode_hex_lower(lost_sk.verifying_key().as_bytes());
        let new_sk = SigningKey::from_bytes(&[64u8; 32]);

        let build_worm_entry = |signer: &SigningKey| -> (String, String) {
            let payload = json!({
                "schema_version": 1u64,
                "entry_index": 0u64,
                "prev_entry_sha256": Value::Null,
                "event": "dr-anchor"
            });
            let payload_canon = canonical_json_str(&payload);
            let mut msg = Vec::with_capacity(21 + payload_canon.len());
            msg.extend_from_slice(b"veil-arena-ledger-v1\n");
            msg.extend_from_slice(payload_canon.as_bytes());
            let sig_hex = encode_hex_lower(&signer.sign(&msg).to_bytes());
            let pk_hex = encode_hex_lower(signer.verifying_key().as_bytes());
            let entry_sha = encode_hex_lower(&Sha256::digest(
                canonical_json_str(&json!({
                    "algorithm": "ed25519",
                    "public_key_hex": pk_hex,
                    "signature_hex": sig_hex,
                    "payload": payload,
                }))
                .as_bytes(),
            ));
            let line = serde_json::to_string(&json!({
                "algorithm": "ed25519",
                "public_key_hex": pk_hex,
                "signature_hex": sig_hex,
                "entry_sha256": entry_sha,
                "payload": payload,
            }))
            .unwrap();
            (line, entry_sha)
        };

        // 1. Rogue/lost-key signed WORM ledger is 100% rejected even when self-consistent!
        let (rogue_line, rogue_tip) = build_worm_entry(&rogue_sk);
        let rogue_ledger = base.join("worm-rogue.jsonl");
        write_dr_atomic_0600(&rogue_ledger, format!("{rogue_line}\n").as_bytes()).unwrap();
        let rogue_bundle_path = base.join("bundle-rogue.json");
        create_dr_bundle(
            DrBundleCreateRequest {
                bundle_id: "dr-r2b01-rogue".to_owned(),
                created_at_unix: now,
                source_host_id: "mac-mini-hub".to_owned(),
                policy_sha256: "a".repeat(64),
                audit_chain_tip_sha256: rogue_tip,
                audit_chain_seq: 1,
                trust_bundle_epoch: 2,
                lost_device_id: "lost-mb-r2".to_owned(),
                lost_key_id: "lost-k-r2".to_owned(),
                lost_public_key_hex: lost_pk_hex.clone(),
                authority_key_id: "hub-root-1".to_owned(),
            },
            &auth_sk,
            &rogue_bundle_path,
        )
        .unwrap();

        let rogue_err = execute_dr_drill(
            &rogue_bundle_path,
            &auth_vk,
            "linux-dr-standby",
            &base.join("restored-rogue"),
            "standby-k3",
            &new_sk,
            &lost_sk,
            now + 5,
            Some(&rogue_ledger),
        )
        .unwrap_err();
        assert!(
            rogue_err.contains("untrusted/non-authority"),
            "unexpected error: {rogue_err}"
        );

        // 2. Authority-signed WORM ledger succeeds cleanly with `ledger_verified`.
        let (auth_line, auth_tip) = build_worm_entry(&auth_sk);
        let auth_ledger = base.join("worm-auth.jsonl");
        write_dr_atomic_0600(&auth_ledger, format!("{auth_line}\n").as_bytes()).unwrap();
        let auth_bundle_path = base.join("bundle-auth.json");
        create_dr_bundle(
            DrBundleCreateRequest {
                bundle_id: "dr-r2b01-auth".to_owned(),
                created_at_unix: now,
                source_host_id: "mac-mini-hub".to_owned(),
                policy_sha256: "a".repeat(64),
                audit_chain_tip_sha256: auth_tip,
                audit_chain_seq: 1,
                trust_bundle_epoch: 2,
                lost_device_id: "lost-mb-r2".to_owned(),
                lost_key_id: "lost-k-r2".to_owned(),
                lost_public_key_hex: lost_pk_hex,
                authority_key_id: "hub-root-1".to_owned(),
            },
            &auth_sk,
            &auth_bundle_path,
        )
        .unwrap();
        let ok_rep = execute_dr_drill(
            &auth_bundle_path,
            &auth_vk,
            "linux-dr-standby",
            &base.join("restored-auth"),
            "standby-k3",
            &new_sk,
            &lost_sk,
            now + 5,
            Some(&auth_ledger),
        )
        .expect("authority-signed WORM ledger must pass");
        assert_eq!(
            ok_rep.audit_verification_mode,
            AUDIT_VERIFICATION_MODE_LEDGER_VERIFIED
        );

        // 3. R2B-06: Multi-level missing-child symlink traversal (`/tmp/.../evil_link/sub/child`)
        // fails closed BEFORE creating `sub/child` inside symlink target.
        let real_target = base.join("real_target");
        fs::create_dir_all(&real_target).unwrap();
        let evil_link = base.join("evil_link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_target, &evil_link).unwrap();
        let nested_child = evil_link.join("sub").join("child");
        assert!(
            ensure_safe_dr_dir(&nested_child).is_err(),
            "multi-level missing child under symlink ancestor must fail closed"
        );
        assert!(
            !real_target.join("sub").exists(),
            "symlink target must not have sub/child created"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn lv73_offline_recovery_kit_2_of_2_passphrase_single_factor_protection_and_trust_marker() {
        let base =
            std::env::temp_dir().join(format!("veil-dr-lv73-offline-kit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let now = 1_800_000_700u64;
        let auth_sk = SigningKey::from_bytes(&[73u8; 32]);
        let auth_vk = auth_sk.verifying_key();
        let rogue_sk = SigningKey::from_bytes(&[74u8; 32]);
        let rogue_vk = rogue_sk.verifying_key();

        let share_a = base.join("share_a.hex");
        let share_b = base.join("share_b.hex");
        let manifest_path = base.join("recovery-manifest.json");
        let passphrase = "correct-horse-battery-staple-lv73";

        // 1. Create kit with 2-of-2 XOR + 100k SHA-256 KDF passphrase + Authority signature.
        let manifest = create_offline_recovery_kit(
            "kit-2026-lv73",
            "hub-authority-1",
            &auth_sk,
            &share_a,
            &share_b,
            &manifest_path,
            Some(passphrase),
            now,
        )
        .expect("create offline recovery kit");

        assert_eq!(manifest.schema_version, DR_OFFLINE_RECOVERY_KIT_SCHEMA_V1);
        assert!(manifest.passphrase_required);
        assert_eq!(manifest.kdf_iterations, DR_OFFLINE_KDF_ITERATIONS_V1);
        assert_eq!(manifest.kdf_salt_hex.len(), 32);

        // Verify 0600 permissions on share files and manifest.
        #[cfg(unix)]
        for p in [&share_a, &share_b, &manifest_path] {
            assert_eq!(
                fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // Manifest JSON must contain ZERO share bytes, ZERO passphrase, ZERO host paths.
        let raw_manifest = fs::read_to_string(&manifest_path).unwrap();
        let raw_a = fs::read_to_string(&share_a).unwrap();
        let raw_b = fs::read_to_string(&share_b).unwrap();
        assert!(!raw_manifest.contains(raw_a.trim()));
        assert!(!raw_manifest.contains(raw_b.trim()));
        assert!(!raw_manifest.contains(passphrase));
        assert!(!contains_secret_like_token(&raw_manifest));
        assert!(!contains_local_path_leak(&raw_manifest));

        // 2. Single-factor theft protection:
        // (a) share_a alone (passed twice) -> FAIL
        assert!(
            verify_offline_recovery_kit(
                &manifest_path,
                &auth_vk,
                &share_a,
                &share_a,
                Some(passphrase),
                None,
                now + 5,
            )
            .is_err()
        );
        // (b) share_b alone (passed twice) -> FAIL
        assert!(
            verify_offline_recovery_kit(
                &manifest_path,
                &auth_vk,
                &share_b,
                &share_b,
                Some(passphrase),
                None,
                now + 5,
            )
            .is_err()
        );
        // (c) share_a + random bogus share_b -> FAIL
        let bogus_share = base.join("bogus_share.hex");
        write_dr_atomic_0600(&bogus_share, format!("{}\n", "cd".repeat(32)).as_bytes()).unwrap();
        assert!(
            verify_offline_recovery_kit(
                &manifest_path,
                &auth_vk,
                &share_a,
                &bogus_share,
                Some(passphrase),
                None,
                now + 5,
            )
            .is_err()
        );
        // (d) wrong passphrase -> FAIL
        assert!(
            verify_offline_recovery_kit(
                &manifest_path,
                &auth_vk,
                &share_a,
                &share_b,
                Some("wrong-passphrase-lv73"),
                None,
                now + 5,
            )
            .is_err()
        );
        // (e) missing passphrase -> FAIL
        assert!(
            verify_offline_recovery_kit(
                &manifest_path,
                &auth_vk,
                &share_a,
                &share_b,
                None,
                None,
                now + 5,
            )
            .is_err()
        );
        // (f) wrong Authority public key -> FAIL
        assert!(
            verify_offline_recovery_kit(
                &manifest_path,
                &rogue_vk,
                &share_a,
                &share_b,
                Some(passphrase),
                None,
                now + 5,
            )
            .is_err()
        );
        // (g) tampered manifest -> FAIL
        let tampered_manifest = base.join("tampered-manifest.json");
        let tampered_raw = raw_manifest.replacen("kit-2026-lv73", "kit-2026-evil", 1);
        write_dr_atomic_0600(&tampered_manifest, tampered_raw.as_bytes()).unwrap();
        assert!(
            verify_offline_recovery_kit(
                &tampered_manifest,
                &auth_vk,
                &share_a,
                &share_b,
                Some(passphrase),
                None,
                now + 5,
            )
            .is_err()
        );
        // (h) protected host path target_state_dir -> FAIL
        assert!(
            verify_offline_recovery_kit(
                &manifest_path,
                &auth_vk,
                &share_a,
                &share_b,
                Some(passphrase),
                Some(Path::new("/etc/veil-forbidden")),
                now + 5,
            )
            .is_err()
        );

        // 3. Full verification + signed recovery-ready trust marker succeeds cleanly.
        let target_dir = base.join("recovered-state");
        let report = verify_offline_recovery_kit(
            &manifest_path,
            &auth_vk,
            &share_a,
            &share_b,
            Some(passphrase),
            Some(&target_dir),
            now + 10,
        )
        .expect("verify offline recovery kit must succeed");
        assert!(report.verified_ok);
        assert!(report.authority_signature_valid);
        assert!(report.shares_hash_valid);
        assert!(report.key_reconstruction_valid);
        assert!(report.live_challenge_verified);
        assert!(report.trust_marker_written);
        assert_eq!(report.secret_leaked_bytes, 0);
        assert!(
            target_dir
                .join("dr-offline-recovery-trust-marker.json")
                .exists()
        );

        // 4. Kit without passphrase also works cleanly and rejects unexpected passphrase.
        let share_a2 = base.join("share_a2.hex");
        let share_b2 = base.join("share_b2.hex");
        let manifest2_path = base.join("recovery-manifest-nopass.json");
        let m2 = create_offline_recovery_kit(
            "kit-2026-nopass",
            "hub-authority-1",
            &auth_sk,
            &share_a2,
            &share_b2,
            &manifest2_path,
            None,
            now,
        )
        .unwrap();
        assert!(!m2.passphrase_required);
        assert_eq!(m2.kdf_iterations, 0);
        assert!(m2.kdf_salt_hex.is_empty());
        assert!(
            verify_offline_recovery_kit(
                &manifest2_path,
                &auth_vk,
                &share_a2,
                &share_b2,
                Some("unexpected"),
                None,
                now + 5,
            )
            .is_err()
        );
        let r2 = verify_offline_recovery_kit(
            &manifest2_path,
            &auth_vk,
            &share_a2,
            &share_b2,
            None,
            None,
            now + 5,
        )
        .unwrap();
        assert!(r2.verified_ok);
        assert_eq!(r2.secret_leaked_bytes, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r1_11_rejects_excessive_kdf_iterations_and_unknown_trust_marker_fields() {
        let salt = [0x42u8; 16];
        let over_limit = MAX_DR_OFFLINE_KDF_ITERATIONS + 1;

        // 1. stretch_offline_recovery_passphrase must reject kdf_iterations > MAX_DR_OFFLINE_KDF_ITERATIONS.
        let stretch_err =
            stretch_offline_recovery_passphrase(&salt, b"passphrase", over_limit).unwrap_err();
        assert!(
            stretch_err.contains("kdf_iterations"),
            "unexpected stretch_err: {stretch_err}"
        );
        // Also below minimum must still fail.
        assert!(
            stretch_offline_recovery_passphrase(
                &salt,
                b"passphrase",
                DR_OFFLINE_KDF_ITERATIONS_V1 - 1
            )
            .is_err()
        );

        // 2. validate_offline_recovery_manifest_fields must reject kdf_iterations > MAX_DR_OFFLINE_KDF_ITERATIONS.
        let rec_sk = SigningKey::from_bytes(&[81u8; 32]);
        let bad_manifest = DrOfflineRecoveryManifestV1 {
            schema_version: DR_OFFLINE_RECOVERY_KIT_SCHEMA_V1.to_owned(),
            kit_id: "kit-dos-test".to_owned(),
            recovery_public_key_hex: encode_hex_lower(rec_sk.verifying_key().as_bytes()),
            share_a_sha256: "a".repeat(64),
            share_b_sha256: "b".repeat(64),
            passphrase_required: true,
            kdf_salt_hex: encode_hex_lower(&salt),
            kdf_iterations: over_limit,
            authority_key_id: "hub-auth-1".to_owned(),
            created_at_unix: 1_800_000_800,
            signature_hex: "0".repeat(128),
        };
        let manifest_err = validate_offline_recovery_manifest_fields(&bad_manifest).unwrap_err();
        assert!(
            manifest_err.contains("kdf_iterations"),
            "unexpected manifest_err: {manifest_err}"
        );

        // Boundary value == MAX_DR_OFFLINE_KDF_ITERATIONS is accepted by field validation.
        let mut ok_manifest = bad_manifest;
        ok_manifest.kdf_iterations = MAX_DR_OFFLINE_KDF_ITERATIONS;
        assert!(validate_offline_recovery_manifest_fields(&ok_manifest).is_ok());

        // 3. DrOfflineRecoveryTrustMarkerV1::from_json_value must reject unknown JSON fields.
        let marker = DrOfflineRecoveryTrustMarkerV1 {
            schema_version: DR_OFFLINE_RECOVERY_TRUST_MARKER_SCHEMA_V1.to_owned(),
            kit_id: "kit-marker-test".to_owned(),
            authority_key_id: "hub-auth-1".to_owned(),
            recovery_public_key_hex: encode_hex_lower(rec_sk.verifying_key().as_bytes()),
            verified_at_unix: 1_800_000_800,
            challenge_signature_hex: "c".repeat(128),
            marker_signature_hex: "d".repeat(128),
        };
        let mut marker_json = marker.to_json_value();
        assert!(DrOfflineRecoveryTrustMarkerV1::from_json_value(&marker_json).is_ok());
        marker_json
            .as_object_mut()
            .unwrap()
            .insert("unexpected_field".to_owned(), json!("injected"));
        let marker_err = DrOfflineRecoveryTrustMarkerV1::from_json_value(&marker_json).unwrap_err();
        assert!(
            marker_err.contains("unexpected trust marker JSON field"),
            "unexpected marker_err: {marker_err}"
        );
    }
}
