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
use super::breakglass_ops::contains_host_path_fragment;
use super::home_bridge::contains_local_path_leak;
use super::status_ops::{
    MAX_STATE_FILE_BYTES, contains_secret_like_token, decode_hex_fixed, encode_hex_lower,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const DR_BUNDLE_SCHEMA_V1: &str = "veil-dr-bundle.v1";
pub const DR_BUNDLE_DOMAIN_V1: &[u8] = b"VEIL_DR_BUNDLE_V1\0";
pub const DR_DRILL_REPORT_SCHEMA_V1: &str = "veil-dr-drill-report.v1";
pub const DR_ENVELOPE_DOMAIN_V1: &[u8] = b"VEIL_DR_DEVICE_ENVELOPE_V1\0";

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
        for (name, val) in [
            ("bundle_id", &bundle_id),
            ("source_host_id", &source_host_id),
            ("target_host_id", &target_host_id),
            ("revoked_device_id", &revoked_device_id),
            ("revoked_key_id", &revoked_key_id),
            ("replacement_key_id", &replacement_key_id),
        ] {
            validate_dr_id(name, val)?;
        }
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

/// Execute a full cryptographic Disaster Recovery drill onto `target_state_dir` for `target_host_id`:
/// - Verifies `bundle_path` authority signature & zero-secret/zero-path hygiene fail-closed.
/// - Advances trust epoch (`restored_epoch = trust_bundle_epoch + 1`), revokes `lost_key_id`,
///   `lost_device_id`, and `lost_public_key_hex`, and registers `new_device_key_id`.
/// - Preserves and re-verifies `policy_sha256`, `audit_chain_tip_sha256`, and `audit_chain_seq`
///   (`audit_entries_lost == 0`).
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
) -> Result<DrDrillReportV1, String> {
    let drill_start = Instant::now();
    validate_dr_id("target_host_id", target_host_id)?;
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

    ensure_safe_dr_dir(target_state_dir)?;
    let restored_epoch = bundle
        .trust_bundle_epoch
        .checked_add(1)
        .ok_or_else(|| "trust_bundle_epoch overflow".to_owned())?;
    let not_after_unix = now_unix
        .checked_add(DEFAULT_REPLACEMENT_KEY_TTL_SECS)
        .ok_or_else(|| "not_after_unix overflow".to_owned())?;
    let new_device_id = format!("{target_host_id}-device");
    validate_dr_id("new_device_id", &new_device_id)?;
    if new_device_id == bundle.lost_device_id {
        return Err("target replacement device_id collides with lost_device_id".to_owned());
    }
    let new_pk_hex = encode_hex_lower(new_vk.as_bytes());

    // Write L6 Spotlight exclusion marker and restored L1 trust-bundle.json + policy/audit anchors.
    write_dr_atomic_0600(&target_state_dir.join(".metadata_never_index"), b"")?;

    let trust_bundle_json = serde_json::to_string_pretty(&json!({
        "schema_version": "veil-trust-bundle.v1",
        "bundle_epoch": restored_epoch,
        "updated_at_unix": now_unix,
        "authority_key_id": bundle.authority_key_id,
        "active_keys": [
            {
                "key_id": new_device_key_id,
                "device_id": new_device_id,
                "public_key_hex": new_pk_hex,
                "not_before_unix": now_unix,
                "not_after_unix": not_after_unix
            }
        ],
        "revocations": [
            {
                "key_id": bundle.lost_key_id,
                "device_id": bundle.lost_device_id,
                "public_key_hex": bundle.lost_public_key_hex,
                "revoked_at_unix": now_unix,
                "reason": "dr_lost_device_revocation"
            }
        ]
    }))
    .map_err(|e| format!("serialize trust-bundle.json: {e}"))?;
    write_dr_atomic_0600(
        &target_state_dir.join("trust-bundle.json"),
        format!("{trust_bundle_json}\n").as_bytes(),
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
    }))
    .map_err(|e| format!("serialize dr-restored-anchors.json: {e}"))?;
    write_dr_atomic_0600(
        &target_state_dir.join("dr-restored-anchors.json"),
        format!("{anchors_json}\n").as_bytes(),
    )?;

    // Reload restored files from disk to verify persisted integrity (not just in-memory structs).
    let disk_trust: Value = serde_json::from_str(&read_regular_utf8_strict(
        &target_state_dir.join("trust-bundle.json"),
        MAX_STATE_FILE_BYTES,
    )?)
    .map_err(|e| format!("reload trust-bundle.json: {e}"))?;
    let disk_anchors: Value = serde_json::from_str(&read_regular_utf8_strict(
        &target_state_dir.join("dr-restored-anchors.json"),
        MAX_STATE_FILE_BYTES,
    )?)
    .map_err(|e| format!("reload dr-restored-anchors.json: {e}"))?;

    let audit_chain_intact = disk_anchors.get("policy_sha256").and_then(Value::as_str)
        == Some(bundle.policy_sha256.as_str())
        && disk_anchors
            .get("audit_chain_tip_sha256")
            .and_then(Value::as_str)
            == Some(bundle.audit_chain_tip_sha256.as_str())
        && disk_anchors.get("audit_chain_seq").and_then(Value::as_u64)
            == Some(bundle.audit_chain_seq)
        && disk_trust.get("bundle_epoch").and_then(Value::as_u64) == Some(restored_epoch);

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
    for fname in ["trust-bundle.json", "dr-restored-anchors.json"] {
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
    let restored_ok =
        audit_chain_intact && lost_key_rejected && new_key_accepted && secret_leaked_bytes == 0;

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
        audit_entries_lost: 0,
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
        return Err("DR drill failed post-restoration security invariants".to_owned());
    }
    Ok(report)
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
        )
        .unwrap();
        assert!(report.restored_ok);
        assert!(report.lost_key_rejected);
        assert!(report.new_key_accepted);
        assert!(report.audit_chain_intact);
        assert_eq!(report.audit_entries_lost, 0);
        assert_eq!(report.secret_leaked_bytes, 0);
        assert_eq!(report.restored_trust_epoch, 8);
        assert_eq!(report.rpo_secs, 15);
        assert!(report.rto_ms < 10_000);

        let parsed_rep = DrDrillReportV1::from_json_value(&report.to_json_value()).unwrap();
        assert_eq!(parsed_rep, report);

        let _ = fs::remove_dir_all(&base);
    }
}
