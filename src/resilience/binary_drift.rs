//! Lv 84 — Installed Binary SHA-256 & SLSA Provenance Drift Audit (`veil-binary-drift-report.v1`).
//!
//! Safety boundaries:
//! - Pure Rust, zero new external crate dependencies, zero Python, zero `unsafe`.
//! - Bounded streaming reads with `O_NOFOLLOW | O_NONBLOCK` refusing symlinks and non-regular files.
//! - Parses `BINARIES.SHA256SUMS` / `SHA256SUMS` via `provenance::ReleaseSumsManifest` and/or
//!   in-toto DSSE `.intoto.jsonl` / Sigstore bundle JSON extracting base64 payload
//!   `subject[*].digest.sha256`.
//! - Zero local host filesystem paths and zero secret tokens in JSON output so reports can be
//!   ingested directly into `defense-scorecard` as `L6-08` primary evidence.

use super::dr_ops::write_dr_atomic_0600;
use super::home_bridge::contains_local_path_leak;
use super::provenance::ReleaseSumsManifest;
use super::status_ops::{contains_secret_like_token, decode_hex_fixed, encode_hex_lower};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub const BINARY_DRIFT_REPORT_SCHEMA_V1: &str = "veil-binary-drift-report.v1";
pub const BINARY_SUMS_SIG_DOMAIN_V1: &[u8] = b"VEIL_BINARY_SUMS_V1\0";
pub const MAX_BINARY_FILE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_SLSA_BUNDLE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_SUMS_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_SIG_FILE_BYTES: u64 = 1024;
pub const MAX_DRIFT_BINARIES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryDriftStatus {
    Ok,
    MissingBinary,
    Sha256Mismatch,
    SlsaSubjectMismatch,
    SymlinkRejected,
    UnlistedBinary,
    IoError,
}

impl BinaryDriftStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::MissingBinary => "missing_binary",
            Self::Sha256Mismatch => "sha256_mismatch",
            Self::SlsaSubjectMismatch => "slsa_subject_mismatch",
            Self::SymlinkRejected => "symlink_rejected",
            Self::UnlistedBinary => "unlisted_binary",
            Self::IoError => "io_error",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryDriftEntry {
    pub binary: String,
    pub status: BinaryDriftStatus,
    pub expected_sha256: Option<String>,
    pub slsa_expected_sha256: Option<String>,
    pub actual_sha256: Option<String>,
    pub detail: String,
}

impl BinaryDriftEntry {
    pub fn to_json_value(&self) -> Value {
        json!({
            "binary": self.binary,
            "status": self.status.as_str(),
            "expected_sha256": self.expected_sha256,
            "slsa_expected_sha256": self.slsa_expected_sha256,
            "actual_sha256": self.actual_sha256,
            "detail": self.detail,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryDriftReportV1 {
    pub schema_version: String,
    pub checked_at_unix: u64,
    pub host_os: String,
    pub host_arch: String,
    pub evidence_tier: String,
    pub passed: bool,
    pub sums_signature_verified: bool,
    pub slsa_signatures_verified: bool,
    pub signature_warning: Option<String>,
    pub checked_count: usize,
    pub drift_count: usize,
    pub sums_manifest_count: usize,
    pub slsa_bundle_count: usize,
    pub entries: Vec<BinaryDriftEntry>,
}

impl BinaryDriftReportV1 {
    pub fn to_json_value(&self) -> Value {
        let entries_json: Vec<Value> = self
            .entries
            .iter()
            .map(BinaryDriftEntry::to_json_value)
            .collect();
        json!({
            "schema_version": self.schema_version,
            "checked_at_unix": self.checked_at_unix,
            "host_os": self.host_os,
            "host_arch": self.host_arch,
            "evidence_tier": self.evidence_tier,
            "passed": self.passed,
            "sums_signature_verified": self.sums_signature_verified,
            "slsa_signatures_verified": self.slsa_signatures_verified,
            "signature_warning": self.signature_warning,
            "checked_count": self.checked_count,
            "drift_count": self.drift_count,
            "sums_manifest_count": self.sums_manifest_count,
            "slsa_bundle_count": self.slsa_bundle_count,
            "entries": entries_json,
        })
    }
}

#[derive(Clone, Debug)]
pub struct BinaryDriftCheckRequest {
    pub bin_dir: PathBuf,
    pub sums_files: Vec<PathBuf>,
    pub sums_sig_file: Option<PathBuf>,
    pub sums_public_hex_file: Option<PathBuf>,
    pub slsa_bundles: Vec<PathBuf>,
    pub binaries: Vec<String>,
    pub now_unix: u64,
}

pub fn sums_manifest_signing_bytes(sums_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(BINARY_SUMS_SIG_DOMAIN_V1.len() + sums_bytes.len());
    out.extend_from_slice(BINARY_SUMS_SIG_DOMAIN_V1);
    out.extend_from_slice(sums_bytes);
    out
}

/// Sign raw `BINARIES.SHA256SUMS` bytes with Ed25519 using domain separator `VEIL_BINARY_SUMS_V1\0`.
pub fn sign_sums_manifest(sums_bytes: &[u8], signing_key: &SigningKey) -> String {
    let msg = sums_manifest_signing_bytes(sums_bytes);
    encode_hex_lower(&signing_key.sign(&msg).to_bytes())
}

/// Verify a detached lowercase 128-hex Ed25519 signature over `BINARIES.SHA256SUMS` bytes.
pub fn verify_sums_manifest_signature(
    sums_bytes: &[u8],
    sig_hex: &str,
    verifying_key: &VerifyingKey,
) -> Result<(), String> {
    let trimmed = sig_hex.trim();
    if trimmed.len() != 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("sums manifest signature must be 128 lowercase hex characters".to_owned());
    }
    let sig_bytes = decode_hex_fixed::<64>(trimmed)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = sums_manifest_signing_bytes(sums_bytes);
    verifying_key
        .verify_strict(&msg, &sig)
        .map_err(|_| "BINARIES.SHA256SUMS Ed25519 signature verification failed".to_owned())
}

/// Read and validate a `BINARIES.SHA256SUMS` file (no symlinks), sign it with Ed25519
/// (`VEIL_BINARY_SUMS_V1\0`), and atomically write the 128-hex signature (`0600`) to `out_path`.
pub fn sign_sums_manifest_file(
    sums_path: &Path,
    signing_key: &SigningKey,
    out_path: &Path,
) -> Result<String, String> {
    reject_symlink_ancestors_and_parent_traversal(out_path)?;
    let raw = read_regular_utf8_nofollow(sums_path, MAX_SUMS_FILE_BYTES)?;
    let _ = ReleaseSumsManifest::parse_str(&raw, "sums-manifest")?;
    let sig_hex = sign_sums_manifest(raw.as_bytes(), signing_key);
    write_dr_atomic_0600(out_path, format!("{sig_hex}\n").as_bytes())?;
    Ok(sig_hex)
}

fn is_macos_root_system_alias(prefix: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        if prefix == Path::new("/tmp") {
            return fs::read_link(prefix).is_ok_and(|t| t == Path::new("private/tmp"));
        }
        if prefix == Path::new("/var") {
            return fs::read_link(prefix).is_ok_and(|t| t == Path::new("private/var"));
        }
        if prefix == Path::new("/etc") {
            return fs::read_link(prefix).is_ok_and(|t| t == Path::new("private/etc"));
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = prefix;
    false
}

/// Pure-Rust anti-traversal and symlink-ancestor validator.
/// Rejects `Component::ParentDir` (`..`) and walks every existing path prefix using
/// `symlink_metadata`, failing closed on any symlink component (permitting only macOS root
/// system aliases `/tmp -> private/tmp`, `/var -> private/var`, `/etc -> private/etc`).
pub fn reject_symlink_ancestors_and_parent_traversal(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("refusing empty path".to_owned());
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("refusing path containing `..`".to_owned());
    }
    let mut prefix = PathBuf::new();
    for comp in path.components() {
        prefix.push(comp.as_os_str());
        if prefix.as_os_str().is_empty() {
            continue;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_macos_root_system_alias(&prefix) {
                    return Err("refusing symlink ancestor or target component".to_owned());
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(e) => return Err(format!("stat path component failed: {:?}", e.kind())),
        }
    }
    Ok(())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_clean_binary_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 128
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid binary name `{name}`: expected clean basename [A-Za-z0-9._-]"
        ));
    }
    Ok(())
}

/// Pure-Rust strict RFC 4648 canonical Base64 decoder supporting standard (`+/`) or URL-safe (`-_`)
/// alphabets without mixing (ignoring ASCII whitespace such as wrapped lines in DSSE payloads),
/// rejecting non-zero trailing padding bits.
pub fn decode_base64_payload(input: &str) -> Result<Vec<u8>, String> {
    let compact: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if compact.is_empty() || !compact.len().is_multiple_of(4) {
        return Err("invalid base64 payload length".to_owned());
    }
    let has_standard = compact.iter().any(|&b| b == b'+' || b == b'/');
    let has_urlsafe = compact.iter().any(|&b| b == b'-' || b == b'_');
    if has_standard && has_urlsafe {
        return Err("base64 payload mixes standard (+/) and URL-safe (-_) alphabets".to_owned());
    }
    let val = |b: u8| -> Result<u8, String> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' | b'-' => Ok(62),
            b'/' | b'_' => Ok(63),
            _ => Err("invalid base64 character".to_owned()),
        }
    };
    let mut out = Vec::with_capacity((compact.len() / 4) * 3);
    let (chunks, _) = compact.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let is_last = idx + 1 == chunks.len();
        if chunk[2] == b'=' && chunk[3] == b'=' {
            if !is_last {
                return Err("unexpected base64 padding before end".to_owned());
            }
            if (b & 0x0F) != 0 {
                return Err("non-canonical base64 trailing padding bits".to_owned());
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err("unexpected base64 padding before end".to_owned());
            }
            let c = val(chunk[2])?;
            if (c & 0x03) != 0 {
                return Err("non-canonical base64 trailing padding bits".to_owned());
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

fn read_regular_utf8_nofollow(path: &Path, max_bytes: u64) -> Result<String, String> {
    reject_symlink_ancestors_and_parent_traversal(path)?;
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat input file failed: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("refusing symlink or non-regular input file".to_owned());
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("open input file failed: {e}"))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat input file failed: {e}"))?;
    if !fmeta.is_file() || fmeta.len() > max_bytes {
        return Err(format!(
            "input file is non-regular or exceeds {max_bytes} B limit"
        ));
    }
    let mut buf = Vec::with_capacity(fmeta.len().min(max_bytes) as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read input file failed: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("input file exceeds {max_bytes} B limit"));
    }
    String::from_utf8(buf).map_err(|_| "input file is not valid UTF-8".to_owned())
}

#[derive(Debug)]
enum BinaryReadOutcome {
    Hash(String),
    Missing,
    Symlink,
    Io(String),
}

fn sha256_regular_binary_nofollow(path: &Path) -> BinaryReadOutcome {
    if let Err(err) = reject_symlink_ancestors_and_parent_traversal(path) {
        if err.contains("symlink") {
            return BinaryReadOutcome::Symlink;
        }
        return BinaryReadOutcome::Io(err);
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return BinaryReadOutcome::Missing,
        Err(e) => return BinaryReadOutcome::Io(format!("stat_error:{:?}", e.kind())),
    };
    if meta.file_type().is_symlink() {
        return BinaryReadOutcome::Symlink;
    }
    if !meta.is_file() {
        return BinaryReadOutcome::Io("not_regular_file".to_owned());
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return BinaryReadOutcome::Missing,
        Err(e) => {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                return BinaryReadOutcome::Symlink;
            }
            return BinaryReadOutcome::Io(format!("open_error:{:?}", e.kind()));
        }
    };
    let fmeta = match file.metadata() {
        Ok(m) => m,
        Err(e) => return BinaryReadOutcome::Io(format!("fstat_error:{:?}", e.kind())),
    };
    if !fmeta.is_file() {
        return BinaryReadOutcome::Io("not_regular_file".to_owned());
    }
    if fmeta.len() > MAX_BINARY_FILE_BYTES {
        return BinaryReadOutcome::Io("binary_exceeds_max_size".to_owned());
    }

    let mut limited = file.take(MAX_BINARY_FILE_BYTES + 1);
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > MAX_BINARY_FILE_BYTES {
                    return BinaryReadOutcome::Io("binary_exceeds_max_size".to_owned());
                }
                hasher.update(&buf[..n]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return BinaryReadOutcome::Io(format!("read_error:{:?}", e.kind())),
        }
    }
    BinaryReadOutcome::Hash(encode_hex_lower(&hasher.finalize()))
}

const OTHER_PLATFORM_TOKENS: &[&str] = &[
    "macos-arm64",
    "macos-aarch64",
    "macos-x86_64",
    "apple-darwin",
    "linux-x86_64",
    "linux-aarch64",
    "linux-arm64",
    "unknown-linux",
    "windows",
];

fn current_host_platform_tokens() -> &'static [&'static str] {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => &["macos-arm64", "macos-aarch64", "aarch64-apple-darwin"],
        ("macos", "x86_64") => &["macos-x86_64", "x86_64-apple-darwin"],
        ("linux", "aarch64") => &["linux-aarch64", "linux-arm64", "aarch64-unknown-linux"],
        ("linux", "x86_64") => &["linux-x86_64", "x86_64-unknown-linux"],
        _ => &[],
    }
}

fn is_foreign_platform_entry(entry_name: &str) -> bool {
    let host_tokens = current_host_platform_tokens();
    if host_tokens.iter().any(|tok| entry_name.contains(tok)) {
        return false;
    }
    OTHER_PLATFORM_TOKENS
        .iter()
        .any(|tok| entry_name.contains(tok))
}

/// Extracted `subject[*].digest.sha256` entries from one or more in-toto DSSE `.intoto.jsonl`
/// or Sigstore bundle JSON documents.
#[derive(Clone, Debug, Default)]
pub struct SlsaSubjectManifest {
    by_name: BTreeMap<String, String>,
    by_basename: BTreeMap<String, Vec<(String, String)>>,
}

impl SlsaSubjectManifest {
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        let mut manifest = Self::default();
        manifest.ingest_str(raw)?;
        if manifest.by_name.is_empty() {
            return Err("SLSA bundle contained zero valid subject digests".to_owned());
        }
        Ok(manifest)
    }

    pub fn load_file(path: &Path) -> Result<Self, String> {
        let raw = read_regular_utf8_nofollow(path, MAX_SLSA_BUNDLE_BYTES)?;
        Self::parse_str(&raw)
    }

    pub fn ingest_str(&mut self, raw: &str) -> Result<(), String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("SLSA bundle is empty".to_owned());
        }
        // Try parsing entire file as a single JSON document first (e.g. pretty-printed Sigstore bundle or DSSE JSON).
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            self.ingest_json_value(&val)?;
            return Ok(());
        }
        // Otherwise parse as JSONL (`.intoto.jsonl` with one DSSE envelope or bundle per line).
        let mut parsed_lines = 0usize;
        for (idx, line) in raw.lines().enumerate() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            let val: Value = serde_json::from_str(l)
                .map_err(|e| format!("invalid JSON on SLSA line {}: {e}", idx + 1))?;
            self.ingest_json_value(&val)?;
            parsed_lines += 1;
        }
        if parsed_lines == 0 {
            return Err("SLSA JSONL file contained no entries".to_owned());
        }
        Ok(())
    }

    fn ingest_json_value(&mut self, val: &Value) -> Result<(), String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "SLSA bundle document must be a JSON object".to_owned())?;

        // 1. Sigstore bundle wrapping `dsseEnvelope`
        if let Some(dsse) = obj.get("dsseEnvelope") {
            return self.ingest_dsse_envelope(dsse);
        }
        // 2. Direct DSSE envelope (`payload` base64 + `payloadType`)
        if obj.contains_key("payload") && obj.contains_key("payloadType") {
            return self.ingest_dsse_envelope(val);
        }
        // 3. Direct in-toto Statement (`subject` array)
        if obj.contains_key("subject") {
            return self.ingest_statement(val);
        }
        Err(
            "unrecognized SLSA bundle structure (expected dsseEnvelope, DSSE payload, or in-toto Statement)"
                .to_owned(),
        )
    }

    fn ingest_dsse_envelope(&mut self, dsse: &Value) -> Result<(), String> {
        let obj = dsse
            .as_object()
            .ok_or_else(|| "dsseEnvelope must be a JSON object".to_owned())?;
        let payload_type = obj
            .get("payloadType")
            .and_then(Value::as_str)
            .ok_or_else(|| "DSSE envelope missing string payloadType".to_owned())?;
        if !payload_type.contains("in-toto") {
            return Err(format!("unexpected DSSE payloadType `{payload_type}`"));
        }
        let payload_b64 = obj
            .get("payload")
            .and_then(Value::as_str)
            .ok_or_else(|| "DSSE envelope missing string base64 payload".to_owned())?;
        let decoded = decode_base64_payload(payload_b64)?;
        if decoded.len() as u64 > MAX_SLSA_BUNDLE_BYTES {
            return Err("decoded DSSE payload exceeds size limit".to_owned());
        }
        let stmt: Value = serde_json::from_slice(&decoded)
            .map_err(|e| format!("parse decoded DSSE in-toto payload JSON: {e}"))?;
        self.ingest_statement(&stmt)
    }

    fn ingest_statement(&mut self, stmt: &Value) -> Result<(), String> {
        let obj = stmt
            .as_object()
            .ok_or_else(|| "in-toto statement must be a JSON object".to_owned())?;
        let stmt_type = obj
            .get("_type")
            .and_then(Value::as_str)
            .ok_or_else(|| "in-toto statement missing string `_type`".to_owned())?;
        if !matches!(
            stmt_type,
            "https://in-toto.io/Statement/v1" | "https://in-toto.io/Statement/v0.1"
        ) {
            return Err(format!(
                "unsupported in-toto statement `_type` `{stmt_type}`"
            ));
        }
        let pred_type = obj
            .get("predicateType")
            .and_then(Value::as_str)
            .ok_or_else(|| "in-toto statement missing string `predicateType`".to_owned())?;
        if !matches!(
            pred_type,
            "https://slsa.dev/provenance/v1" | "https://slsa.dev/provenance/v0.2"
        ) {
            return Err(format!(
                "unsupported in-toto statement `predicateType` `{pred_type}`"
            ));
        }
        let subjects = obj
            .get("subject")
            .and_then(Value::as_array)
            .ok_or_else(|| "in-toto statement missing `subject` array".to_owned())?;
        if subjects.is_empty() {
            return Err("in-toto statement `subject` array is empty".to_owned());
        }
        for (idx, sub) in subjects.iter().enumerate() {
            let sobj = sub
                .as_object()
                .ok_or_else(|| format!("subject[{idx}] must be a JSON object"))?;
            let raw_name = sobj
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .ok_or_else(|| format!("subject[{idx}] missing string `name`"))?;
            let norm = raw_name.strip_prefix("./").unwrap_or(raw_name);
            if norm.is_empty() || norm.contains("..") {
                return Err(format!("invalid subject[{idx}].name `{raw_name}`"));
            }
            let sha = sobj
                .get("digest")
                .and_then(Value::as_object)
                .and_then(|d| d.get("sha256"))
                .and_then(Value::as_str)
                .map(str::trim)
                .ok_or_else(|| format!("subject[{idx}] missing string `digest.sha256`"))?;
            if !is_valid_sha256_hex(sha) {
                return Err(format!("subject[{idx}] has invalid sha256 hex"));
            }
            let sha_lower = sha.to_ascii_lowercase();
            if let Some(prev) = self.by_name.get(norm)
                && prev != &sha_lower
            {
                return Err(format!(
                    "conflicting SLSA subject sha256 digests for `{norm}`"
                ));
            }
            self.by_name.insert(norm.to_owned(), sha_lower.clone());
            if let Some(base) = Path::new(norm).file_name().and_then(|s| s.to_str()) {
                let list = self.by_basename.entry(base.to_owned()).or_default();
                let item = (norm.to_owned(), sha_lower);
                if !list.contains(&item) {
                    list.push(item);
                }
            }
        }
        Ok(())
    }

    pub fn resolve_expected_hash(&self, lookup_name: &str) -> Result<String, String> {
        let norm = lookup_name.strip_prefix("./").unwrap_or(lookup_name);
        if let Some(h) = self.by_name.get(norm) {
            return Ok(h.clone());
        }
        let base = Path::new(norm)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(norm);
        let Some(entries) = self.by_basename.get(base) else {
            return Err(format!("binary `{base}` absent from SLSA subjects"));
        };
        let applicable: Vec<&(String, String)> = entries
            .iter()
            .filter(|(n, _)| !is_foreign_platform_entry(n))
            .collect();
        if applicable.is_empty() {
            return Err(format!(
                "binary `{base}` has only foreign-platform entries in SLSA subjects"
            ));
        }
        let unique: BTreeSet<&str> = applicable.iter().map(|(_, h)| h.as_str()).collect();
        if unique.len() == 1 {
            return Ok((*unique.iter().next().unwrap()).to_owned());
        }
        let tokens = current_host_platform_tokens();
        let host_matches: BTreeSet<&str> = applicable
            .iter()
            .filter(|(n, _)| tokens.iter().any(|tok| n.contains(tok)))
            .map(|(_, h)| h.as_str())
            .collect();
        if host_matches.len() == 1 {
            return Ok((*host_matches.iter().next().unwrap()).to_owned());
        }
        Err(format!(
            "ambiguous SLSA subject entries for basename `{base}`"
        ))
    }

    pub fn host_expected_binaries(&self) -> Result<Vec<(String, String)>, String> {
        let host_tokens = current_host_platform_tokens();
        let mut out = Vec::new();
        for (base, entries) in &self.by_basename {
            let host_hashes: BTreeSet<&str> = entries
                .iter()
                .filter(|(n, _)| host_tokens.iter().any(|tok| n.contains(tok)))
                .map(|(_, h)| h.as_str())
                .collect();
            if host_hashes.len() == 1 {
                out.push((
                    base.clone(),
                    (*host_hashes.iter().next().unwrap()).to_owned(),
                ));
                continue;
            }
            if host_hashes.len() > 1 {
                return Err(format!(
                    "conflicting host-platform SLSA subject digests for basename `{base}` ({} distinct hashes)",
                    host_hashes.len()
                ));
            }
            let any_platform_tagged = entries
                .iter()
                .any(|(n, _)| OTHER_PLATFORM_TOKENS.iter().any(|tok| n.contains(tok)));
            if !any_platform_tagged {
                let unique: BTreeSet<&str> = entries.iter().map(|(_, h)| h.as_str()).collect();
                if unique.len() == 1 {
                    out.push((base.clone(), (*unique.iter().next().unwrap()).to_owned()));
                } else if unique.len() > 1 {
                    return Err(format!(
                        "conflicting untagged SLSA subject digests for basename `{base}` ({} distinct hashes)",
                        unique.len()
                    ));
                }
            }
        }
        Ok(out)
    }
}

fn load_sums_file_nofollow(path: &Path) -> Result<ReleaseSumsManifest, String> {
    let raw = read_regular_utf8_nofollow(path, MAX_SUMS_FILE_BYTES)?;
    ReleaseSumsManifest::parse_str(&raw, "sums-manifest")
}

/// Audit installed binaries inside `req.bin_dir` against release SHA256SUMS manifests and/or
/// SLSA in-toto DSSE bundles. Fail-closed on missing binary, 1-byte SHA-256 tamper, SLSA subject
/// mismatch, symlinked binary, conflicting hashes, invalid sums signature, or empty target set.
pub fn check_binary_drift(req: &BinaryDriftCheckRequest) -> Result<BinaryDriftReportV1, String> {
    if req.sums_files.is_empty() && req.slsa_bundles.is_empty() {
        return Err(
            "binary-drift check requires at least one --sums-file or --slsa-bundle".to_owned(),
        );
    }
    reject_symlink_ancestors_and_parent_traversal(&req.bin_dir)?;
    let dir_meta =
        fs::symlink_metadata(&req.bin_dir).map_err(|e| format!("stat --bin-dir failed: {e}"))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err("refusing symlink or non-directory --bin-dir".to_owned());
    }

    let mut sums_manifests = Vec::with_capacity(req.sums_files.len());
    let sums_signature_verified = match (&req.sums_sig_file, &req.sums_public_hex_file) {
        (Some(sig_path), Some(pk_path)) => {
            if req.sums_files.len() != 1 {
                return Err(
                    "--sums-sig-file and --sums-public-hex-file require exactly one --sums-file"
                        .to_owned(),
                );
            }
            let pk_raw = read_regular_utf8_nofollow(pk_path, MAX_SIG_FILE_BYTES)?;
            let pk_bytes = decode_hex_fixed::<32>(pk_raw.trim())
                .map_err(|e| format!("invalid --sums-public-hex-file: {e}"))?;
            let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| {
                "invalid Ed25519 verifying key in --sums-public-hex-file".to_owned()
            })?;
            let sig_raw = read_regular_utf8_nofollow(sig_path, MAX_SIG_FILE_BYTES)?;
            let sums_raw = read_regular_utf8_nofollow(&req.sums_files[0], MAX_SUMS_FILE_BYTES)?;
            verify_sums_manifest_signature(sums_raw.as_bytes(), &sig_raw, &vk)?;
            sums_manifests.push(ReleaseSumsManifest::parse_str(&sums_raw, "sums-manifest")?);
            true
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(
                "--sums-sig-file and --sums-public-hex-file must both be specified together"
                    .to_owned(),
            );
        }
        (None, None) => {
            for sf in &req.sums_files {
                sums_manifests.push(load_sums_file_nofollow(sf)?);
            }
            false
        }
    };

    let mut slsa_manifests = Vec::with_capacity(req.slsa_bundles.len());
    for sb in &req.slsa_bundles {
        slsa_manifests.push(SlsaSubjectManifest::load_file(sb)?);
    }

    let target_binaries: Vec<String> = if !req.binaries.is_empty() {
        let mut dedup = BTreeSet::new();
        for b in &req.binaries {
            validate_clean_binary_name(b)?;
            dedup.insert(b.clone());
        }
        dedup.into_iter().collect()
    } else {
        let mut discovered = BTreeSet::new();
        for m in &sums_manifests {
            for (name, _) in m.host_expected_binaries()? {
                if validate_clean_binary_name(&name).is_ok() {
                    discovered.insert(name);
                }
            }
        }
        for s in &slsa_manifests {
            for (name, _) in s.host_expected_binaries()? {
                if validate_clean_binary_name(&name).is_ok() {
                    discovered.insert(name);
                }
            }
        }
        discovered.into_iter().collect()
    };

    if target_binaries.is_empty() {
        return Err(
            "no host-applicable binaries found to check (specify --binary NAME)".to_owned(),
        );
    }
    if target_binaries.len() > MAX_DRIFT_BINARIES {
        return Err(format!(
            "target binary count ({}) exceeds max {MAX_DRIFT_BINARIES}",
            target_binaries.len()
        ));
    }

    let mut entries = Vec::with_capacity(target_binaries.len());
    let mut drift_count = 0usize;

    for bin_name in target_binaries {
        // Resolve expected SHA-256 across all sums manifests (detecting conflicts fail-closed).
        let mut sums_expected: Option<String> = None;
        let mut sums_conflict = false;
        if !sums_manifests.is_empty() {
            for m in &sums_manifests {
                match m.resolve_expected_hash(&bin_name) {
                    Ok(h) => {
                        if let Some(prev) = &sums_expected {
                            if prev != &h {
                                sums_conflict = true;
                            }
                        } else {
                            sums_expected = Some(h);
                        }
                    }
                    Err(e) if e.contains("ambiguous") => {
                        return Err(e);
                    }
                    Err(_) => {}
                }
            }
        }

        // Resolve expected SHA-256 across all SLSA bundles (detecting conflicts fail-closed).
        let mut slsa_expected: Option<String> = None;
        let mut slsa_conflict = false;
        if !slsa_manifests.is_empty() {
            for s in &slsa_manifests {
                match s.resolve_expected_hash(&bin_name) {
                    Ok(h) => {
                        if let Some(prev) = &slsa_expected {
                            if prev != &h {
                                slsa_conflict = true;
                            }
                        } else {
                            slsa_expected = Some(h);
                        }
                    }
                    Err(e) if e.contains("ambiguous") => {
                        return Err(e);
                    }
                    Err(_) => {}
                }
            }
        }

        let bin_path = req.bin_dir.join(&bin_name);
        let entry = match sha256_regular_binary_nofollow(&bin_path) {
            BinaryReadOutcome::Missing => BinaryDriftEntry {
                binary: bin_name,
                status: BinaryDriftStatus::MissingBinary,
                expected_sha256: sums_expected,
                slsa_expected_sha256: slsa_expected,
                actual_sha256: None,
                detail: "installed_binary_missing".to_owned(),
            },
            BinaryReadOutcome::Symlink => BinaryDriftEntry {
                binary: bin_name,
                status: BinaryDriftStatus::SymlinkRejected,
                expected_sha256: sums_expected,
                slsa_expected_sha256: slsa_expected,
                actual_sha256: None,
                detail: "installed_binary_is_symlink_rejected".to_owned(),
            },
            BinaryReadOutcome::Io(reason) => BinaryDriftEntry {
                binary: bin_name,
                status: BinaryDriftStatus::IoError,
                expected_sha256: sums_expected,
                slsa_expected_sha256: slsa_expected,
                actual_sha256: None,
                detail: reason,
            },
            BinaryReadOutcome::Hash(actual) => {
                if sums_conflict {
                    BinaryDriftEntry {
                        binary: bin_name,
                        status: BinaryDriftStatus::Sha256Mismatch,
                        expected_sha256: sums_expected,
                        slsa_expected_sha256: slsa_expected,
                        actual_sha256: Some(actual),
                        detail: "conflicting_sums_manifests".to_owned(),
                    }
                } else if !sums_manifests.is_empty() && sums_expected.is_none() {
                    BinaryDriftEntry {
                        binary: bin_name,
                        status: BinaryDriftStatus::UnlistedBinary,
                        expected_sha256: None,
                        slsa_expected_sha256: slsa_expected,
                        actual_sha256: Some(actual),
                        detail: "binary_not_listed_in_sums_manifest".to_owned(),
                    }
                } else if let Some(exp) = &sums_expected
                    && exp != &actual
                {
                    BinaryDriftEntry {
                        binary: bin_name,
                        status: BinaryDriftStatus::Sha256Mismatch,
                        expected_sha256: sums_expected,
                        slsa_expected_sha256: slsa_expected,
                        actual_sha256: Some(actual),
                        detail: "sha256_mismatch_detected".to_owned(),
                    }
                } else if slsa_conflict {
                    BinaryDriftEntry {
                        binary: bin_name,
                        status: BinaryDriftStatus::SlsaSubjectMismatch,
                        expected_sha256: sums_expected,
                        slsa_expected_sha256: slsa_expected,
                        actual_sha256: Some(actual),
                        detail: "conflicting_slsa_bundle_subjects".to_owned(),
                    }
                } else if !slsa_manifests.is_empty() && slsa_expected.is_none() {
                    BinaryDriftEntry {
                        binary: bin_name,
                        status: BinaryDriftStatus::SlsaSubjectMismatch,
                        expected_sha256: sums_expected,
                        slsa_expected_sha256: None,
                        actual_sha256: Some(actual),
                        detail: "binary_absent_from_slsa_subjects".to_owned(),
                    }
                } else if let Some(slsa_exp) = &slsa_expected
                    && slsa_exp != &actual
                {
                    BinaryDriftEntry {
                        binary: bin_name,
                        status: BinaryDriftStatus::SlsaSubjectMismatch,
                        expected_sha256: sums_expected,
                        slsa_expected_sha256: slsa_expected,
                        actual_sha256: Some(actual),
                        detail: "slsa_subject_digest_mismatch".to_owned(),
                    }
                } else {
                    BinaryDriftEntry {
                        binary: bin_name,
                        status: BinaryDriftStatus::Ok,
                        expected_sha256: sums_expected,
                        slsa_expected_sha256: slsa_expected,
                        actual_sha256: Some(actual),
                        detail: "verified_exact_sha256_match".to_owned(),
                    }
                }
            }
        };

        if entry.status != BinaryDriftStatus::Ok {
            drift_count += 1;
        }
        entries.push(entry);
    }

    let checked_count = entries.len();
    let passed = checked_count > 0 && drift_count == 0;
    let slsa_signatures_verified = false;
    let signature_warning = match (sums_signature_verified, !slsa_manifests.is_empty()) {
        (false, true) => Some(
            "unsigned SHA256SUMS manifest and unverified SLSA DSSE envelope signatures (verify SLSA bundles externally with cosign or gh attestation verify)"
                .to_owned(),
        ),
        (false, false) => Some(
            "unsigned SHA256SUMS manifest; pass --sums-sig-file and --sums-public-hex-file for cryptographic verification"
                .to_owned(),
        ),
        (true, true) => Some(
            "SLSA DSSE envelope signatures are not verified externally (verify SLSA bundles with cosign or gh attestation verify)"
                .to_owned(),
        ),
        (true, false) => None,
    };
    let evidence_tier = if passed && sums_signature_verified {
        "tier1_physical_hardware".to_owned()
    } else {
        "tier3_formal_unit".to_owned()
    };
    let report = BinaryDriftReportV1 {
        schema_version: BINARY_DRIFT_REPORT_SCHEMA_V1.to_owned(),
        checked_at_unix: req.now_unix,
        host_os: std::env::consts::OS.to_owned(),
        host_arch: std::env::consts::ARCH.to_owned(),
        evidence_tier,
        passed,
        sums_signature_verified,
        slsa_signatures_verified,
        signature_warning,
        checked_count,
        drift_count,
        sums_manifest_count: sums_manifests.len(),
        slsa_bundle_count: slsa_manifests.len(),
        entries,
    };

    let serialized = serde_json::to_string(&report.to_json_value()).map_err(|e| e.to_string())?;
    if contains_secret_like_token(&serialized) || contains_local_path_leak(&serialized) {
        return Err(
            "refusing binary drift report containing secret token or local host path".to_owned(),
        );
    }
    Ok(report)
}

pub fn write_binary_drift_report_file(
    report: &BinaryDriftReportV1,
    out_path: &Path,
) -> Result<(), String> {
    reject_symlink_ancestors_and_parent_traversal(out_path)?;
    let serialized = serde_json::to_string_pretty(&report.to_json_value())
        .map_err(|e| format!("serialize binary drift report: {e}"))?;
    if contains_secret_like_token(&serialized) || contains_local_path_leak(&serialized) {
        return Err(
            "refusing binary drift report containing secret token or local host path".to_owned(),
        );
    }
    write_dr_atomic_0600(out_path, format!("{serialized}\n").as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_b64_test(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn lv84_binary_drift_detects_1byte_tamper_missing_symlink_and_slsa_dsse_mismatch() {
        let base =
            std::env::temp_dir().join(format!("veil-binary-drift-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let bin_dir = base.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        let bin_bytes = b"\x7fELF-fake-veil-proxy-binary-v1.0.0";
        let bin_path = bin_dir.join("veil-proxy");
        fs::write(&bin_path, bin_bytes).unwrap();
        let expected_sha = encode_hex_lower(&Sha256::digest(bin_bytes));

        // Release SHA256SUMS manifest
        let sums_path = base.join("BINARIES.SHA256SUMS");
        fs::write(&sums_path, format!("{expected_sha}  veil-proxy\n")).unwrap();

        // SLSA in-toto DSSE `.intoto.jsonl` bundle
        let stmt = json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {
                    "name": "veil-proxy",
                    "digest": { "sha256": expected_sha }
                }
            ],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {}
        });
        let dsse_payload_b64 = encode_b64_test(stmt.to_string().as_bytes());
        let slsa_dsse_path = base.join("provenance.intoto.jsonl");
        fs::write(
            &slsa_dsse_path,
            format!(
                "{}\n",
                json!({
                    "payloadType": "application/vnd.in-toto+json",
                    "payload": dsse_payload_b64,
                    "signatures": []
                })
            ),
        )
        .unwrap();

        // Also test Sigstore bundle wrapper format (`dsseEnvelope`).
        let sigstore_bundle_path = base.join("bundle.sigstore.json");
        fs::write(
            &sigstore_bundle_path,
            serde_json::to_string_pretty(&json!({
                "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2",
                "dsseEnvelope": {
                    "payloadType": "application/vnd.in-toto+json",
                    "payload": dsse_payload_b64,
                    "signatures": []
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // 1. Intact binary against unsigned sums + SLSA DSSE + Sigstore bundle -> PASS,
        //    but honest evidence_tier MUST be `tier3_formal_unit` with signature_warning!
        let ok_report = check_binary_drift(&BinaryDriftCheckRequest {
            bin_dir: bin_dir.clone(),
            sums_files: vec![sums_path.clone()],
            sums_sig_file: None,
            sums_public_hex_file: None,
            slsa_bundles: vec![slsa_dsse_path.clone(), sigstore_bundle_path],
            binaries: vec!["veil-proxy".to_owned()],
            now_unix: 1_800_000_100,
        })
        .unwrap();
        assert!(ok_report.passed);
        assert!(!ok_report.sums_signature_verified);
        assert!(!ok_report.slsa_signatures_verified);
        assert!(ok_report.signature_warning.is_some());
        assert_eq!(ok_report.evidence_tier, "tier3_formal_unit");
        assert_eq!(ok_report.checked_count, 1);
        assert_eq!(ok_report.drift_count, 0);
        assert_eq!(ok_report.entries[0].status, BinaryDriftStatus::Ok);
        let ok_json = serde_json::to_string(&ok_report.to_json_value()).unwrap();
        assert!(!contains_local_path_leak(&ok_json));
        assert!(!contains_secret_like_token(&ok_json));

        // 2. Auto-discovery without explicit --binary succeeds too.
        let auto_report = check_binary_drift(&BinaryDriftCheckRequest {
            bin_dir: bin_dir.clone(),
            sums_files: vec![sums_path.clone()],
            sums_sig_file: None,
            sums_public_hex_file: None,
            slsa_bundles: vec![slsa_dsse_path.clone()],
            binaries: vec![],
            now_unix: 1_800_000_101,
        })
        .unwrap();
        assert!(auto_report.passed);
        assert_eq!(auto_report.checked_count, 1);

        // 3. 1-byte tamper in installed binary -> 100% Fail-Closed `sha256_mismatch`!
        let mut tampered = bin_bytes.to_vec();
        let last_idx = tampered.len() - 1;
        tampered[last_idx] ^= 0x01;
        fs::write(&bin_path, &tampered).unwrap();
        let tamper_report = check_binary_drift(&BinaryDriftCheckRequest {
            bin_dir: bin_dir.clone(),
            sums_files: vec![sums_path.clone()],
            sums_sig_file: None,
            sums_public_hex_file: None,
            slsa_bundles: vec![slsa_dsse_path.clone()],
            binaries: vec!["veil-proxy".to_owned()],
            now_unix: 1_800_000_102,
        })
        .unwrap();
        assert!(!tamper_report.passed);
        assert_eq!(tamper_report.drift_count, 1);
        assert_eq!(
            tamper_report.entries[0].status,
            BinaryDriftStatus::Sha256Mismatch
        );

        // Restore intact binary and verify SLSA-only mismatch fails closed with `slsa_subject_mismatch`.
        fs::write(&bin_path, bin_bytes).unwrap();
        let bad_stmt = json!({
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [
                {
                    "name": "veil-proxy",
                    "digest": { "sha256": "f".repeat(64) }
                }
            ]
        });
        let bad_slsa_path = base.join("bad.intoto.jsonl");
        fs::write(
            &bad_slsa_path,
            format!(
                "{}\n",
                json!({
                    "payloadType": "application/vnd.in-toto+json",
                    "payload": encode_b64_test(bad_stmt.to_string().as_bytes()),
                    "signatures": []
                })
            ),
        )
        .unwrap();
        let slsa_mismatch = check_binary_drift(&BinaryDriftCheckRequest {
            bin_dir: bin_dir.clone(),
            sums_files: vec![sums_path.clone()],
            sums_sig_file: None,
            sums_public_hex_file: None,
            slsa_bundles: vec![bad_slsa_path],
            binaries: vec!["veil-proxy".to_owned()],
            now_unix: 1_800_000_103,
        })
        .unwrap();
        assert!(!slsa_mismatch.passed);
        assert_eq!(
            slsa_mismatch.entries[0].status,
            BinaryDriftStatus::SlsaSubjectMismatch
        );

        // 4. Missing binary -> Fail-Closed `missing_binary`.
        let missing_report = check_binary_drift(&BinaryDriftCheckRequest {
            bin_dir: bin_dir.clone(),
            sums_files: vec![sums_path.clone()],
            sums_sig_file: None,
            sums_public_hex_file: None,
            slsa_bundles: vec![],
            binaries: vec!["veil-warden".to_owned()],
            now_unix: 1_800_000_104,
        })
        .unwrap();
        assert!(!missing_report.passed);
        assert_eq!(
            missing_report.entries[0].status,
            BinaryDriftStatus::MissingBinary
        );

        // 5. Symlinked binary -> Fail-Closed `symlink_rejected`.
        #[cfg(unix)]
        {
            let link_path = bin_dir.join("veil-link");
            std::os::unix::fs::symlink(&bin_path, &link_path).unwrap();
            let link_sums = base.join("LINK.SHA256SUMS");
            fs::write(&link_sums, format!("{expected_sha}  veil-link\n")).unwrap();
            let link_report = check_binary_drift(&BinaryDriftCheckRequest {
                bin_dir: bin_dir.clone(),
                sums_files: vec![link_sums],
                sums_sig_file: None,
                sums_public_hex_file: None,
                slsa_bundles: vec![],
                binaries: vec!["veil-link".to_owned()],
                now_unix: 1_800_000_105,
            })
            .unwrap();
            assert!(!link_report.passed);
            assert_eq!(
                link_report.entries[0].status,
                BinaryDriftStatus::SymlinkRejected
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r1_11_signed_sums_manifest_upgrades_to_tier1_and_rejects_tamper_or_wrong_key() {
        let base =
            std::env::temp_dir().join(format!("veil-binary-drift-r1-11-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let bin_dir = base.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        let bin_bytes = b"\x7fELF-signed-sums-test-binary";
        fs::write(bin_dir.join("veil-proxy"), bin_bytes).unwrap();
        let expected_sha = encode_hex_lower(&Sha256::digest(bin_bytes));

        let sums_path = base.join("BINARIES.SHA256SUMS");
        fs::write(&sums_path, format!("{expected_sha}  veil-proxy\n")).unwrap();

        let sk = SigningKey::from_bytes(&[91u8; 32]);
        let vk = sk.verifying_key();
        let pk_path = base.join("sums.pk.hex");
        fs::write(&pk_path, format!("{}\n", encode_hex_lower(vk.as_bytes()))).unwrap();
        let sig_path = base.join("BINARIES.SHA256SUMS.sig");
        let sig_hex = sign_sums_manifest_file(&sums_path, &sk, &sig_path).unwrap();
        assert_eq!(sig_hex.len(), 128);

        // 1. Valid Ed25519 signature over sums manifest (without unverified SLSA bundle) -> Tier 1 + no warning!
        let signed_report = check_binary_drift(&BinaryDriftCheckRequest {
            bin_dir: bin_dir.clone(),
            sums_files: vec![sums_path.clone()],
            sums_sig_file: Some(sig_path.clone()),
            sums_public_hex_file: Some(pk_path.clone()),
            slsa_bundles: vec![],
            binaries: vec!["veil-proxy".to_owned()],
            now_unix: 1_800_000_200,
        })
        .unwrap();
        assert!(signed_report.passed);
        assert!(signed_report.sums_signature_verified);
        assert!(!signed_report.slsa_signatures_verified);
        assert_eq!(signed_report.signature_warning, None);
        assert_eq!(signed_report.evidence_tier, "tier1_physical_hardware");

        // 2. Providing SLSA bundle alongside verified sums still marks slsa_signatures_verified=false + warning.
        let stmt = json!({
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [{ "name": "veil-proxy", "digest": { "sha256": expected_sha } }]
        });
        let slsa_path = base.join("prov.intoto.jsonl");
        fs::write(
            &slsa_path,
            format!(
                "{}\n",
                json!({
                    "payloadType": "application/vnd.in-toto+json",
                    "payload": encode_b64_test(stmt.to_string().as_bytes()),
                    "signatures": []
                })
            ),
        )
        .unwrap();
        let with_slsa = check_binary_drift(&BinaryDriftCheckRequest {
            bin_dir: bin_dir.clone(),
            sums_files: vec![sums_path.clone()],
            sums_sig_file: Some(sig_path.clone()),
            sums_public_hex_file: Some(pk_path.clone()),
            slsa_bundles: vec![slsa_path],
            binaries: vec!["veil-proxy".to_owned()],
            now_unix: 1_800_000_201,
        })
        .unwrap();
        assert!(with_slsa.passed);
        assert!(with_slsa.sums_signature_verified);
        assert!(!with_slsa.slsa_signatures_verified);
        assert!(with_slsa.signature_warning.is_some());
        assert_eq!(with_slsa.evidence_tier, "tier1_physical_hardware");

        // 3. Wrong public key or tampered sums manifest must fail closed!
        let wrong_vk = SigningKey::from_bytes(&[92u8; 32]).verifying_key();
        let wrong_pk_path = base.join("wrong.pk.hex");
        fs::write(
            &wrong_pk_path,
            format!("{}\n", encode_hex_lower(wrong_vk.as_bytes())),
        )
        .unwrap();
        assert!(
            check_binary_drift(&BinaryDriftCheckRequest {
                bin_dir: bin_dir.clone(),
                sums_files: vec![sums_path.clone()],
                sums_sig_file: Some(sig_path.clone()),
                sums_public_hex_file: Some(wrong_pk_path),
                slsa_bundles: vec![],
                binaries: vec!["veil-proxy".to_owned()],
                now_unix: 1_800_000_202,
            })
            .is_err()
        );

        // Tamper 1 byte in BINARIES.SHA256SUMS after signing -> Err!
        fs::write(&sums_path, format!("{expected_sha}  veil-proxy \n")).unwrap();
        assert!(
            check_binary_drift(&BinaryDriftCheckRequest {
                bin_dir: bin_dir.clone(),
                sums_files: vec![sums_path.clone()],
                sums_sig_file: Some(sig_path.clone()),
                sums_public_hex_file: Some(pk_path.clone()),
                slsa_bundles: vec![],
                binaries: vec!["veil-proxy".to_owned()],
                now_unix: 1_800_000_203,
            })
            .is_err()
        );

        // Providing only --sums-sig-file without --sums-public-hex-file must fail closed.
        assert!(
            check_binary_drift(&BinaryDriftCheckRequest {
                bin_dir: bin_dir.clone(),
                sums_files: vec![sums_path],
                sums_sig_file: Some(sig_path),
                sums_public_hex_file: None,
                slsa_bundles: vec![],
                binaries: vec!["veil-proxy".to_owned()],
                now_unix: 1_800_000_204,
            })
            .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r1_12_conflicting_sums_manifest_entries_fail_closed_in_binary_drift() {
        let base =
            std::env::temp_dir().join(format!("veil-binary-drift-r1-12-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let bin_dir = base.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let bin_bytes = b"binary-content";
        fs::write(bin_dir.join("veil-proxy"), bin_bytes).unwrap();
        let h1 = encode_hex_lower(&Sha256::digest(bin_bytes));
        let h2 = "b".repeat(64);

        let conflicting_sums = base.join("CONFLICT.SHA256SUMS");
        fs::write(
            &conflicting_sums,
            format!("{h1}  dir-a/veil-proxy\n{h2}  dir-b/veil-proxy\n"),
        )
        .unwrap();

        // Auto-discovery must fail closed with Err (never silently skip conflicting basename).
        let err_auto = check_binary_drift(&BinaryDriftCheckRequest {
            bin_dir: bin_dir.clone(),
            sums_files: vec![conflicting_sums.clone()],
            sums_sig_file: None,
            sums_public_hex_file: None,
            slsa_bundles: vec![],
            binaries: vec![],
            now_unix: 1_800_000_300,
        })
        .unwrap_err();
        assert!(
            err_auto.contains("conflicting"),
            "unexpected auto conflict err: {err_auto}"
        );

        // Explicit --binary must also fail closed with Err.
        let err_explicit = check_binary_drift(&BinaryDriftCheckRequest {
            bin_dir,
            sums_files: vec![conflicting_sums],
            sums_sig_file: None,
            sums_public_hex_file: None,
            slsa_bundles: vec![],
            binaries: vec!["veil-proxy".to_owned()],
            now_unix: 1_800_000_301,
        })
        .unwrap_err();
        assert!(
            err_explicit.contains("ambiguous"),
            "unexpected explicit conflict err: {err_explicit}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r1_13_canonical_base64_and_strict_intoto_statement_types() {
        // 1. Valid canonical standard and URL-safe base64 decode cleanly.
        assert_eq!(decode_base64_payload("QQ==").unwrap(), b"A");
        assert_eq!(decode_base64_payload("QUI=").unwrap(), b"AB");
        assert_eq!(decode_base64_payload("+/8=").unwrap(), vec![0xfb, 0xff]);
        assert_eq!(decode_base64_payload("-_8=").unwrap(), vec![0xfb, 0xff]);

        // 2. Non-canonical trailing padding bits MUST be rejected (`==` with low 4 bits != 0, `=` with low 2 bits != 0).
        // "QR==" has b='R'=17 (0b010001), low 4 bits = 0b0001 != 0.
        let err_pad2 = decode_base64_payload("QR==").unwrap_err();
        assert!(err_pad2.contains("non-canonical"), "err: {err_pad2}");
        // "QUJ=" has c='J'=9 (0b001001), low 2 bits = 0b01 != 0.
        let err_pad1 = decode_base64_payload("QUJ=").unwrap_err();
        assert!(err_pad1.contains("non-canonical"), "err: {err_pad1}");

        // 3. Mixed standard (+/) and URL-safe (-_) alphabets MUST be rejected.
        let err_mix1 = decode_base64_payload("+_8=").unwrap_err();
        assert!(err_mix1.contains("mixes"), "err: {err_mix1}");
        let err_mix2 = decode_base64_payload("-/8=").unwrap_err();
        assert!(err_mix2.contains("mixes"), "err: {err_mix2}");

        // 4. Strictly validate in-toto `_type` and `predicateType`.
        let good_sha = "a".repeat(64);
        let valid_v01 = json!({
            "_type": "https://in-toto.io/Statement/v0.1",
            "predicateType": "https://slsa.dev/provenance/v0.2",
            "subject": [{ "name": "veil-proxy", "digest": { "sha256": good_sha } }]
        });
        assert!(SlsaSubjectManifest::parse_str(&valid_v01.to_string()).is_ok());

        for bad_stmt in [
            // Missing `_type`
            json!({
                "predicateType": "https://slsa.dev/provenance/v1",
                "subject": [{ "name": "veil-proxy", "digest": { "sha256": good_sha } }]
            }),
            // Invalid `_type`
            json!({
                "_type": "https://evil.example/Statement/v1",
                "predicateType": "https://slsa.dev/provenance/v1",
                "subject": [{ "name": "veil-proxy", "digest": { "sha256": good_sha } }]
            }),
            // Missing `predicateType`
            json!({
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{ "name": "veil-proxy", "digest": { "sha256": good_sha } }]
            }),
            // Invalid `predicateType`
            json!({
                "_type": "https://in-toto.io/Statement/v1",
                "predicateType": "https://evil.example/predicate/v1",
                "subject": [{ "name": "veil-proxy", "digest": { "sha256": good_sha } }]
            }),
        ] {
            assert!(
                SlsaSubjectManifest::parse_str(&bad_stmt.to_string()).is_err(),
                "invalid statement must be rejected: {bad_stmt}"
            );
        }
    }

    #[test]
    fn r2a_07_symlink_ancestor_directories_fail_closed_in_binary_drift() {
        #[cfg(unix)]
        {
            let base = std::env::temp_dir()
                .join(format!("veil-binary-drift-r2a07-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let real_dir = base.join("real");
            let real_bin_dir = real_dir.join("bin");
            fs::create_dir_all(&real_bin_dir).unwrap();

            let bin_bytes = b"\x7fELF-ancestor-test";
            let real_bin = real_bin_dir.join("veil-proxy");
            fs::write(&real_bin, bin_bytes).unwrap();
            let sha = encode_hex_lower(&Sha256::digest(bin_bytes));

            let real_sums = real_dir.join("BINARIES.SHA256SUMS");
            fs::write(&real_sums, format!("{sha}  veil-proxy\n")).unwrap();

            let symlink_ancestor = base.join("link_ancestor");
            std::os::unix::fs::symlink(&real_dir, &symlink_ancestor).unwrap();

            // 1. Direct helper rejects symlink ancestor and parent traversal `..`.
            assert!(
                reject_symlink_ancestors_and_parent_traversal(&symlink_ancestor.join("bin"))
                    .is_err()
            );
            assert!(
                reject_symlink_ancestors_and_parent_traversal(
                    &real_dir.join("bin").join("..").join("bin")
                )
                .is_err()
            );
            assert!(reject_symlink_ancestors_and_parent_traversal(&real_bin_dir).is_ok());

            // 2. `--bin-dir` under symlinked ancestor directory fails closed.
            let err_bin_dir = check_binary_drift(&BinaryDriftCheckRequest {
                bin_dir: symlink_ancestor.join("bin"),
                sums_files: vec![real_sums.clone()],
                sums_sig_file: None,
                sums_public_hex_file: None,
                slsa_bundles: vec![],
                binaries: vec!["veil-proxy".to_owned()],
                now_unix: 1_800_000_400,
            })
            .unwrap_err();
            assert!(
                err_bin_dir.contains("symlink"),
                "expected symlink ancestor error for --bin-dir, got: {err_bin_dir}"
            );

            // 3. `--sums-file` under symlinked ancestor directory fails closed.
            let err_sums = check_binary_drift(&BinaryDriftCheckRequest {
                bin_dir: real_bin_dir.clone(),
                sums_files: vec![symlink_ancestor.join("BINARIES.SHA256SUMS")],
                sums_sig_file: None,
                sums_public_hex_file: None,
                slsa_bundles: vec![],
                binaries: vec!["veil-proxy".to_owned()],
                now_unix: 1_800_000_401,
            })
            .unwrap_err();
            assert!(
                err_sums.contains("symlink"),
                "expected symlink ancestor error for --sums-file, got: {err_sums}"
            );

            // 4. `sha256_regular_binary_nofollow` rejects symlinked ancestor directory directly.
            assert!(matches!(
                sha256_regular_binary_nofollow(&symlink_ancestor.join("bin").join("veil-proxy")),
                BinaryReadOutcome::Symlink
            ));

            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn r2a_08_foreign_platform_only_sums_and_slsa_rejected_with_explicit_binary() {
        let base =
            std::env::temp_dir().join(format!("veil-binary-drift-r2a08-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let bin_dir = base.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        let bin_bytes = b"\x7fELF-foreign-platform-binary";
        fs::write(bin_dir.join("veil-proxy"), bin_bytes).unwrap();
        let sha = encode_hex_lower(&Sha256::digest(bin_bytes));

        let foreign_tag = match (std::env::consts::OS, std::env::consts::ARCH) {
            ("macos", _) => "linux-x86_64",
            _ => "macos-arm64",
        };

        // 1. Foreign-platform-only SHA256SUMS must be rejected even with explicit `--binary veil-proxy`
        //    and matching file SHA-256!
        let foreign_sums = base.join("FOREIGN.SHA256SUMS");
        fs::write(
            &foreign_sums,
            format!("{sha}  veil-arena-0.26.0-{foreign_tag}/veil-proxy\n"),
        )
        .unwrap();

        let sums_report = check_binary_drift(&BinaryDriftCheckRequest {
            bin_dir: bin_dir.clone(),
            sums_files: vec![foreign_sums],
            sums_sig_file: None,
            sums_public_hex_file: None,
            slsa_bundles: vec![],
            binaries: vec!["veil-proxy".to_owned()],
            now_unix: 1_800_000_500,
        })
        .unwrap();
        assert!(
            !sums_report.passed,
            "foreign-platform-only SHA256SUMS must fail closed with explicit --binary"
        );
        assert_eq!(sums_report.drift_count, 1);
        assert_eq!(
            sums_report.entries[0].status,
            BinaryDriftStatus::UnlistedBinary
        );

        // 2. Foreign-platform-only SLSA subject must also be rejected with explicit `--binary veil-proxy`.
        let foreign_stmt = json!({
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [
                {
                    "name": format!("veil-arena-0.26.0-{foreign_tag}/veil-proxy"),
                    "digest": { "sha256": sha }
                }
            ]
        });
        let foreign_slsa = base.join("foreign.intoto.jsonl");
        fs::write(
            &foreign_slsa,
            format!(
                "{}\n",
                json!({
                    "payloadType": "application/vnd.in-toto+json",
                    "payload": encode_b64_test(foreign_stmt.to_string().as_bytes()),
                    "signatures": []
                })
            ),
        )
        .unwrap();

        let slsa_manifest = SlsaSubjectManifest::load_file(&foreign_slsa).unwrap();
        assert!(
            slsa_manifest
                .resolve_expected_hash("veil-proxy")
                .unwrap_err()
                .contains("foreign-platform")
        );

        let slsa_report = check_binary_drift(&BinaryDriftCheckRequest {
            bin_dir,
            sums_files: vec![],
            sums_sig_file: None,
            sums_public_hex_file: None,
            slsa_bundles: vec![foreign_slsa],
            binaries: vec!["veil-proxy".to_owned()],
            now_unix: 1_800_000_501,
        })
        .unwrap();
        assert!(
            !slsa_report.passed,
            "foreign-platform-only SLSA bundle must fail closed with explicit --binary"
        );
        assert_eq!(slsa_report.drift_count, 1);
        assert_eq!(
            slsa_report.entries[0].status,
            BinaryDriftStatus::SlsaSubjectMismatch
        );

        let _ = fs::remove_dir_all(&base);
    }
}
