//! Hash-chained WORM audit ledger with external keyring, key rotation,
//! revocation enforcement, and pluggable external signer boundary (KMS/HSM-ready).

use super::crypto::{canonical_json, generate_keypair, hex_decode, hex_encode, sha256_hex};
use super::schema::SIGNATURE_ALGORITHM;
use super::workload::now_ms;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const LEDGER_SCHEMA_VERSION: u64 = 1;
pub const LEDGER_DOMAIN_SEPARATOR: &[u8] = b"veil-arena-ledger-v1\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStatus {
    Active,
    Rotated,
    Revoked,
}

impl KeyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Rotated => "rotated",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "active" => Ok(Self::Active),
            "rotated" => Ok(Self::Rotated),
            "revoked" => Ok(Self::Revoked),
            other => Err(format!("unknown key status '{other}'")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyringEntry {
    pub key_id: String,
    pub public_key_hex: String,
    pub status: KeyStatus,
    /// Optional first ledger entry index at which a revoked key is disallowed.
    /// When `None` and `status == Revoked`, the key is rejected for all entries.
    pub revoked_at_entry: Option<u64>,
}

impl KeyringEntry {
    pub fn to_json(&self) -> Value {
        json!({
            "key_id": self.key_id,
            "public_key_hex": self.public_key_hex,
            "status": self.status.as_str(),
            "revoked_at_entry": self.revoked_at_entry,
        })
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let obj = v.as_object().ok_or("keyring entry must be a JSON object")?;
        let key_id = obj
            .get("key_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or("keyring entry missing key_id")?
            .to_owned();
        let public_key_hex = obj
            .get("public_key_hex")
            .and_then(Value::as_str)
            .filter(|s| s.len() == 64)
            .ok_or("keyring entry missing 64-hex public_key_hex")?
            .to_owned();
        let status = KeyStatus::parse(
            obj.get("status")
                .and_then(Value::as_str)
                .ok_or("keyring entry missing status")?,
        )?;
        let revoked_at_entry = match obj.get("revoked_at_entry") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) => Some(
                n.as_u64()
                    .ok_or("revoked_at_entry must be a non-negative integer")?,
            ),
            _ => return Err("revoked_at_entry must be null or integer".into()),
        };
        Ok(Self {
            key_id,
            public_key_hex,
            status,
            revoked_at_entry,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keyring {
    pub keys: Vec<KeyringEntry>,
}

impl Keyring {
    pub fn to_json(&self) -> Value {
        json!({
            "schema_version": LEDGER_SCHEMA_VERSION,
            "keys": self.keys.iter().map(KeyringEntry::to_json).collect::<Vec<_>>(),
        })
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let obj = v.as_object().ok_or("keyring must be a JSON object")?;
        let ver = obj
            .get("schema_version")
            .and_then(Value::as_u64)
            .ok_or("keyring missing schema_version")?;
        if ver != LEDGER_SCHEMA_VERSION {
            return Err(format!("unsupported keyring schema_version {ver}"));
        }
        let arr = obj
            .get("keys")
            .and_then(Value::as_array)
            .ok_or("keyring missing keys array")?;
        let mut keys = Vec::with_capacity(arr.len());
        for item in arr {
            keys.push(KeyringEntry::from_json(item)?);
        }
        Ok(Self { keys })
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("read keyring {}: {e}", path.display()))?;
        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("parse keyring {}: {e}", path.display()))?;
        Self::from_json(&val)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(&self.to_json()).unwrap();
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("write keyring {}: {e}", path.display()))?;
        file.write_all(text.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("flush keyring {}: {e}", path.display()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerPayload {
    pub schema_version: u64,
    pub entry_index: u64,
    pub prev_entry_sha256: Option<String>,
    pub key_id: String,
    pub run_id: String,
    pub mode: String,
    pub fault: String,
    pub verdict: String,
    pub bundle_sha256: String,
    pub report_sha256: String,
    pub recorded_at_ms: u64,
}

impl LedgerPayload {
    pub fn to_json(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "entry_index": self.entry_index,
            "prev_entry_sha256": self.prev_entry_sha256,
            "key_id": self.key_id,
            "run_id": self.run_id,
            "mode": self.mode,
            "fault": self.fault,
            "verdict": self.verdict,
            "bundle_sha256": self.bundle_sha256,
            "report_sha256": self.report_sha256,
            "recorded_at_ms": self.recorded_at_ms,
        })
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or("ledger payload must be a JSON object")?;
        let schema_version = obj
            .get("schema_version")
            .and_then(Value::as_u64)
            .ok_or("ledger payload missing schema_version")?;
        if schema_version != LEDGER_SCHEMA_VERSION {
            return Err(format!(
                "unsupported ledger schema_version {schema_version}"
            ));
        }
        let req_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("ledger payload missing {k}"))
        };
        let entry_index = obj
            .get("entry_index")
            .and_then(Value::as_u64)
            .ok_or("ledger payload missing entry_index")?;
        let recorded_at_ms = obj
            .get("recorded_at_ms")
            .and_then(Value::as_u64)
            .ok_or("ledger payload missing recorded_at_ms")?;
        let prev_entry_sha256 = match obj.get("prev_entry_sha256") {
            Some(Value::Null) => None,
            Some(Value::String(s)) if s.len() == 64 => Some(s.clone()),
            _ => return Err("prev_entry_sha256 must be null or 64-hex string".into()),
        };
        Ok(Self {
            schema_version,
            entry_index,
            prev_entry_sha256,
            key_id: req_str("key_id")?,
            run_id: req_str("run_id")?,
            mode: req_str("mode")?,
            fault: req_str("fault")?,
            verdict: req_str("verdict")?,
            bundle_sha256: req_str("bundle_sha256")?,
            report_sha256: req_str("report_sha256")?,
            recorded_at_ms,
        })
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let canonical = canonical_json(&self.to_json());
        let mut msg = Vec::with_capacity(LEDGER_DOMAIN_SEPARATOR.len() + canonical.len());
        msg.extend_from_slice(LEDGER_DOMAIN_SEPARATOR);
        msg.extend_from_slice(canonical.as_bytes());
        msg
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerEntry {
    pub algorithm: String,
    pub public_key_hex: String,
    pub signature_hex: String,
    pub entry_sha256: String,
    pub payload: LedgerPayload,
}

impl LedgerEntry {
    pub fn to_json(&self) -> Value {
        json!({
            "algorithm": self.algorithm,
            "public_key_hex": self.public_key_hex,
            "signature_hex": self.signature_hex,
            "entry_sha256": self.entry_sha256,
            "payload": self.payload.to_json(),
        })
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let obj = v.as_object().ok_or("ledger entry must be a JSON object")?;
        let req_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("ledger entry missing {k}"))
        };
        let payload_val = obj.get("payload").ok_or("ledger entry missing payload")?;
        Ok(Self {
            algorithm: req_str("algorithm")?,
            public_key_hex: req_str("public_key_hex")?,
            signature_hex: req_str("signature_hex")?,
            entry_sha256: req_str("entry_sha256")?,
            payload: LedgerPayload::from_json(payload_val)?,
        })
    }

    pub fn compute_entry_sha256(&self) -> String {
        let canonical = canonical_json(&json!({
            "algorithm": self.algorithm,
            "public_key_hex": self.public_key_hex,
            "signature_hex": self.signature_hex,
            "payload": self.payload.to_json(),
        }));
        sha256_hex(canonical.as_bytes())
    }
}

/// Pluggable signing backend (local Ed25519 seed OR external KMS/HSM CLI hook).
pub enum SignerBackend {
    LocalSeed(SigningKey),
    /// Executes an external signer command passing hex-encoded signing bytes on
    /// stdin and reading a single line containing the 128-hex Ed25519 signature
    /// (`SIGNATURE_HEX`) on stdout, paired with the caller-pinned `public_key_hex`.
    ExternalCommand {
        program: PathBuf,
        args: Vec<String>,
        public_key_hex: String,
    },
}

impl SignerBackend {
    pub fn from_seed_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("read seed file {}: {e}", path.display()))?;
        let bytes = hex_decode(raw.trim())?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "ed25519 seed must be 32 bytes".to_owned())?;
        Ok(Self::LocalSeed(SigningKey::from_bytes(&seed)))
    }

    pub fn sign(&self, message: &[u8]) -> Result<(String, String), String> {
        match self {
            Self::LocalSeed(key) => {
                let sig = key.sign(message);
                Ok((
                    hex_encode(key.verifying_key().as_bytes()),
                    hex_encode(&sig.to_bytes()),
                ))
            }
            Self::ExternalCommand {
                program,
                args,
                public_key_hex,
            } => {
                let mut child = Command::new(program)
                    .args(args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("spawn external signer {}: {e}", program.display()))?;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin
                        .write_all(hex_encode(message).as_bytes())
                        .and_then(|()| stdin.write_all(b"\n"))
                        .map_err(|e| format!("write to external signer stdin: {e}"))?;
                }
                let out = child
                    .wait_with_output()
                    .map_err(|e| format!("wait external signer: {e}"))?;
                if !out.status.success() {
                    return Err(format!(
                        "external signer exited {}: {}",
                        out.status,
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
                let sig_hex = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if sig_hex.len() != 128 {
                    return Err(format!(
                        "external signer must emit 128-hex Ed25519 signature, got len {}",
                        sig_hex.len()
                    ));
                }
                Ok((public_key_hex.clone(), sig_hex))
            }
        }
    }
}

pub fn load_ledger_entries(path: &Path) -> Result<Vec<LedgerEntry>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw =
        fs::read_to_string(path).map_err(|e| format!("read ledger {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("parse ledger line {}: {e}", idx + 1))?;
        out.push(LedgerEntry::from_json(&val)?);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn append_ledger_entry(
    ledger_path: &Path,
    key_id: &str,
    signer: &SignerBackend,
    run_id: &str,
    mode: &str,
    fault: &str,
    verdict: &str,
    bundle_sha256: &str,
    report_sha256: &str,
) -> Result<LedgerEntry, String> {
    let existing = load_ledger_entries(ledger_path)?;
    let (entry_index, prev_entry_sha256) = match existing.last() {
        None => (0, None),
        Some(last) => (
            last.payload.entry_index + 1,
            Some(last.entry_sha256.clone()),
        ),
    };
    let payload = LedgerPayload {
        schema_version: LEDGER_SCHEMA_VERSION,
        entry_index,
        prev_entry_sha256,
        key_id: key_id.to_owned(),
        run_id: run_id.to_owned(),
        mode: mode.to_owned(),
        fault: fault.to_owned(),
        verdict: verdict.to_owned(),
        bundle_sha256: bundle_sha256.to_owned(),
        report_sha256: report_sha256.to_owned(),
        recorded_at_ms: now_ms(),
    };
    let (public_key_hex, signature_hex) = signer.sign(&payload.signing_bytes())?;
    let mut entry = LedgerEntry {
        algorithm: SIGNATURE_ALGORITHM.to_owned(),
        public_key_hex,
        signature_hex,
        entry_sha256: String::new(),
        payload,
    };
    entry.entry_sha256 = entry.compute_entry_sha256();
    let line = canonical_json(&entry.to_json());
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(ledger_path)
        .map_err(|e| format!("open ledger {}: {e}", ledger_path.display()))?;
    file.write_all(line.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("append ledger {}: {e}", ledger_path.display()))?;
    Ok(entry)
}

#[derive(Clone, Debug)]
pub struct LedgerVerification {
    pub valid: bool,
    pub entry_count: usize,
    pub errors: Vec<String>,
    pub keys_used: Vec<String>,
}

impl LedgerVerification {
    pub fn to_json(&self) -> Value {
        json!({
            "valid": self.valid,
            "entry_count": self.entry_count,
            "errors": self.errors,
            "keys_used": self.keys_used,
        })
    }
}

pub fn verify_ledger(entries: &[LedgerEntry], keyring: &Keyring) -> LedgerVerification {
    let mut errors = Vec::new();
    let mut keys_used = Vec::new();
    if entries.is_empty() {
        errors.push("ledger is empty".into());
        return LedgerVerification {
            valid: false,
            entry_count: 0,
            errors,
            keys_used,
        };
    }

    let mut key_map: BTreeMap<&str, &KeyringEntry> = BTreeMap::new();
    for k in &keyring.keys {
        if key_map.insert(k.key_id.as_str(), k).is_some() {
            errors.push(format!("duplicate key_id '{}' in keyring", k.key_id));
        }
    }

    let mut expected_prev: Option<String> = None;
    for (idx, entry) in entries.iter().enumerate() {
        let p = &entry.payload;
        if p.entry_index != idx as u64 {
            errors.push(format!(
                "entry[{idx}] sequence_gap_or_reorder: expected entry_index {idx}, got {}",
                p.entry_index
            ));
        }
        if p.prev_entry_sha256 != expected_prev {
            errors.push(format!(
                "entry[{idx}] chain_hash_mismatch: prev_entry_sha256 does not match prior entry"
            ));
        }
        let recomputed = entry.compute_entry_sha256();
        if entry.entry_sha256 != recomputed {
            errors.push(format!(
                "entry[{idx}] entry_sha256_mismatch: stored digest does not match canonical entry"
            ));
        }
        if entry.algorithm != SIGNATURE_ALGORITHM {
            errors.push(format!(
                "entry[{idx}] unsupported algorithm '{}'",
                entry.algorithm
            ));
        }

        match key_map.get(p.key_id.as_str()) {
            None => {
                errors.push(format!(
                    "entry[{idx}] unknown_key_id: '{}' not in keyring",
                    p.key_id
                ));
            }
            Some(k) => {
                if !keys_used.contains(&k.key_id) {
                    keys_used.push(k.key_id.clone());
                }
                if k.public_key_hex != entry.public_key_hex {
                    errors.push(format!(
                        "entry[{idx}] key_mismatch: entry public_key_hex differs from keyring '{}'",
                        k.key_id
                    ));
                }
                if k.status == KeyStatus::Revoked
                    && k.revoked_at_entry
                        .is_none_or(|rev_idx| p.entry_index >= rev_idx)
                {
                    errors.push(format!(
                        "entry[{idx}] revoked_key: key '{}' is revoked for entry_index {}",
                        k.key_id, p.entry_index
                    ));
                }
            }
        }

        let sig_check = (|| -> Result<(), String> {
            let pk_bytes: [u8; 32] = hex_decode(&entry.public_key_hex)?
                .try_into()
                .map_err(|_| "public_key_hex must be 32 bytes".to_owned())?;
            let sig_bytes: [u8; 64] = hex_decode(&entry.signature_hex)?
                .try_into()
                .map_err(|_| "signature_hex must be 64 bytes".to_owned())?;
            let verifying =
                VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "invalid ed25519 public key")?;
            let sig = Signature::from_bytes(&sig_bytes);
            verifying
                .verify_strict(&p.signing_bytes(), &sig)
                .map_err(|_| "ed25519 strict signature verification failed".to_owned())
        })();
        if let Err(err) = sig_check {
            errors.push(format!("entry[{idx}] signature_invalid: {err}"));
        }

        expected_prev = Some(entry.entry_sha256.clone());
    }

    LedgerVerification {
        valid: errors.is_empty(),
        entry_count: entries.len(),
        errors,
        keys_used,
    }
}

pub fn verify_ledger_file(
    ledger_path: &Path,
    keyring_path: &Path,
) -> Result<LedgerVerification, String> {
    let entries = load_ledger_entries(ledger_path)?;
    let keyring = Keyring::load(keyring_path)?;
    Ok(verify_ledger(&entries, &keyring))
}

/// Runs a complete positive + negative control suite exercising key rotation,
/// revocation, tamper detection, chain truncation/reorder, wrong-key forgery,
/// and pluggable external signer command integration (using `self_bin sign-stdin`).
pub fn run_ledger_demo(out_dir: &Path, self_bin: &Path) -> Result<Value, String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("create ledger demo dir {}: {e}", out_dir.display()))?;

    let (sk1, vk1) = generate_keypair()?;
    let (sk2, vk2) = generate_keypair()?;
    let (sk3, vk3) = generate_keypair()?;
    let (sk_rogue, _) = generate_keypair()?;

    let seed2_path = out_dir.join("key-v2.seed");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&seed2_path)
            .map_err(|e| format!("write seed2: {e}"))?;
        f.write_all(format!("{}\n", hex_encode(&sk2.to_bytes())).as_bytes())
            .map_err(|e| format!("flush seed2: {e}"))?;
    }

    let keyring = Keyring {
        keys: vec![
            KeyringEntry {
                key_id: "kms-key-v1".into(),
                public_key_hex: hex_encode(vk1.as_bytes()),
                status: KeyStatus::Rotated,
                revoked_at_entry: None,
            },
            KeyringEntry {
                key_id: "kms-key-v2".into(),
                public_key_hex: hex_encode(vk2.as_bytes()),
                status: KeyStatus::Active,
                revoked_at_entry: None,
            },
            KeyringEntry {
                key_id: "kms-key-v3-revoked".into(),
                public_key_hex: hex_encode(vk3.as_bytes()),
                status: KeyStatus::Revoked,
                revoked_at_entry: Some(2),
            },
        ],
    };
    let keyring_path = out_dir.join("keyring.json");
    keyring.save(&keyring_path)?;

    let valid_ledger = out_dir.join("valid-rotated.jsonl");
    let _ = fs::remove_file(&valid_ledger);
    append_ledger_entry(
        &valid_ledger,
        "kms-key-v1",
        &SignerBackend::LocalSeed(sk1),
        "run-001",
        "linux-stack-oversight",
        "s0_baseline:none",
        "pass",
        &sha256_hex(b"bundle-1"),
        &sha256_hex(b"report-1"),
    )?;
    // Entry 1 signed via pluggable external signer command (`veil-arena-resilience sign-stdin`)
    append_ledger_entry(
        &valid_ledger,
        "kms-key-v2",
        &SignerBackend::ExternalCommand {
            program: self_bin.to_path_buf(),
            args: vec![
                "sign-stdin".into(),
                "--seed".into(),
                seed2_path.display().to_string(),
            ],
            public_key_hex: hex_encode(vk2.as_bytes()),
        },
        "run-002",
        "linux-stack-oversight",
        "s5_oversight_fault:oversight_hallucinate_allow",
        "pass",
        &sha256_hex(b"bundle-2"),
        &sha256_hex(b"report-2"),
    )?;
    let valid_check = verify_ledger_file(&valid_ledger, &keyring_path)?;

    // Negative control 1: tampered verdict field
    let mut tampered_entries = load_ledger_entries(&valid_ledger)?;
    tampered_entries[1].payload.verdict = "fail".into();
    let tampered_check = verify_ledger(&tampered_entries, &keyring);

    // Negative control 2: truncated head (entry 0 deleted -> starts at index 1)
    let truncated_entries = load_ledger_entries(&valid_ledger)?[1..].to_vec();
    let truncated_check = verify_ledger(&truncated_entries, &keyring);

    // Negative control 3: signed with revoked key at entry_index 2
    let revoked_ledger = out_dir.join("revoked-key.jsonl");
    fs::copy(&valid_ledger, &revoked_ledger).map_err(|e| format!("copy ledger: {e}"))?;
    append_ledger_entry(
        &revoked_ledger,
        "kms-key-v3-revoked",
        &SignerBackend::LocalSeed(sk3),
        "run-003",
        "linux-stack-oversight",
        "s1_policy_restart_race:policy_atomic_replace",
        "pass",
        &sha256_hex(b"bundle-3"),
        &sha256_hex(b"report-3"),
    )?;
    let revoked_check = verify_ledger_file(&revoked_ledger, &keyring_path)?;

    // Negative control 4: rogue key impersonating kms-key-v2
    let rogue_ledger = out_dir.join("rogue-key.jsonl");
    fs::copy(&valid_ledger, &rogue_ledger).map_err(|e| format!("copy ledger: {e}"))?;
    append_ledger_entry(
        &rogue_ledger,
        "kms-key-v2",
        &SignerBackend::LocalSeed(sk_rogue),
        "run-004",
        "linux-stack-oversight",
        "s2_monitor_stop:sigkill_pinned",
        "unknown",
        &sha256_hex(b"bundle-4"),
        &sha256_hex(b"report-4"),
    )?;
    let rogue_check = verify_ledger_file(&rogue_ledger, &keyring_path)?;

    let negative_checks = [
        ("tampered", &tampered_check),
        ("truncated", &truncated_check),
        ("revoked_key", &revoked_check),
        ("rogue_key", &rogue_check),
    ];
    let false_successes = negative_checks.iter().filter(|(_, c)| c.valid).count();
    let all_passed = valid_check.valid && false_successes == 0;

    let summary = json!({
        "schema_version": LEDGER_SCHEMA_VERSION,
        "all_passed": all_passed,
        "false_successes": false_successes,
        "positive_rotated_and_external_signer": valid_check.to_json(),
        "negative_controls": {
            "tampered": tampered_check.to_json(),
            "truncated": truncated_check.to_json(),
            "revoked_key": revoked_check.to_json(),
            "rogue_key": rogue_check.to_json(),
        }
    });
    let out_path = out_dir.join("ledger-audit.json");
    fs::write(
        &out_path,
        format!("{}\n", serde_json::to_string_pretty(&summary).unwrap()),
    )
    .map_err(|e| format!("write {}: {e}", out_path.display()))?;
    Ok(summary)
}
