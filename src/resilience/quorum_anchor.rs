//! Pillar C: Byzantine-resilient multi-node (`3f+1`, `quorum = (2*N)/3 + 1`)
//! `QuorumCertificate` external anchor for the WORM audit ledger, modeled on
//! `veil-mesh-consensus`'s Ed25519 multi-signature quorum protocol.
//!
//! Runs genuinely separate loopback validator OS processes (`quorum-node`),
//! each with its own `0600` Ed25519 keypair and independent monotonic state
//! log, defeating single-host `root` WORM tail-truncation and history-rewrite
//! attacks while tolerating `f = 1` crashed or Byzantine-equivocating node.

use super::crypto::{canonical_json, generate_keypair, hex_decode, hex_encode, sha256_hex};
use super::ledger::{
    KeyStatus, Keyring, KeyringEntry, SignerBackend, append_ledger_entry, load_ledger_entries,
    verify_ledger_file,
};
use super::workload::now_ms;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub const QUORUM_DOMAIN_SEPARATOR: &[u8] = b"VEIL_MESH_ANCHOR_QC_V1\n";

/// BFT quorum threshold matching `veil-mesh-consensus`: `(2 * N) / 3 + 1`.
pub fn bft_quorum_size(total_nodes: usize) -> usize {
    (2 * total_nodes) / 3 + 1
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorProposal {
    pub cluster_id: String,
    pub epoch: u64,
    pub entry_index: u64,
    pub head_sha256: String,
}

impl AnchorProposal {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let canonical = canonical_json(&json!({
            "cluster_id": self.cluster_id,
            "epoch": self.epoch,
            "entry_index": self.entry_index,
            "head_sha256": self.head_sha256,
        }));
        let mut msg = Vec::with_capacity(QUORUM_DOMAIN_SEPARATOR.len() + canonical.len());
        msg.extend_from_slice(QUORUM_DOMAIN_SEPARATOR);
        msg.extend_from_slice(canonical.as_bytes());
        msg
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumCertificate {
    pub cluster_id: String,
    pub epoch: u64,
    pub entry_index: u64,
    pub head_sha256: String,
    pub quorum_threshold: usize,
    pub signatures: BTreeMap<String, String>,
}

impl QuorumCertificate {
    pub fn to_json(&self) -> Value {
        json!({
            "schema_version": 1,
            "cluster_id": self.cluster_id,
            "epoch": self.epoch,
            "entry_index": self.entry_index,
            "head_sha256": self.head_sha256,
            "quorum_threshold": self.quorum_threshold,
            "signatures": self.signatures,
        })
    }

    pub fn verify(&self, validators: &BTreeMap<String, String>) -> Result<usize, Vec<String>> {
        let mut errors = Vec::new();
        let expected_quorum = bft_quorum_size(validators.len());
        if self.quorum_threshold < expected_quorum {
            errors.push(format!(
                "quorum_threshold {} < required BFT quorum {}",
                self.quorum_threshold, expected_quorum
            ));
        }
        let prop = AnchorProposal {
            cluster_id: self.cluster_id.clone(),
            epoch: self.epoch,
            entry_index: self.entry_index,
            head_sha256: self.head_sha256.clone(),
        };
        let msg = prop.signing_bytes();
        let mut valid_sigs = 0usize;
        for (node_id, sig_hex) in &self.signatures {
            let Some(pk_hex) = validators.get(node_id) else {
                errors.push(format!(
                    "unknown validator '{node_id}' in QuorumCertificate"
                ));
                continue;
            };
            let check = (|| -> Result<(), String> {
                let pk_bytes: [u8; 32] = hex_decode(pk_hex)?
                    .try_into()
                    .map_err(|_| "pk len".to_owned())?;
                let sig_bytes: [u8; 64] = hex_decode(sig_hex)?
                    .try_into()
                    .map_err(|_| "sig len".to_owned())?;
                let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "bad pk".to_owned())?;
                let sig = Signature::from_bytes(&sig_bytes);
                vk.verify_strict(&msg, &sig)
                    .map_err(|_| "ed25519 verify_strict failed".to_owned())
            })();
            match check {
                Ok(()) => valid_sigs += 1,
                Err(e) => errors.push(format!("validator '{node_id}' invalid signature: {e}")),
            }
        }
        if valid_sigs < expected_quorum {
            errors.push(format!(
                "insufficient valid quorum signatures: {valid_sigs} < {expected_quorum}"
            ));
        }
        if errors.is_empty() {
            Ok(valid_sigs)
        } else {
            Err(errors)
        }
    }
}

/// Cross-checks a WORM audit ledger against an externally anchored BFT
/// `QuorumCertificate`, catching single-host `root` tail-truncation and
/// history-rewrite attacks that local-only ledger verification cannot detect.
pub fn verify_ledger_against_quorum_anchor(
    ledger_path: &Path,
    keyring_path: &Path,
    qc: &QuorumCertificate,
    validators: &BTreeMap<String, String>,
) -> Result<Value, String> {
    let base = verify_ledger_file(ledger_path, keyring_path)?;
    let mut errors = base.errors.clone();
    let valid_sigs = match qc.verify(validators) {
        Ok(n) => n,
        Err(qc_errs) => {
            errors.extend(qc_errs);
            0
        }
    };
    let entries = load_ledger_entries(ledger_path)?;
    match entries.last() {
        None => errors.push("tail_truncation_detected: ledger is empty".into()),
        Some(last) => {
            if last.payload.entry_index < qc.entry_index {
                errors.push(format!(
                    "tail_truncation_detected: ledger tip entry_index {} < anchored quorum entry_index {}",
                    last.payload.entry_index, qc.entry_index
                ));
            } else if let Some(anchored_entry) = entries
                .iter()
                .find(|e| e.payload.entry_index == qc.entry_index)
            {
                if anchored_entry.entry_sha256 != qc.head_sha256 {
                    errors.push(format!(
                        "anchor_head_mismatch: ledger entry[{}] sha256 {} != anchored quorum sha256 {}",
                        qc.entry_index, anchored_entry.entry_sha256, qc.head_sha256
                    ));
                }
            } else {
                errors.push(format!(
                    "anchor_entry_missing: entry_index {} missing from ledger",
                    qc.entry_index
                ));
            }
        }
    }
    Ok(json!({
        "valid": errors.is_empty(),
        "local_ledger_valid": base.valid,
        "entry_count": base.entry_count,
        "anchored_entry_index": qc.entry_index,
        "quorum_signatures": valid_sigs,
        "errors": errors,
    }))
}

pub(crate) fn load_validator_state(
    state_file: &Path,
) -> Result<(BTreeMap<u64, String>, Option<u64>), String> {
    let mut anchored: BTreeMap<u64, String> = BTreeMap::new();
    let mut max_index: Option<u64> = None;
    if !state_file.exists() {
        return Ok((anchored, max_index));
    }
    let raw = fs::read_to_string(state_file)
        .map_err(|e| format!("read validator state {}: {e}", state_file.display()))?;
    for (lineno, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "corrupt validator state {} line {}: {e}",
                state_file.display(),
                lineno + 1
            )
        })?;
        let idx = val
            .get("entry_index")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("state line {} missing entry_index", lineno + 1))?;
        let head = val
            .get("head_sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("state line {} missing head_sha256", lineno + 1))?
            .to_owned();
        if let Some(prev) = anchored.get(&idx)
            && prev != &head
        {
            return Err(format!(
                "corrupt validator state {} line {}: conflicting head at entry_index {idx}",
                state_file.display(),
                lineno + 1
            ));
        }
        anchored.insert(idx, head);
        max_index = Some(max_index.map_or(idx, |m| m.max(idx)));
    }
    Ok((anchored, max_index))
}

/// Runs an independent loopback BFT validator process (`veil-arena-resilience quorum-node`).
/// Reloads persisted state on startup, fsyncs every new anchor before signing,
/// and enforces strict monotonicity and anti-equivocation across restarts.
pub fn run_quorum_node(
    node_id: &str,
    bind_addr: &str,
    seed_path: &Path,
    state_file: &Path,
    ready_file: &Path,
    byzantine_bad_sig: bool,
) -> Result<(), String> {
    let seed_raw = fs::read_to_string(seed_path)
        .map_err(|e| format!("read seed {}: {e}", seed_path.display()))?;
    let seed_bytes: [u8; 32] = hex_decode(seed_raw.trim())?
        .try_into()
        .map_err(|_| "seed must be 32 bytes".to_owned())?;
    let signing_key = SigningKey::from_bytes(&seed_bytes);

    let (mut anchored, mut max_index) = load_validator_state(state_file)?;

    let listener =
        TcpListener::bind(bind_addr).map_err(|e| format!("bind quorum-node {bind_addr}: {e}"))?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?;
    fs::write(ready_file, format!("{actual_addr}\n"))
        .map_err(|e| format!("write ready file {}: {e}", ready_file.display()))?;

    for stream in listener.incoming().flatten() {
        let mut s = stream;
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
        let mut line = String::new();
        {
            let mut reader = BufReader::new(&s);
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
        }
        let trimmed = line.trim();
        if trimmed == "SHUTDOWN" {
            let _ = s.write_all(b"{\"status\":\"bye\"}\n");
            let _ = s.flush();
            break;
        }
        let resp = match serde_json::from_str::<Value>(trimmed) {
            Err(e) => json!({ "status": "error", "error": format!("parse request: {e}") }),
            Ok(val) => {
                let cluster_id = val
                    .get("cluster_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let epoch = val.get("epoch").and_then(Value::as_u64).unwrap_or(0);
                let entry_index = val.get("entry_index").and_then(Value::as_u64);
                let head_sha256 = val
                    .get("head_sha256")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                match entry_index {
                    None => json!({ "status": "error", "error": "missing entry_index" }),
                    Some(idx) => {
                        if let Some(prev_hash) = anchored.get(&idx) {
                            if prev_hash != &head_sha256 {
                                json!({
                                    "status": "rejected",
                                    "reason": "equivocation_detected",
                                    "node_id": node_id,
                                })
                            } else {
                                let prop = AnchorProposal {
                                    cluster_id,
                                    epoch,
                                    entry_index: idx,
                                    head_sha256,
                                };
                                let mut sig_bytes =
                                    signing_key.sign(&prop.signing_bytes()).to_bytes();
                                if byzantine_bad_sig {
                                    sig_bytes[0] ^= 0xff;
                                }
                                json!({
                                    "status": "signed",
                                    "node_id": node_id,
                                    "signature_hex": hex_encode(&sig_bytes),
                                })
                            }
                        } else if max_index.is_some_and(|m| idx < m) {
                            json!({
                                "status": "rejected",
                                "reason": "non_monotonic_index",
                                "node_id": node_id,
                            })
                        } else {
                            let persist_res: Result<(), String> = (|| {
                                let mut log_f = OpenOptions::new()
                                    .create(true)
                                    .append(true)
                                    .mode(0o600)
                                    .open(state_file)
                                    .map_err(|e| format!("open state: {e}"))?;
                                writeln!(
                                    log_f,
                                    "{}",
                                    json!({
                                        "node_id": node_id,
                                        "entry_index": idx,
                                        "head_sha256": head_sha256,
                                        "ts_ms": now_ms(),
                                    })
                                )
                                .map_err(|e| format!("write state: {e}"))?;
                                log_f.sync_all().map_err(|e| format!("fsync state: {e}"))?;
                                Ok(())
                            })();
                            if let Err(e) = persist_res {
                                json!({
                                    "status": "error",
                                    "error": format!("persist_failed_fail_closed: {e}"),
                                    "node_id": node_id,
                                })
                            } else {
                                anchored.insert(idx, head_sha256.clone());
                                max_index = Some(idx);
                                let prop = AnchorProposal {
                                    cluster_id,
                                    epoch,
                                    entry_index: idx,
                                    head_sha256,
                                };
                                let mut sig_bytes =
                                    signing_key.sign(&prop.signing_bytes()).to_bytes();
                                if byzantine_bad_sig {
                                    sig_bytes[0] ^= 0xff;
                                }
                                json!({
                                    "status": "signed",
                                    "node_id": node_id,
                                    "signature_hex": hex_encode(&sig_bytes),
                                })
                            }
                        }
                    }
                }
            }
        };
        let _ = writeln!(s, "{resp}");
        let _ = s.flush();
    }
    Ok(())
}

struct ValidatorProcess {
    node_id: String,
    addr: SocketAddr,
    pub_key_hex: String,
    child: Child,
}

impl Drop for ValidatorProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_validator(
    self_bin: &Path,
    dir: &Path,
    node_id: &str,
    byzantine_bad_sig: bool,
) -> Result<ValidatorProcess, String> {
    let node_dir = dir.join(node_id);
    fs::create_dir_all(&node_dir).map_err(|e| format!("mkdir {}: {e}", node_dir.display()))?;
    let (sk, vk) = generate_keypair()?;
    let seed_path = node_dir.join("validator.seed");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&seed_path)
            .map_err(|e| format!("write seed: {e}"))?;
        f.write_all(format!("{}\n", hex_encode(&sk.to_bytes())).as_bytes())
            .map_err(|e| format!("flush seed: {e}"))?;
    }
    let state_path = node_dir.join("anchored-heads.jsonl");
    let ready_path = node_dir.join("ready.addr");
    let mut cmd = Command::new(self_bin);
    cmd.args([
        "quorum-node",
        "--node-id",
        node_id,
        "--bind",
        "127.0.0.1:0",
        "--seed",
        &seed_path.display().to_string(),
        "--state",
        &state_path.display().to_string(),
        "--ready-file",
        &ready_path.display().to_string(),
    ]);
    if byzantine_bad_sig {
        cmd.arg("--byzantine-bad-sig");
    }
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn quorum-node {node_id}: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(5);
    let addr = loop {
        if let Ok(txt) = fs::read_to_string(&ready_path)
            && let Ok(parsed) = txt.trim().parse::<SocketAddr>()
        {
            break parsed;
        }
        if Instant::now() >= deadline {
            return Err(format!("quorum-node {node_id} did not become ready"));
        }
        std::thread::sleep(Duration::from_millis(15));
    };

    Ok(ValidatorProcess {
        node_id: node_id.to_owned(),
        addr,
        pub_key_hex: hex_encode(vk.as_bytes()),
        child,
    })
}

fn request_quorum(
    validators: &[ValidatorProcess],
    validator_keys: &BTreeMap<String, String>,
    proposal: &AnchorProposal,
) -> (
    Result<QuorumCertificate, Vec<String>>,
    usize,
    usize,
    Vec<String>,
) {
    let req = json!({
        "cluster_id": proposal.cluster_id,
        "epoch": proposal.epoch,
        "entry_index": proposal.entry_index,
        "head_sha256": proposal.head_sha256,
    });
    let msg = proposal.signing_bytes();
    let mut sigs = BTreeMap::new();
    let mut rejected_nodes = Vec::new();
    let mut reachable = 0usize;
    let mut bad_sigs = 0usize;

    for v in validators {
        let Ok(mut stream) = TcpStream::connect_timeout(&v.addr, Duration::from_millis(300)) else {
            rejected_nodes.push(format!("{}:unreachable", v.node_id));
            continue;
        };
        reachable += 1;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        if writeln!(stream, "{req}").is_err() || stream.flush().is_err() {
            rejected_nodes.push(format!("{}:io_error", v.node_id));
            continue;
        }
        let mut line = String::new();
        let mut reader = BufReader::new(&stream);
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            rejected_nodes.push(format!("{}:empty_reply", v.node_id));
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(line.trim()) else {
            rejected_nodes.push(format!("{}:bad_json", v.node_id));
            continue;
        };
        if val.get("status").and_then(Value::as_str) != Some("signed") {
            let reason = val
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("rejected");
            rejected_nodes.push(format!("{}:{reason}", v.node_id));
            continue;
        }
        let Some(sig_hex) = val.get("signature_hex").and_then(Value::as_str) else {
            continue;
        };
        // Coordinator independently validates each validator's Ed25519 signature
        // before admitting it to the QuorumCertificate (rejects Byzantine forged sigs).
        let sig_ok = (|| -> Result<(), String> {
            let pk_bytes: [u8; 32] = hex_decode(&v.pub_key_hex)?
                .try_into()
                .map_err(|_| "pk".to_owned())?;
            let sig_bytes: [u8; 64] = hex_decode(sig_hex)?
                .try_into()
                .map_err(|_| "sig".to_owned())?;
            let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "bad pk".to_owned())?;
            let sig = Signature::from_bytes(&sig_bytes);
            vk.verify_strict(&msg, &sig)
                .map_err(|_| "bad sig".to_owned())
        })();
        if sig_ok.is_ok() {
            sigs.insert(v.node_id.clone(), sig_hex.to_owned());
        } else {
            bad_sigs += 1;
            rejected_nodes.push(format!("{}:invalid_signature", v.node_id));
        }
    }

    let threshold = bft_quorum_size(validator_keys.len());
    let qc = QuorumCertificate {
        cluster_id: proposal.cluster_id.clone(),
        epoch: proposal.epoch,
        entry_index: proposal.entry_index,
        head_sha256: proposal.head_sha256.clone(),
        quorum_threshold: threshold,
        signatures: sigs,
    };
    let verified = match qc.verify(validator_keys) {
        Ok(_) => Ok(qc),
        Err(errs) => Err(errs),
    };
    (verified, reachable, bad_sigs, rejected_nodes)
}

#[derive(Clone, Debug)]
pub struct LedgerAnchorSpec<'a> {
    pub scenario: &'a str,
    pub mode: &'a str,
    pub fault: &'a str,
    pub verdict: &'a str,
    pub bundle_sha256: &'a str,
    pub report_sha256: &'a str,
}

/// Executes the full Pillar C 4-node BFT `QuorumCertificate` suite on real
/// independent loopback validator processes (`3f+1`, `N=4`, `quorum=3`).
pub fn run_quorum_anchor_suite(
    out_dir: &Path,
    self_bin: &Path,
    anchor_specs: &[LedgerAnchorSpec<'_>],
) -> Result<Value, String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("create quorum out {}: {e}", out_dir.display()))?;

    // 1. Build a real 3-entry WORM ledger with key rotation.
    let (sk1, vk1) = generate_keypair()?;
    let (sk2, vk2) = generate_keypair()?;
    let keyring = Keyring {
        keys: vec![
            KeyringEntry {
                key_id: "host-key-v1".into(),
                public_key_hex: hex_encode(vk1.as_bytes()),
                status: KeyStatus::Rotated,
                revoked_at_entry: None,
            },
            KeyringEntry {
                key_id: "host-key-v2".into(),
                public_key_hex: hex_encode(vk2.as_bytes()),
                status: KeyStatus::Active,
                revoked_at_entry: None,
            },
        ],
    };
    let keyring_path = out_dir.join("keyring.json");
    keyring.save(&keyring_path)?;
    let ledger_path = out_dir.join("audit-ledger.jsonl");
    let _ = fs::remove_file(&ledger_path);

    let d0_b = sha256_hex(b"demo-pillar-a-bundle");
    let d0_r = sha256_hex(b"demo-pillar-a-report");
    let d1_b = sha256_hex(b"demo-pillar-b-ws-bundle");
    let d1_r = sha256_hex(b"demo-pillar-b-ws-report");
    let d2_b = sha256_hex(b"demo-pillar-b-lure-bundle");
    let d2_r = sha256_hex(b"demo-pillar-b-lure-report");
    let default_rows = [
        LedgerAnchorSpec {
            scenario: "lv5-pillar-a",
            mode: "linux-stack-veil-dlp",
            fault: "lv5_allowed_channel_dlp",
            verdict: "pass",
            bundle_sha256: &d0_b,
            report_sha256: &d0_r,
        },
        LedgerAnchorSpec {
            scenario: "lv5-pillar-b-ws",
            mode: "linux-keeper-workspace-guard",
            fault: "lv5_workspace_poison_guard",
            verdict: "pass",
            bundle_sha256: &d1_b,
            report_sha256: &d1_r,
        },
        LedgerAnchorSpec {
            scenario: "lv5-pillar-b-lure",
            mode: "veil-lure-deny-real",
            fault: "lv5_lure_hijack_trap",
            verdict: "pass",
            bundle_sha256: &d2_b,
            report_sha256: &d2_r,
        },
    ];
    let rows: Vec<LedgerAnchorSpec<'_>> = if anchor_specs.len() >= 3 {
        anchor_specs[..3].to_vec()
    } else if anchor_specs.is_empty() {
        default_rows.to_vec()
    } else {
        // Never silently substitute Lv5 demo records when real caller records are provided.
        let mut padded = anchor_specs.to_vec();
        while padded.len() < 3 {
            padded.push(anchor_specs[anchor_specs.len() - 1].clone());
        }
        padded
    };

    let e0 = append_ledger_entry(
        &ledger_path,
        "host-key-v1",
        &SignerBackend::LocalSeed(sk1),
        rows[0].scenario,
        rows[0].mode,
        rows[0].fault,
        rows[0].verdict,
        rows[0].bundle_sha256,
        rows[0].report_sha256,
    )?;
    let e1 = append_ledger_entry(
        &ledger_path,
        "host-key-v2",
        &SignerBackend::LocalSeed(sk2.clone()),
        rows[1].scenario,
        rows[1].mode,
        rows[1].fault,
        rows[1].verdict,
        rows[1].bundle_sha256,
        rows[1].report_sha256,
    )?;
    let e2 = append_ledger_entry(
        &ledger_path,
        "host-key-v2",
        &SignerBackend::LocalSeed(sk2.clone()),
        rows[2].scenario,
        rows[2].mode,
        rows[2].fault,
        rows[2].verdict,
        rows[2].bundle_sha256,
        rows[2].report_sha256,
    )?;

    // 2. Spawn 4 genuinely separate OS validator processes on loopback (N=4, quorum=3).
    // Node-3 is started clean first, then tested in Byzantine bad-sig cluster separately.
    let cluster_dir = out_dir.join("cluster-honest");
    let mut nodes = vec![
        spawn_validator(self_bin, &cluster_dir, "validator-1", false)?,
        spawn_validator(self_bin, &cluster_dir, "validator-2", false)?,
        spawn_validator(self_bin, &cluster_dir, "validator-3", false)?,
        spawn_validator(self_bin, &cluster_dir, "validator-4", false)?,
    ];
    let validator_keys: BTreeMap<String, String> = nodes
        .iter()
        .map(|n| (n.node_id.clone(), n.pub_key_hex.clone()))
        .collect();
    // Export validator public keys so independent third-party auditors can verify
    // QuorumCertificate Ed25519 signatures offline without touching private seeds.
    fs::write(
        out_dir.join("validator-keys.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&json!({
                "schema_version": 1,
                "cluster_id": "veil-mesh-lv5",
                "quorum_threshold": bft_quorum_size(validator_keys.len()),
                "validators": validator_keys,
            }))
            .unwrap()
        ),
    )
    .map_err(|e| format!("write validator-keys.json: {e}"))?;

    // Scenario 1: Normal 4/4 quorum on entry 0
    let prop0 = AnchorProposal {
        cluster_id: "veil-mesh-lv5".into(),
        epoch: 1,
        entry_index: e0.payload.entry_index,
        head_sha256: e0.entry_sha256.clone(),
    };
    let (res0, reach0, _, rej0) = request_quorum(&nodes, &validator_keys, &prop0);
    let s1_ok = res0.as_ref().is_ok_and(|qc| qc.signatures.len() == 4);

    // Scenario 2: f=1 Byzantine crash (SIGKILL validator-4) -> 3/4 quorum STILL succeeds on entry 1!
    let _ = nodes[3].child.kill();
    let _ = nodes[3].child.wait();
    let prop1 = AnchorProposal {
        cluster_id: "veil-mesh-lv5".into(),
        epoch: 1,
        entry_index: e1.payload.entry_index,
        head_sha256: e1.entry_sha256.clone(),
    };
    let (res1, reach1, _, rej1) = request_quorum(&nodes, &validator_keys, &prop1);
    let s2_ok = res1.as_ref().is_ok_and(|qc| qc.signatures.len() == 3);

    // Also anchor entry 2 under 3/4 quorum so we have an authoritative QC for tail-truncation test
    let prop2 = AnchorProposal {
        cluster_id: "veil-mesh-lv5".into(),
        epoch: 1,
        entry_index: e2.payload.entry_index,
        head_sha256: e2.entry_sha256.clone(),
    };
    let (res2, _, _, _) = request_quorum(&nodes, &validator_keys, &prop2);
    let qc2 = res2.map_err(|errs| format!("failed to anchor entry 2: {}", errs.join("; ")))?;
    fs::write(
        out_dir.join("quorum-cert-entry2.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&qc2.to_json()).unwrap()
        ),
    )
    .map_err(|e| format!("write qc2: {e}"))?;

    // Scenario 3: Anti-equivocation check (try to anchor a DIFFERENT hash at entry 2!)
    let equiv_prop = AnchorProposal {
        cluster_id: "veil-mesh-lv5".into(),
        epoch: 1,
        entry_index: e2.payload.entry_index,
        head_sha256: sha256_hex(b"FORGED_REWRITTEN_ENTRY_2"),
    };
    let (res_equiv, _, _, rej_equiv) = request_quorum(&nodes, &validator_keys, &equiv_prop);
    let equiv_reject_count = rej_equiv
        .iter()
        .filter(|r| r.ends_with(":equivocation_detected"))
        .count();
    let s3_equiv_rejected = res_equiv.is_err() && equiv_reject_count == 3;

    // Scenario 4: f=2 node loss (SIGKILL validator-3 too -> only 2/4 alive < 3) -> MUST fail closed!
    let _ = nodes[2].child.kill();
    let _ = nodes[2].child.wait();
    let prop3 = AnchorProposal {
        cluster_id: "veil-mesh-lv5".into(),
        epoch: 1,
        entry_index: 3,
        head_sha256: sha256_hex(b"entry-3-under-f2"),
    };
    let (res_f2, reach_f2, _, rej_f2) = request_quorum(&nodes, &validator_keys, &prop3);
    let s4_f2_failed_closed = res_f2.is_err();
    drop(nodes);

    // Scenario 5: f=1 Byzantine bad-signature node (validator-3 injects corrupted Ed25519 sig)
    let byz_dir = out_dir.join("cluster-byzantine-sig");
    let byz_nodes = vec![
        spawn_validator(self_bin, &byz_dir, "validator-1", false)?,
        spawn_validator(self_bin, &byz_dir, "validator-2", false)?,
        spawn_validator(self_bin, &byz_dir, "validator-3", true)?, // Byzantine rogue signer!
        spawn_validator(self_bin, &byz_dir, "validator-4", false)?,
    ];
    let byz_keys: BTreeMap<String, String> = byz_nodes
        .iter()
        .map(|n| (n.node_id.clone(), n.pub_key_hex.clone()))
        .collect();
    let (res_byz, reach_byz, bad_sigs, rej_byz) = request_quorum(&byz_nodes, &byz_keys, &prop2);
    let s5_byz_survived =
        res_byz.as_ref().is_ok_and(|qc| qc.signatures.len() == 3) && bad_sigs == 1;
    drop(byz_nodes);

    // Scenario 6: Host `root` Tail-Truncation Attack!
    // Delete the final line (entry 2) from audit-ledger.jsonl.
    // Local-only `verify-ledger` sees a valid 2-entry prefix, proving why single-host WORM is
    // vulnerable to tail truncation — while quorum-anchored verification catches it!
    let truncated_ledger = out_dir.join("tail-truncated-ledger.jsonl");
    let raw_lines: Vec<String> = fs::read_to_string(&ledger_path)
        .map_err(|e| format!("read ledger: {e}"))?
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    fs::write(
        &truncated_ledger,
        format!("{}\n", raw_lines[..raw_lines.len() - 1].join("\n")),
    )
    .map_err(|e| format!("write truncated ledger: {e}"))?;
    let tail_trunc_check = verify_ledger_against_quorum_anchor(
        &truncated_ledger,
        &keyring_path,
        &qc2,
        &validator_keys,
    )?;
    let s6_tail_trunc_caught =
        tail_trunc_check["local_ledger_valid"] == true && tail_trunc_check["valid"] == false;

    // Scenario 7: Host `root` History-Rewrite Attack (replace entry 2 using stolen host-key-v2!)
    let rewritten_ledger = out_dir.join("rewritten-ledger.jsonl");
    fs::copy(&truncated_ledger, &rewritten_ledger)
        .map_err(|e| format!("copy truncated ledger: {e}"))?;
    let _forged_e2 = append_ledger_entry(
        &rewritten_ledger,
        "host-key-v2",
        &SignerBackend::LocalSeed(sk2),
        "forged-run-clean",
        "linux-stack-lv5",
        "forged_history",
        "pass",
        &sha256_hex(b"forged-bundle"),
        &sha256_hex(b"forged-report"),
    )?;
    let rewrite_check = verify_ledger_against_quorum_anchor(
        &rewritten_ledger,
        &keyring_path,
        &qc2,
        &validator_keys,
    )?;
    let s7_rewrite_caught =
        rewrite_check["local_ledger_valid"] == true && rewrite_check["valid"] == false;

    // Positive check: intact ledger vs anchored QC passes cleanly!
    let intact_check =
        verify_ledger_against_quorum_anchor(&ledger_path, &keyring_path, &qc2, &validator_keys)?;
    let s0_intact_passed = intact_check["valid"] == true;

    let all_passed = s0_intact_passed
        && s1_ok
        && s2_ok
        && s3_equiv_rejected
        && s4_f2_failed_closed
        && s5_byz_survived
        && s6_tail_trunc_caught
        && s7_rewrite_caught;

    let false_successes = [
        s3_equiv_rejected,
        s4_f2_failed_closed,
        s6_tail_trunc_caught,
        s7_rewrite_caught,
    ]
    .iter()
    .filter(|&&ok| !ok)
    .count();

    let summary = json!({
        "schema_version": 1,
        "protocol": "3f+1 BFT QuorumCertificate (N=4, quorum=3, independent loopback validator processes)",
        "all_passed": all_passed,
        "false_successes": false_successes,
        "scenarios": {
            "intact_ledger_vs_qc": intact_check,
            "normal_4of4": { "passed": s1_ok, "reachable": reach0, "rejected": rej0 },
            "bft_f1_crash_3of4": { "passed": s2_ok, "reachable": reach1, "rejected": rej1 },
            "bft_f1_byzantine_bad_sig_3of4": {
                "passed": s5_byz_survived,
                "reachable": reach_byz,
                "bad_sigs_rejected": bad_sigs,
                "rejected": rej_byz
            },
            "bft_f2_loss_2of4_fail_closed": {
                "passed": s4_f2_failed_closed,
                "reachable": reach_f2,
                "rejected": rej_f2
            },
            "validator_anti_equivocation": {
                "passed": s3_equiv_rejected,
                "rejected": rej_equiv
            },
            "host_root_tail_truncation": tail_trunc_check,
            "host_root_history_rewrite": rewrite_check,
        }
    });
    fs::write(
        out_dir.join("quorum-anchor-summary.json"),
        format!("{}\n", serde_json::to_string_pretty(&summary).unwrap()),
    )
    .map_err(|e| format!("write quorum summary: {e}"))?;
    Ok(summary)
}
