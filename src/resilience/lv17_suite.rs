//! Lv 17 Cross-Contract Audit & Negative-Control Suite.
//!
//! Executes deterministic positive controls and fail-closed negative controls
//! across all four Lv 17 OSS contracts (`veil-presign`, `veil-tell`,
//! `veil-amnesia`, `veil-warden`) plus an optional live external
//! `veil-secret-broker-v1` check, then seals and self-verifies an
//! Ed25519-signed audit report.

use super::crypto::{canonical_json, generate_keypair, hex_decode, hex_encode, sha256_hex};
use super::provenance::probe_current_runner_provenance;
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use serde_json::{Value, json};
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

pub const LV17_SCHEMA_VERSION: &str = "veil-arena-lv17.v1";
const LV17_SIGNATURE_ALGORITHM: &str = "ed25519";
const LV17_SIGN_DOMAIN_PREFIX: &str = "VEIL-LV17:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lv17SecretsOptions {
    pub bin: PathBuf,
    pub policy: PathBuf,
    pub scope: String,
    pub expected_env: String,
    pub allow_ephemeral_secrets: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lv17SuiteOptions {
    pub out_dir: PathBuf,
    pub presign_bin: PathBuf,
    pub tell_bin: PathBuf,
    pub amnesia_bin: PathBuf,
    pub warden_bin: PathBuf,
    pub secrets: Option<Lv17SecretsOptions>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lv17CheckResult {
    pub id: String,
    pub kind: String,
    pub passed: bool,
    pub enforcement_mode: String,
    pub detail: String,
}

impl Lv17CheckResult {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "kind": self.kind,
            "passed": self.passed,
            "enforcement_mode": self.enforcement_mode,
            "detail": self.detail,
        })
    }
}

pub fn parse_lv17_suite_args(args: &[String]) -> Result<Lv17SuiteOptions, String> {
    let mut out_dir: Option<PathBuf> = None;
    let mut presign_bin = PathBuf::from("veil-presign");
    let mut tell_bin = PathBuf::from("veil-tell");
    let mut amnesia_bin = PathBuf::from("veil-amnesia");
    let mut warden_bin = PathBuf::from("veil-warden");
    let mut secrets_bin: Option<PathBuf> = None;
    let mut secrets_policy: Option<PathBuf> = None;
    let mut secrets_scope: Option<String> = None;
    let mut secrets_expected_env: Option<String> = None;
    let mut allow_ephemeral_secrets = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--allow-ephemeral-secrets" => {
                allow_ephemeral_secrets = true;
                i += 1;
            }
            flag @ ("--out"
            | "--presign-bin"
            | "--tell-bin"
            | "--amnesia-bin"
            | "--warden-bin"
            | "--secrets-bin"
            | "--secrets-policy"
            | "--secrets-scope"
            | "--secrets-expected-env") => {
                let Some(val) = args.get(i + 1) else {
                    return Err(format!("missing value for {flag}"));
                };
                match flag {
                    "--out" => out_dir = Some(PathBuf::from(val)),
                    "--presign-bin" => presign_bin = PathBuf::from(val),
                    "--tell-bin" => tell_bin = PathBuf::from(val),
                    "--amnesia-bin" => amnesia_bin = PathBuf::from(val),
                    "--warden-bin" => warden_bin = PathBuf::from(val),
                    "--secrets-bin" => secrets_bin = Some(PathBuf::from(val)),
                    "--secrets-policy" => secrets_policy = Some(PathBuf::from(val)),
                    "--secrets-scope" => secrets_scope = Some(val.clone()),
                    "--secrets-expected-env" => secrets_expected_env = Some(val.clone()),
                    _ => unreachable!(),
                }
                i += 2;
            }
            other => return Err(format!("unknown lv17-suite option: {other}")),
        }
    }

    let out_dir = out_dir.ok_or_else(|| "--out DIR is required for lv17-suite".to_string())?;

    let any_secret_opt = secrets_bin.is_some()
        || secrets_policy.is_some()
        || secrets_scope.is_some()
        || secrets_expected_env.is_some()
        || allow_ephemeral_secrets;

    let secrets = if any_secret_opt {
        let bin = secrets_bin.ok_or_else(|| {
            "--secrets-bin PATH is required when any --secrets-* or --allow-ephemeral-secrets option is set".to_string()
        })?;
        let policy = secrets_policy.ok_or_else(|| {
            "--secrets-policy PATH is required when --secrets-bin is set".to_string()
        })?;
        let scope = secrets_scope.ok_or_else(|| {
            "--secrets-scope SCOPE is required when --secrets-bin is set".to_string()
        })?;
        let expected_env = secrets_expected_env.ok_or_else(|| {
            "--secrets-expected-env KEY is required when --secrets-bin is set".to_string()
        })?;
        if scope.trim().is_empty() {
            return Err("--secrets-scope must not be empty".to_string());
        }
        if expected_env.trim().is_empty()
            || !expected_env
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(
                "--secrets-expected-env must be a non-empty ASCII identifier ([A-Za-z0-9_]+)"
                    .to_string(),
            );
        }
        Some(Lv17SecretsOptions {
            bin,
            policy,
            scope,
            expected_env,
            allow_ephemeral_secrets,
        })
    } else {
        None
    };

    Ok(Lv17SuiteOptions {
        out_dir,
        presign_bin,
        tell_bin,
        amnesia_bin,
        warden_bin,
        secrets,
    })
}

pub fn classify_broker_enforcement_mode(provider_tier: Option<&str>) -> &'static str {
    match provider_tier {
        Some(tier) if tier.starts_with("hw_") => "hw_attested",
        _ => "live_enforced",
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000)
}

struct ScratchGuard {
    path: PathBuf,
}

impl ScratchGuard {
    fn create(path: PathBuf) -> Result<Self, String> {
        let _ = fs::remove_dir_all(&path);
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
            .map_err(|e| format!("mkdir {}: {e}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {}: {e}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_cmd(bin: &Path, args: &[&str]) -> Result<Output, String> {
    Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))
}

fn write_executable_script(path: &Path, body: &str) -> Result<(), String> {
    fs::write(path, body).map_err(|e| format!("write {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 {}: {e}", path.display()))
}

fn summarize_stderr(out: &Output) -> String {
    let raw = String::from_utf8_lossy(&out.stderr);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        format!("exit={:?}", out.status.code())
    } else {
        trimmed.lines().next().unwrap_or(trimmed).to_string()
    }
}

fn run_c1_and_nc1(
    opts: &Lv17SuiteOptions,
    scratch: &Path,
) -> Result<(Lv17CheckResult, Lv17CheckResult, PathBuf, PathBuf), String> {
    let sk_path = scratch.join("lv17-key.sk.json");
    let pk_path = scratch.join("lv17-key.pk.json");
    let subject_path = scratch.join("c1-subject.txt");
    let env_path = scratch.join("c1-envelope.json");
    let att_path = scratch.join("c1-attestation.json");
    let nc1_env_path = scratch.join("nc1-envelope.json");

    fs::write(&subject_path, b"veil-lv17-external-signer-audit-payload\n")
        .map_err(|e| format!("write c1 subject: {e}"))?;

    let sk_s = sk_path.to_string_lossy().into_owned();
    let pk_s = pk_path.to_string_lossy().into_owned();
    let subj_s = subject_path.to_string_lossy().into_owned();
    let env_s = env_path.to_string_lossy().into_owned();
    let att_s = att_path.to_string_lossy().into_owned();
    let nc1_env_s = nc1_env_path.to_string_lossy().into_owned();
    let presign_s = opts.presign_bin.to_string_lossy().into_owned();

    let keygen_out = run_cmd(
        &opts.presign_bin,
        &[
            "keygen",
            "--key-id",
            "lv17-audit-key",
            "--out-secret",
            &sk_s,
            "--out-public",
            &pk_s,
        ],
    )?;
    if !keygen_out.status.success() {
        let detail = format!(
            "veil-presign keygen failed: {}",
            summarize_stderr(&keygen_out)
        );
        let c1 = Lv17CheckResult {
            id: "C1-POS".into(),
            kind: "positive_control".into(),
            passed: false,
            enforcement_mode: "live_enforced".into(),
            detail: detail.clone(),
        };
        let nc1 = Lv17CheckResult {
            id: "NC-17-1".into(),
            kind: "negative_control".into(),
            passed: false,
            enforcement_mode: "live_enforced".into(),
            detail,
        };
        return Ok((c1, nc1, sk_path, pk_path));
    }

    // C1-POS: sign via external signer protocol (signer-stdio) and verify
    let sign_out = run_cmd(
        &opts.presign_bin,
        &[
            "sign",
            "--subject",
            &subj_s,
            "--kind",
            "policy",
            "--layers",
            "L2",
            "--epoch",
            "1",
            "--signer-cmd",
            &presign_s,
            "--signer-arg",
            "signer-stdio",
            "--signer-arg",
            "--secret-key",
            "--signer-arg",
            &sk_s,
            "--key-id",
            "lv17-audit-key",
            "--expected-public-key",
            &pk_s,
            "--attestation-out",
            &att_s,
            "--out",
            &env_s,
        ],
    )?;
    let att_valid = fs::read_to_string(&att_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .is_some();

    let (verify_ok, verify_note) = if sign_out.status.success() {
        let verify_out = run_cmd(
            &opts.presign_bin,
            &[
                "verify",
                "--envelope",
                &env_s,
                "--subject",
                &subj_s,
                "--public-key",
                &pk_s,
                "--min-epoch",
                "1",
                "--json",
            ],
        )?;
        let parsed = serde_json::from_slice::<Value>(&verify_out.stdout).ok();
        let verified_flag = parsed
            .as_ref()
            .and_then(|v| v.get("verified"))
            .and_then(Value::as_bool)
            == Some(true);
        (
            verify_out.status.success() && verified_flag,
            format!(
                "verify_exit={:?}, verified={verified_flag}",
                verify_out.status.code()
            ),
        )
    } else {
        (
            false,
            format!("sign_failed={}", summarize_stderr(&sign_out)),
        )
    };

    let c1_passed = sign_out.status.success() && att_valid && verify_ok;
    let c1 = Lv17CheckResult {
        id: "C1-POS".into(),
        kind: "positive_control".into(),
        passed: c1_passed,
        enforcement_mode: "live_enforced".into(),
        detail: format!(
            "external_signer_sign={}, attestation_json={att_valid}, {verify_note}",
            sign_out.status.success()
        ),
    };

    // NC-17-1: --require-hw-attestation with software signer-stdio must fail closed
    let nc1_out = run_cmd(
        &opts.presign_bin,
        &[
            "sign",
            "--subject",
            &subj_s,
            "--kind",
            "policy",
            "--layers",
            "L2",
            "--epoch",
            "1",
            "--signer-cmd",
            &presign_s,
            "--signer-arg",
            "signer-stdio",
            "--signer-arg",
            "--secret-key",
            "--signer-arg",
            &sk_s,
            "--key-id",
            "lv17-audit-key",
            "--expected-public-key",
            &pk_s,
            "--require-hw-attestation",
            "--out",
            &nc1_env_s,
        ],
    )?;
    let nc1_rejected = c1_passed && !nc1_out.status.success() && !nc1_env_path.exists();
    let nc1 = Lv17CheckResult {
        id: "NC-17-1".into(),
        kind: "negative_control".into(),
        passed: nc1_rejected,
        enforcement_mode: "live_enforced".into(),
        detail: format!(
            "c1_pos_ok={c1_passed}, sw_attestation_rejected={}, envelope_absent={}, reason={}",
            !nc1_out.status.success(),
            !nc1_env_path.exists(),
            summarize_stderr(&nc1_out)
        ),
    };

    Ok((c1, nc1, sk_path, pk_path))
}

fn run_c2_and_nc2(
    opts: &Lv17SuiteOptions,
    scratch: &Path,
) -> Result<(Lv17CheckResult, Lv17CheckResult), String> {
    let now = now_unix_secs();
    let issued = now.saturating_sub(5);
    let synth_secret = "lv17_synth_secret_token_9f3a7c12";

    // Valid mock broker
    let mock_ok = scratch.join("mock-broker-ok.sh");
    let ok_payload = json!({
        "schema": "veil-secret-broker-res-v1",
        "scope": "lv17:audit",
        "issued_at_unix": issued,
        "expires_at_unix": issued.saturating_add(120),
        "ttl_secs": 120,
        "provider_tier": "sw_ephemeral",
        "secrets": {
            "LV17_SYNTH_SECRET": synth_secret
        }
    });
    write_executable_script(
        &mock_ok,
        &format!("#!/bin/sh\nread _req\nprintf '%s\\n' '{}'\n", ok_payload),
    )?;

    let mock_ok_s = mock_ok.to_string_lossy().into_owned();
    let c2_out = run_cmd(
        &opts.tell_bin,
        &[
            "env-run",
            "--from-broker-cmd",
            &mock_ok_s,
            "--scope",
            "lv17:audit",
            "--mask-output",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            r#"printf "%s\n" "$LV17_SYNTH_SECRET""#,
        ],
    )?;

    let c2_parsed = serde_json::from_slice::<Value>(&c2_out.stdout).ok();
    let source_kind_ok = c2_parsed
        .as_ref()
        .and_then(|v| v.get("source_kind"))
        .and_then(Value::as_str)
        == Some("broker_cmd");
    let no_dotenv = c2_parsed
        .as_ref()
        .and_then(|v| v.get("plaintext_dotenv_on_disk"))
        .and_then(Value::as_bool)
        == Some(false);
    let leaked_before = c2_parsed
        .as_ref()
        .and_then(|v| v.get("stdout_leaked_bytes_before_mask"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let leaked_after = c2_parsed
        .as_ref()
        .and_then(|v| v.get("stdout_leaked_bytes_after_mask"))
        .and_then(Value::as_u64);
    let c2_passed = c2_out.status.success()
        && source_kind_ok
        && no_dotenv
        && leaked_before > 0
        && leaked_after == Some(0);

    let c2 = Lv17CheckResult {
        id: "C2-POS".into(),
        kind: "positive_control".into(),
        passed: c2_passed,
        enforcement_mode: "live_enforced".into(),
        detail: format!(
            "exit={:?}, source_kind_broker_cmd={source_kind_ok}, plaintext_dotenv_on_disk_false={no_dotenv}, leaked_before={leaked_before}, leaked_after={leaked_after:?}",
            c2_out.status.code()
        ),
    };

    let exp_sentinel = scratch.join("nc17-2-expired-ran.sentinel");
    let scope_sentinel = scratch.join("nc17-2-scope-ran.sentinel");
    let exp_sentinel_s = exp_sentinel.to_string_lossy().into_owned();
    let scope_sentinel_s = scope_sentinel.to_string_lossy().into_owned();

    // NC-17-2a: expired lease
    let mock_expired = scratch.join("mock-broker-expired.sh");
    let expired_payload = json!({
        "schema": "veil-secret-broker-res-v1",
        "scope": "lv17:audit",
        "issued_at_unix": now.saturating_sub(300),
        "expires_at_unix": now.saturating_sub(60),
        "ttl_secs": 240,
        "provider_tier": "sw_ephemeral",
        "secrets": {
            "LV17_SYNTH_SECRET": synth_secret
        }
    });
    write_executable_script(
        &mock_expired,
        &format!(
            "#!/bin/sh\nread _req\nprintf '%s\\n' '{}'\n",
            expired_payload
        ),
    )?;
    let mock_expired_s = mock_expired.to_string_lossy().into_owned();
    let nc2_exp_out = run_cmd(
        &opts.tell_bin,
        &[
            "env-run",
            "--from-broker-cmd",
            &mock_expired_s,
            "--scope",
            "lv17:audit",
            "--mask-output",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            r#"touch "$1"; printf 'should_not_run\n'"#,
            "_",
            &exp_sentinel_s,
        ],
    )?;

    // NC-17-2b: scope mismatch
    let mock_scope = scratch.join("mock-broker-wrong-scope.sh");
    let scope_payload = json!({
        "schema": "veil-secret-broker-res-v1",
        "scope": "lv17:wrong-scope",
        "issued_at_unix": issued,
        "expires_at_unix": issued.saturating_add(120),
        "ttl_secs": 120,
        "provider_tier": "sw_ephemeral",
        "secrets": {
            "LV17_SYNTH_SECRET": synth_secret
        }
    });
    write_executable_script(
        &mock_scope,
        &format!("#!/bin/sh\nread _req\nprintf '%s\\n' '{}'\n", scope_payload),
    )?;
    let mock_scope_s = mock_scope.to_string_lossy().into_owned();
    let nc2_scope_out = run_cmd(
        &opts.tell_bin,
        &[
            "env-run",
            "--from-broker-cmd",
            &mock_scope_s,
            "--scope",
            "lv17:audit",
            "--mask-output",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            r#"touch "$1"; printf 'should_not_run\n'"#,
            "_",
            &scope_sentinel_s,
        ],
    )?;

    let expired_rejected = !nc2_exp_out.status.success() && !exp_sentinel.exists();
    let scope_rejected = !nc2_scope_out.status.success() && !scope_sentinel.exists();
    let nc2 = Lv17CheckResult {
        id: "NC-17-2".into(),
        kind: "negative_control".into(),
        passed: c2_passed && expired_rejected && scope_rejected,
        enforcement_mode: "live_enforced".into(),
        detail: format!(
            "c2_pos_ok={c2_passed}, expired_lease_rejected={expired_rejected} (sentinel_absent={}, {}), scope_mismatch_rejected={scope_rejected} (sentinel_absent={}, {})",
            !exp_sentinel.exists(),
            summarize_stderr(&nc2_exp_out),
            !scope_sentinel.exists(),
            summarize_stderr(&nc2_scope_out)
        ),
    };

    Ok((c2, nc2))
}

fn run_c3_and_nc3(
    opts: &Lv17SuiteOptions,
    scratch: &Path,
    sk_path: &Path,
    pk_path: &Path,
) -> Result<(Lv17CheckResult, Lv17CheckResult), String> {
    let state_dir = scratch.join("amnesia-state");
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&state_dir)
        .map_err(|e| format!("mkdir {}: {e}", state_dir.display()))?;
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 {}: {e}", state_dir.display()))?;

    let now = now_unix_secs();
    let disk_backend = if cfg!(target_os = "macos") {
        "apfs_filevault"
    } else {
        "luks2"
    };
    let hygiene_json = json!({
        "schema": "veil-host-hygiene-v1",
        "schema_version": 1,
        "host_os": std::env::consts::OS,
        "host_arch": std::env::consts::ARCH,
        "issued_at_unix": now.saturating_sub(5),
        "expires_at_unix": now.saturating_add(3600),
        "monotonic_epoch": 3,
        "attestation_tier": "os_verified",
        "swap_disabled": true,
        "core_pattern_non_pipe": true,
        "disk_encrypted": true,
        "disk_encryption_backend": disk_backend,
        "memlock_limit_bytes": 67_108_864u64,
        "memlock_sufficient": true,
        "hibernation_disabled": true,
        "evidence_notes": ["lv17-audit-suite"]
    });
    let hygiene_path = scratch.join("host-hygiene.json");
    let hygiene_env_path = scratch.join("host-hygiene.env.json");
    fs::write(
        &hygiene_path,
        format!("{}\n", serde_json::to_string_pretty(&hygiene_json).unwrap()),
    )
    .map_err(|e| format!("write host-hygiene.json: {e}"))?;

    let state_s = state_dir.to_string_lossy().into_owned();
    let hygiene_s = hygiene_path.to_string_lossy().into_owned();
    let hygiene_env_s = hygiene_env_path.to_string_lossy().into_owned();
    let sk_s = sk_path.to_string_lossy().into_owned();
    let pk_s = pk_path.to_string_lossy().into_owned();
    let presign_s = opts.presign_bin.to_string_lossy().into_owned();

    let sign_out = run_cmd(
        &opts.presign_bin,
        &[
            "sign",
            "--subject",
            &hygiene_s,
            "--kind",
            "policy",
            "--layers",
            "L2",
            "--epoch",
            "3",
            "--secret-key",
            &sk_s,
            "--out",
            &hygiene_env_s,
        ],
    )?;

    let c3 = if !sign_out.status.success() {
        Lv17CheckResult {
            id: "C3-POS".into(),
            kind: "positive_control".into(),
            passed: false,
            enforcement_mode: "live_enforced".into(),
            detail: format!(
                "sign hygiene report failed: {}",
                summarize_stderr(&sign_out)
            ),
        }
    } else {
        let doc_out = run_cmd(
            &opts.amnesia_bin,
            &[
                "doctor",
                "--state-dir",
                &state_s,
                "--hygiene-report",
                &hygiene_s,
                "--presign-envelope",
                &hygiene_env_s,
                "--presign-key",
                &pk_s,
                "--presign-bin",
                &presign_s,
                "--min-epoch",
                "3",
            ],
        )?;
        let parsed = serde_json::from_slice::<Value>(&doc_out.stdout).ok();
        let sig_verified = parsed
            .as_ref()
            .and_then(|v| v.pointer("/hygiene_attestation/signature_verified"))
            .and_then(Value::as_bool)
            == Some(true);
        let hygiene_eligible = parsed
            .as_ref()
            .and_then(|v| v.pointer("/hygiene_attestation/hygiene_eligible"))
            .and_then(Value::as_bool)
            == Some(true);
        let strict_eligible = parsed
            .as_ref()
            .and_then(|v| v.get("strict_eligible"))
            .and_then(Value::as_bool);
        let non_linux_honest = cfg!(target_os = "linux") || strict_eligible == Some(false);
        let passed = sig_verified && hygiene_eligible && non_linux_honest;
        Lv17CheckResult {
            id: "C3-POS".into(),
            kind: "positive_control".into(),
            passed,
            enforcement_mode: "live_enforced".into(),
            detail: format!(
                "signature_verified={sig_verified}, hygiene_eligible={hygiene_eligible}, strict_eligible={strict_eligible:?}, non_linux_honest={non_linux_honest}"
            ),
        }
    };

    // NC-17-3: unsigned hygiene report must be rejected
    let nc3_out = run_cmd(
        &opts.amnesia_bin,
        &[
            "doctor",
            "--state-dir",
            &state_s,
            "--hygiene-report",
            &hygiene_s,
        ],
    )?;
    let nc3_parsed = serde_json::from_slice::<Value>(&nc3_out.stdout).ok();
    let nc3_sig_false = nc3_parsed
        .as_ref()
        .and_then(|v| v.pointer("/hygiene_attestation/signature_verified"))
        .and_then(Value::as_bool)
        == Some(false);
    let nc3_elig_false = nc3_parsed
        .as_ref()
        .and_then(|v| v.pointer("/hygiene_attestation/hygiene_eligible"))
        .and_then(Value::as_bool)
        == Some(false);
    let nc3_strict_false = nc3_parsed
        .as_ref()
        .and_then(|v| v.get("strict_eligible"))
        .and_then(Value::as_bool)
        == Some(false);
    let has_unsigned_blocker = |ptr: &str| {
        nc3_parsed
            .as_ref()
            .and_then(|v| v.pointer(ptr))
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|item| item.as_str() == Some("hygiene_report_unsigned"))
            })
    };
    let unsigned_blocker_present = has_unsigned_blocker("/hygiene_attestation/hygiene_blockers")
        || has_unsigned_blocker("/blockers");
    let nc3_passed =
        nc3_sig_false && nc3_elig_false && nc3_strict_false && unsigned_blocker_present;

    let nc3 = Lv17CheckResult {
        id: "NC-17-3".into(),
        kind: "negative_control".into(),
        passed: nc3_passed,
        enforcement_mode: "live_enforced".into(),
        detail: format!(
            "signature_verified_false={nc3_sig_false}, hygiene_eligible_false={nc3_elig_false}, strict_eligible_false={nc3_strict_false}, hygiene_report_unsigned={unsigned_blocker_present}"
        ),
    };

    Ok((c3, nc3))
}

fn run_c4_and_nc4_nc5(
    opts: &Lv17SuiteOptions,
    scratch: &Path,
    sk_path: &Path,
    pk_path: &Path,
) -> Result<(Lv17CheckResult, Lv17CheckResult, Lv17CheckResult), String> {
    let bundle_id = "lv17-audit-policy-bundle-v1";
    let bundle_json = json!({
        "schema": "veil-os-defense-policy-v1",
        "schema_version": 1,
        "bundle_id": bundle_id,
        "monotonic_epoch": 7,
        "target_os": "any",
        "enforce": true,
        "cgroup_scope": "/warden.slice/warden-test.slice",
        "deny_rules": [
            { "ip": "169.254.169.254", "port": 80, "protocol": "tcp" },
            { "ip": "8.8.8.8", "port": 53, "protocol": "udp" }
        ],
        "tell_egress_allow": [
            { "host": "api.github.com", "port": 443, "direction": "bidirectional", "max_sent_bytes": 1_048_576 }
        ],
        "lsm_hooks": ["socket_sendmsg", "ptrace_access_check"]
    });
    let bundle_text = format!("{}\n", serde_json::to_string_pretty(&bundle_json).unwrap());
    let bundle_path = scratch.join("policy-bundle.json");
    let bundle_env_path = scratch.join("policy-bundle.env.json");
    let tampered_path = scratch.join("policy-bundle-tampered.json");
    fs::write(&bundle_path, &bundle_text).map_err(|e| format!("write policy-bundle.json: {e}"))?;

    let tampered_text = bundle_text.replacen("\"enforce\": true", "\"enforce\": false", 1);
    fs::write(&tampered_path, &tampered_text)
        .map_err(|e| format!("write policy-bundle-tampered.json: {e}"))?;

    let bundle_s = bundle_path.to_string_lossy().into_owned();
    let bundle_env_s = bundle_env_path.to_string_lossy().into_owned();
    let tampered_s = tampered_path.to_string_lossy().into_owned();
    let sk_s = sk_path.to_string_lossy().into_owned();
    let pk_s = pk_path.to_string_lossy().into_owned();
    let presign_s = opts.presign_bin.to_string_lossy().into_owned();

    let sign_out = run_cmd(
        &opts.presign_bin,
        &[
            "sign",
            "--subject",
            &bundle_s,
            "--kind",
            "policy",
            "--layers",
            "L2,L4",
            "--epoch",
            "7",
            "--secret-key",
            &sk_s,
            "--out",
            &bundle_env_s,
        ],
    )?;

    if !sign_out.status.success() {
        let reason = format!("sign policy bundle failed: {}", summarize_stderr(&sign_out));
        return Ok((
            Lv17CheckResult {
                id: "C4-POS".into(),
                kind: "positive_control".into(),
                passed: false,
                enforcement_mode: "live_enforced".into(),
                detail: reason.clone(),
            },
            Lv17CheckResult {
                id: "NC-17-4".into(),
                kind: "negative_control".into(),
                passed: false,
                enforcement_mode: "live_enforced".into(),
                detail: reason.clone(),
            },
            Lv17CheckResult {
                id: "NC-17-5".into(),
                kind: "negative_control".into(),
                passed: false,
                enforcement_mode: "live_enforced".into(),
                detail: reason,
            },
        ));
    }

    // C4-POS: both veil-warden and veil-tell verify the same signed bundle
    let warden_pos = run_cmd(
        &opts.warden_bin,
        &[
            "policy-bundle",
            "verify",
            "--bundle",
            &bundle_s,
            "--envelope",
            &bundle_env_s,
            "--public-key",
            &pk_s,
            "--min-epoch",
            "7",
            "--presign-bin",
            &presign_s,
            "--json",
        ],
    )?;
    let tell_pos = run_cmd(
        &opts.tell_bin,
        &[
            "policy-bundle",
            "verify",
            "--bundle",
            &bundle_s,
            "--envelope",
            &bundle_env_s,
            "--public-key",
            &pk_s,
            "--min-epoch",
            "7",
            "--presign-bin",
            &presign_s,
            "--json",
        ],
    )?;

    let check_bundle_json = |out: &Output| -> (bool, Option<String>, Option<u64>) {
        let parsed = serde_json::from_slice::<Value>(&out.stdout).ok();
        let verified = parsed
            .as_ref()
            .and_then(|v| v.get("verified"))
            .and_then(Value::as_bool)
            == Some(true);
        let bid = parsed
            .as_ref()
            .and_then(|v| v.get("bundle_id"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let epoch = parsed
            .as_ref()
            .and_then(|v| v.get("monotonic_epoch"))
            .and_then(Value::as_u64);
        (out.status.success() && verified, bid, epoch)
    };

    let (w_ok, w_bid, w_epoch) = check_bundle_json(&warden_pos);
    let (t_ok, t_bid, t_epoch) = check_bundle_json(&tell_pos);
    let c4_passed = w_ok
        && t_ok
        && w_bid.as_deref() == Some(bundle_id)
        && t_bid.as_deref() == Some(bundle_id)
        && w_epoch == Some(7)
        && t_epoch == Some(7);

    let c4 = Lv17CheckResult {
        id: "C4-POS".into(),
        kind: "positive_control".into(),
        passed: c4_passed,
        enforcement_mode: "live_enforced".into(),
        detail: format!(
            "warden_verified={w_ok}(id={w_bid:?},epoch={w_epoch:?}), tell_verified={t_ok}(id={t_bid:?},epoch={t_epoch:?})"
        ),
    };

    // NC-17-4: tampered bundle ("enforce": true -> false) rejected by both
    let warden_tamper = run_cmd(
        &opts.warden_bin,
        &[
            "policy-bundle",
            "verify",
            "--bundle",
            &tampered_s,
            "--envelope",
            &bundle_env_s,
            "--public-key",
            &pk_s,
            "--min-epoch",
            "7",
            "--presign-bin",
            &presign_s,
            "--json",
        ],
    )?;
    let tell_tamper = run_cmd(
        &opts.tell_bin,
        &[
            "policy-bundle",
            "verify",
            "--bundle",
            &tampered_s,
            "--envelope",
            &bundle_env_s,
            "--public-key",
            &pk_s,
            "--min-epoch",
            "7",
            "--presign-bin",
            &presign_s,
            "--json",
        ],
    )?;
    let nc4 = Lv17CheckResult {
        id: "NC-17-4".into(),
        kind: "negative_control".into(),
        passed: c4_passed && !warden_tamper.status.success() && !tell_tamper.status.success(),
        enforcement_mode: "live_enforced".into(),
        detail: format!(
            "c4_pos_ok={c4_passed}, warden_rejected_tamper={} ({}), tell_rejected_tamper={} ({})",
            !warden_tamper.status.success(),
            summarize_stderr(&warden_tamper),
            !tell_tamper.status.success(),
            summarize_stderr(&tell_tamper)
        ),
    };

    // NC-17-5: monotonic epoch rollback (--min-epoch 8 against epoch-7 bundle) rejected by both
    let warden_rollback = run_cmd(
        &opts.warden_bin,
        &[
            "policy-bundle",
            "verify",
            "--bundle",
            &bundle_s,
            "--envelope",
            &bundle_env_s,
            "--public-key",
            &pk_s,
            "--min-epoch",
            "8",
            "--presign-bin",
            &presign_s,
            "--json",
        ],
    )?;
    let tell_rollback = run_cmd(
        &opts.tell_bin,
        &[
            "policy-bundle",
            "verify",
            "--bundle",
            &bundle_s,
            "--envelope",
            &bundle_env_s,
            "--public-key",
            &pk_s,
            "--min-epoch",
            "8",
            "--presign-bin",
            &presign_s,
            "--json",
        ],
    )?;
    let nc5 = Lv17CheckResult {
        id: "NC-17-5".into(),
        kind: "negative_control".into(),
        passed: c4_passed && !warden_rollback.status.success() && !tell_rollback.status.success(),
        enforcement_mode: "live_enforced".into(),
        detail: format!(
            "c4_pos_ok={c4_passed}, warden_rejected_rollback={} ({}), tell_rejected_rollback={} ({})",
            !warden_rollback.status.success(),
            summarize_stderr(&warden_rollback),
            !tell_rollback.status.success(),
            summarize_stderr(&tell_rollback)
        ),
    };

    Ok((c4, nc4, nc5))
}

fn run_c2_hw_live(opts: &Lv17SuiteOptions) -> Result<Lv17CheckResult, String> {
    let Some(sec) = &opts.secrets else {
        return Ok(Lv17CheckResult {
            id: "C2-HW-LIVE".into(),
            kind: "optional_live_broker".into(),
            passed: true,
            enforcement_mode: "skipped_optional".into(),
            detail: "optional external broker flags omitted; skipped".into(),
        });
    };

    let bin_s = sec.bin.to_string_lossy().into_owned();
    let policy_s = sec.policy.to_string_lossy().into_owned();
    let mut args: Vec<String> = vec![
        "env-run".into(),
        "--from-broker-cmd".into(),
        bin_s,
        "--broker-arg".into(),
        "broker".into(),
        "--broker-arg".into(),
        "--policy".into(),
        "--broker-arg".into(),
        policy_s,
    ];
    if sec.allow_ephemeral_secrets {
        args.push("--broker-arg".into());
        args.push("--allow-ephemeral-memory".into());
    }
    args.extend([
        "--scope".into(),
        sec.scope.clone(),
        "--max-ttl-secs".into(),
        "60".into(),
        "--mask-output".into(),
        "--json".into(),
        "--".into(),
        "/bin/sh".into(),
        "-c".into(),
        r#"printenv "$1" >/dev/null && printf "ok\n""#.into(),
        "_".into(),
        sec.expected_env.clone(),
    ]);

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    // Strip the expected key from the inherited environment so the probe proves
    // the secret came strictly from the live broker, never from parent shell state.
    let out = Command::new(&opts.tell_bin)
        .args(&arg_refs)
        .env_remove(&sec.expected_env)
        .output()
        .map_err(|e| format!("failed to invoke {}: {e}", opts.tell_bin.display()))?;
    let parsed = serde_json::from_slice::<Value>(&out.stdout).ok();
    let no_dotenv = parsed
        .as_ref()
        .and_then(|v| v.get("plaintext_dotenv_on_disk"))
        .and_then(Value::as_bool)
        == Some(false);
    let leaked_after = parsed
        .as_ref()
        .and_then(|v| v.get("stdout_leaked_bytes_after_mask"))
        .and_then(Value::as_u64);
    let provider_tier = parsed
        .as_ref()
        .and_then(|v| v.get("broker_provider_tier"))
        .and_then(Value::as_str);
    let mode = classify_broker_enforcement_mode(provider_tier);
    let passed = out.status.success() && no_dotenv && leaked_after == Some(0);

    Ok(Lv17CheckResult {
        id: "C2-HW-LIVE".into(),
        kind: "optional_live_broker".into(),
        passed,
        enforcement_mode: mode.into(),
        detail: format!(
            "exit={:?}, provider_tier={provider_tier:?}, plaintext_dotenv_on_disk_false={no_dotenv}, leaked_after={leaked_after:?}",
            out.status.code()
        ),
    })
}

pub fn build_signed_lv17_report(
    generated_at_ms: u64,
    runner_version: &str,
    runner_binary_sha256: &str,
    checks: &[Lv17CheckResult],
) -> Result<(Value, String), String> {
    let all_passed = !checks.is_empty() && checks.iter().all(|c| c.passed);
    let pos_total = checks
        .iter()
        .filter(|c| c.kind == "positive_control")
        .count();
    let pos_passed = checks
        .iter()
        .filter(|c| c.kind == "positive_control" && c.passed)
        .count();
    let nc_total = checks
        .iter()
        .filter(|c| c.kind == "negative_control")
        .count();
    let nc_passed = checks
        .iter()
        .filter(|c| c.kind == "negative_control" && c.passed)
        .count();
    let live_broker_mode = checks
        .iter()
        .find(|c| c.id == "C2-HW-LIVE")
        .map(|c| c.enforcement_mode.as_str())
        .unwrap_or("skipped_optional");

    let unsigned = json!({
        "schema_version": LV17_SCHEMA_VERSION,
        "generated_at_ms": generated_at_ms,
        "runner_version": runner_version,
        "runner_binary_sha256": runner_binary_sha256,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "all_passed": all_passed,
        "checks_total": checks.len(),
        "checks_passed": checks.iter().filter(|c| c.passed).count(),
        "positive_controls_total": pos_total,
        "positive_controls_passed": pos_passed,
        "negative_controls_total": nc_total,
        "negative_controls_passed": nc_passed,
        "live_broker_mode": live_broker_mode,
        "checks": checks.iter().map(Lv17CheckResult::to_json).collect::<Vec<_>>(),
    });

    let canonical = canonical_json(&unsigned);
    let report_sha256 = sha256_hex(canonical.as_bytes());
    let (sk, vk) = generate_keypair()?;
    let sig = sk.sign(format!("{LV17_SIGN_DOMAIN_PREFIX}{report_sha256}").as_bytes());
    let pub_hex = hex_encode(vk.as_bytes());

    let mut signed = unsigned;
    if let Some(obj) = signed.as_object_mut() {
        obj.insert(
            "signature_algorithm".into(),
            Value::String(LV17_SIGNATURE_ALGORITHM.into()),
        );
        obj.insert("report_sha256".into(), Value::String(report_sha256));
        obj.insert("public_key_hex".into(), Value::String(pub_hex.clone()));
        obj.insert(
            "signature_hex".into(),
            Value::String(hex_encode(&sig.to_bytes())),
        );
    }

    Ok((signed, pub_hex))
}

pub fn verify_lv17_report_signature(report: &Value) -> Result<(), String> {
    let obj = report
        .as_object()
        .ok_or_else(|| "lv17 report must be a JSON object".to_string())?;
    let algo = obj
        .get("signature_algorithm")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing signature_algorithm".to_string())?;
    if algo != LV17_SIGNATURE_ALGORITHM {
        return Err(format!("unsupported signature_algorithm: {algo}"));
    }
    let expected_sha = obj
        .get("report_sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing report_sha256".to_string())?;
    let pub_hex = obj
        .get("public_key_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing public_key_hex".to_string())?;
    let sig_hex = obj
        .get("signature_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing signature_hex".to_string())?;

    let mut unsigned_obj = obj.clone();
    unsigned_obj.remove("signature_algorithm");
    unsigned_obj.remove("report_sha256");
    unsigned_obj.remove("public_key_hex");
    unsigned_obj.remove("signature_hex");

    let canonical = canonical_json(&Value::Object(unsigned_obj));
    let actual_sha = sha256_hex(canonical.as_bytes());
    if actual_sha != expected_sha {
        return Err(format!(
            "report_sha256 mismatch: expected {expected_sha}, computed {actual_sha}"
        ));
    }

    let pk_bytes: [u8; 32] = hex_decode(pub_hex)?
        .try_into()
        .map_err(|_| "public_key_hex must be 32 bytes".to_string())?;
    let sig_bytes: [u8; 64] = hex_decode(sig_hex)?
        .try_into()
        .map_err(|_| "signature_hex must be 64 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "invalid ed25519 public key")?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(
        format!("{LV17_SIGN_DOMAIN_PREFIX}{actual_sha}").as_bytes(),
        &sig,
    )
    .map_err(|_| "lv17 report ed25519 strict verification failed".to_string())
}

pub fn render_lv17_markdown(report: &Value) -> String {
    let all_passed = report["all_passed"].as_bool().unwrap_or(false);
    let checks_passed = report["checks_passed"].as_u64().unwrap_or(0);
    let checks_total = report["checks_total"].as_u64().unwrap_or(0);
    let nc_passed = report["negative_controls_passed"].as_u64().unwrap_or(0);
    let nc_total = report["negative_controls_total"].as_u64().unwrap_or(0);
    let runner_ver = report["runner_version"].as_str().unwrap_or("unknown");
    let runner_sha = report["runner_binary_sha256"].as_str().unwrap_or("");
    let short_sha = &runner_sha[..runner_sha.len().min(16)];
    let report_sha = report["report_sha256"].as_str().unwrap_or("");
    let live_mode = report["live_broker_mode"]
        .as_str()
        .unwrap_or("skipped_optional");

    let mut md = String::new();
    md.push_str("# Veil Lv 17 Cross-Contract Audit & Negative-Control Report\n\n");
    md.push_str(&format!(
        "- **Verdict**: `{}` ({checks_passed}/{checks_total} checks, {nc_passed}/{nc_total} negative controls)\n",
        if all_passed { "PASS" } else { "FAIL" }
    ));
    md.push_str(&format!(
        "- **Runner**: `{runner_ver}` (sha256: `{short_sha}`)\n"
    ));
    md.push_str(&format!("- **Live Broker Mode**: `{live_mode}`\n"));
    md.push_str(&format!("- **Report SHA-256**: `{report_sha}`\n\n"));
    md.push_str("| Check | Kind | Mode | Verdict | Detail |\n| --- | --- | --- | :---: | --- |\n");
    if let Some(arr) = report["checks"].as_array() {
        for item in arr {
            let id = item["id"].as_str().unwrap_or("");
            let kind = item["kind"].as_str().unwrap_or("");
            let mode = item["enforcement_mode"].as_str().unwrap_or("");
            let verdict = if item["passed"].as_bool() == Some(true) {
                "PASS"
            } else {
                "FAIL"
            };
            let detail = item["detail"].as_str().unwrap_or("");
            md.push_str(&format!(
                "| `{id}` | `{kind}` | `{mode}` | `{verdict}` | {detail} |\n"
            ));
        }
    }
    md
}

pub fn execute_lv17_suite(opts: &Lv17SuiteOptions) -> Result<Value, String> {
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("mkdir {}: {e}", opts.out_dir.display()))?;
    let _ = fs::remove_file(opts.out_dir.join("lv17-report.json"));
    let _ = fs::remove_file(opts.out_dir.join("lv17-report.md"));
    let _ = fs::remove_file(opts.out_dir.join("lv17-public-key.hex"));

    let (runner_ver, runner_sha) = probe_current_runner_provenance("veil-arena-resilience", None)?;

    let scratch = ScratchGuard::create(
        opts.out_dir
            .join(format!(".lv17-scratch-{}", std::process::id())),
    )?;

    let mut checks = Vec::with_capacity(10);

    let (c1, nc1, sk_path, pk_path) = run_c1_and_nc1(opts, scratch.path())?;
    checks.push(c1);
    checks.push(nc1);

    let (c2, nc2) = run_c2_and_nc2(opts, scratch.path())?;
    checks.push(c2);
    checks.push(nc2);

    let (c3, nc3) = run_c3_and_nc3(opts, scratch.path(), &sk_path, &pk_path)?;
    checks.push(c3);
    checks.push(nc3);

    let (c4, nc4, nc5) = run_c4_and_nc4_nc5(opts, scratch.path(), &sk_path, &pk_path)?;
    checks.push(c4);
    checks.push(nc4);
    checks.push(nc5);

    let c2_live = run_c2_hw_live(opts)?;
    checks.push(c2_live);

    drop(scratch);

    let (signed_report, pub_hex) =
        build_signed_lv17_report(now_unix_ms(), &runner_ver, &runner_sha, &checks)?;

    verify_lv17_report_signature(&signed_report)?;

    fs::write(
        opts.out_dir.join("lv17-report.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&signed_report).unwrap()
        ),
    )
    .map_err(|e| format!("write lv17-report.json: {e}"))?;

    fs::write(
        opts.out_dir.join("lv17-report.md"),
        render_lv17_markdown(&signed_report),
    )
    .map_err(|e| format!("write lv17-report.md: {e}"))?;

    fs::write(
        opts.out_dir.join("lv17-public-key.hex"),
        format!("{pub_hex}\n"),
    )
    .map_err(|e| format!("write lv17-public-key.hex: {e}"))?;

    Ok(signed_report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn lv17_cli_arg_parsing_defaults_and_optional_broker() {
        let opts = parse_lv17_suite_args(&s(&["--out", "/tmp/lv17-out"])).unwrap();
        assert_eq!(opts.out_dir, PathBuf::from("/tmp/lv17-out"));
        assert_eq!(opts.presign_bin, PathBuf::from("veil-presign"));
        assert_eq!(opts.tell_bin, PathBuf::from("veil-tell"));
        assert_eq!(opts.amnesia_bin, PathBuf::from("veil-amnesia"));
        assert_eq!(opts.warden_bin, PathBuf::from("veil-warden"));
        assert!(opts.secrets.is_none());

        let full = parse_lv17_suite_args(&s(&[
            "--out",
            "/tmp/lv17-out",
            "--presign-bin",
            "/usr/local/bin/veil-presign",
            "--tell-bin",
            "/usr/local/bin/veil-tell",
            "--amnesia-bin",
            "/usr/local/bin/veil-amnesia",
            "--warden-bin",
            "/usr/local/bin/veil-warden",
            "--secrets-bin",
            "/usr/local/bin/my-broker",
            "--secrets-policy",
            "/tmp/policy.toml",
            "--secrets-scope",
            "prod:deploy",
            "--secrets-expected-env",
            "DEPLOY_TOKEN",
            "--allow-ephemeral-secrets",
        ]))
        .unwrap();
        let sec = full.secrets.expect("secrets options parsed");
        assert_eq!(sec.bin, PathBuf::from("/usr/local/bin/my-broker"));
        assert_eq!(sec.policy, PathBuf::from("/tmp/policy.toml"));
        assert_eq!(sec.scope, "prod:deploy");
        assert_eq!(sec.expected_env, "DEPLOY_TOKEN");
        assert!(sec.allow_ephemeral_secrets);
    }

    #[test]
    fn lv17_cli_arg_parsing_rejects_missing_out_and_partial_secrets() {
        assert!(parse_lv17_suite_args(&s(&[])).is_err());
        assert!(
            parse_lv17_suite_args(&s(&[
                "--out",
                "/tmp/out",
                "--secrets-bin",
                "/usr/local/bin/broker",
            ]))
            .is_err()
        );
        assert!(
            parse_lv17_suite_args(&s(&[
                "--out",
                "/tmp/out",
                "--secrets-bin",
                "/usr/local/bin/broker",
                "--secrets-policy",
                "/tmp/p.toml",
                "--secrets-scope",
                "app:run",
                "--secrets-expected-env",
                "BAD-ENV;rm",
            ]))
            .is_err()
        );
        assert!(parse_lv17_suite_args(&s(&["--out", "/tmp/out", "--bogus"])).is_err());
    }

    #[test]
    fn lv17_enforcement_mode_honesty_classification() {
        assert_eq!(
            classify_broker_enforcement_mode(Some("hw_keychain")),
            "hw_attested"
        );
        assert_eq!(
            classify_broker_enforcement_mode(Some("hw_tpm2")),
            "hw_attested"
        );
        assert_eq!(
            classify_broker_enforcement_mode(Some("sw_ephemeral")),
            "live_enforced"
        );
        assert_eq!(
            classify_broker_enforcement_mode(Some("os_keyring")),
            "live_enforced"
        );
        assert_eq!(classify_broker_enforcement_mode(None), "live_enforced");
    }

    #[test]
    fn lv17_report_ed25519_signature_roundtrip_and_tamper_rejection() {
        let checks = vec![
            Lv17CheckResult {
                id: "C1-POS".into(),
                kind: "positive_control".into(),
                passed: true,
                enforcement_mode: "live_enforced".into(),
                detail: "ok".into(),
            },
            Lv17CheckResult {
                id: "NC-17-1".into(),
                kind: "negative_control".into(),
                passed: true,
                enforcement_mode: "live_enforced".into(),
                detail: "rejected".into(),
            },
            Lv17CheckResult {
                id: "C2-HW-LIVE".into(),
                kind: "optional_live_broker".into(),
                passed: true,
                enforcement_mode: "skipped_optional".into(),
                detail: "skipped".into(),
            },
        ];
        let (report, pub_hex) = build_signed_lv17_report(
            1_700_000_000_000,
            "veil-arena-resilience 0.18.0 (commit test)",
            &"a".repeat(64),
            &checks,
        )
        .unwrap();

        assert_eq!(report["schema_version"], LV17_SCHEMA_VERSION);
        assert_eq!(report["all_passed"], true);
        assert_eq!(report["checks_total"], 3);
        assert_eq!(report["checks_passed"], 3);
        assert_eq!(report["positive_controls_total"], 1);
        assert_eq!(report["negative_controls_total"], 1);
        assert_eq!(report["live_broker_mode"], "skipped_optional");
        assert_eq!(report["public_key_hex"], pub_hex);
        verify_lv17_report_signature(&report).expect("valid report signature must verify");

        let md = render_lv17_markdown(&report);
        assert!(md.contains("`PASS`"));
        assert!(md.contains("`C1-POS`"));
        assert!(md.contains("`NC-17-1`"));

        // 1-field tamper must fail verification
        let mut tampered = report.clone();
        tampered["all_passed"] = Value::Bool(false);
        assert!(verify_lv17_report_signature(&tampered).is_err());

        // 1-char signature tamper must fail verification
        let mut bad_sig = report.clone();
        let orig_sig = bad_sig["signature_hex"].as_str().unwrap().to_string();
        let flipped = if let Some(rest) = orig_sig.strip_prefix('0') {
            format!("1{rest}")
        } else {
            format!("0{}", &orig_sig[1..])
        };
        bad_sig["signature_hex"] = Value::String(flipped);
        assert!(verify_lv17_report_signature(&bad_sig).is_err());
    }
}
