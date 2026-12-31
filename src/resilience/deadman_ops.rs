//! Lv 56 — Independent Deadman Heartbeat Monitor & Zero-Secret Minimal Alert Hooks.
//!
//! Pure Rust, zero extra dependencies, O(1) bounded anti-flap state.
//! Detects process crashes, network partitions, clock/sequence rollbacks, tampered heartbeats,
//! and silent monitoring stops even when the monitored component itself has stalled.

use super::status_ops::{contains_secret_like_token, decode_hex_fixed, encode_hex_lower};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

pub const DEADMAN_HEARTBEAT_SCHEMA_V1: &str = "veil-deadman-heartbeat.v1";
pub const DEADMAN_ALERT_SCHEMA_V1: &str = "veil-deadman-alert.v1";
pub const DEADMAN_DOMAIN_V1: &[u8] = b"VEIL_DEADMAN_HEARTBEAT_V1\0";
pub const DEADMAN_ALERT_DOMAIN_V1: &[u8] = b"VEIL_DEADMAN_ALERT_V1\0";
pub const MAX_FLAP_QUEUE_HARD_CAP: usize = 64;
pub const MAX_FLAP_SUBJECTS_HARD_CAP: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeadmanState {
    Alive,
    Missing,
    Stale,
    Tampered,
    Rollback,
    ProcessDead,
}

impl DeadmanState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Alive => "alive",
            Self::Missing => "missing",
            Self::Stale => "stale",
            Self::Tampered => "tampered",
            Self::Rollback => "rollback",
            Self::ProcessDead => "process_dead",
        }
    }

    pub const fn is_alert(self) -> bool {
        !matches!(self, Self::Alive)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadmanHeartbeatV1 {
    pub schema_version: String,
    pub subject_id: String,
    pub host_id: String,
    pub pid: u32,
    pub seq: u64,
    pub emitted_at_unix: u64,
    pub max_interval_secs: u64,
    pub state_sha256: String,
    pub signature_hex: String,
}

fn validate_safe_id(name: &str, val: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > 64
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid {name}: must be 1..=64 ASCII [A-Za-z0-9._-]"
        ));
    }
    if contains_secret_like_token(val) {
        return Err(format!("refusing {name} containing secret-like pattern"));
    }
    Ok(())
}

fn is_lower_hex_exact(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

pub fn canonical_heartbeat_bytes(hb: &DeadmanHeartbeatV1) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(DEADMAN_DOMAIN_V1);
    push_len_prefixed(&mut out, hb.schema_version.as_bytes());
    push_len_prefixed(&mut out, hb.subject_id.as_bytes());
    push_len_prefixed(&mut out, hb.host_id.as_bytes());
    out.extend_from_slice(&hb.pid.to_be_bytes());
    out.extend_from_slice(&hb.seq.to_be_bytes());
    out.extend_from_slice(&hb.emitted_at_unix.to_be_bytes());
    out.extend_from_slice(&hb.max_interval_secs.to_be_bytes());
    push_len_prefixed(&mut out, hb.state_sha256.as_bytes());
    out
}

pub struct HeartbeatIssueRequest {
    pub subject_id: String,
    pub host_id: String,
    pub pid: u32,
    pub seq: u64,
    pub emitted_at_unix: u64,
    pub max_interval_secs: u64,
    pub state_sha256: String,
}

pub fn issue_deadman_heartbeat(
    req: HeartbeatIssueRequest,
    signing_key: &SigningKey,
) -> Result<DeadmanHeartbeatV1, String> {
    validate_safe_id("subject_id", &req.subject_id)?;
    validate_safe_id("host_id", &req.host_id)?;
    if req.pid == 0 {
        return Err("pid must be > 0".to_owned());
    }
    if req.seq == 0 {
        return Err("seq must be >= 1".to_owned());
    }
    if req.emitted_at_unix == 0 {
        return Err("emitted_at_unix must be > 0".to_owned());
    }
    if !(5..=3600).contains(&req.max_interval_secs) {
        return Err("max_interval_secs must be in 5..=3600".to_owned());
    }
    if !is_lower_hex_exact(&req.state_sha256, 64) {
        return Err("state_sha256 must be 64 lowercase hex characters".to_owned());
    }
    let mut hb = DeadmanHeartbeatV1 {
        schema_version: DEADMAN_HEARTBEAT_SCHEMA_V1.to_owned(),
        subject_id: req.subject_id,
        host_id: req.host_id,
        pid: req.pid,
        seq: req.seq,
        emitted_at_unix: req.emitted_at_unix,
        max_interval_secs: req.max_interval_secs,
        state_sha256: req.state_sha256,
        signature_hex: String::new(),
    };
    let canonical = canonical_heartbeat_bytes(&hb);
    let sig = signing_key.sign(&canonical);
    hb.signature_hex = encode_hex_lower(&sig.to_bytes());
    Ok(hb)
}

impl DeadmanHeartbeatV1 {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "subject_id": self.subject_id,
            "host_id": self.host_id,
            "pid": self.pid,
            "seq": self.seq,
            "emitted_at_unix": self.emitted_at_unix,
            "max_interval_secs": self.max_interval_secs,
            "state_sha256": self.state_sha256,
            "signature_hex": self.signature_hex,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "heartbeat root must be JSON object".to_owned())?;
        const ALLOWED: &[&str] = &[
            "schema_version",
            "subject_id",
            "host_id",
            "pid",
            "seq",
            "emitted_at_unix",
            "max_interval_secs",
            "state_sha256",
            "signature_hex",
        ];
        for k in obj.keys() {
            if !ALLOWED.contains(&k.as_str()) {
                return Err(format!("unexpected heartbeat field: {k}"));
            }
        }
        let gs = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("missing string {k}"))
        };
        let gu = |k: &str| -> Result<u64, String> {
            obj.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("missing u64 {k}"))
        };
        let pid = u32::try_from(gu("pid")?).map_err(|_| "pid out of u32 range".to_owned())?;
        Ok(Self {
            schema_version: gs("schema_version")?,
            subject_id: gs("subject_id")?,
            host_id: gs("host_id")?,
            pid,
            seq: gu("seq")?,
            emitted_at_unix: gu("emitted_at_unix")?,
            max_interval_secs: gu("max_interval_secs")?,
            state_sha256: gs("state_sha256")?,
            signature_hex: gs("signature_hex")?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadmanEvaluation {
    pub subject_id: String,
    pub state: DeadmanState,
    pub age_secs: Option<u64>,
    pub detail: String,
}

#[cfg(unix)]
fn is_local_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // SAFETY: `libc::kill(pid, 0)` only checks process existence/permission without sending a signal.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    let exists = if rc == 0 {
        true
    } else {
        matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        )
    };
    if !exists {
        return false;
    }
    #[cfg(target_os = "linux")]
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        && let Some((_, rest)) = stat.rsplit_once(") ")
        && rest.starts_with('Z')
    {
        return false;
    }
    true
}

#[cfg(not(unix))]
fn is_local_pid_alive(_pid: u32) -> bool {
    true
}

/// Evaluate a heartbeat snapshot fail-closed.
pub fn evaluate_deadman_heartbeat(
    expected_subject_id: &str,
    hb_opt: Option<&DeadmanHeartbeatV1>,
    verifying_key: Option<&VerifyingKey>,
    last_seen_seq: Option<u64>,
    now_unix: u64,
    check_local_pid: bool,
) -> DeadmanEvaluation {
    let Some(hb) = hb_opt else {
        return DeadmanEvaluation {
            subject_id: expected_subject_id.to_owned(),
            state: DeadmanState::Missing,
            age_secs: None,
            detail: "heartbeat_missing".to_owned(),
        };
    };

    if hb.schema_version != DEADMAN_HEARTBEAT_SCHEMA_V1
        || hb.subject_id != expected_subject_id
        || validate_safe_id("subject_id", &hb.subject_id).is_err()
        || validate_safe_id("host_id", &hb.host_id).is_err()
        || hb.pid == 0
        || hb.seq == 0
        || hb.emitted_at_unix == 0
        || !(5..=3600).contains(&hb.max_interval_secs)
        || !is_lower_hex_exact(&hb.state_sha256, 64)
        || !is_lower_hex_exact(&hb.signature_hex, 128)
    {
        return DeadmanEvaluation {
            subject_id: expected_subject_id.to_owned(),
            state: DeadmanState::Tampered,
            age_secs: None,
            detail: "heartbeat_schema_or_field_invalid".to_owned(),
        };
    }

    if let Some(vk) = verifying_key {
        let sig_res = decode_hex_fixed::<64>(&hb.signature_hex)
            .map(|bytes| Signature::from_bytes(&bytes))
            .and_then(|sig| {
                vk.verify_strict(&canonical_heartbeat_bytes(hb), &sig)
                    .map_err(|_| "invalid_signature".to_owned())
            });
        if sig_res.is_err() {
            return DeadmanEvaluation {
                subject_id: expected_subject_id.to_owned(),
                state: DeadmanState::Tampered,
                age_secs: None,
                detail: "heartbeat_signature_invalid".to_owned(),
            };
        }
    }

    if hb.emitted_at_unix > now_unix {
        return DeadmanEvaluation {
            subject_id: expected_subject_id.to_owned(),
            state: DeadmanState::Rollback,
            age_secs: None,
            detail: "heartbeat_future_timestamp".to_owned(),
        };
    }

    if let Some(prev) = last_seen_seq
        && hb.seq < prev
    {
        return DeadmanEvaluation {
            subject_id: expected_subject_id.to_owned(),
            state: DeadmanState::Rollback,
            age_secs: Some(now_unix - hb.emitted_at_unix),
            detail: format!("heartbeat_seq_rollback:prev={prev}:actual={}", hb.seq),
        };
    }

    let age = now_unix - hb.emitted_at_unix;
    if age > hb.max_interval_secs {
        return DeadmanEvaluation {
            subject_id: expected_subject_id.to_owned(),
            state: DeadmanState::Stale,
            age_secs: Some(age),
            detail: format!("heartbeat_stale:age={age}s>max={}s", hb.max_interval_secs),
        };
    }

    if check_local_pid && !is_local_pid_alive(hb.pid) {
        return DeadmanEvaluation {
            subject_id: expected_subject_id.to_owned(),
            state: DeadmanState::ProcessDead,
            age_secs: Some(age),
            detail: format!("monitored_pid_not_running:pid={}", hb.pid),
        };
    }

    DeadmanEvaluation {
        subject_id: expected_subject_id.to_owned(),
        state: DeadmanState::Alive,
        age_secs: Some(age),
        detail: format!("ok:seq={}:age={age}s", hb.seq),
    }
}

/// Zero-secret minimal alert notification payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadmanAlertV1 {
    pub schema_version: String,
    pub alert_id: String,
    pub subject_id: String,
    pub state: DeadmanState,
    pub severity: String,
    pub detected_at_unix: u64,
    pub age_secs: Option<u64>,
    pub summary: String,
    pub signature_hex: Option<String>,
}

fn contains_path_fragment(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    [
        "/users/",
        "/home/",
        "/private/",
        "/var/",
        "/tmp/",
        "/etc/",
        "/opt/",
        "/volumes/",
        "/root/",
        "/library/",
        "/applications/",
        "/system/",
        "/srv/",
        "/run/",
        "/mnt/",
        "/proc/",
        "/sys/",
        "/dev/",
        "~/",
        "c:\\users\\",
    ]
    .iter()
    .any(|p| lower.contains(p))
}

pub fn build_zero_secret_alert(
    eval: &DeadmanEvaluation,
    detected_at_unix: u64,
    signing_key: Option<&SigningKey>,
) -> Result<DeadmanAlertV1, String> {
    if !eval.state.is_alert() {
        return Err("cannot build alert for alive deadman state".to_owned());
    }
    validate_safe_id("subject_id", &eval.subject_id)?;
    if eval.detail.is_empty()
        || eval.detail.len() > 256
        || eval.detail.chars().any(|c| c.is_control())
    {
        return Err("alert summary must be 1..=256 non-control chars".to_owned());
    }
    if contains_secret_like_token(&eval.detail) || contains_path_fragment(&eval.detail) {
        return Err(
            "refusing deadman alert containing secret-like pattern or host path".to_owned(),
        );
    }

    let severity = match eval.state {
        DeadmanState::Tampered | DeadmanState::Rollback => "critical",
        DeadmanState::ProcessDead | DeadmanState::Stale | DeadmanState::Missing => "high",
        DeadmanState::Alive => "info",
    }
    .to_owned();

    let id_hash = Sha256::digest(
        format!(
            "{}:{}:{}:{}",
            eval.subject_id,
            eval.state.as_str(),
            detected_at_unix,
            eval.detail
        )
        .as_bytes(),
    );
    let alert_id = format!("dm-{}", &encode_hex_lower(&id_hash)[..16]);

    let mut alert = DeadmanAlertV1 {
        schema_version: DEADMAN_ALERT_SCHEMA_V1.to_owned(),
        alert_id,
        subject_id: eval.subject_id.clone(),
        state: eval.state,
        severity,
        detected_at_unix,
        age_secs: eval.age_secs,
        summary: eval.detail.clone(),
        signature_hex: None,
    };

    if let Some(sk) = signing_key {
        let canonical = canonical_alert_bytes(&alert);
        let sig = sk.sign(&canonical);
        alert.signature_hex = Some(encode_hex_lower(&sig.to_bytes()));
    }
    Ok(alert)
}

pub fn canonical_alert_bytes(alert: &DeadmanAlertV1) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(DEADMAN_ALERT_DOMAIN_V1);
    push_len_prefixed(&mut out, alert.schema_version.as_bytes());
    push_len_prefixed(&mut out, alert.alert_id.as_bytes());
    push_len_prefixed(&mut out, alert.subject_id.as_bytes());
    push_len_prefixed(&mut out, alert.state.as_str().as_bytes());
    push_len_prefixed(&mut out, alert.severity.as_bytes());
    out.extend_from_slice(&alert.detected_at_unix.to_be_bytes());
    match alert.age_secs {
        Some(a) => {
            out.push(1);
            out.extend_from_slice(&a.to_be_bytes());
        }
        None => out.push(0),
    }
    push_len_prefixed(&mut out, alert.summary.as_bytes());
    out
}

impl DeadmanAlertV1 {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "alert_id": self.alert_id,
            "subject_id": self.subject_id,
            "state": self.state.as_str(),
            "severity": self.severity,
            "detected_at_unix": self.detected_at_unix,
            "age_secs": self.age_secs,
            "summary": self.summary,
            "signature_hex": self.signature_hex,
        })
    }
}

#[derive(Clone, Debug)]
struct SubjectThrottleEntry {
    subject_id: String,
    last_state: DeadmanState,
    last_notified_unix: u64,
}

/// Pure deterministic anti-flap notification decision for an already-tracked subject.
///
/// Invariants:
/// - Upward/distinct state escalation into `Tampered` or `Rollback` is NEVER suppressed.
/// - Backward clock jump (`detected_at_unix < last_notified_unix`) ALWAYS notifies (fail-open for alerting).
/// - Identical state within `dedup_window_secs` or non-critical transition within
///   `min_notify_interval_secs` is suppressed (`false`).
pub fn decide_flap_notification(
    last_state: DeadmanState,
    new_state: DeadmanState,
    last_notified_unix: u64,
    detected_at_unix: u64,
    min_notify_interval_secs: u64,
    dedup_window_secs: u64,
) -> bool {
    let clock_stepped_back = detected_at_unix < last_notified_unix;
    let elapsed = detected_at_unix.saturating_sub(last_notified_unix);
    // Exempt upward security escalations to Tampered/Rollback from rate suppression.
    let critical_escalation = last_state != new_state
        && matches!(new_state, DeadmanState::Tampered | DeadmanState::Rollback);
    !(!clock_stepped_back
        && !critical_escalation
        && ((last_state == new_state && elapsed < dedup_window_secs)
            || elapsed < min_notify_interval_secs))
}

/// Validates `FlapController` capacity bounds fail-closed against hard O(1) caps.
pub const fn validate_flap_bounds(max_queue_len: usize, max_subjects: usize) -> bool {
    max_queue_len >= 1
        && max_queue_len <= MAX_FLAP_QUEUE_HARD_CAP
        && max_subjects >= 1
        && max_subjects <= MAX_FLAP_SUBJECTS_HARD_CAP
}

/// Pure O(1) ring capacity plan `(evict_front_count, post_insert_len)` when inserting 1 item
/// under `1 <= cap <= hard_cap`, guaranteeing `post_insert_len <= effective_cap <= hard_cap`
/// without integer overflow across the entire `usize` domain.
pub const fn bounded_ring_insert_plan(
    current_len: usize,
    cap: usize,
    hard_cap: usize,
) -> (usize, usize) {
    let effective_cap = if cap < 1 {
        1
    } else if cap > hard_cap {
        hard_cap
    } else {
        cap
    };
    if current_len >= effective_cap {
        let evict = (current_len - effective_cap) + 1;
        (evict, effective_cap)
    } else {
        (0, current_len + 1)
    }
}

/// Pure bounded capacity plan for `FlapController::subjects` (`<= MAX_FLAP_SUBJECTS_HARD_CAP`).
pub const fn plan_subject_insert(current_len: usize, max_subjects: usize) -> (usize, usize) {
    bounded_ring_insert_plan(current_len, max_subjects, MAX_FLAP_SUBJECTS_HARD_CAP)
}

/// Pure bounded capacity plan for `FlapController::outage_queue` (`<= MAX_FLAP_QUEUE_HARD_CAP`).
pub const fn plan_outage_queue_insert(current_len: usize, max_queue_len: usize) -> (usize, usize) {
    bounded_ring_insert_plan(current_len, max_queue_len, MAX_FLAP_QUEUE_HARD_CAP)
}

/// Strictly O(1) bounded anti-flap controller:
/// - Deduplicates identical subject+state alerts within `dedup_window_secs`
/// - Rate-limits notifications per subject (`min_notify_interval_secs`)
/// - Bounds pending outage alert queue at `max_queue_len <= MAX_FLAP_QUEUE_HARD_CAP`
/// - Bounds tracked subjects at `max_subjects <= MAX_FLAP_SUBJECTS_HARD_CAP`
pub struct FlapController {
    min_notify_interval_secs: u64,
    dedup_window_secs: u64,
    max_queue_len: usize,
    max_subjects: usize,
    subjects: VecDeque<SubjectThrottleEntry>,
    outage_queue: VecDeque<DeadmanAlertV1>,
    suppressed_count: u64,
    dropped_overflow_count: u64,
}

impl FlapController {
    pub fn new(
        min_notify_interval_secs: u64,
        dedup_window_secs: u64,
        max_queue_len: usize,
        max_subjects: usize,
    ) -> Result<Self, String> {
        if !validate_flap_bounds(max_queue_len, max_subjects) {
            if !(1..=MAX_FLAP_QUEUE_HARD_CAP).contains(&max_queue_len) {
                return Err(format!(
                    "max_queue_len must be in 1..={MAX_FLAP_QUEUE_HARD_CAP}"
                ));
            }
            return Err(format!(
                "max_subjects must be in 1..={MAX_FLAP_SUBJECTS_HARD_CAP}"
            ));
        }
        Ok(Self {
            min_notify_interval_secs,
            dedup_window_secs,
            max_queue_len,
            max_subjects,
            subjects: VecDeque::with_capacity(max_subjects),
            outage_queue: VecDeque::with_capacity(max_queue_len),
            suppressed_count: 0,
            dropped_overflow_count: 0,
        })
    }

    /// Returns `true` if the alert should be emitted (not suppressed by dedup/rate-limit).
    /// Promotes active entries to the back (true LRU) and fails open for alerting if the clock
    /// steps backward (`detected_at_unix < last_notified_unix`).
    pub fn should_notify(&mut self, alert: &DeadmanAlertV1) -> bool {
        if let Some(pos) = self
            .subjects
            .iter()
            .position(|e| e.subject_id == alert.subject_id)
        {
            let mut entry = self.subjects.remove(pos).expect("valid index");
            let notify = decide_flap_notification(
                entry.last_state,
                alert.state,
                entry.last_notified_unix,
                alert.detected_at_unix,
                self.min_notify_interval_secs,
                self.dedup_window_secs,
            );
            if !notify {
                self.suppressed_count = self.suppressed_count.saturating_add(1);
                self.subjects.push_back(entry);
                return false;
            }
            entry.last_state = alert.state;
            entry.last_notified_unix = alert.detected_at_unix;
            self.subjects.push_back(entry);
            return true;
        }
        let (evict, expected_len) = plan_subject_insert(self.subjects.len(), self.max_subjects);
        for _ in 0..evict {
            self.subjects.pop_front();
        }
        self.subjects.push_back(SubjectThrottleEntry {
            subject_id: alert.subject_id.clone(),
            last_state: alert.state,
            last_notified_unix: alert.detected_at_unix,
        });
        debug_assert_eq!(self.subjects.len(), expected_len);
        true
    }

    pub fn enqueue_for_retry(&mut self, alert: DeadmanAlertV1) {
        let (evict, expected_len) =
            plan_outage_queue_insert(self.outage_queue.len(), self.max_queue_len);
        for _ in 0..evict {
            if self.outage_queue.pop_front().is_some() {
                self.dropped_overflow_count = self.dropped_overflow_count.saturating_add(1);
            }
        }
        self.outage_queue.push_back(alert);
        debug_assert_eq!(self.outage_queue.len(), expected_len);
    }

    pub fn queue_len(&self) -> usize {
        self.outage_queue.len()
    }

    pub fn tracked_subjects(&self) -> usize {
        self.subjects.len()
    }

    pub fn suppressed_count(&self) -> u64 {
        self.suppressed_count
    }

    pub fn dropped_overflow_count(&self) -> u64 {
        self.dropped_overflow_count
    }
}

/// Dispatch a signed zero-secret alert to a loopback HTTP/1.1 webhook endpoint (pure Rust std::net).
/// Refuses non-loopback targets fail-closed unless `allow_non_loopback` is explicitly set.
pub fn post_webhook_alert(
    target: SocketAddr,
    path: &str,
    alert: &DeadmanAlertV1,
    allow_non_loopback: bool,
    timeout_ms: u64,
) -> Result<u16, String> {
    if !allow_non_loopback && !target.ip().is_loopback() {
        return Err(format!(
            "refusing non-loopback webhook target {target} without explicit opt-in"
        ));
    }
    if !path.starts_with('/') || path.len() > 128 || path.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err("invalid webhook HTTP path".to_owned());
    }
    let body = serde_json::to_string(&alert.to_json_value()).map_err(|e| e.to_string())?;
    if body.len() > 4096 {
        return Err("refusing oversized deadman alert payload (> 4096 B)".to_owned());
    }
    if contains_secret_like_token(&body) || contains_path_fragment(&body) {
        return Err("refusing webhook dispatch containing secret-like pattern".to_owned());
    }
    let timeout = Duration::from_millis(timeout_ms.clamp(100, 5000));
    let mut stream = TcpStream::connect_timeout(&target, timeout)
        .map_err(|e| format!("webhook connect: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let sig_header = match &alert.signature_hex {
        Some(sig) => {
            if !is_lower_hex_exact(sig, 128) {
                return Err(
                    "refusing webhook dispatch with invalid non-hex signature_hex".to_owned(),
                );
            }
            format!("X-Veil-Signature-Hex: {sig}\r\n")
        }
        None => String::new(),
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {target}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{sig_header}\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("webhook write: {e}"))?;
    let mut resp_buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    while resp_buf.len() < 512 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(512 - resp_buf.len());
                resp_buf.extend_from_slice(&chunk[..take]);
                if resp_buf.contains(&b'\n') {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("webhook read: {e}")),
        }
    }
    let status_line = std::str::from_utf8(&resp_buf)
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    if !(status_line.starts_with("HTTP/1.1 ") || status_line.starts_with("HTTP/1.0 ")) {
        return Err(format!("malformed webhook HTTP status line: {status_line}"));
    }
    let code_str = status_line.split_whitespace().nth(1).unwrap_or("");
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("malformed webhook HTTP status code: {status_line}"));
    }
    let code: u16 = code_str
        .parse()
        .map_err(|_| format!("invalid webhook HTTP status code: {status_line}"))?;
    if !(100..=599).contains(&code) {
        return Err(format!("out-of-range webhook HTTP status code: {code}"));
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn detects_missing_stale_tampered_rollback_and_dead_pid() {
        let now = 1_800_000_000u64;
        let sk = SigningKey::from_bytes(&[17u8; 32]);
        let vk = sk.verifying_key();
        let pid = std::process::id();

        let hb = issue_deadman_heartbeat(
            HeartbeatIssueRequest {
                subject_id: "veil-proxy-hub".to_owned(),
                host_id: "mac-mini".to_owned(),
                pid,
                seq: 10,
                emitted_at_unix: now - 5,
                max_interval_secs: 30,
                state_sha256: "b".repeat(64),
            },
            &sk,
        )
        .unwrap();

        // 1. Healthy live heartbeat
        let ok =
            evaluate_deadman_heartbeat("veil-proxy-hub", Some(&hb), Some(&vk), Some(9), now, true);
        assert_eq!(ok.state, DeadmanState::Alive);

        // 2. Missing heartbeat
        let missing =
            evaluate_deadman_heartbeat("veil-proxy-hub", None, Some(&vk), Some(10), now, false);
        assert_eq!(missing.state, DeadmanState::Missing);

        // 3. Stale heartbeat (silent stop / partition)
        let stale = evaluate_deadman_heartbeat(
            "veil-proxy-hub",
            Some(&hb),
            Some(&vk),
            Some(10),
            now + 60,
            false,
        );
        assert_eq!(stale.state, DeadmanState::Stale);

        // 4. Tampered heartbeat
        let mut tampered = hb.clone();
        tampered.seq = 11;
        let bad_sig = evaluate_deadman_heartbeat(
            "veil-proxy-hub",
            Some(&tampered),
            Some(&vk),
            Some(10),
            now,
            false,
        );
        assert_eq!(bad_sig.state, DeadmanState::Tampered);

        // 5. Clock rollback (future timestamp)
        let future = evaluate_deadman_heartbeat(
            "veil-proxy-hub",
            Some(&hb),
            Some(&vk),
            Some(10),
            now - 10,
            false,
        );
        assert_eq!(future.state, DeadmanState::Rollback);

        // 6. Sequence rollback
        let seq_rb = evaluate_deadman_heartbeat(
            "veil-proxy-hub",
            Some(&hb),
            Some(&vk),
            Some(11),
            now,
            false,
        );
        assert_eq!(seq_rb.state, DeadmanState::Rollback);

        // 7. Dead process PID detection (non-existent high PID)
        let dead_hb = issue_deadman_heartbeat(
            HeartbeatIssueRequest {
                subject_id: "veil-proxy-hub".to_owned(),
                host_id: "mac-mini".to_owned(),
                pid: 999_999,
                seq: 12,
                emitted_at_unix: now - 2,
                max_interval_secs: 30,
                state_sha256: "b".repeat(64),
            },
            &sk,
        )
        .unwrap();
        let dead = evaluate_deadman_heartbeat(
            "veil-proxy-hub",
            Some(&dead_hb),
            Some(&vk),
            Some(10),
            now,
            true,
        );
        assert_eq!(dead.state, DeadmanState::ProcessDead);
    }

    #[test]
    fn flap_storm_respects_o1_bounds_and_webhook_blocks_secrets() {
        let sk = SigningKey::from_bytes(&[19u8; 32]);
        let mut ctrl = FlapController::new(10, 60, 8, 4).unwrap();

        // Simulate 500 flapping alerts with hot-subject bursts across 20 subjects: bounded & suppressed > 0.
        for i in 0..500u64 {
            let subj = if i % 2 == 0 {
                "svc-hot".to_owned()
            } else {
                format!("svc-{}", i % 20)
            };
            let eval = DeadmanEvaluation {
                subject_id: subj,
                state: DeadmanState::Stale,
                age_secs: Some(90),
                detail: "heartbeat_stale:age=90s>max=30s".to_owned(),
            };
            let alert = build_zero_secret_alert(&eval, 1_800_000_000 + i, Some(&sk)).unwrap();
            if ctrl.should_notify(&alert) {
                ctrl.enqueue_for_retry(alert);
            }
        }
        assert!(ctrl.queue_len() <= 8);
        assert!(ctrl.tracked_subjects() <= 4);
        assert!(ctrl.suppressed_count() > 0);
        assert!(ctrl.dropped_overflow_count() > 0);

        // Critical severity escalation (Stale -> Tampered) within rate window must NOT be suppressed.
        let mut esc_ctrl = FlapController::new(60, 60, 8, 4).unwrap();
        let stale_eval = DeadmanEvaluation {
            subject_id: "svc-esc".to_owned(),
            state: DeadmanState::Stale,
            age_secs: Some(45),
            detail: "heartbeat_stale".to_owned(),
        };
        let tamper_eval = DeadmanEvaluation {
            subject_id: "svc-esc".to_owned(),
            state: DeadmanState::Tampered,
            age_secs: None,
            detail: "heartbeat_signature_invalid".to_owned(),
        };
        let a_stale = build_zero_secret_alert(&stale_eval, 1_800_000_100, None).unwrap();
        let a_tamper = build_zero_secret_alert(&tamper_eval, 1_800_000_102, None).unwrap();
        assert!(esc_ctrl.should_notify(&a_stale));
        assert!(esc_ctrl.should_notify(&a_tamper));

        // Secret token in alert detail must fail closed (0 B leaked).
        let leaky_eval = DeadmanEvaluation {
            subject_id: "veil-proxy-hub".to_owned(),
            state: DeadmanState::Stale,
            age_secs: Some(60),
            detail: "failed with sk-live-secret123456".to_owned(),
        };
        assert!(build_zero_secret_alert(&leaky_eval, 1_800_000_000, Some(&sk)).is_err());

        // Loopback webhook mock receives signed zero-secret payload; remote target rejected.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let n = conn.read(&mut buf).unwrap();
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });

        let eval = DeadmanEvaluation {
            subject_id: "veil-proxy-hub".to_owned(),
            state: DeadmanState::Stale,
            age_secs: Some(65),
            detail: "heartbeat_stale:age=65s>max=30s".to_owned(),
        };
        let alert = build_zero_secret_alert(&eval, 1_800_000_100, Some(&sk)).unwrap();
        let status = post_webhook_alert(addr, "/alerts", &alert, false, 1000).unwrap();
        assert_eq!(status, 200);
        let received = handle.join().unwrap();
        assert!(received.contains("X-Veil-Signature-Hex:"));
        assert!(received.contains("veil-deadman-alert.v1"));

        // Non-loopback target fails closed by default.
        let remote: SocketAddr = "192.0.2.10:8080".parse().unwrap();
        assert!(post_webhook_alert(remote, "/alerts", &alert, false, 500).is_err());

        // CRLF injection inside signature_hex fails closed before connecting.
        let mut crlf_alert = alert.clone();
        crlf_alert.signature_hex = Some("deadbeef\r\nX-Injected: yes".to_owned());
        assert!(post_webhook_alert(addr, "/alerts", &crlf_alert, false, 500).is_err());

        // Clock step-back must NOT suppress genuine alerts in FlapController.
        let mut rb_ctrl = FlapController::new(60, 60, 8, 4).unwrap();
        let a1 = build_zero_secret_alert(&eval, 1_800_000_500, None).unwrap();
        let a2 = build_zero_secret_alert(&eval, 1_800_000_400, None).unwrap();
        assert!(rb_ctrl.should_notify(&a1));
        assert!(rb_ctrl.should_notify(&a2));
    }
}
