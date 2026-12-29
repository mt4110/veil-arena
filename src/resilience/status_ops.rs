//! Unified L1-L7 operational observability (`veil-status`) and fail-closed short-TTL temporary
//! exception approval flow (`Lv 46`, pure Rust, zero extra crate dependencies).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const STATUS_SCHEMA_V1: &str = "veil-status.v1";
pub const EXCEPTION_SCHEMA_V1: &str = "veil-status.temp-exception.v1";
pub const EXCEPTION_DOMAIN_V1: &[u8] = b"VEIL_TEMP_EXCEPTION_V1\0";
pub const MAX_EXCEPTION_TTL_SECS: u64 = 3600;
pub const MAX_STATE_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayerHealth {
    Healthy,
    Warn,
    Degraded,
    Missing,
}

impl LayerHealth {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Warn => "warn",
            Self::Degraded => "degraded",
            Self::Missing => "missing",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "healthy" => Ok(Self::Healthy),
            "warn" => Ok(Self::Warn),
            "degraded" => Ok(Self::Degraded),
            "missing" => Ok(Self::Missing),
            other => Err(format!("invalid layer health value: {other}")),
        }
    }
}

#[derive(Clone, Debug)]
pub struct LayerStatusItem {
    pub layer: &'static str,
    pub component: &'static str,
    pub health: LayerHealth,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct StackStatusSummary {
    pub generated_at_unix: u64,
    pub state_dir: String,
    pub overall_health: LayerHealth,
    pub layers: Vec<LayerStatusItem>,
    pub min_key_ttl_secs: Option<i64>,
    pub l2_recent_alerts: u64,
    pub bft_quorum_ok: Option<bool>,
    pub active_exceptions: usize,
    pub expired_exceptions: usize,
}

impl StackStatusSummary {
    pub fn to_json_value(&self) -> Value {
        let layers: Vec<Value> = self
            .layers
            .iter()
            .map(|l| {
                json!({
                    "layer": l.layer,
                    "component": l.component,
                    "health": l.health.as_str(),
                    "detail": l.detail,
                })
            })
            .collect();
        json!({
            "schema_version": STATUS_SCHEMA_V1,
            "generated_at_unix": self.generated_at_unix,
            "state_dir": self.state_dir,
            "overall_health": self.overall_health.as_str(),
            "min_key_ttl_secs": self.min_key_ttl_secs,
            "l2_recent_alerts": self.l2_recent_alerts,
            "bft_quorum_ok": self.bft_quorum_ok,
            "active_exceptions": self.active_exceptions,
            "expired_exceptions": self.expired_exceptions,
            "layers": layers,
        })
    }

    pub fn render_table(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "VEIL STACK STATUS  overall={}  dir={}\n",
            self.overall_health.as_str().to_uppercase(),
            self.state_dir
        ));
        out.push_str("------------------------------------------------------------------------\n");
        out.push_str("LAYER | COMPONENT        | HEALTH   | DETAIL\n");
        out.push_str("------------------------------------------------------------------------\n");
        for item in &self.layers {
            out.push_str(&format!(
                "{:<5} | {:<16} | {:<8} | {}\n",
                item.layer,
                item.component,
                item.health.as_str(),
                item.detail
            ));
        }
        out.push_str("------------------------------------------------------------------------\n");
        let ttl_str = match self.min_key_ttl_secs {
            Some(s) => format!("{s}s"),
            None => "n/a".to_owned(),
        };
        out.push_str(&format!(
            "min_key_ttl={}  l2_alerts={}  bft_quorum_ok={:?}  active_exceptions={}  expired_exceptions={}\n",
            ttl_str,
            self.l2_recent_alerts,
            self.bft_quorum_ok,
            self.active_exceptions,
            self.expired_exceptions
        ));
        out
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Read an optional regular non-symlink file from a single `O_NOFOLLOW` descriptor with a strict
/// byte cap (`max_bytes`), returning `Ok(None)` when absent.
fn read_regular_string_bounded(path: &Path, max_bytes: u64) -> Result<Option<String>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing symlink/non-regular file {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("open {}: {e}", path.display())),
    };
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!("refusing non-regular file {}", path.display()));
    }
    if fmeta.len() > max_bytes {
        return Err(format!("file exceeds {max_bytes} B limit"));
    }
    let mut buf = Vec::with_capacity(fmeta.len().min(max_bytes) as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("file exceeds {max_bytes} B limit"));
    }
    let raw = String::from_utf8(buf).map_err(|e| format!("utf8 {}: {e}", path.display()))?;
    Ok(Some(raw))
}

fn read_regular_json(path: &Path) -> Result<Option<Value>, String> {
    let Some(raw) = read_regular_string_bounded(path, MAX_STATE_FILE_BYTES)? else {
        return Ok(None);
    };
    let val: Value = serde_json::from_str(&raw).map_err(|e| format!("parse JSON: {e}"))?;
    Ok(Some(val))
}

pub fn combine_health(current: LayerHealth, next: LayerHealth) -> LayerHealth {
    use LayerHealth::*;
    match (current, next) {
        (Degraded, _) | (_, Degraded) => Degraded,
        (Warn, _) | (_, Warn) | (Missing, _) | (_, Missing) => Warn,
        (Healthy, Healthy) => Healthy,
    }
}

/// Inspect all 7 Veil defense layers from a local state directory in a single fast pass (< 50 ms).
pub fn inspect_stack_status(state_dir: &Path, now_unix: u64) -> Result<StackStatusSummary, String> {
    let dir_meta = fs::symlink_metadata(state_dir)
        .map_err(|e| format!("state_dir {} unavailable: {e}", state_dir.display()))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(format!(
            "refusing symlink or non-directory state_dir {}",
            state_dir.display()
        ));
    }

    let mut layers = Vec::with_capacity(7);
    let mut min_key_ttl_secs: Option<i64> = None;
    let mut l2_recent_alerts = 0u64;
    let mut bft_quorum_ok: Option<bool> = None;

    // L1: KeyTrustBundleV1 (key expiry, not-before, future timestamp, rotation, revocation counts)
    let l1 = match read_regular_json(&state_dir.join("trust-bundle.json")) {
        Ok(Some(v)) => {
            let epoch = v.get("bundle_epoch").and_then(Value::as_u64).unwrap_or(0);
            let future_updated_at = v
                .get("updated_at_unix")
                .and_then(Value::as_u64)
                .is_some_and(|ts| ts > now_unix);
            let active = v
                .get("active_keys")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let revocations = v
                .get("revocations")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let mut min_rem: Option<i64> = None;
            let mut currently_valid_keys = 0usize;
            let mut expired_keys = 0usize;
            let mut future_keys = 0usize;
            for k in &active {
                let not_before = k
                    .get("not_before_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let not_after = k.get("not_after_unix").and_then(Value::as_u64).unwrap_or(0);
                let grace = k.get("grace_until_unix").and_then(Value::as_u64);
                let eff = grace.map_or(not_after, |g| g.min(not_after));
                if not_before > now_unix {
                    future_keys += 1;
                    continue;
                }
                let rem = (eff as i128 - now_unix as i128).clamp(i64::MIN as i128, i64::MAX as i128)
                    as i64;
                min_rem = Some(min_rem.map_or(rem, |m| m.min(rem)));
                if eff <= now_unix {
                    expired_keys += 1;
                } else {
                    currently_valid_keys += 1;
                }
            }
            min_key_ttl_secs = min_rem;
            let (health, note) = if epoch == 0 || active.is_empty() {
                (LayerHealth::Degraded, "no_active_keys_or_invalid_epoch")
            } else if future_updated_at {
                (LayerHealth::Degraded, "future_bundle_updated_at")
            } else if currently_valid_keys == 0 {
                if future_keys > 0 && expired_keys == 0 {
                    (LayerHealth::Degraded, "all_keys_not_yet_valid")
                } else {
                    (LayerHealth::Degraded, "key_expired")
                }
            } else if expired_keys > 0 || min_rem.is_some_and(|r| r <= 0) {
                (LayerHealth::Degraded, "key_expired")
            } else if future_keys > 0 {
                (LayerHealth::Warn, "future_not_before_key_present")
            } else if min_rem.is_some_and(|r| r < 86_400) {
                (LayerHealth::Warn, "key_expiring_within_24h")
            } else {
                (LayerHealth::Healthy, "ok")
            };
            LayerStatusItem {
                layer: "L1",
                component: "veil-presign",
                health,
                detail: format!(
                    "epoch={epoch} active={} valid={currently_valid_keys} future={future_keys} revoked={} min_ttl={}s ({note})",
                    active.len(),
                    revocations,
                    min_rem.unwrap_or(0)
                ),
            }
        }
        Ok(None) => LayerStatusItem {
            layer: "L1",
            component: "veil-presign",
            health: LayerHealth::Missing,
            detail: "trust-bundle.json absent".to_owned(),
        },
        Err(err) => LayerStatusItem {
            layer: "L1",
            component: "veil-presign",
            health: LayerHealth::Degraded,
            detail: err,
        },
    };
    layers.push(l1);

    // L2: veil-blackhole -> veil-proxy UDS alert snapshot
    let l2 = match read_regular_json(&state_dir.join("l2-alerts-status.json")) {
        Ok(Some(v)) => {
            let received = v.get("received_count").and_then(Value::as_u64).unwrap_or(0);
            let rejected = v.get("rejected_count").and_then(Value::as_u64).unwrap_or(0);
            let io_error_count = v.get("io_error_count").and_then(Value::as_u64).unwrap_or(0);
            l2_recent_alerts = received;
            let health = if received > 0 || rejected > 0 || io_error_count > 0 {
                LayerHealth::Degraded
            } else {
                LayerHealth::Healthy
            };
            LayerStatusItem {
                layer: "L2",
                component: "veil-blackhole",
                health,
                detail: format!(
                    "alerts_received={received} malformed_rejected={rejected} io_errors={io_error_count}"
                ),
            }
        }
        Ok(None) => LayerStatusItem {
            layer: "L2",
            component: "veil-blackhole",
            health: LayerHealth::Missing,
            detail: "l2-alerts-status.json absent".to_owned(),
        },
        Err(err) => LayerStatusItem {
            layer: "L2",
            component: "veil-blackhole",
            health: LayerHealth::Degraded,
            detail: err,
        },
    };
    layers.push(l2);

    // L3: macOS PF scoped anchor / network guard status
    let l3 = match read_regular_json(&state_dir.join("l3-pf-status.json")) {
        Ok(Some(v)) => {
            let mode = v.get("mode").and_then(Value::as_str).unwrap_or("unknown");
            let ok = v.get("healthy").and_then(Value::as_bool).unwrap_or(false);
            LayerStatusItem {
                layer: "L3",
                component: "macos-pf",
                health: if ok {
                    LayerHealth::Healthy
                } else {
                    LayerHealth::Degraded
                },
                detail: format!("mode={mode} healthy={ok}"),
            }
        }
        Ok(None) => LayerStatusItem {
            layer: "L3",
            component: "macos-pf",
            health: LayerHealth::Missing,
            detail: "l3-pf-status.json absent (default audit_only)".to_owned(),
        },
        Err(err) => LayerStatusItem {
            layer: "L3",
            component: "macos-pf",
            health: LayerHealth::Degraded,
            detail: err,
        },
    };
    layers.push(l3);

    // L4: veil-proxy readiness + handoff socket
    let l4 = match read_regular_json(&state_dir.join("ready.json")) {
        Ok(Some(v)) => {
            let status = v.get("status").and_then(Value::as_str).unwrap_or("unknown");
            let listen = v.get("listen").and_then(Value::as_str).unwrap_or("unknown");
            let adoption = v
                .get("adoption_source")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let loopback_ok = listen
                .parse::<std::net::SocketAddr>()
                .is_ok_and(|a| a.ip().is_loopback());
            let health = if status == "ready" && loopback_ok {
                LayerHealth::Healthy
            } else {
                LayerHealth::Degraded
            };
            LayerStatusItem {
                layer: "L4",
                component: "veil-proxy",
                health,
                detail: format!("status={status} listen={listen} adoption={adoption}"),
            }
        }
        Ok(None) => LayerStatusItem {
            layer: "L4",
            component: "veil-proxy",
            health: LayerHealth::Missing,
            detail: "ready.json absent".to_owned(),
        },
        Err(err) => LayerStatusItem {
            layer: "L4",
            component: "veil-proxy",
            health: LayerHealth::Degraded,
            detail: err,
        },
    };
    layers.push(l4);

    // L5: Seatbelt + veil-db-guard SQL boundary
    let l5 = match read_regular_json(&state_dir.join("l5-runtime-status.json")) {
        Ok(Some(v)) => {
            let seatbelt_ok = v
                .get("seatbelt_enforced")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let sql_guard_ok = v
                .get("sql_guard_enforced")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let blocked = v.get("blocked_events").and_then(Value::as_u64).unwrap_or(0);
            let health = if seatbelt_ok && sql_guard_ok {
                LayerHealth::Healthy
            } else {
                LayerHealth::Degraded
            };
            LayerStatusItem {
                layer: "L5",
                component: "tell+db-guard",
                health,
                detail: format!(
                    "seatbelt={seatbelt_ok} sql_guard={sql_guard_ok} blocked={blocked}"
                ),
            }
        }
        Ok(None) => LayerStatusItem {
            layer: "L5",
            component: "tell+db-guard",
            health: LayerHealth::Missing,
            detail: "l5-runtime-status.json absent".to_owned(),
        },
        Err(err) => LayerStatusItem {
            layer: "L5",
            component: "tell+db-guard",
            health: LayerHealth::Degraded,
            detail: err,
        },
    };
    layers.push(l5);

    // L6: Local state directory hygiene (0700 + non-symlink .metadata_never_index) + hygiene-status.json
    let l6 = {
        #[cfg(unix)]
        let perms_ok = (dir_meta.permissions().mode() & 0o077) == 0;
        #[cfg(not(unix))]
        let perms_ok = true;
        let no_index = fs::symlink_metadata(state_dir.join(".metadata_never_index"))
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file());
        match read_regular_json(&state_dir.join("hygiene-status.json")) {
            Ok(Some(v)) => {
                // Prioritize `veil-amnesia macos-hygiene` real output schema
                // (`macos_hygiene_eligible`); fall back to legacy `all_passed` only when absent.
                let report_ok = match v.get("macos_hygiene_eligible") {
                    Some(field) => field.as_bool().unwrap_or(false),
                    None => v
                        .get("all_passed")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                };
                let health = if perms_ok && no_index && report_ok {
                    LayerHealth::Healthy
                } else {
                    LayerHealth::Degraded
                };
                LayerStatusItem {
                    layer: "L6",
                    component: "veil-amnesia",
                    health,
                    detail: format!(
                        "dir_0700={perms_ok} spotlight_excluded={no_index} hygiene_ok={report_ok}"
                    ),
                }
            }
            Ok(None) => {
                let health = if perms_ok && no_index {
                    LayerHealth::Missing
                } else {
                    LayerHealth::Degraded
                };
                LayerStatusItem {
                    layer: "L6",
                    component: "veil-amnesia",
                    health,
                    detail: format!(
                        "dir_0700={perms_ok} spotlight_excluded={no_index} hygiene-status.json absent"
                    ),
                }
            }
            Err(err) => LayerStatusItem {
                layer: "L6",
                component: "veil-amnesia",
                health: LayerHealth::Degraded,
                detail: format!(
                    "dir_0700={perms_ok} spotlight_excluded={no_index} hygiene_error={err}"
                ),
            },
        }
    };
    layers.push(l6);

    // L7: BFT quorum synchronization + temporary exceptions (corrupt/symlink exceptions degrade L7)
    let (active_exceptions, expired_exceptions, exceptions_err) =
        match count_exceptions(&state_dir.join("exceptions.jsonl"), now_unix) {
            Ok((active, expired)) => (active, expired, None),
            Err(err) => (0, 0, Some(err)),
        };
    let mut l7 = match read_regular_json(&state_dir.join("bft-quorum-status.json")) {
        Ok(Some(v)) => {
            let online = v.get("nodes_online").and_then(Value::as_u64).unwrap_or(0);
            let required = v
                .get("quorum_required")
                .and_then(Value::as_u64)
                .unwrap_or(2);
            let tip_match = v
                .get("wal_tip_consistent")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let q_ok = required >= 2 && online >= required && tip_match;
            bft_quorum_ok = Some(q_ok);
            LayerStatusItem {
                layer: "L7",
                component: "bft-mesh",
                health: if q_ok {
                    LayerHealth::Healthy
                } else {
                    LayerHealth::Degraded
                },
                detail: format!(
                    "online={online}/{required} wal_tip_consistent={tip_match} active_exc={active_exceptions}"
                ),
            }
        }
        Ok(None) => LayerStatusItem {
            layer: "L7",
            component: "bft-mesh",
            health: LayerHealth::Missing,
            detail: format!("bft-quorum-status.json absent active_exc={active_exceptions}"),
        },
        Err(err) => LayerStatusItem {
            layer: "L7",
            component: "bft-mesh",
            health: LayerHealth::Degraded,
            detail: err,
        },
    };
    if let Some(exc_err) = exceptions_err {
        l7.health = LayerHealth::Degraded;
        l7.detail = format!("{} | exceptions_error={exc_err}", l7.detail);
    }
    layers.push(l7);

    let overall_health = layers.iter().fold(LayerHealth::Healthy, |acc, item| {
        combine_health(acc, item.health)
    });

    Ok(StackStatusSummary {
        generated_at_unix: now_unix,
        state_dir: state_dir.display().to_string(),
        overall_health,
        layers,
        min_key_ttl_secs,
        l2_recent_alerts,
        bft_quorum_ok,
        active_exceptions,
        expired_exceptions,
    })
}

/// Signed, short-TTL, scope-bounded temporary exception grant requiring a BFT audit commit hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TempExceptionGrant {
    pub exception_id: String,
    pub layer: String,
    pub scope: String,
    pub reason: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub bft_audit_commit_sha256: String,
    pub issuer_key_id: String,
    pub signature_hex: String,
}

fn is_token_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_')
}

fn token_run_len<F: Fn(u8) -> bool>(bytes: &[u8], start: usize, pred: F) -> usize {
    let mut n = 0usize;
    while start + n < bytes.len() && pred(bytes[start + n]) {
        n += 1;
    }
    n
}

fn has_prefixed_token<F: Fn(u8) -> bool>(
    haystack: &str,
    prefix: &str,
    min_suffix_len: usize,
    suffix_pred: F,
) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = haystack[offset..].find(prefix) {
        let idx = offset + rel;
        let after = idx + prefix.len();
        if is_token_boundary_before(bytes, idx)
            && token_run_len(bytes, after, &suffix_pred) >= min_suffix_len
        {
            return true;
        }
        offset = idx + 1;
    }
    false
}

fn has_key_value_secret(haystack: &str, key_eq: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = haystack[offset..].find(key_eq) {
        let idx = offset + rel;
        let after = idx + key_eq.len();
        let boundary_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        if boundary_ok && after < bytes.len() && !bytes[after].is_ascii_whitespace() {
            return true;
        }
        offset = idx + 1;
    }
    false
}

fn has_jwt_like_token(haystack: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = haystack[offset..].find("eyj") {
        let idx = offset + rel;
        let after = idx + 3;
        if is_token_boundary_before(bytes, idx) {
            let seg1 = token_run_len(bytes, after, |b| {
                b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
            });
            if seg1 >= 10
                && after + seg1 + 1 < bytes.len()
                && bytes[after + seg1] == b'.'
                && (bytes[after + seg1 + 1].is_ascii_alphanumeric()
                    || bytes[after + seg1 + 1] == b'-'
                    || bytes[after + seg1 + 1] == b'_')
            {
                return true;
            }
        }
        offset = idx + 1;
    }
    false
}

type BytePredicate = fn(u8) -> bool;

pub fn contains_secret_like_token(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let is_token_char: BytePredicate = |b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let is_alnum: BytePredicate = |b| b.is_ascii_alphanumeric();
    let is_b64_char: BytePredicate =
        |b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_');

    if [
        "begin private key",
        "begin rsa private key",
        "begin openssh private key",
        "begin ec private key",
        "begin pgp private key",
        "begin dsa private key",
        "begin encrypted private key",
    ]
    .iter()
    .any(|pat| lower.contains(pat))
    {
        return true;
    }

    if has_jwt_like_token(&lower) {
        return true;
    }

    if ["password=", "api_key=", "token="]
        .iter()
        .any(|kv| has_key_value_secret(&lower, kv))
    {
        return true;
    }

    let prefixed_rules: &[(&str, usize, BytePredicate)] = &[
        ("sk-", 16, is_token_char),
        ("sk-live-", 4, is_token_char),
        ("sk-test-", 4, is_token_char),
        ("sk-proj-", 4, is_token_char),
        ("sk-ant-", 4, is_token_char),
        ("sk_live_", 4, is_token_char),
        ("sk_test_", 4, is_token_char),
        ("akia", 12, is_alnum),
        ("asia", 12, is_alnum),
        ("aiza", 10, is_token_char),
        ("ghp_", 3, is_token_char),
        ("gho_", 3, is_token_char),
        ("ghs_", 3, is_token_char),
        ("ghu_", 3, is_token_char),
        ("ghr_", 3, is_token_char),
        ("github_pat_", 3, is_token_char),
        ("glpat-", 3, is_token_char),
        ("xoxb-", 3, is_token_char),
        ("xoxp-", 3, is_token_char),
        ("xoxa-", 3, is_token_char),
        ("xoxr-", 3, is_token_char),
        ("xoxs-", 3, is_token_char),
        ("npm_", 6, is_token_char),
        ("pypi-", 6, is_token_char),
        ("hf_", 6, is_token_char),
        ("bearer ", 4, is_b64_char),
        ("basic ", 8, is_b64_char),
    ];
    prefixed_rules
        .iter()
        .any(|&(prefix, min_len, pred)| has_prefixed_token(&lower, prefix, min_len, pred))
}

pub fn is_valid_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_exception_fields(grant: &TempExceptionGrant) -> Result<(), String> {
    if grant.exception_id.is_empty()
        || grant.exception_id.len() > 64
        || !grant
            .exception_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("invalid exception_id".to_owned());
    }
    if !matches!(
        grant.layer.as_str(),
        "L1" | "L2" | "L3" | "L4" | "L5" | "L6" | "L7"
    ) {
        return Err(format!("invalid defense layer: {}", grant.layer));
    }
    if grant.scope.is_empty()
        || grant.scope.len() > 128
        || grant.scope != grant.scope.trim()
        || grant.scope.contains('*')
        || grant.scope.contains('?')
        || grant.scope.chars().any(|c| c.is_control())
        || grant.scope.eq_ignore_ascii_case("all")
    {
        return Err(
            "exception scope must be specific, trimmed, non-wildcard, and free of control chars (1..=128 chars)"
                .to_owned(),
        );
    }
    if grant.reason.trim().is_empty()
        || grant.reason.len() > 256
        || grant.reason.chars().any(|c| c.is_control())
    {
        return Err("exception reason must be 1..=256 non-empty non-control chars".to_owned());
    }
    if contains_secret_like_token(&grant.scope) || contains_secret_like_token(&grant.reason) {
        return Err("refusing exception containing secret-like credential pattern".to_owned());
    }
    if grant.expires_at_unix <= grant.issued_at_unix {
        return Err("expires_at_unix must be > issued_at_unix".to_owned());
    }
    let ttl = grant.expires_at_unix - grant.issued_at_unix;
    if ttl > MAX_EXCEPTION_TTL_SECS {
        return Err(format!(
            "temporary exception TTL {ttl}s exceeds hard cap {MAX_EXCEPTION_TTL_SECS}s"
        ));
    }
    if !is_valid_hex_64(&grant.bft_audit_commit_sha256) {
        return Err("bft_audit_commit_sha256 must be a 64-char hex SHA-256 digest".to_owned());
    }
    if grant.issuer_key_id.is_empty()
        || grant.issuer_key_id.len() > 64
        || !grant
            .issuer_key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("invalid issuer_key_id".to_owned());
    }
    Ok(())
}

fn canonical_exception_bytes(grant: &TempExceptionGrant) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(EXCEPTION_DOMAIN_V1);
    for field in [
        EXCEPTION_SCHEMA_V1,
        &grant.exception_id,
        &grant.layer,
        &grant.scope,
        &grant.reason,
        &grant.bft_audit_commit_sha256,
        &grant.issuer_key_id,
    ] {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out.extend_from_slice(&grant.issued_at_unix.to_be_bytes());
    out.extend_from_slice(&grant.expires_at_unix.to_be_bytes());
    out
}

pub fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn decode_hex_fixed<const N: usize>(hex: &str) -> Result<[u8; N], String> {
    if hex.len() != N * 2 {
        return Err(format!("expected {} hex chars, got {}", N * 2, hex.len()));
    }
    let mut out = [0u8; N];
    let bytes = hex.as_bytes();
    for i in 0..N {
        let hi = (bytes[i * 2] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit".to_owned())?;
        let lo = (bytes[i * 2 + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit".to_owned())?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

pub struct TempExceptionIssueRequest {
    pub exception_id: String,
    pub layer: String,
    pub scope: String,
    pub reason: String,
    pub ttl_secs: u64,
    pub now_unix: u64,
    pub bft_audit_commit_sha256: String,
    pub issuer_key_id: String,
}

pub fn issue_temp_exception(
    req: TempExceptionIssueRequest,
    signing_key: &SigningKey,
) -> Result<TempExceptionGrant, String> {
    let expires_at_unix = req
        .now_unix
        .checked_add(req.ttl_secs)
        .ok_or_else(|| "exception expiry timestamp overflow".to_owned())?;
    let mut grant = TempExceptionGrant {
        exception_id: req.exception_id,
        layer: req.layer,
        scope: req.scope,
        reason: req.reason,
        issued_at_unix: req.now_unix,
        expires_at_unix,
        bft_audit_commit_sha256: req.bft_audit_commit_sha256,
        issuer_key_id: req.issuer_key_id,
        signature_hex: String::new(),
    };
    validate_exception_fields(&grant)?;
    let msg = canonical_exception_bytes(&grant);
    let sig = signing_key.sign(&msg);
    grant.signature_hex = encode_hex_lower(&sig.to_bytes());
    Ok(grant)
}

pub fn verify_temp_exception(
    grant: &TempExceptionGrant,
    verifying_key: &VerifyingKey,
    expected_layer: &str,
    expected_scope: &str,
    now_unix: u64,
) -> Result<(), String> {
    validate_exception_fields(grant)?;
    if grant.layer != expected_layer || grant.scope != expected_scope {
        return Err(format!(
            "exception scope/layer mismatch: grant={}:{} expected={expected_layer}:{expected_scope}",
            grant.layer, grant.scope
        ));
    }
    if now_unix < grant.issued_at_unix {
        return Err("exception not yet valid".to_owned());
    }
    if now_unix >= grant.expires_at_unix {
        return Err("exception TTL expired (auto-revoked fail-closed)".to_owned());
    }
    let sig_bytes = decode_hex_fixed::<64>(&grant.signature_hex)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = canonical_exception_bytes(grant);
    verifying_key
        .verify_strict(&msg, &sig)
        .map_err(|_| "exception Ed25519 signature invalid".to_owned())?;
    Ok(())
}

impl TempExceptionGrant {
    pub fn to_json_value(&self) -> Value {
        let digest = encode_hex_lower(&Sha256::digest(canonical_exception_bytes(self)));
        json!({
            "schema_version": EXCEPTION_SCHEMA_V1,
            "exception_id": self.exception_id,
            "layer": self.layer,
            "scope": self.scope,
            "reason": self.reason,
            "issued_at_unix": self.issued_at_unix,
            "expires_at_unix": self.expires_at_unix,
            "bft_audit_commit_sha256": self.bft_audit_commit_sha256,
            "issuer_key_id": self.issuer_key_id,
            "signature_hex": self.signature_hex,
            "grant_sha256": digest,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let schema = v
            .get("schema_version")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing schema_version".to_owned())?;
        if schema != EXCEPTION_SCHEMA_V1 {
            return Err(format!("unsupported exception schema: {schema}"));
        }
        let get_str = |k: &str| -> Result<String, String> {
            v.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("missing string field {k}"))
        };
        let get_u64 = |k: &str| -> Result<u64, String> {
            v.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("missing u64 field {k}"))
        };
        Ok(Self {
            exception_id: get_str("exception_id")?,
            layer: get_str("layer")?,
            scope: get_str("scope")?,
            reason: get_str("reason")?,
            issued_at_unix: get_u64("issued_at_unix")?,
            expires_at_unix: get_u64("expires_at_unix")?,
            bft_audit_commit_sha256: get_str("bft_audit_commit_sha256")?,
            issuer_key_id: get_str("issuer_key_id")?,
            signature_hex: get_str("signature_hex")?,
        })
    }
}

pub fn append_exception_record(path: &Path, grant: &TempExceptionGrant) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let pmeta = fs::symlink_metadata(parent)
            .map_err(|e| format!("stat exception log parent {}: {e}", parent.display()))?;
        if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
            return Err(format!(
                "refusing symlink or non-directory exception log parent {}",
                parent.display()
            ));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(format!("refusing symlink exception log {}", path.display()));
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut f = opts
        .open(path)
        .map_err(|e| format!("open exception log: {e}"))?;
    let fmeta = f
        .metadata()
        .map_err(|e| format!("fstat exception log: {e}"))?;
    if !fmeta.is_file() {
        return Err(format!(
            "refusing non-regular exception log {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    if (fmeta.permissions().mode() & 0o777) != 0o600 {
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 exception log: {e}"))?;
    }
    let line = serde_json::to_string(&grant.to_json_value())
        .map_err(|e| format!("serialize exception: {e}"))?;
    writeln!(f, "{line}").map_err(|e| format!("write exception log: {e}"))?;
    Ok(())
}

fn count_exceptions(path: &Path, now_unix: u64) -> Result<(usize, usize), String> {
    let Some(raw) = read_regular_string_bounded(path, MAX_STATE_FILE_BYTES)? else {
        return Ok((0, 0));
    };
    let mut active = 0usize;
    let mut expired = 0usize;
    for (idx, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line)
            .map_err(|e| format!("corrupt exceptions.jsonl line {}: {e}", idx + 1))?;
        let g = TempExceptionGrant::from_json_value(&v)
            .map_err(|e| format!("invalid exception grant at line {}: {e}", idx + 1))?;
        validate_exception_fields(&g)
            .map_err(|e| format!("invalid exception fields at line {}: {e}", idx + 1))?;
        if now_unix >= g.issued_at_unix && now_unix < g.expires_at_unix {
            active += 1;
        } else {
            expired += 1;
        }
    }
    Ok((active, expired))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_healthy_state(dir: &Path, now: u64) {
        fs::create_dir_all(dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(dir.join(".metadata_never_index"), b"").unwrap();
        fs::write(
            dir.join("trust-bundle.json"),
            serde_json::to_vec(&json!({
                "bundle_epoch": 3,
                "active_keys": [{"key_id": "mb-k2", "not_after_unix": now + 200_000}],
                "revocations": []
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("l2-alerts-status.json"),
            serde_json::to_vec(&json!({"received_count": 0, "rejected_count": 0})).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("l3-pf-status.json"),
            serde_json::to_vec(&json!({"mode": "audit_only", "healthy": true})).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("ready.json"),
            serde_json::to_vec(&json!({
                "status": "ready",
                "listen": "127.0.0.1:18080",
                "adoption_source": "launchd_socket"
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("l5-runtime-status.json"),
            serde_json::to_vec(&json!({
                "seatbelt_enforced": true,
                "sql_guard_enforced": true,
                "blocked_events": 0
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("hygiene-status.json"),
            serde_json::to_vec(&json!({"macos_hygiene_eligible": true})).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("bft-quorum-status.json"),
            serde_json::to_vec(&json!({
                "nodes_online": 3,
                "quorum_required": 2,
                "wal_tip_consistent": true
            }))
            .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn detects_fault_injection_across_all_seven_layers() {
        let now = 1_800_000_000u64;
        let base = std::env::temp_dir().join(format!("veil-status-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        write_healthy_state(&base, now);

        let clean = inspect_stack_status(&base, now).unwrap();
        assert_eq!(clean.overall_health, LayerHealth::Healthy);
        assert_eq!(clean.layers.len(), 7);

        // Inject fault into each layer L1..L7 independently and verify 100% detection.
        let faults: &[(&str, &str, Value)] = &[
            (
                "L1",
                "trust-bundle.json",
                json!({"bundle_epoch": 3, "active_keys": [{"key_id": "mb", "not_after_unix": now - 10}], "revocations": []}),
            ),
            (
                "L2",
                "l2-alerts-status.json",
                json!({"received_count": 2, "rejected_count": 0}),
            ),
            (
                "L3",
                "l3-pf-status.json",
                json!({"mode": "audit_only", "healthy": false}),
            ),
            (
                "L4",
                "ready.json",
                json!({"status": "ready", "listen": "0.0.0.0:18080", "adoption_source": "cold_bind"}),
            ),
            (
                "L5",
                "l5-runtime-status.json",
                json!({"seatbelt_enforced": false, "sql_guard_enforced": true, "blocked_events": 0}),
            ),
            (
                "L6",
                "hygiene-status.json",
                json!({"macos_hygiene_eligible": false}),
            ),
            (
                "L7",
                "bft-quorum-status.json",
                json!({"nodes_online": 1, "quorum_required": 2, "wal_tip_consistent": false}),
            ),
        ];

        for (layer_id, file, body) in faults {
            let d = base.join(format!("fault-{layer_id}"));
            write_healthy_state(&d, now);
            fs::write(d.join(file), serde_json::to_vec(body).unwrap()).unwrap();
            let summary = inspect_stack_status(&d, now).unwrap();
            assert_eq!(
                summary.overall_health,
                LayerHealth::Degraded,
                "overall must degrade on {layer_id} fault"
            );
            let item = summary
                .layers
                .iter()
                .find(|l| l.layer == *layer_id)
                .unwrap();
            assert_eq!(
                item.health,
                LayerHealth::Degraded,
                "layer {layer_id} did not report degraded"
            );
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn corrupt_exceptions_degrades_l7_l1_ttl_clamps_and_l6_rejects_symlink_marker() {
        let now = 1_800_000_000u64;
        let base =
            std::env::temp_dir().join(format!("veil-status-hardening-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        // 1. Corrupt exceptions.jsonl line must degrade L7 and overall health.
        let d_corrupt = base.join("corrupt-exc");
        write_healthy_state(&d_corrupt, now);
        fs::write(d_corrupt.join("exceptions.jsonl"), "{not-valid-json\n").unwrap();
        let sum_corrupt = inspect_stack_status(&d_corrupt, now).unwrap();
        assert_eq!(sum_corrupt.overall_health, LayerHealth::Degraded);
        let l7 = sum_corrupt.layers.iter().find(|l| l.layer == "L7").unwrap();
        assert_eq!(l7.health, LayerHealth::Degraded);
        assert!(l7.detail.contains("exceptions_error="));

        // 2. L1 TTL calculation must clamp safely without i64 overflow on u64::MAX.
        let d_ttl = base.join("ttl-overflow");
        write_healthy_state(&d_ttl, now);
        fs::write(
            d_ttl.join("trust-bundle.json"),
            serde_json::to_vec(&json!({
                "bundle_epoch": 3,
                "active_keys": [{"key_id": "mb-max", "not_after_unix": u64::MAX}],
                "revocations": []
            }))
            .unwrap(),
        )
        .unwrap();
        let sum_ttl = inspect_stack_status(&d_ttl, 0).unwrap();
        assert_eq!(sum_ttl.min_key_ttl_secs, Some(i64::MAX));
        let sum_neg = inspect_stack_status(&d_ttl, u64::MAX).unwrap();
        assert_eq!(sum_neg.min_key_ttl_secs, Some(0));

        // 3. L6 .metadata_never_index symlink must degrade L6.
        #[cfg(unix)]
        {
            let d_sym = base.join("l6-symlink");
            write_healthy_state(&d_sym, now);
            let marker = d_sym.join(".metadata_never_index");
            fs::remove_file(&marker).unwrap();
            let decoy = base.join("decoy-marker");
            fs::write(&decoy, b"").unwrap();
            std::os::unix::fs::symlink(&decoy, &marker).unwrap();
            let sum_sym = inspect_stack_status(&d_sym, now).unwrap();
            let l6 = sum_sym.layers.iter().find(|l| l.layer == "L6").unwrap();
            assert_eq!(l6.health, LayerHealth::Degraded);
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn temp_exception_enforces_short_ttl_bft_audit_secret_redaction_and_auto_expiry() {
        let now = 1_800_000_000u64;
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let bft_commit = "a".repeat(64);

        let make_req = |id: &str, scope: &str, reason: &str, ttl: u64, key_id: &str| {
            TempExceptionIssueRequest {
                exception_id: id.into(),
                layer: "L5".into(),
                scope: scope.into(),
                reason: reason.into(),
                ttl_secs: ttl,
                now_unix: now,
                bft_audit_commit_sha256: bft_commit.clone(),
                issuer_key_id: key_id.into(),
            }
        };

        // Reject wildcards (*, ?), "all"/"ALL", untrimmed scope, control chars, bad issuer_key_id, excessive TTL.
        for bad_scope in [
            "*",
            "sql:orders:?",
            "all",
            "ALL",
            " sql:orders:read",
            "sql:orders:read ",
            "sql:orders\nread",
        ] {
            assert!(
                issue_temp_exception(make_req("exc-s", bad_scope, "debug", 300, "hub-root"), &sk)
                    .is_err(),
                "scope {bad_scope:?} must be rejected"
            );
        }
        assert!(
            issue_temp_exception(
                make_req("exc-k", "sql:orders:read", "debug", 300, "hub/root"),
                &sk
            )
            .is_err()
        );
        assert!(
            issue_temp_exception(
                make_req("exc-2", "sql:orders:read", "debug", 7200, "hub-root"),
                &sk
            )
            .is_err()
        );

        // Reject expanded secret-like token patterns.
        for secret_reason in [
            "using sk-live-secret123",
            "token ghs_1234567890",
            "token ghu_1234567890",
            "token github_pat_abc",
            "aws ASIA1234567890ABCDEF",
            "gcp AIzaSyDummyKey123",
            "gitlab glpat-abcdef",
            "slack xoxp-1234",
            "slack xoxa-1234",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "jwt eyJhbGciOiJIUzI1NiJ9.aaa.bbb",
            "auth Basic dXNlcjpwYXNz",
        ] {
            assert!(
                issue_temp_exception(
                    make_req("exc-sec", "sql:orders:read", secret_reason, 300, "hub-root"),
                    &sk
                )
                .is_err(),
                "secret pattern {secret_reason:?} must be rejected"
            );
        }

        // Valid 120s grant passes during TTL and auto-blocks after TTL.
        let grant = issue_temp_exception(
            make_req(
                "exc-ok-1",
                "sql:orders:read",
                "incident_triage",
                120,
                "hub.root_1-key",
            ),
            &sk,
        )
        .unwrap();
        assert!(verify_temp_exception(&grant, &vk, "L5", "sql:orders:read", now + 60).is_ok());
        assert!(verify_temp_exception(&grant, &vk, "L5", "sql:secrets:read", now + 60).is_err());
        assert!(verify_temp_exception(&grant, &vk, "L5", "sql:orders:read", now + 120).is_err());

        // Zero false positives on benign operational strings containing substrings like "sk-" or "eyj".
        for benign in [
            "task-123",
            "disk-full",
            "mask-output",
            "keyjson",
            "asia-northeast1",
        ] {
            assert!(
                issue_temp_exception(make_req("exc-fp", benign, benign, 120, "hub-root"), &sk)
                    .is_ok(),
                "benign operational string {benign:?} must not trigger secret false positive"
            );
        }

        // Expanded FN detection: long sk- keys, Stripe sk_live_/sk_test_, npm_, pypi-, hf_, password=/api_key=/token=.
        for extra_secret in [
            "key sk-1234567890abcdef",
            "stripe sk_live_abcdef123456",
            "stripe sk_test_abcdef123456",
            "pkg npm_1234567890abcdef",
            "pkg pypi-AgEIcHlwaS5vcmc",
            "ml hf_abcdefghijklmnop",
            "db password=supersecret",
            "hdr api_key=abc123xyz",
            "auth token=my_secret_tok",
            "auth access_token=my_secret_tok",
        ] {
            assert!(
                issue_temp_exception(
                    make_req("exc-fn", "sql:orders:read", extra_secret, 120, "hub-root"),
                    &sk
                )
                .is_err(),
                "secret pattern {extra_secret:?} must be rejected"
            );
        }

        // Timestamp overflow in expires_at_unix must fail closed via checked_add.
        assert!(
            issue_temp_exception(
                TempExceptionIssueRequest {
                    exception_id: "exc-ovf".into(),
                    layer: "L5".into(),
                    scope: "sql:orders:read".into(),
                    reason: "triage".into(),
                    ttl_secs: 120,
                    now_unix: u64::MAX - 10,
                    bft_audit_commit_sha256: bft_commit,
                    issuer_key_id: "hub-root".into(),
                },
                &sk
            )
            .is_err()
        );
    }

    #[test]
    fn round2_layer_regressions_l1_l2_l4_l6_l7() {
        let now = 1_800_000_000u64;
        let base = std::env::temp_dir().join(format!("veil-status-r2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        // R2B-03: missing hygiene-status.json -> L6 Missing (not Healthy); real schema takes priority over all_passed.
        let d_l6_missing = base.join("l6-missing");
        write_healthy_state(&d_l6_missing, now);
        fs::remove_file(d_l6_missing.join("hygiene-status.json")).unwrap();
        let sum = inspect_stack_status(&d_l6_missing, now).unwrap();
        let l6 = sum.layers.iter().find(|l| l.layer == "L6").unwrap();
        assert_eq!(l6.health, LayerHealth::Missing);
        assert_ne!(sum.overall_health, LayerHealth::Healthy);

        let d_l6_prio = base.join("l6-prio");
        write_healthy_state(&d_l6_prio, now);
        fs::write(
            d_l6_prio.join("hygiene-status.json"),
            serde_json::to_vec(&json!({"macos_hygiene_eligible": false, "all_passed": true}))
                .unwrap(),
        )
        .unwrap();
        let l6_prio = inspect_stack_status(&d_l6_prio, now)
            .unwrap()
            .layers
            .into_iter()
            .find(|l| l.layer == "L6")
            .unwrap();
        assert_eq!(l6_prio.health, LayerHealth::Degraded);

        let d_l6_legacy = base.join("l6-legacy");
        write_healthy_state(&d_l6_legacy, now);
        fs::write(
            d_l6_legacy.join("hygiene-status.json"),
            serde_json::to_vec(&json!({"all_passed": true})).unwrap(),
        )
        .unwrap();
        let l6_legacy = inspect_stack_status(&d_l6_legacy, now)
            .unwrap()
            .layers
            .into_iter()
            .find(|l| l.layer == "L6")
            .unwrap();
        assert_eq!(l6_legacy.health, LayerHealth::Healthy);

        // R2B-04: L2 io_error_count > 0 degrades L2 and prints io_errors=N.
        let d_l2_io = base.join("l2-io-err");
        write_healthy_state(&d_l2_io, now);
        fs::write(
            d_l2_io.join("l2-alerts-status.json"),
            serde_json::to_vec(&json!({
                "received_count": 0,
                "rejected_count": 0,
                "io_error_count": 3
            }))
            .unwrap(),
        )
        .unwrap();
        let l2_io = inspect_stack_status(&d_l2_io, now)
            .unwrap()
            .layers
            .into_iter()
            .find(|l| l.layer == "L2")
            .unwrap();
        assert_eq!(l2_io.health, LayerHealth::Degraded);
        assert!(l2_io.detail.contains("io_errors=3"));

        // R2B-05: exceptions.jsonl with invalid fields (L99, *, long TTL) degrades L7.
        let valid_bft = "a".repeat(64);
        for (tag, bad_line) in [
            (
                "bad-layer",
                json!({
                    "schema_version": EXCEPTION_SCHEMA_V1,
                    "exception_id": "exc-1",
                    "layer": "L99",
                    "scope": "sql:orders:read",
                    "reason": "triage",
                    "issued_at_unix": now - 10,
                    "expires_at_unix": now + 60,
                    "bft_audit_commit_sha256": valid_bft,
                    "issuer_key_id": "hub-root",
                    "signature_hex": "00".repeat(64),
                }),
            ),
            (
                "wildcard-scope",
                json!({
                    "schema_version": EXCEPTION_SCHEMA_V1,
                    "exception_id": "exc-2",
                    "layer": "L5",
                    "scope": "*",
                    "reason": "triage",
                    "issued_at_unix": now - 10,
                    "expires_at_unix": now + 60,
                    "bft_audit_commit_sha256": valid_bft,
                    "issuer_key_id": "hub-root",
                    "signature_hex": "00".repeat(64),
                }),
            ),
            (
                "long-ttl",
                json!({
                    "schema_version": EXCEPTION_SCHEMA_V1,
                    "exception_id": "exc-3",
                    "layer": "L5",
                    "scope": "sql:orders:read",
                    "reason": "triage",
                    "issued_at_unix": now - 10,
                    "expires_at_unix": now + 99999,
                    "bft_audit_commit_sha256": valid_bft,
                    "issuer_key_id": "hub-root",
                    "signature_hex": "00".repeat(64),
                }),
            ),
        ] {
            let d = base.join(format!("l7-{tag}"));
            write_healthy_state(&d, now);
            fs::write(
                d.join("exceptions.jsonl"),
                format!("{}\n", serde_json::to_string(&bad_line).unwrap()),
            )
            .unwrap();
            let s = inspect_stack_status(&d, now).unwrap();
            let l7 = s.layers.iter().find(|l| l.layer == "L7").unwrap();
            assert_eq!(l7.health, LayerHealth::Degraded, "{tag} must degrade L7");
            assert!(l7.detail.contains("exceptions_error="));
        }

        // R2B-07: L4 SocketAddr loopback parsing rejects malformed listen strings and accepts 127.0.0.2 / [::1].
        for (tag, listen, expected) in [
            (
                "malformed-port",
                "127.0.0.1:notaport",
                LayerHealth::Degraded,
            ),
            (
                "spoofed-suffix",
                "127.0.0.1:18080@evil",
                LayerHealth::Degraded,
            ),
            ("ipv4-loopback2", "127.0.0.2:18080", LayerHealth::Healthy),
            ("ipv6-loopback", "[::1]:18080", LayerHealth::Healthy),
        ] {
            let d = base.join(format!("l4-{tag}"));
            write_healthy_state(&d, now);
            fs::write(
                d.join("ready.json"),
                serde_json::to_vec(&json!({
                    "status": "ready",
                    "listen": listen,
                    "adoption_source": "cold_bind"
                }))
                .unwrap(),
            )
            .unwrap();
            let l4 = inspect_stack_status(&d, now)
                .unwrap()
                .layers
                .into_iter()
                .find(|l| l.layer == "L4")
                .unwrap();
            assert_eq!(l4.health, expected, "listen={listen}");
        }

        // R2B-08: L1 future not_before_unix and future updated_at_unix detection.
        let d_l1_future_only = base.join("l1-future-only");
        write_healthy_state(&d_l1_future_only, now);
        fs::write(
            d_l1_future_only.join("trust-bundle.json"),
            serde_json::to_vec(&json!({
                "bundle_epoch": 3,
                "active_keys": [{
                    "key_id": "future-k1",
                    "not_before_unix": now + 3600,
                    "not_after_unix": now + 200_000
                }],
                "revocations": []
            }))
            .unwrap(),
        )
        .unwrap();
        let l1_fonly = inspect_stack_status(&d_l1_future_only, now)
            .unwrap()
            .layers
            .into_iter()
            .find(|l| l.layer == "L1")
            .unwrap();
        assert_eq!(l1_fonly.health, LayerHealth::Degraded);

        let d_l1_future_staged = base.join("l1-future-staged");
        write_healthy_state(&d_l1_future_staged, now);
        fs::write(
            d_l1_future_staged.join("trust-bundle.json"),
            serde_json::to_vec(&json!({
                "bundle_epoch": 3,
                "active_keys": [
                    {"key_id": "cur-k1", "not_before_unix": now - 60, "not_after_unix": now + 200_000},
                    {"key_id": "next-k2", "not_before_unix": now + 3600, "not_after_unix": now + 400_000}
                ],
                "revocations": []
            }))
            .unwrap(),
        )
        .unwrap();
        let l1_fstaged = inspect_stack_status(&d_l1_future_staged, now)
            .unwrap()
            .layers
            .into_iter()
            .find(|l| l.layer == "L1")
            .unwrap();
        assert_eq!(l1_fstaged.health, LayerHealth::Warn);

        let d_l1_future_ts = base.join("l1-future-updated");
        write_healthy_state(&d_l1_future_ts, now);
        fs::write(
            d_l1_future_ts.join("trust-bundle.json"),
            serde_json::to_vec(&json!({
                "bundle_epoch": 3,
                "updated_at_unix": now + 600,
                "active_keys": [{"key_id": "cur-k1", "not_after_unix": now + 200_000}],
                "revocations": []
            }))
            .unwrap(),
        )
        .unwrap();
        let l1_fts = inspect_stack_status(&d_l1_future_ts, now)
            .unwrap()
            .layers
            .into_iter()
            .find(|l| l.layer == "L1")
            .unwrap();
        assert_eq!(l1_fts.health, LayerHealth::Degraded);

        let _ = fs::remove_dir_all(&base);
    }
}
