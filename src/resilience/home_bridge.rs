//! Read-only, zero-secret, versioned JSON contract (`veil-home-bridge.v1`) bridging
//! `veil-status` L1-L7 operational summaries to external read-only dashboards (`Veil Home`).
//!
//! Pure Rust, zero extra dependencies, fail-closed on schema drift, missing/duplicate layers,
//! consistency mismatch, tampering, clock rollback, staleness, local path leaks, or secret tokens.

use super::status_ops::{
    LayerHealth, StackStatusSummary, combine_health, contains_secret_like_token, decode_hex_fixed,
    encode_hex_lower,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const BRIDGE_SCHEMA_V1: &str = "veil-home-bridge.v1";
pub const BRIDGE_DOMAIN_V1: &[u8] = b"VEIL_HOME_BRIDGE_V1\0";
pub const EXPECTED_LAYERS: [&str; 7] = ["L1", "L2", "L3", "L4", "L5", "L6", "L7"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeBridgeLayerItem {
    pub layer: String,
    pub component: String,
    pub health: LayerHealth,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeBridgeExportOptions {
    pub host_id: String,
    pub host_os: String,
    pub host_arch: String,
    pub release_version: String,
    pub binary_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeBridgeSnapshotV1 {
    pub schema_version: String,
    pub generated_at_unix: u64,
    pub host_id: String,
    pub host_os: String,
    pub host_arch: String,
    pub release_version: String,
    pub binary_sha256: String,
    pub overall_health: LayerHealth,
    pub min_key_ttl_secs: Option<i64>,
    pub l2_recent_alerts: u64,
    pub bft_quorum_ok: Option<bool>,
    pub active_exceptions: usize,
    pub expired_exceptions: usize,
    pub layers: Vec<HomeBridgeLayerItem>,
    pub payload_sha256: String,
    pub signature_hex: Option<String>,
}

fn is_lower_hex_exact(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn contains_local_path_leak(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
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
    .any(|prefix| lower.contains(prefix))
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Sanitize local host filesystem path tokens (standalone or embedded `key=/path`)
/// inside status diagnostic strings before crossing the read-only bridge boundary.
pub fn sanitize_bridge_detail(raw: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for token in raw.split_whitespace() {
        let trimmed = token.trim_end_matches(':');
        let has_colon = token.ends_with(':');
        if trimmed.starts_with('/') || trimmed.starts_with("~/") {
            out.push(if has_colon {
                "<redacted-path>:".to_owned()
            } else {
                "<redacted-path>".to_owned()
            });
        } else if let Some((k, v)) = token.split_once('=')
            && (v.starts_with('/') || v.starts_with("~/") || contains_local_path_leak(v))
        {
            out.push(format!("{k}=<redacted-path>"));
        } else if contains_local_path_leak(token) {
            out.push("<redacted-path>".to_owned());
        } else {
            out.push(token.to_owned());
        }
    }
    let joined = out.join(" ");
    if joined.is_empty() {
        "n/a".to_owned()
    } else {
        truncate_utf8_bytes(&joined, 512)
    }
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

pub fn canonical_bridge_bytes(snapshot: &HomeBridgeSnapshotV1) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(BRIDGE_DOMAIN_V1);
    push_len_prefixed(&mut out, snapshot.schema_version.as_bytes());
    out.extend_from_slice(&snapshot.generated_at_unix.to_be_bytes());
    push_len_prefixed(&mut out, snapshot.host_id.as_bytes());
    push_len_prefixed(&mut out, snapshot.host_os.as_bytes());
    push_len_prefixed(&mut out, snapshot.host_arch.as_bytes());
    push_len_prefixed(&mut out, snapshot.release_version.as_bytes());
    push_len_prefixed(&mut out, snapshot.binary_sha256.as_bytes());
    push_len_prefixed(&mut out, snapshot.overall_health.as_str().as_bytes());
    match snapshot.min_key_ttl_secs {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_be_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&snapshot.l2_recent_alerts.to_be_bytes());
    match snapshot.bft_quorum_ok {
        Some(true) => out.push(2),
        Some(false) => out.push(1),
        None => out.push(0),
    }
    out.extend_from_slice(&(snapshot.active_exceptions as u64).to_be_bytes());
    out.extend_from_slice(&(snapshot.expired_exceptions as u64).to_be_bytes());
    out.extend_from_slice(&(snapshot.layers.len() as u32).to_be_bytes());
    for layer in &snapshot.layers {
        push_len_prefixed(&mut out, layer.layer.as_bytes());
        push_len_prefixed(&mut out, layer.component.as_bytes());
        push_len_prefixed(&mut out, layer.health.as_str().as_bytes());
        push_len_prefixed(&mut out, layer.detail.as_bytes());
    }
    out
}

pub fn compute_bridge_payload_sha256(snapshot: &HomeBridgeSnapshotV1) -> String {
    encode_hex_lower(&Sha256::digest(canonical_bridge_bytes(snapshot)))
}

pub fn export_home_bridge_snapshot(
    summary: &StackStatusSummary,
    opts: HomeBridgeExportOptions,
    signing_key: Option<&SigningKey>,
) -> Result<HomeBridgeSnapshotV1, String> {
    let layers: Vec<HomeBridgeLayerItem> = summary
        .layers
        .iter()
        .map(|l| {
            // Strip exact state_dir verbatim first so paths containing spaces are never leaked.
            let pre_scrubbed = if !summary.state_dir.is_empty() {
                l.detail.replace(&summary.state_dir, "<redacted-path>")
            } else {
                l.detail.clone()
            };
            HomeBridgeLayerItem {
                layer: l.layer.to_owned(),
                component: l.component.to_owned(),
                health: l.health,
                detail: sanitize_bridge_detail(&pre_scrubbed),
            }
        })
        .collect();
    let mut snapshot = HomeBridgeSnapshotV1 {
        schema_version: BRIDGE_SCHEMA_V1.to_owned(),
        generated_at_unix: summary.generated_at_unix,
        host_id: opts.host_id,
        host_os: opts.host_os,
        host_arch: opts.host_arch,
        release_version: opts.release_version,
        binary_sha256: opts.binary_sha256.to_ascii_lowercase(),
        overall_health: summary.overall_health,
        min_key_ttl_secs: summary.min_key_ttl_secs,
        l2_recent_alerts: summary.l2_recent_alerts,
        bft_quorum_ok: summary.bft_quorum_ok,
        active_exceptions: summary.active_exceptions,
        expired_exceptions: summary.expired_exceptions,
        layers,
        payload_sha256: String::new(),
        signature_hex: None,
    };
    let canonical = canonical_bridge_bytes(&snapshot);
    snapshot.payload_sha256 = encode_hex_lower(&Sha256::digest(&canonical));
    if let Some(sk) = signing_key {
        let sig = sk.sign(&canonical);
        snapshot.signature_hex = Some(encode_hex_lower(&sig.to_bytes()));
    }
    let vk = signing_key.map(SigningKey::verifying_key);
    validate_home_bridge_snapshot(&snapshot, vk.as_ref(), snapshot.generated_at_unix, Some(0))?;
    Ok(snapshot)
}

pub fn validate_home_bridge_snapshot(
    snapshot: &HomeBridgeSnapshotV1,
    verifying_key: Option<&VerifyingKey>,
    now_unix: u64,
    max_age_secs: Option<u64>,
) -> Result<(), String> {
    if snapshot.schema_version != BRIDGE_SCHEMA_V1 {
        return Err(format!(
            "unsupported bridge schema_version: {}",
            snapshot.schema_version
        ));
    }
    if snapshot.generated_at_unix == 0 {
        return Err("generated_at_unix must be > 0".to_owned());
    }
    if snapshot.generated_at_unix > now_unix {
        return Err(format!(
            "bridge snapshot timestamp {} is in the future (now={now_unix})",
            snapshot.generated_at_unix
        ));
    }
    if let Some(max_age) = max_age_secs {
        let age = now_unix - snapshot.generated_at_unix;
        if age > max_age {
            return Err(format!(
                "bridge snapshot is stale: age={age}s > max_age={max_age}s"
            ));
        }
    }
    if snapshot.host_id.is_empty()
        || snapshot.host_id.len() > 64
        || !snapshot
            .host_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("invalid host_id (1..=64 ASCII [A-Za-z0-9._-])".to_owned());
    }
    if snapshot.host_os.is_empty()
        || snapshot.host_os.len() > 32
        || !snapshot
            .host_os
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err("invalid host_os".to_owned());
    }
    if snapshot.host_arch.is_empty()
        || snapshot.host_arch.len() > 32
        || !snapshot
            .host_arch
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err("invalid host_arch".to_owned());
    }
    if snapshot.release_version.is_empty()
        || snapshot.release_version.len() > 64
        || !snapshot
            .release_version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-'))
    {
        return Err("invalid release_version".to_owned());
    }
    if !is_lower_hex_exact(&snapshot.binary_sha256, 64) {
        return Err("binary_sha256 must be 64 lowercase hex characters".to_owned());
    }
    if contains_secret_like_token(&snapshot.host_id)
        || contains_secret_like_token(&snapshot.release_version)
    {
        return Err("refusing bridge metadata containing secret-like pattern".to_owned());
    }

    if snapshot.layers.len() != EXPECTED_LAYERS.len() {
        return Err(format!(
            "expected exactly {} layers (L1..L7), got {}",
            EXPECTED_LAYERS.len(),
            snapshot.layers.len()
        ));
    }
    let mut seen = [false; 7];
    let mut computed_overall = LayerHealth::Healthy;
    for item in &snapshot.layers {
        let Some(pos) = EXPECTED_LAYERS.iter().position(|&l| l == item.layer) else {
            return Err(format!("unknown defense layer in bridge: {}", item.layer));
        };
        if seen[pos] {
            return Err(format!("duplicate defense layer in bridge: {}", item.layer));
        }
        seen[pos] = true;
        if item.component.is_empty()
            || item.component.len() > 32
            || !item
                .component
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
        {
            return Err(format!("invalid component name for {}", item.layer));
        }
        if item.detail.trim().is_empty()
            || item.detail.len() > 512
            || item.detail.chars().any(|c| c.is_control())
        {
            return Err(format!("invalid detail string for {}", item.layer));
        }
        if contains_local_path_leak(&item.detail) {
            return Err(format!(
                "refusing bridge snapshot leaking local filesystem path in {}",
                item.layer
            ));
        }
        if contains_secret_like_token(&item.component) || contains_secret_like_token(&item.detail) {
            return Err(format!(
                "refusing bridge snapshot containing secret-like pattern in {}",
                item.layer
            ));
        }
        computed_overall = combine_health(computed_overall, item.health);
    }
    if !seen.iter().all(|&b| b) {
        return Err("missing one or more required L1..L7 layers".to_owned());
    }
    if snapshot.overall_health != computed_overall {
        return Err(format!(
            "overall_health mismatch: declared={} computed={}",
            snapshot.overall_health.as_str(),
            computed_overall.as_str()
        ));
    }

    // Cross-check top-level operational counters against corresponding layer health (exact directional invariants).
    let layer_health = |id: &str| -> Option<LayerHealth> {
        snapshot
            .layers
            .iter()
            .find(|l| l.layer == id)
            .map(|l| l.health)
    };
    match snapshot.min_key_ttl_secs {
        Some(ttl) if ttl <= 0 => {
            if layer_health("L1") != Some(LayerHealth::Degraded) {
                return Err(
                    "inconsistent bridge snapshot: min_key_ttl_secs <= 0 requires L1 == degraded"
                        .to_owned(),
                );
            }
        }
        Some(ttl) if ttl < 86_400 => {
            if layer_health("L1") == Some(LayerHealth::Healthy) {
                return Err(
                    "inconsistent bridge snapshot: min_key_ttl_secs < 86400 cannot report L1 == healthy"
                        .to_owned(),
                );
            }
        }
        None => {
            if layer_health("L1") == Some(LayerHealth::Healthy) {
                return Err(
                    "inconsistent bridge snapshot: min_key_ttl_secs is null while L1 == healthy"
                        .to_owned(),
                );
            }
        }
        Some(_) => {}
    }
    if snapshot.l2_recent_alerts > 0 && layer_health("L2") != Some(LayerHealth::Degraded) {
        return Err(
            "inconsistent bridge snapshot: l2_recent_alerts > 0 requires L2 == degraded".to_owned(),
        );
    }
    match snapshot.bft_quorum_ok {
        Some(false) => {
            if layer_health("L7") != Some(LayerHealth::Degraded) {
                return Err(
                    "inconsistent bridge snapshot: bft_quorum_ok == false requires L7 == degraded"
                        .to_owned(),
                );
            }
        }
        None => {
            if layer_health("L7") == Some(LayerHealth::Healthy) {
                return Err(
                    "inconsistent bridge snapshot: bft_quorum_ok is null while L7 == healthy"
                        .to_owned(),
                );
            }
        }
        Some(true) => {}
    }

    if !is_lower_hex_exact(&snapshot.payload_sha256, 64) {
        return Err("payload_sha256 must be 64 lowercase hex characters".to_owned());
    }
    let expected_sha = compute_bridge_payload_sha256(snapshot);
    if snapshot.payload_sha256 != expected_sha {
        return Err(format!(
            "payload_sha256 tamper mismatch: expected={expected_sha} actual={}",
            snapshot.payload_sha256
        ));
    }

    match (&snapshot.signature_hex, verifying_key) {
        (Some(sig_hex), Some(vk)) => {
            if !is_lower_hex_exact(sig_hex, 128) {
                return Err("signature_hex must be 128 lowercase hex characters".to_owned());
            }
            let sig_bytes = decode_hex_fixed::<64>(sig_hex)?;
            let sig = Signature::from_bytes(&sig_bytes);
            let canonical = canonical_bridge_bytes(snapshot);
            vk.verify_strict(&canonical, &sig)
                .map_err(|_| "bridge Ed25519 signature invalid".to_owned())?;
        }
        (None, Some(_)) => {
            return Err(
                "bridge snapshot is unsigned while signature verification was requested".to_owned(),
            );
        }
        (Some(sig_hex), None) => {
            if !is_lower_hex_exact(sig_hex, 128) {
                return Err("signature_hex must be 128 lowercase hex characters".to_owned());
            }
        }
        (None, None) => {}
    }

    Ok(())
}

impl HomeBridgeSnapshotV1 {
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
            "schema_version": self.schema_version,
            "generated_at_unix": self.generated_at_unix,
            "host_id": self.host_id,
            "host_os": self.host_os,
            "host_arch": self.host_arch,
            "release_version": self.release_version,
            "binary_sha256": self.binary_sha256,
            "overall_health": self.overall_health.as_str(),
            "min_key_ttl_secs": self.min_key_ttl_secs,
            "l2_recent_alerts": self.l2_recent_alerts,
            "bft_quorum_ok": self.bft_quorum_ok,
            "active_exceptions": self.active_exceptions,
            "expired_exceptions": self.expired_exceptions,
            "layers": layers,
            "payload_sha256": self.payload_sha256,
            "signature_hex": self.signature_hex,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "bridge snapshot root must be a JSON object".to_owned())?;
        const ALLOWED_KEYS: &[&str] = &[
            "schema_version",
            "generated_at_unix",
            "host_id",
            "host_os",
            "host_arch",
            "release_version",
            "binary_sha256",
            "overall_health",
            "min_key_ttl_secs",
            "l2_recent_alerts",
            "bft_quorum_ok",
            "active_exceptions",
            "expired_exceptions",
            "layers",
            "payload_sha256",
            "signature_hex",
        ];
        for key in obj.keys() {
            if !ALLOWED_KEYS.contains(&key.as_str()) {
                return Err(format!("unexpected bridge JSON field: {key}"));
            }
        }
        let get_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("missing or non-string field {k}"))
        };
        let get_u64 = |k: &str| -> Result<u64, String> {
            obj.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("missing or non-u64 field {k}"))
        };
        let min_key_ttl_secs = match obj.get("min_key_ttl_secs") {
            Some(Value::Null) => None,
            Some(val) => Some(
                val.as_i64()
                    .ok_or_else(|| "min_key_ttl_secs must be i64 or null".to_owned())?,
            ),
            None => return Err("missing field min_key_ttl_secs".to_owned()),
        };
        let bft_quorum_ok = match obj.get("bft_quorum_ok") {
            Some(Value::Null) => None,
            Some(val) => Some(
                val.as_bool()
                    .ok_or_else(|| "bft_quorum_ok must be bool or null".to_owned())?,
            ),
            None => return Err("missing field bft_quorum_ok".to_owned()),
        };
        let signature_hex = match obj.get("signature_hex") {
            Some(Value::Null) | None => None,
            Some(val) => Some(
                val.as_str()
                    .ok_or_else(|| "signature_hex must be string or null".to_owned())?
                    .to_owned(),
            ),
        };
        let active_exceptions = usize::try_from(get_u64("active_exceptions")?)
            .map_err(|_| "active_exceptions overflow".to_owned())?;
        let expired_exceptions = usize::try_from(get_u64("expired_exceptions")?)
            .map_err(|_| "expired_exceptions overflow".to_owned())?;
        let layers_arr = obj
            .get("layers")
            .and_then(Value::as_array)
            .ok_or_else(|| "missing or non-array field layers".to_owned())?;
        let mut layers = Vec::with_capacity(layers_arr.len());
        for (idx, item) in layers_arr.iter().enumerate() {
            let lobj = item
                .as_object()
                .ok_or_else(|| format!("layers[{idx}] must be an object"))?;
            for k in lobj.keys() {
                if !matches!(k.as_str(), "layer" | "component" | "health" | "detail") {
                    return Err(format!("unexpected layer field layers[{idx}].{k}"));
                }
            }
            let lget = |k: &str| -> Result<String, String> {
                lobj.get(k)
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .ok_or_else(|| format!("missing string layers[{idx}].{k}"))
            };
            layers.push(HomeBridgeLayerItem {
                layer: lget("layer")?,
                component: lget("component")?,
                health: LayerHealth::parse_str(&lget("health")?)?,
                detail: lget("detail")?,
            });
        }
        Ok(Self {
            schema_version: get_str("schema_version")?,
            generated_at_unix: get_u64("generated_at_unix")?,
            host_id: get_str("host_id")?,
            host_os: get_str("host_os")?,
            host_arch: get_str("host_arch")?,
            release_version: get_str("release_version")?,
            binary_sha256: get_str("binary_sha256")?,
            overall_health: LayerHealth::parse_str(&get_str("overall_health")?)?,
            min_key_ttl_secs,
            l2_recent_alerts: get_u64("l2_recent_alerts")?,
            bft_quorum_ok,
            active_exceptions,
            expired_exceptions,
            layers,
            payload_sha256: get_str("payload_sha256")?,
            signature_hex,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::status_ops::LayerStatusItem;
    use super::*;

    fn sample_summary(now: u64) -> StackStatusSummary {
        StackStatusSummary {
            generated_at_unix: now,
            state_dir: "/Users/alice/.local/state/veil-hub".to_owned(),
            overall_health: LayerHealth::Healthy,
            layers: vec![
                LayerStatusItem {
                    layer: "L1",
                    component: "veil-presign",
                    health: LayerHealth::Healthy,
                    detail: "epoch=3 active=1 valid=1 future=0 revoked=0 min_ttl=100000s (ok)"
                        .to_owned(),
                },
                LayerStatusItem {
                    layer: "L2",
                    component: "veil-blackhole",
                    health: LayerHealth::Healthy,
                    detail: "alerts_received=0 malformed_rejected=0 io_errors=0".to_owned(),
                },
                LayerStatusItem {
                    layer: "L3",
                    component: "macos-pf",
                    health: LayerHealth::Healthy,
                    detail: "mode=audit_only healthy=true".to_owned(),
                },
                LayerStatusItem {
                    layer: "L4",
                    component: "veil-proxy",
                    health: LayerHealth::Healthy,
                    detail: "status=ready listen=127.0.0.1:18080 adoption=launchd_socket"
                        .to_owned(),
                },
                LayerStatusItem {
                    layer: "L5",
                    component: "tell+db-guard",
                    health: LayerHealth::Healthy,
                    detail: "seatbelt=true sql_guard=true blocked=0".to_owned(),
                },
                LayerStatusItem {
                    layer: "L6",
                    component: "veil-amnesia",
                    health: LayerHealth::Healthy,
                    detail: "dir_0700=true spotlight_excluded=true hygiene_ok=true".to_owned(),
                },
                LayerStatusItem {
                    layer: "L7",
                    component: "bft-mesh",
                    health: LayerHealth::Healthy,
                    detail: "online=4/3 wal_tip_consistent=true active_exc=0".to_owned(),
                },
            ],
            min_key_ttl_secs: Some(100_000),
            l2_recent_alerts: 0,
            bft_quorum_ok: Some(true),
            active_exceptions: 0,
            expired_exceptions: 0,
        }
    }

    fn sample_opts() -> HomeBridgeExportOptions {
        HomeBridgeExportOptions {
            host_id: "mac-mini-hub".to_owned(),
            host_os: "macos".to_owned(),
            host_arch: "aarch64".to_owned(),
            release_version: "0.23.0".to_owned(),
            binary_sha256: "a".repeat(64),
        }
    }

    #[test]
    fn bridge_v1_roundtrip_signed_and_rejects_tamper_staleness_missing_and_secrets() {
        let now = 1_800_000_000u64;
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let vk = sk.verifying_key();

        let snap = export_home_bridge_snapshot(&sample_summary(now), sample_opts(), Some(&sk))
            .expect("valid bridge export");
        let val = snap.to_json_value();
        let raw_json = serde_json::to_string(&val).unwrap();
        // Local state_dir must never appear in exported bridge JSON.
        assert!(!raw_json.contains("/Users/alice"));
        assert!(!raw_json.contains("state_dir"));

        let parsed = HomeBridgeSnapshotV1::from_json_value(&val).unwrap();
        assert_eq!(parsed, snap);
        assert!(validate_home_bridge_snapshot(&parsed, Some(&vk), now + 30, Some(300)).is_ok());

        // 1. Stale snapshot rejected fail-closed.
        assert!(validate_home_bridge_snapshot(&parsed, Some(&vk), now + 301, Some(300)).is_err());

        // 2. Future timestamp (clock rollback) rejected fail-closed.
        assert!(validate_home_bridge_snapshot(&parsed, Some(&vk), now - 1, Some(300)).is_err());

        // 3. 1-byte tamper of payload field caught by payload_sha256 and Ed25519 signature.
        let mut tampered = parsed.clone();
        tampered.l2_recent_alerts = 1;
        assert!(validate_home_bridge_snapshot(&tampered, None, now + 10, Some(300)).is_err());
        tampered.payload_sha256 = compute_bridge_payload_sha256(&tampered);
        assert!(validate_home_bridge_snapshot(&tampered, Some(&vk), now + 10, Some(300)).is_err());

        // 4. Forged overall_health inconsistent with layer health rejected even with recomputed hash.
        let mut forged = parsed.clone();
        forged.signature_hex = None;
        forged.layers[1].health = LayerHealth::Degraded;
        forged.payload_sha256 = compute_bridge_payload_sha256(&forged);
        assert!(validate_home_bridge_snapshot(&forged, None, now + 10, Some(300)).is_err());

        // 5. Missing layer rejected.
        let mut missing_layer = parsed.clone();
        missing_layer.signature_hex = None;
        missing_layer.layers.pop();
        missing_layer.payload_sha256 = compute_bridge_payload_sha256(&missing_layer);
        assert!(validate_home_bridge_snapshot(&missing_layer, None, now + 10, Some(300)).is_err());

        // 6. Unknown JSON field rejected fail-closed.
        let mut extra_val = val.clone();
        extra_val
            .as_object_mut()
            .unwrap()
            .insert("injected".to_owned(), json!("evil"));
        assert!(HomeBridgeSnapshotV1::from_json_value(&extra_val).is_err());

        // 7. Secret token in layer detail rejected on both export and validation (0 B secret exposure).
        let mut leaky = sample_summary(now);
        leaky.layers[0].detail = "err token=sk-live-secret1234567890".to_owned();
        assert!(export_home_bridge_snapshot(&leaky, sample_opts(), None).is_err());

        let mut leaky_snap = parsed.clone();
        leaky_snap.signature_hex = None;
        leaky_snap.layers[0].detail = "reason ghp_1234567890abcdef".to_owned();
        leaky_snap.payload_sha256 = compute_bridge_payload_sha256(&leaky_snap);
        assert!(validate_home_bridge_snapshot(&leaky_snap, None, now + 10, Some(300)).is_err());

        // 8. Local filesystem path inside diagnostic detail is sanitized on export and rejected if injected.
        let mut path_summary = sample_summary(now);
        path_summary.layers[2].detail =
            "stat /Users/alice/.local/state/l3-pf-status.json: permission denied".to_owned();
        let sanitized = export_home_bridge_snapshot(&path_summary, sample_opts(), None).unwrap();
        assert!(!sanitized.layers[2].detail.contains("/Users/alice"));
        assert!(sanitized.layers[2].detail.contains("<redacted-path>"));

        let mut injected_path = parsed.clone();
        injected_path.signature_hex = None;
        injected_path.layers[2].detail = "path /Users/alice/secret.txt".to_owned();
        injected_path.payload_sha256 = compute_bridge_payload_sha256(&injected_path);
        assert!(validate_home_bridge_snapshot(&injected_path, None, now + 10, Some(300)).is_err());

        // 9. Unsigned snapshot rejected when verifying_key is required.
        let unsigned =
            export_home_bridge_snapshot(&sample_summary(now), sample_opts(), None).unwrap();
        assert!(validate_home_bridge_snapshot(&unsigned, None, now + 10, Some(300)).is_ok());
        assert!(validate_home_bridge_snapshot(&unsigned, Some(&vk), now + 10, Some(300)).is_err());

        // 10. Embedded key=/path sanitization, multibyte UTF-8 <= 512B truncation, and counter consistency.
        assert_eq!(
            sanitize_bridge_detail("err dir=/var/lib/veil file=/etc/veil.toml"),
            "err dir=<redacted-path> file=<redacted-path>"
        );
        let mb = "あ".repeat(300); // 900 UTF-8 bytes
        let trunc = sanitize_bridge_detail(&mb);
        assert!(trunc.len() <= 512);

        let mut inconsistent_l2 = parsed.clone();
        inconsistent_l2.signature_hex = None;
        inconsistent_l2.l2_recent_alerts = 5;
        inconsistent_l2.payload_sha256 = compute_bridge_payload_sha256(&inconsistent_l2);
        assert!(
            validate_home_bridge_snapshot(&inconsistent_l2, None, now + 10, Some(300)).is_err()
        );

        let mut inconsistent_bft = parsed.clone();
        inconsistent_bft.signature_hex = None;
        inconsistent_bft.bft_quorum_ok = Some(false);
        inconsistent_bft.payload_sha256 = compute_bridge_payload_sha256(&inconsistent_bft);
        assert!(
            validate_home_bridge_snapshot(&inconsistent_bft, None, now + 10, Some(300)).is_err()
        );

        let mut inconsistent_ttl = parsed.clone();
        inconsistent_ttl.signature_hex = None;
        inconsistent_ttl.min_key_ttl_secs = Some(0);
        inconsistent_ttl.payload_sha256 = compute_bridge_payload_sha256(&inconsistent_ttl);
        assert!(
            validate_home_bridge_snapshot(&inconsistent_ttl, None, now + 10, Some(300)).is_err()
        );
    }
}
