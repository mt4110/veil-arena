//! Read-only, zero-secret, versioned JSON contract (`veil-home-bridge.v1` and backward-compatible
//! `veil-home-bridge.v1.1`) bridging `veil-status` L1-L7 operational summaries and Lv 64-67
//! resilience telemetry to external read-only dashboards (`Veil Home`).
//!
//! Pure Rust, zero extra dependencies, fail-closed on schema drift, missing/duplicate layers,
//! consistency mismatch, tampering, clock rollback, staleness, local path leaks, shell injection,
//! or secret tokens.

use super::breakglass_ops::MAX_BREAKGLASS_TTL_SECS;
use super::status_ops::{
    LayerHealth, StackStatusSummary, combine_health, contains_secret_like_token, decode_hex_fixed,
    encode_hex_lower,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const BRIDGE_SCHEMA_V1: &str = "veil-home-bridge.v1";
pub const BRIDGE_DOMAIN_V1: &[u8] = b"VEIL_HOME_BRIDGE_V1\0";

pub const BRIDGE_SCHEMA_V1_1: &str = "veil-home-bridge.v1.1";
pub const BRIDGE_DOMAIN_V1_1: &[u8] = b"VEIL_HOME_BRIDGE_V1_1\0";

pub const EXPECTED_LAYERS: [&str; 7] = ["L1", "L2", "L3", "L4", "L5", "L6", "L7"];
pub const MAX_RECOVERY_GUIDE_ITEMS: usize = 16;

pub const MAX_SLA_LATENCY_MS: f64 = 600_000.0;
pub const MAX_SLA_LATENCY_MS_X1000: u64 = 600_000_000;
pub const MAX_SLA_FP_RATE_PCT: f64 = 100.0;
pub const MAX_SLA_FP_RATE_PPM: u64 = 1_000_000;
pub const MAX_SLA_RSS_SLOPE_ABS_KIB_PER_HOUR: f64 = 1.0e9;
pub const MAX_SLA_RSS_SLOPE_ABS_X100: i64 = 100_000_000_000;
pub const MAX_SLA_DISK_USAGE_PCT: f64 = 100.0;
pub const MAX_SLA_DISK_USAGE_PCT_X100: u64 = 10_000;

pub const ALLOWED_RECOVERY_VEIL_CLIS: &[&str] = &[
    "veil-status",
    "veil-arena-resilience",
    "veil-presign",
    "veil-proxy",
    "veil-blackhole",
    "veil-warden",
    "veil-db-guard",
    "veil-tell",
    "veil-amnesia",
];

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
pub struct BridgeBreakGlassSummary {
    pub active_count: usize,
    pub expired_count: usize,
    pub revoked_count: usize,
    pub chain_valid: bool,
    pub min_remaining_ttl_secs: Option<u64>,
    pub max_expires_at_unix: Option<u64>,
}

impl BridgeBreakGlassSummary {
    pub fn to_json_value(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("active_count".to_owned(), json!(self.active_count));
        obj.insert("expired_count".to_owned(), json!(self.expired_count));
        obj.insert("revoked_count".to_owned(), json!(self.revoked_count));
        obj.insert("chain_valid".to_owned(), json!(self.chain_valid));
        if let Some(min_ttl) = self.min_remaining_ttl_secs {
            obj.insert("min_remaining_ttl_secs".to_owned(), json!(min_ttl));
        }
        if let Some(max_exp) = self.max_expires_at_unix {
            obj.insert("max_expires_at_unix".to_owned(), json!(max_exp));
        }
        Value::Object(obj)
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "breakglass summary must be a JSON object".to_owned())?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "active_count"
                    | "expired_count"
                    | "revoked_count"
                    | "chain_valid"
                    | "min_remaining_ttl_secs"
                    | "max_expires_at_unix"
            ) {
                return Err(format!("unexpected breakglass summary field `{k}`"));
            }
        }
        let get_usize = |k: &str| -> Result<usize, String> {
            let n = obj
                .get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("missing or non-u64 breakglass.{k}"))?;
            usize::try_from(n).map_err(|_| format!("breakglass.{k} overflow"))
        };
        let get_opt_u64 = |k: &str| -> Result<Option<u64>, String> {
            match obj.get(k) {
                None | Some(Value::Null) => Ok(None),
                Some(val) => val
                    .as_u64()
                    .map(Some)
                    .ok_or_else(|| format!("breakglass.{k} must be u64 or null")),
            }
        };
        let chain_valid = obj
            .get("chain_valid")
            .and_then(Value::as_bool)
            .ok_or_else(|| "missing or non-bool breakglass.chain_valid".to_owned())?;
        Ok(Self {
            active_count: get_usize("active_count")?,
            expired_count: get_usize("expired_count")?,
            revoked_count: get_usize("revoked_count")?,
            chain_valid,
            min_remaining_ttl_secs: get_opt_u64("min_remaining_ttl_secs")?,
            max_expires_at_unix: get_opt_u64("max_expires_at_unix")?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeAbDeploySummary {
    pub active_slot: String,
    pub active_version: String,
    pub rollback_count: u64,
    pub last_rollback_ms: Option<u64>,
    pub boot_loop_guarded: bool,
}

impl BridgeAbDeploySummary {
    pub fn to_json_value(&self) -> Value {
        json!({
            "active_slot": self.active_slot,
            "active_version": self.active_version,
            "rollback_count": self.rollback_count,
            "last_rollback_ms": self.last_rollback_ms,
            "boot_loop_guarded": self.boot_loop_guarded,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "ab_deploy summary must be a JSON object".to_owned())?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "active_slot"
                    | "active_version"
                    | "rollback_count"
                    | "last_rollback_ms"
                    | "boot_loop_guarded"
            ) {
                return Err(format!("unexpected ab_deploy summary field `{k}`"));
            }
        }
        let active_slot = obj
            .get("active_slot")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| "missing or non-string ab_deploy.active_slot".to_owned())?;
        let active_version = obj
            .get("active_version")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| "missing or non-string ab_deploy.active_version".to_owned())?;
        let rollback_count = obj
            .get("rollback_count")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing or non-u64 ab_deploy.rollback_count".to_owned())?;
        let last_rollback_ms = match obj.get("last_rollback_ms") {
            Some(Value::Null) | None => None,
            Some(val) => Some(
                val.as_u64()
                    .ok_or_else(|| "ab_deploy.last_rollback_ms must be u64 or null".to_owned())?,
            ),
        };
        let boot_loop_guarded = obj
            .get("boot_loop_guarded")
            .and_then(Value::as_bool)
            .ok_or_else(|| "missing or non-bool ab_deploy.boot_loop_guarded".to_owned())?;
        Ok(Self {
            active_slot,
            active_version,
            rollback_count,
            last_rollback_ms,
            boot_loop_guarded,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeDrSummary {
    pub last_verified_unix: u64,
    pub rpo_secs: u64,
    pub rto_ms: u64,
    pub revoked_lost_key_rejected: bool,
}

impl BridgeDrSummary {
    pub fn to_json_value(&self) -> Value {
        json!({
            "last_verified_unix": self.last_verified_unix,
            "rpo_secs": self.rpo_secs,
            "rto_ms": self.rto_ms,
            "revoked_lost_key_rejected": self.revoked_lost_key_rejected,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "dr summary must be a JSON object".to_owned())?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "last_verified_unix" | "rpo_secs" | "rto_ms" | "revoked_lost_key_rejected"
            ) {
                return Err(format!("unexpected dr summary field `{k}`"));
            }
        }
        let get_u64 = |k: &str| -> Result<u64, String> {
            obj.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("missing or non-u64 dr.{k}"))
        };
        let revoked_lost_key_rejected = obj
            .get("revoked_lost_key_rejected")
            .and_then(Value::as_bool)
            .ok_or_else(|| "missing or non-bool dr.revoked_lost_key_rejected".to_owned())?;
        Ok(Self {
            last_verified_unix: get_u64("last_verified_unix")?,
            rpo_secs: get_u64("rpo_secs")?,
            rto_ms: get_u64("rto_ms")?,
            revoked_lost_key_rejected,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeSlaSummary {
    pub p50_latency_ms_x1000: u64,
    pub p99_latency_ms_x1000: u64,
    pub fp_rate_ppm: u64,
    pub rss_slope_kib_per_hour_x100: i64,
    pub disk_usage_pct_x100: u64,
}

impl BridgeSlaSummary {
    pub fn to_json_value(&self) -> Value {
        json!({
            "p50_latency_ms_x1000": self.p50_latency_ms_x1000,
            "p99_latency_ms_x1000": self.p99_latency_ms_x1000,
            "fp_rate_ppm": self.fp_rate_ppm,
            "rss_slope_kib_per_hour_x100": self.rss_slope_kib_per_hour_x100,
            "disk_usage_pct_x100": self.disk_usage_pct_x100,
            "p50_latency_ms": (self.p50_latency_ms_x1000 as f64) / 1000.0,
            "p99_latency_ms": (self.p99_latency_ms_x1000 as f64) / 1000.0,
            "rss_slope_kib_per_hour": (self.rss_slope_kib_per_hour_x100 as f64) / 100.0,
            "disk_usage_pct": (self.disk_usage_pct_x100 as f64) / 100.0,
        })
    }

    /// Strict parser for `veil-home-bridge.v1.1` payloads: requires canonical fixed-point integers
    /// and verifies any companion float display fields match exact fixed-point rounding.
    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "sla summary must be a JSON object".to_owned())?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "p50_latency_ms_x1000"
                    | "p99_latency_ms_x1000"
                    | "fp_rate_ppm"
                    | "rss_slope_kib_per_hour_x100"
                    | "disk_usage_pct_x100"
                    | "p50_latency_ms"
                    | "p99_latency_ms"
                    | "rss_slope_kib_per_hour"
                    | "disk_usage_pct"
            ) {
                return Err(format!("unexpected sla summary field `{k}`"));
            }
        }
        let get_u64 = |k: &str| -> Result<u64, String> {
            obj.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("missing or non-u64 sla.{k}"))
        };
        let p50 = get_u64("p50_latency_ms_x1000")?;
        let p99 = get_u64("p99_latency_ms_x1000")?;
        let fp_rate_ppm = get_u64("fp_rate_ppm")?;
        let rss_slope = obj
            .get("rss_slope_kib_per_hour_x100")
            .and_then(Value::as_i64)
            .ok_or_else(|| "missing or non-i64 sla.rss_slope_kib_per_hour_x100".to_owned())?;
        let disk_pct = get_u64("disk_usage_pct_x100")?;

        if p50 > MAX_SLA_LATENCY_MS_X1000 || p99 > MAX_SLA_LATENCY_MS_X1000 {
            return Err(format!(
                "sla latency exceeds {MAX_SLA_LATENCY_MS_X1000} us (600,000 ms) domain bound"
            ));
        }
        if p99 < p50 {
            return Err("sla.p99_latency_ms_x1000 < sla.p50_latency_ms_x1000".to_owned());
        }
        if fp_rate_ppm > MAX_SLA_FP_RATE_PPM {
            return Err(format!(
                "sla.fp_rate_ppm ({fp_rate_ppm}) exceeds {MAX_SLA_FP_RATE_PPM}"
            ));
        }
        if !(-MAX_SLA_RSS_SLOPE_ABS_X100..=MAX_SLA_RSS_SLOPE_ABS_X100).contains(&rss_slope) {
            return Err(
                "sla.rss_slope_kib_per_hour_x100 out of -1e9..=1e9 KiB/h domain".to_owned(),
            );
        }
        if disk_pct > MAX_SLA_DISK_USAGE_PCT_X100 {
            return Err(format!(
                "sla.disk_usage_pct_x100 ({disk_pct}) exceeds {MAX_SLA_DISK_USAGE_PCT_X100}"
            ));
        }

        let verify_opt_u64_float =
            |fk: &str, max_f: f64, scale: f64, expected: u64| -> Result<(), String> {
                if let Some(fv) = obj.get(fk) {
                    let f = fv
                        .as_f64()
                        .filter(|n| n.is_finite() && (0.0..=max_f).contains(n))
                        .ok_or_else(|| format!("invalid or out-of-bounds float sla.{fk}"))?;
                    let scaled = (f * scale).round() as u64;
                    if scaled != expected {
                        return Err(format!(
                            "sla.{fk} ({f}) mismatches canonical fixed-point value ({expected})"
                        ));
                    }
                }
                Ok(())
            };
        verify_opt_u64_float("p50_latency_ms", MAX_SLA_LATENCY_MS, 1000.0, p50)?;
        verify_opt_u64_float("p99_latency_ms", MAX_SLA_LATENCY_MS, 1000.0, p99)?;
        verify_opt_u64_float("disk_usage_pct", MAX_SLA_DISK_USAGE_PCT, 100.0, disk_pct)?;
        if let Some(fv) = obj.get("rss_slope_kib_per_hour") {
            let f = fv
                .as_f64()
                .filter(|n| {
                    n.is_finite()
                        && (-MAX_SLA_RSS_SLOPE_ABS_KIB_PER_HOUR
                            ..=MAX_SLA_RSS_SLOPE_ABS_KIB_PER_HOUR)
                            .contains(n)
                })
                .ok_or_else(|| {
                    "invalid or out-of-bounds float sla.rss_slope_kib_per_hour".to_owned()
                })?;
            let scaled = (f * 100.0).round() as i64;
            if scaled != rss_slope {
                return Err(format!(
                    "sla.rss_slope_kib_per_hour ({f}) mismatches canonical fixed-point value ({rss_slope})"
                ));
            }
        }

        Ok(Self {
            p50_latency_ms_x1000: p50,
            p99_latency_ms_x1000: p99,
            fp_rate_ppm,
            rss_slope_kib_per_hour_x100: rss_slope,
            disk_usage_pct_x100: disk_pct,
        })
    }

    /// Flexible parser for `--sla-json` CLI input: accepts either canonical fixed-point integers
    /// (`*_x1000`, `*_x100`) or bounded finite float metrics (`p50_latency_ms`, `p99_latency_ms`,
    /// `fp_rate_pct`, `rss_slope_kib_per_hour`, `disk_usage_pct`).
    pub fn from_input_json_value(v: &Value) -> Result<Self, String> {
        if let Ok(exact) = Self::from_json_value(v) {
            return Ok(exact);
        }
        let obj = v
            .as_object()
            .ok_or_else(|| "SLA input JSON must be an object".to_owned())?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "p50_latency_ms_x1000"
                    | "p99_latency_ms_x1000"
                    | "fp_rate_ppm"
                    | "fp_rate_pct"
                    | "rss_slope_kib_per_hour_x100"
                    | "disk_usage_pct_x100"
                    | "p50_latency_ms"
                    | "p99_latency_ms"
                    | "rss_slope_kib_per_hour"
                    | "disk_usage_pct"
            ) {
                return Err(format!("unexpected SLA input field `{k}`"));
            }
        }
        let read_scaled_u64 = |int_k: &str,
                               float_k: &str,
                               max_int: u64,
                               max_float: f64,
                               scale: f64|
         -> Result<u64, String> {
            let from_int = match obj.get(int_k) {
                Some(iv) => {
                    let n = iv
                        .as_u64()
                        .ok_or_else(|| format!("invalid u64 `{int_k}`"))?;
                    if n > max_int {
                        return Err(format!("`{int_k}` ({n}) exceeds domain max {max_int}"));
                    }
                    Some(n)
                }
                None => None,
            };
            let from_float = match obj.get(float_k) {
                Some(fv) => {
                    let f = fv
                        .as_f64()
                        .filter(|n| n.is_finite() && (0.0..=max_float).contains(n))
                        .ok_or_else(|| {
                            format!("`{float_k}` must be a finite float within 0.0..={max_float}")
                        })?;
                    Some((f * scale).round() as u64)
                }
                None => None,
            };
            match (from_int, from_float) {
                (Some(i), Some(fl)) if i != fl => {
                    Err(format!("`{int_k}` ({i}) mismatches `{float_k}` ({fl})"))
                }
                (Some(i), _) => Ok(i),
                (None, Some(fl)) => Ok(fl),
                (None, None) => Err(format!("missing `{int_k}` or `{float_k}`")),
            }
        };

        let p50 = read_scaled_u64(
            "p50_latency_ms_x1000",
            "p50_latency_ms",
            MAX_SLA_LATENCY_MS_X1000,
            MAX_SLA_LATENCY_MS,
            1000.0,
        )?;
        let p99 = read_scaled_u64(
            "p99_latency_ms_x1000",
            "p99_latency_ms",
            MAX_SLA_LATENCY_MS_X1000,
            MAX_SLA_LATENCY_MS,
            1000.0,
        )?;
        if p99 < p50 {
            return Err("SLA input `p99_latency_ms` must be >= `p50_latency_ms`".to_owned());
        }

        let fp_from_ppm = match obj.get("fp_rate_ppm") {
            Some(pv) => {
                if let Some(n) = pv.as_u64() {
                    if n > MAX_SLA_FP_RATE_PPM {
                        return Err(format!("`fp_rate_ppm` ({n}) exceeds {MAX_SLA_FP_RATE_PPM}"));
                    }
                    Some(n)
                } else {
                    let f = pv
                        .as_f64()
                        .filter(|n| {
                            n.is_finite() && (0.0..=(MAX_SLA_FP_RATE_PPM as f64)).contains(n)
                        })
                        .ok_or_else(|| "`fp_rate_ppm` must be within 0..=1_000_000".to_owned())?;
                    Some(f.round() as u64)
                }
            }
            None => None,
        };
        let fp_from_pct = match obj.get("fp_rate_pct") {
            Some(fv) => {
                let f = fv
                    .as_f64()
                    .filter(|n| n.is_finite() && (0.0..=MAX_SLA_FP_RATE_PCT).contains(n))
                    .ok_or_else(|| {
                        format!(
                            "`fp_rate_pct` must be a finite float within 0.0..={MAX_SLA_FP_RATE_PCT}"
                        )
                    })?;
                Some((f * 10_000.0).round() as u64)
            }
            None => None,
        };
        let fp_rate_ppm = match (fp_from_ppm, fp_from_pct) {
            (Some(a), Some(b)) if a != b => {
                return Err(format!(
                    "`fp_rate_ppm` ({a}) mismatches `fp_rate_pct` ({b} ppm)"
                ));
            }
            (Some(a), _) => a,
            (None, Some(b)) => b,
            (None, None) => return Err("missing `fp_rate_ppm` or `fp_rate_pct`".to_owned()),
        };

        let rss_from_int = match obj.get("rss_slope_kib_per_hour_x100") {
            Some(iv) => {
                let n = iv
                    .as_i64()
                    .ok_or_else(|| "invalid i64 `rss_slope_kib_per_hour_x100`".to_owned())?;
                if !(-MAX_SLA_RSS_SLOPE_ABS_X100..=MAX_SLA_RSS_SLOPE_ABS_X100).contains(&n) {
                    return Err(
                        "`rss_slope_kib_per_hour_x100` out of -1e9..=1e9 KiB/h domain".to_owned(),
                    );
                }
                Some(n)
            }
            None => None,
        };
        let rss_from_float = match obj.get("rss_slope_kib_per_hour") {
            Some(fv) => {
                let f = fv
                    .as_f64()
                    .filter(|n| {
                        n.is_finite()
                            && (-MAX_SLA_RSS_SLOPE_ABS_KIB_PER_HOUR
                                ..=MAX_SLA_RSS_SLOPE_ABS_KIB_PER_HOUR)
                                .contains(n)
                    })
                    .ok_or_else(|| {
                        "`rss_slope_kib_per_hour` must be a finite float within -1e9..=1e9"
                            .to_owned()
                    })?;
                Some((f * 100.0).round() as i64)
            }
            None => None,
        };
        let rss_slope = match (rss_from_int, rss_from_float) {
            (Some(a), Some(b)) if a != b => {
                return Err(format!(
                    "`rss_slope_kib_per_hour_x100` ({a}) mismatches `rss_slope_kib_per_hour` ({b})"
                ));
            }
            (Some(a), _) => a,
            (None, Some(b)) => b,
            (None, None) => {
                return Err(
                    "missing `rss_slope_kib_per_hour_x100` or `rss_slope_kib_per_hour`".to_owned(),
                );
            }
        };

        let disk = read_scaled_u64(
            "disk_usage_pct_x100",
            "disk_usage_pct",
            MAX_SLA_DISK_USAGE_PCT_X100,
            MAX_SLA_DISK_USAGE_PCT,
            100.0,
        )?;

        Ok(Self {
            p50_latency_ms_x1000: p50,
            p99_latency_ms_x1000: p99,
            fp_rate_ppm,
            rss_slope_kib_per_hour_x100: rss_slope,
            disk_usage_pct_x100: disk,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeRecoveryGuideItem {
    pub layer: String,
    pub reason_code: String,
    pub one_action_cmd: String,
}

impl BridgeRecoveryGuideItem {
    pub fn to_json_value(&self) -> Value {
        json!({
            "layer": self.layer,
            "reason_code": self.reason_code,
            "one_action_cmd": self.one_action_cmd,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "recovery_guide item must be a JSON object".to_owned())?;
        for k in obj.keys() {
            if !matches!(k.as_str(), "layer" | "reason_code" | "one_action_cmd") {
                return Err(format!("unexpected recovery_guide field `{k}`"));
            }
        }
        let get_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("missing or non-string recovery_guide.{k}"))
        };
        Ok(Self {
            layer: get_str("layer")?,
            reason_code: get_str("reason_code")?,
            one_action_cmd: get_str("one_action_cmd")?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeDefenseScorecardSummary {
    pub coverage_pct_x100: u64,
    pub covered_threats: u32,
    pub total_threats: u32,
    pub tier1_count: u32,
    pub tier2_count: u32,
    pub tier3_count: u32,
    pub out_of_scope_count: u32,
    pub recent_locks: u64,
    pub recent_unlocks: u64,
    pub scorecard_sha256: String,
}

impl BridgeDefenseScorecardSummary {
    pub fn to_json_value(&self) -> Value {
        json!({
            "coverage_pct_x100": self.coverage_pct_x100,
            "covered_threats": self.covered_threats,
            "total_threats": self.total_threats,
            "tier1_count": self.tier1_count,
            "tier2_count": self.tier2_count,
            "tier3_count": self.tier3_count,
            "out_of_scope_count": self.out_of_scope_count,
            "recent_locks": self.recent_locks,
            "recent_unlocks": self.recent_unlocks,
            "scorecard_sha256": self.scorecard_sha256,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "defense_scorecard summary must be a JSON object".to_owned())?;
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "coverage_pct_x100"
                    | "covered_threats"
                    | "total_threats"
                    | "tier1_count"
                    | "tier2_count"
                    | "tier3_count"
                    | "out_of_scope_count"
                    | "recent_locks"
                    | "recent_unlocks"
                    | "scorecard_sha256"
            ) {
                return Err(format!("unexpected defense_scorecard summary field `{k}`"));
            }
        }
        let get_u64 = |k: &str| -> Result<u64, String> {
            obj.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("missing or non-u64 defense_scorecard.{k}"))
        };
        let get_u32 = |k: &str| -> Result<u32, String> {
            u32::try_from(get_u64(k)?)
                .map_err(|_| format!("defense_scorecard.{k} out of u32 range"))
        };
        let scorecard_sha256 = obj
            .get("scorecard_sha256")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| "missing or non-string defense_scorecard.scorecard_sha256".to_owned())?;
        let summary = Self {
            coverage_pct_x100: get_u64("coverage_pct_x100")?,
            covered_threats: get_u32("covered_threats")?,
            total_threats: get_u32("total_threats")?,
            tier1_count: get_u32("tier1_count")?,
            tier2_count: get_u32("tier2_count")?,
            tier3_count: get_u32("tier3_count")?,
            out_of_scope_count: get_u32("out_of_scope_count")?,
            recent_locks: get_u64("recent_locks")?,
            recent_unlocks: get_u64("recent_unlocks")?,
            scorecard_sha256,
        };
        summary.validate()?;
        Ok(summary)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.total_threats == 0 {
            return Err("defense_scorecard.total_threats must be > 0".to_owned());
        }
        if self.coverage_pct_x100 > 10_000 {
            return Err(format!(
                "defense_scorecard.coverage_pct_x100 ({}) exceeds 10_000",
                self.coverage_pct_x100
            ));
        }
        if self.covered_threats > self.total_threats {
            return Err("defense_scorecard.covered_threats exceeds total_threats".to_owned());
        }
        let tier_sum = self
            .tier1_count
            .saturating_add(self.tier2_count)
            .saturating_add(self.tier3_count);
        if tier_sum != self.covered_threats {
            return Err(format!(
                "defense_scorecard tier counts sum ({tier_sum}) != covered_threats ({})",
                self.covered_threats
            ));
        }
        if self.covered_threats.saturating_add(self.out_of_scope_count) > self.total_threats {
            return Err(
                "defense_scorecard covered_threats + out_of_scope_count exceeds total_threats"
                    .to_owned(),
            );
        }
        let expected_pct_x100 =
            ((self.covered_threats as f64 / self.total_threats as f64) * 10_000.0).round() as u64;
        if self.coverage_pct_x100 != expected_pct_x100 {
            return Err(format!(
                "defense_scorecard.coverage_pct_x100 ({}) mismatches covered/total ({expected_pct_x100})",
                self.coverage_pct_x100
            ));
        }
        if !is_lower_hex_exact(&self.scorecard_sha256, 64) {
            return Err(
                "defense_scorecard.scorecard_sha256 must be 64 lowercase hex characters".to_owned(),
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HomeBridgeTelemetryV1_1 {
    pub breakglass: Option<BridgeBreakGlassSummary>,
    pub ab_deploy: Option<BridgeAbDeploySummary>,
    pub dr: Option<BridgeDrSummary>,
    pub sla: Option<BridgeSlaSummary>,
    pub recovery_guide: Option<Vec<BridgeRecoveryGuideItem>>,
    pub defense_scorecard: Option<BridgeDefenseScorecardSummary>,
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
    pub breakglass: Option<BridgeBreakGlassSummary>,
    pub ab_deploy: Option<BridgeAbDeploySummary>,
    pub dr: Option<BridgeDrSummary>,
    pub sla: Option<BridgeSlaSummary>,
    pub recovery_guide: Vec<BridgeRecoveryGuideItem>,
    pub defense_scorecard: Option<BridgeDefenseScorecardSummary>,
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

fn validate_recovery_one_action_cmd(cmd: &str) -> Result<(), String> {
    if cmd.is_empty() || cmd.len() > 160 || cmd != cmd.trim() {
        return Err("recovery_guide.one_action_cmd must be 1..=160 trimmed ASCII chars".to_owned());
    }
    if cmd.chars().any(|c| c.is_control() || !c.is_ascii()) {
        return Err(
            "recovery_guide.one_action_cmd must be printable ASCII without control chars"
                .to_owned(),
        );
    }
    if cmd.bytes().any(|b| {
        matches!(
            b,
            b'|' | b';'
                | b'&'
                | b'`'
                | b'$'
                | b'('
                | b')'
                | b'<'
                | b'>'
                | b'\\'
                | b'\''
                | b'"'
                | b'*'
                | b'?'
                | b'~'
                | b'/'
                | b'{'
                | b'}'
                | b'['
                | b']'
                | b'#'
                | b'!'
        )
    }) || cmd.contains("..")
    {
        return Err(
            "recovery_guide.one_action_cmd forbids shell chaining, brace/glob/comment metacharacters, and filesystem paths"
                .to_owned(),
        );
    }
    if contains_local_path_leak(cmd) || contains_secret_like_token(cmd) {
        return Err(
            "recovery_guide.one_action_cmd must not contain local paths or secret tokens"
                .to_owned(),
        );
    }
    let first_tok = cmd.split_whitespace().next().unwrap_or("");
    if !ALLOWED_RECOVERY_VEIL_CLIS.contains(&first_tok) {
        return Err(format!(
            "recovery_guide.one_action_cmd first token `{first_tok}` is not in explicit Veil CLI allowlist"
        ));
    }
    Ok(())
}

fn default_recovery_guide_for_layers(
    layers: &[HomeBridgeLayerItem],
    breakglass: Option<&BridgeBreakGlassSummary>,
    ab_deploy: Option<&BridgeAbDeploySummary>,
) -> Vec<BridgeRecoveryGuideItem> {
    let mut guide = Vec::new();
    for item in layers {
        if item.health == LayerHealth::Healthy {
            continue;
        }
        let (reason_code, cmd) = match item.layer.as_str() {
            "L1" => (
                "l1_trust_key_attention",
                "veil-status check --state-dir STATE_DIR --json",
            ),
            "L2" => (
                "l2_dns_alert_attention",
                "veil-status check --state-dir STATE_DIR --json",
            ),
            "L3" => (
                "l3_lan_boundary_attention",
                "veil-arena-resilience lan-boundary verify-matrix --json",
            ),
            "L4" => (
                "l4_service_readiness_attention",
                "veil-arena-resilience upgrade-check --json",
            ),
            "L5" => (
                "l5_runtime_isolation_attention",
                "veil-arena-resilience upgrade-check --json",
            ),
            "L6" => (
                "l6_state_hygiene_attention",
                "veil-status check --state-dir STATE_DIR --json",
            ),
            "L7" => (
                "l7_bft_quorum_attention",
                "veil-status check --state-dir STATE_DIR --json",
            ),
            _ => continue,
        };
        guide.push(BridgeRecoveryGuideItem {
            layer: item.layer.clone(),
            reason_code: reason_code.to_owned(),
            one_action_cmd: cmd.to_owned(),
        });
    }
    if let Some(bg) = breakglass
        && !bg.chain_valid
        && guide.len() < MAX_RECOVERY_GUIDE_ITEMS
    {
        guide.push(BridgeRecoveryGuideItem {
            layer: "L7".to_owned(),
            reason_code: "breakglass_audit_chain_invalid".to_owned(),
            one_action_cmd:
                "veil-status breakglass audit --ledger LEDGER_FILE --public-hex-file PUB_KEY --json"
                    .to_owned(),
        });
    }
    if let Some(ab) = ab_deploy
        && !ab.boot_loop_guarded
        && guide.len() < MAX_RECOVERY_GUIDE_ITEMS
    {
        guide.push(BridgeRecoveryGuideItem {
            layer: "L4".to_owned(),
            reason_code: "ab_deploy_boot_loop_attention".to_owned(),
            one_action_cmd: "veil-arena-resilience ab-deploy status --root DEPLOY_ROOT --json"
                .to_owned(),
        });
    }
    guide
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
    let is_v1_1 = snapshot.schema_version == BRIDGE_SCHEMA_V1_1;
    let mut out = Vec::with_capacity(if is_v1_1 { 1024 } else { 512 });
    if is_v1_1 {
        out.extend_from_slice(BRIDGE_DOMAIN_V1_1);
    } else {
        out.extend_from_slice(BRIDGE_DOMAIN_V1);
    }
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

    // For `veil-home-bridge.v1`, return immediately so canonical bytes remain 100% byte-identical.
    if !is_v1_1 {
        return out;
    }

    match &snapshot.breakglass {
        Some(bg) => {
            out.push(1);
            out.extend_from_slice(&(bg.active_count as u64).to_be_bytes());
            out.extend_from_slice(&(bg.expired_count as u64).to_be_bytes());
            out.extend_from_slice(&(bg.revoked_count as u64).to_be_bytes());
            out.push(u8::from(bg.chain_valid));
        }
        None => out.push(0),
    }
    match &snapshot.ab_deploy {
        Some(ab) => {
            out.push(1);
            push_len_prefixed(&mut out, ab.active_slot.as_bytes());
            push_len_prefixed(&mut out, ab.active_version.as_bytes());
            out.extend_from_slice(&ab.rollback_count.to_be_bytes());
            match ab.last_rollback_ms {
                Some(ms) => {
                    out.push(1);
                    out.extend_from_slice(&ms.to_be_bytes());
                }
                None => out.push(0),
            }
            out.push(u8::from(ab.boot_loop_guarded));
        }
        None => out.push(0),
    }
    match &snapshot.dr {
        Some(dr) => {
            out.push(1);
            out.extend_from_slice(&dr.last_verified_unix.to_be_bytes());
            out.extend_from_slice(&dr.rpo_secs.to_be_bytes());
            out.extend_from_slice(&dr.rto_ms.to_be_bytes());
            out.push(u8::from(dr.revoked_lost_key_rejected));
        }
        None => out.push(0),
    }
    match &snapshot.sla {
        Some(sla) => {
            out.push(1);
            out.extend_from_slice(&sla.p50_latency_ms_x1000.to_be_bytes());
            out.extend_from_slice(&sla.p99_latency_ms_x1000.to_be_bytes());
            out.extend_from_slice(&sla.fp_rate_ppm.to_be_bytes());
            out.extend_from_slice(&sla.rss_slope_kib_per_hour_x100.to_be_bytes());
            out.extend_from_slice(&sla.disk_usage_pct_x100.to_be_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&(snapshot.recovery_guide.len() as u32).to_be_bytes());
    for item in &snapshot.recovery_guide {
        push_len_prefixed(&mut out, item.layer.as_bytes());
        push_len_prefixed(&mut out, item.reason_code.as_bytes());
        push_len_prefixed(&mut out, item.one_action_cmd.as_bytes());
    }
    // Backward-compatible optional v1.1 extension: append canonical bytes ONLY when present so
    // existing v1.1 snapshots without `defense_scorecard` retain 100% byte-identical signatures.
    if let Some(sc) = &snapshot.defense_scorecard {
        out.push(0x01);
        push_len_prefixed(&mut out, b"defense_scorecard");
        out.extend_from_slice(&sc.coverage_pct_x100.to_be_bytes());
        out.extend_from_slice(&sc.covered_threats.to_be_bytes());
        out.extend_from_slice(&sc.total_threats.to_be_bytes());
        out.extend_from_slice(&sc.tier1_count.to_be_bytes());
        out.extend_from_slice(&sc.tier2_count.to_be_bytes());
        out.extend_from_slice(&sc.tier3_count.to_be_bytes());
        out.extend_from_slice(&sc.out_of_scope_count.to_be_bytes());
        out.extend_from_slice(&sc.recent_locks.to_be_bytes());
        out.extend_from_slice(&sc.recent_unlocks.to_be_bytes());
        push_len_prefixed(&mut out, sc.scorecard_sha256.as_bytes());
    }
    // Backward-compatible optional v1.1 Break-Glass TTL extension: append tagged canonical bytes
    // ONLY when at least one TTL field is `Some`, keeping existing snapshots 100% byte-identical.
    if let Some(bg) = &snapshot.breakglass
        && (bg.min_remaining_ttl_secs.is_some() || bg.max_expires_at_unix.is_some())
    {
        out.push(0x02);
        push_len_prefixed(&mut out, b"breakglass_ttl");
        match bg.min_remaining_ttl_secs {
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&v.to_be_bytes());
            }
            None => out.push(0),
        }
        match bg.max_expires_at_unix {
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&v.to_be_bytes());
            }
            None => out.push(0),
        }
    }
    out
}

pub fn compute_bridge_payload_sha256(snapshot: &HomeBridgeSnapshotV1) -> String {
    encode_hex_lower(&Sha256::digest(canonical_bridge_bytes(snapshot)))
}

fn build_sanitized_layers(summary: &StackStatusSummary) -> Vec<HomeBridgeLayerItem> {
    summary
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
        .collect()
}

pub fn export_home_bridge_snapshot(
    summary: &StackStatusSummary,
    opts: HomeBridgeExportOptions,
    signing_key: Option<&SigningKey>,
) -> Result<HomeBridgeSnapshotV1, String> {
    let layers = build_sanitized_layers(summary);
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
        breakglass: None,
        ab_deploy: None,
        dr: None,
        sla: None,
        recovery_guide: Vec::new(),
        defense_scorecard: None,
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

pub fn export_home_bridge_snapshot_v1_1(
    summary: &StackStatusSummary,
    opts: HomeBridgeExportOptions,
    telemetry: HomeBridgeTelemetryV1_1,
    signing_key: Option<&SigningKey>,
) -> Result<HomeBridgeSnapshotV1, String> {
    let layers = build_sanitized_layers(summary);
    let recovery_guide = match telemetry.recovery_guide {
        Some(items) => items,
        None => default_recovery_guide_for_layers(
            &layers,
            telemetry.breakglass.as_ref(),
            telemetry.ab_deploy.as_ref(),
        ),
    };
    let mut snapshot = HomeBridgeSnapshotV1 {
        schema_version: BRIDGE_SCHEMA_V1_1.to_owned(),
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
        breakglass: telemetry.breakglass,
        ab_deploy: telemetry.ab_deploy,
        dr: telemetry.dr,
        sla: telemetry.sla,
        recovery_guide,
        defense_scorecard: telemetry.defense_scorecard,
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
    let is_v1 = snapshot.schema_version == BRIDGE_SCHEMA_V1;
    let is_v1_1 = snapshot.schema_version == BRIDGE_SCHEMA_V1_1;
    if !is_v1 && !is_v1_1 {
        return Err(format!(
            "unsupported bridge schema_version: {}",
            snapshot.schema_version
        ));
    }
    if is_v1
        && (snapshot.breakglass.is_some()
            || snapshot.ab_deploy.is_some()
            || snapshot.dr.is_some()
            || snapshot.sla.is_some()
            || !snapshot.recovery_guide.is_empty()
            || snapshot.defense_scorecard.is_some())
    {
        return Err(
            "veil-home-bridge.v1 snapshot must not carry v1.1 extension telemetry fields"
                .to_owned(),
        );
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
    if contains_local_path_leak(&snapshot.host_id)
        || contains_local_path_leak(&snapshot.release_version)
    {
        return Err("refusing bridge metadata containing local filesystem path".to_owned());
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

    // Validate v1.1 operational telemetry blocks (zero-secret, zero-path, domain invariants).
    if is_v1_1 {
        if let Some(bg) = &snapshot.breakglass {
            if bg.min_remaining_ttl_secs.is_some() != bg.max_expires_at_unix.is_some() {
                return Err(
                    "invalid breakglass summary: min_remaining_ttl_secs and max_expires_at_unix must be both present or both absent"
                        .to_owned(),
                );
            }
            if let (Some(ttl), Some(max_exp)) = (bg.min_remaining_ttl_secs, bg.max_expires_at_unix)
            {
                if bg.active_count == 0 {
                    return Err(
                        "invalid breakglass summary: remaining TTL/expiry requires active_count > 0"
                            .to_owned(),
                    );
                }
                if ttl == 0 || ttl > MAX_BREAKGLASS_TTL_SECS {
                    return Err(format!(
                        "invalid breakglass summary: min_remaining_ttl_secs ({ttl}) must be in 1..={MAX_BREAKGLASS_TTL_SECS}s"
                    ));
                }
                if max_exp <= snapshot.generated_at_unix {
                    return Err(format!(
                        "invalid breakglass summary: max_expires_at_unix ({max_exp}) must be > generated_at_unix ({})",
                        snapshot.generated_at_unix
                    ));
                }
                let max_allowed_exp = snapshot
                    .generated_at_unix
                    .saturating_add(MAX_BREAKGLASS_TTL_SECS);
                if max_exp > max_allowed_exp {
                    return Err(format!(
                        "invalid breakglass summary: max_expires_at_unix ({max_exp}) exceeds generated_at_unix + {MAX_BREAKGLASS_TTL_SECS}s ({max_allowed_exp})"
                    ));
                }
                let min_exp = snapshot.generated_at_unix.saturating_add(ttl);
                if min_exp > max_exp {
                    return Err(format!(
                        "invalid breakglass summary: generated_at_unix ({}) + min_remaining_ttl_secs ({ttl}) exceeds max_expires_at_unix ({max_exp})",
                        snapshot.generated_at_unix
                    ));
                }
                if bg.active_count == 1 && min_exp != max_exp {
                    return Err(format!(
                        "invalid breakglass summary: active_count == 1 requires generated_at_unix ({}) + min_remaining_ttl_secs ({ttl}) == max_expires_at_unix ({max_exp})",
                        snapshot.generated_at_unix
                    ));
                }
            }
        }
        if let Some(ab) = &snapshot.ab_deploy {
            if !matches!(ab.active_slot.as_str(), "slot_a" | "slot_b") {
                return Err(format!(
                    "invalid ab_deploy.active_slot `{}` (expected slot_a|slot_b)",
                    ab.active_slot
                ));
            }
            if ab.active_version.is_empty()
                || ab.active_version.len() > 64
                || ab.active_version.contains("..")
                || !ab
                    .active_version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-'))
            {
                return Err("invalid ab_deploy.active_version".to_owned());
            }
            if contains_secret_like_token(&ab.active_version)
                || contains_local_path_leak(&ab.active_version)
            {
                return Err(
                    "refusing ab_deploy.active_version containing secret or local path".to_owned(),
                );
            }
        }
        if let Some(dr) = &snapshot.dr
            && (dr.last_verified_unix == 0 || dr.last_verified_unix > now_unix)
        {
            return Err(format!(
                "invalid dr.last_verified_unix {} (must be in 1..={now_unix})",
                dr.last_verified_unix
            ));
        }
        if let Some(sla) = &snapshot.sla {
            if sla.p50_latency_ms_x1000 > MAX_SLA_LATENCY_MS_X1000
                || sla.p99_latency_ms_x1000 > MAX_SLA_LATENCY_MS_X1000
            {
                return Err(
                    "invalid sla summary: latency exceeds 600,000 ms domain bound".to_owned(),
                );
            }
            if sla.p99_latency_ms_x1000 < sla.p50_latency_ms_x1000 {
                return Err(
                    "invalid sla summary: p99_latency_ms_x1000 < p50_latency_ms_x1000".to_owned(),
                );
            }
            if sla.fp_rate_ppm > MAX_SLA_FP_RATE_PPM {
                return Err("invalid sla summary: fp_rate_ppm > 1_000_000".to_owned());
            }
            if !(-MAX_SLA_RSS_SLOPE_ABS_X100..=MAX_SLA_RSS_SLOPE_ABS_X100)
                .contains(&sla.rss_slope_kib_per_hour_x100)
            {
                return Err(
                    "invalid sla summary: rss_slope_kib_per_hour_x100 out of -1e9..=1e9 KiB/h domain"
                        .to_owned(),
                );
            }
            if sla.disk_usage_pct_x100 > MAX_SLA_DISK_USAGE_PCT_X100 {
                return Err(
                    "invalid sla summary: disk_usage_pct_x100 > 10_000 (100.00%)".to_owned(),
                );
            }
        }
        if snapshot.recovery_guide.len() > MAX_RECOVERY_GUIDE_ITEMS {
            return Err(format!(
                "recovery_guide exceeds {MAX_RECOVERY_GUIDE_ITEMS} items"
            ));
        }
        for item in &snapshot.recovery_guide {
            if !EXPECTED_LAYERS.contains(&item.layer.as_str()) {
                return Err(format!("invalid recovery_guide.layer `{}`", item.layer));
            }
            if item.reason_code.is_empty()
                || item.reason_code.len() > 64
                || item.reason_code.contains("..")
                || !item.reason_code.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                })
            {
                return Err(format!(
                    "invalid recovery_guide.reason_code `{}`",
                    item.reason_code
                ));
            }
            if contains_secret_like_token(&item.reason_code)
                || contains_local_path_leak(&item.reason_code)
            {
                return Err(
                    "refusing recovery_guide.reason_code containing secret or local path"
                        .to_owned(),
                );
            }
            validate_recovery_one_action_cmd(&item.one_action_cmd)?;
        }
        if let Some(sc) = &snapshot.defense_scorecard {
            sc.validate()?;
        }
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
        if self.schema_version == BRIDGE_SCHEMA_V1_1 {
            let guide: Vec<Value> = self
                .recovery_guide
                .iter()
                .map(BridgeRecoveryGuideItem::to_json_value)
                .collect();
            let mut obj = serde_json::Map::new();
            obj.insert("schema_version".to_owned(), json!(self.schema_version));
            obj.insert(
                "generated_at_unix".to_owned(),
                json!(self.generated_at_unix),
            );
            obj.insert("host_id".to_owned(), json!(self.host_id));
            obj.insert("host_os".to_owned(), json!(self.host_os));
            obj.insert("host_arch".to_owned(), json!(self.host_arch));
            obj.insert("release_version".to_owned(), json!(self.release_version));
            obj.insert("binary_sha256".to_owned(), json!(self.binary_sha256));
            obj.insert(
                "overall_health".to_owned(),
                json!(self.overall_health.as_str()),
            );
            obj.insert("min_key_ttl_secs".to_owned(), json!(self.min_key_ttl_secs));
            obj.insert("l2_recent_alerts".to_owned(), json!(self.l2_recent_alerts));
            obj.insert("bft_quorum_ok".to_owned(), json!(self.bft_quorum_ok));
            obj.insert(
                "active_exceptions".to_owned(),
                json!(self.active_exceptions),
            );
            obj.insert(
                "expired_exceptions".to_owned(),
                json!(self.expired_exceptions),
            );
            obj.insert("layers".to_owned(), json!(layers));
            obj.insert(
                "breakglass".to_owned(),
                json!(
                    self.breakglass
                        .as_ref()
                        .map(BridgeBreakGlassSummary::to_json_value)
                ),
            );
            obj.insert(
                "ab_deploy".to_owned(),
                json!(
                    self.ab_deploy
                        .as_ref()
                        .map(BridgeAbDeploySummary::to_json_value)
                ),
            );
            obj.insert(
                "dr".to_owned(),
                json!(self.dr.as_ref().map(BridgeDrSummary::to_json_value)),
            );
            obj.insert(
                "sla".to_owned(),
                json!(self.sla.as_ref().map(BridgeSlaSummary::to_json_value)),
            );
            obj.insert("recovery_guide".to_owned(), json!(guide));
            if let Some(sc) = &self.defense_scorecard {
                obj.insert("defense_scorecard".to_owned(), sc.to_json_value());
            }
            obj.insert("payload_sha256".to_owned(), json!(self.payload_sha256));
            obj.insert("signature_hex".to_owned(), json!(self.signature_hex));
            Value::Object(obj)
        } else {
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
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "bridge snapshot root must be a JSON object".to_owned())?;
        let get_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("missing or non-string field {k}"))
        };
        let schema_version = get_str("schema_version")?;
        let is_v1 = schema_version == BRIDGE_SCHEMA_V1;
        let is_v1_1 = schema_version == BRIDGE_SCHEMA_V1_1;
        if !is_v1 && !is_v1_1 {
            return Err(format!(
                "unsupported bridge schema_version: {schema_version}"
            ));
        }

        const ALLOWED_KEYS_V1: &[&str] = &[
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
        const ALLOWED_KEYS_V1_1_EXT: &[&str] = &[
            "breakglass",
            "ab_deploy",
            "dr",
            "sla",
            "recovery_guide",
            "defense_scorecard",
        ];
        for key in obj.keys() {
            let ok_base = ALLOWED_KEYS_V1.contains(&key.as_str());
            let ok_ext = is_v1_1 && ALLOWED_KEYS_V1_1_EXT.contains(&key.as_str());
            if !ok_base && !ok_ext {
                return Err(format!("unexpected bridge JSON field: {key}"));
            }
        }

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

        let (breakglass, ab_deploy, dr, sla, recovery_guide, defense_scorecard) = if is_v1_1 {
            let bg = match obj.get("breakglass") {
                Some(Value::Null) | None => None,
                Some(val) => Some(BridgeBreakGlassSummary::from_json_value(val)?),
            };
            let ab = match obj.get("ab_deploy") {
                Some(Value::Null) | None => None,
                Some(val) => Some(BridgeAbDeploySummary::from_json_value(val)?),
            };
            let dr_sum = match obj.get("dr") {
                Some(Value::Null) | None => None,
                Some(val) => Some(BridgeDrSummary::from_json_value(val)?),
            };
            let sla_sum = match obj.get("sla") {
                Some(Value::Null) | None => None,
                Some(val) => Some(BridgeSlaSummary::from_json_value(val)?),
            };
            let guide = match obj.get("recovery_guide") {
                Some(Value::Null) | None => Vec::new(),
                Some(val) => {
                    let arr = val
                        .as_array()
                        .ok_or_else(|| "recovery_guide must be an array or null".to_owned())?;
                    if arr.len() > MAX_RECOVERY_GUIDE_ITEMS {
                        return Err(format!(
                            "recovery_guide exceeds {MAX_RECOVERY_GUIDE_ITEMS} items"
                        ));
                    }
                    let mut items = Vec::with_capacity(arr.len());
                    for item in arr {
                        items.push(BridgeRecoveryGuideItem::from_json_value(item)?);
                    }
                    items
                }
            };
            let sc_sum = match obj.get("defense_scorecard") {
                Some(Value::Null) | None => None,
                Some(val) => Some(BridgeDefenseScorecardSummary::from_json_value(val)?),
            };
            (bg, ab, dr_sum, sla_sum, guide, sc_sum)
        } else {
            (None, None, None, None, Vec::new(), None)
        };

        Ok(Self {
            schema_version,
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
            breakglass,
            ab_deploy,
            dr,
            sla,
            recovery_guide,
            defense_scorecard,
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
        // Local state_dir and v1.1 extension keys must never appear in exported v1 JSON.
        assert!(!raw_json.contains("/Users/alice"));
        assert!(!raw_json.contains("state_dir"));
        assert!(!raw_json.contains("breakglass"));
        assert!(!raw_json.contains("ab_deploy"));
        assert!(!raw_json.contains("recovery_guide"));

        let parsed = HomeBridgeSnapshotV1::from_json_value(&val).unwrap();
        assert_eq!(parsed, snap);
        assert!(validate_home_bridge_snapshot(&parsed, Some(&vk), now + 30, Some(300)).is_ok());

        // v1 payload smuggling a v1.1 field must be rejected fail-closed!
        let mut smuggled_v1 = val.clone();
        smuggled_v1
            .as_object_mut()
            .unwrap()
            .insert("recovery_guide".to_owned(), json!([]));
        assert!(HomeBridgeSnapshotV1::from_json_value(&smuggled_v1).is_err());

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
        let mb = "あ".repeat(300);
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

    #[test]
    fn bridge_v1_1_telemetry_roundtrip_tamper_secret_path_and_cmd_injection_rejection() {
        let now = 1_800_000_000u64;
        let sk = SigningKey::from_bytes(&[33u8; 32]);
        let vk = sk.verifying_key();

        let mut summary = sample_summary(now);
        summary.layers[3].health = LayerHealth::Warn;
        summary.overall_health = LayerHealth::Warn;

        let telemetry = HomeBridgeTelemetryV1_1 {
            breakglass: Some(BridgeBreakGlassSummary {
                active_count: 1,
                expired_count: 2,
                revoked_count: 1,
                chain_valid: true,
                min_remaining_ttl_secs: None,
                max_expires_at_unix: None,
            }),
            ab_deploy: Some(BridgeAbDeploySummary {
                active_slot: "slot_b".to_owned(),
                active_version: "0.24.0".to_owned(),
                rollback_count: 1,
                last_rollback_ms: Some(142),
                boot_loop_guarded: true,
            }),
            dr: Some(BridgeDrSummary {
                last_verified_unix: now - 60,
                rpo_secs: 15,
                rto_ms: 8,
                revoked_lost_key_rejected: true,
            }),
            sla: Some(BridgeSlaSummary {
                p50_latency_ms_x1000: 420,
                p99_latency_ms_x1000: 1850,
                fp_rate_ppm: 0,
                rss_slope_kib_per_hour_x100: -25,
                disk_usage_pct_x100: 3140,
            }),
            recovery_guide: None, // auto-synthesizes guide for non-healthy L4
            defense_scorecard: None,
        };

        let snap = export_home_bridge_snapshot_v1_1(&summary, sample_opts(), telemetry, Some(&sk))
            .expect("valid bridge v1.1 export");
        assert_eq!(snap.schema_version, BRIDGE_SCHEMA_V1_1);
        assert_eq!(snap.recovery_guide.len(), 1);
        assert_eq!(snap.recovery_guide[0].layer, "L4");

        let val = snap.to_json_value();
        let raw_json = serde_json::to_string(&val).unwrap();
        assert!(!contains_local_path_leak(&raw_json));
        assert!(!contains_secret_like_token(&raw_json));

        let parsed = HomeBridgeSnapshotV1::from_json_value(&val).unwrap();
        assert_eq!(parsed, snap);
        assert!(validate_home_bridge_snapshot(&parsed, Some(&vk), now + 10, Some(300)).is_ok());

        // 1. Tampering any v1.1 telemetry field invalidates canonical payload_sha256 & Ed25519 signature.
        let mut tampered_bg = parsed.clone();
        tampered_bg.breakglass.as_mut().unwrap().active_count = 0;
        assert!(
            validate_home_bridge_snapshot(&tampered_bg, Some(&vk), now + 10, Some(300)).is_err()
        );
        tampered_bg.payload_sha256 = compute_bridge_payload_sha256(&tampered_bg);
        assert!(
            validate_home_bridge_snapshot(&tampered_bg, Some(&vk), now + 10, Some(300)).is_err()
        );

        // 2. Desyncing SLA display float from canonical fixed-point int in JSON is rejected fail-closed.
        let mut desynced_sla = val.clone();
        desynced_sla["sla"]["p99_latency_ms"] = json!(9.99);
        assert!(HomeBridgeSnapshotV1::from_json_value(&desynced_sla).is_err());

        // 3. Shell chaining (`|`, `;`, `&&`), host paths, and secrets in `one_action_cmd` are rejected.
        for bad_cmd in [
            "veil-status check && rm -rf STATE_DIR",
            "veil-status check; id",
            "veil-status check | cat",
            "veil-status check --state-dir /Users/alice/veil",
            "veil-status check --token=sk-live-secret1234567890",
            "bash -c whoami",
        ] {
            let mut bad = parsed.clone();
            bad.signature_hex = None;
            bad.recovery_guide[0].one_action_cmd = bad_cmd.to_owned();
            bad.payload_sha256 = compute_bridge_payload_sha256(&bad);
            assert!(
                validate_home_bridge_snapshot(&bad, None, now + 10, Some(300)).is_err(),
                "must reject unsafe recovery_guide command `{bad_cmd}`"
            );
        }

        // 4. Secret or path leak in `ab_deploy.active_version` rejected fail-closed.
        let mut bad_ab = parsed.clone();
        bad_ab.signature_hex = None;
        bad_ab.ab_deploy.as_mut().unwrap().active_version = "ghp_1234567890abcdef".to_owned();
        bad_ab.payload_sha256 = compute_bridge_payload_sha256(&bad_ab);
        assert!(validate_home_bridge_snapshot(&bad_ab, None, now + 10, Some(300)).is_err());

        // 5. Verify v1 canonical hash fixture determinism (unchanged domain `VEIL_HOME_BRIDGE_V1\0`).
        let v1_snap =
            export_home_bridge_snapshot(&sample_summary(now), sample_opts(), Some(&sk)).unwrap();
        assert!(canonical_bridge_bytes(&v1_snap).starts_with(BRIDGE_DOMAIN_V1));
        assert!(canonical_bridge_bytes(&snap).starts_with(BRIDGE_DOMAIN_V1_1));
    }

    #[test]
    fn r1_14_sla_domain_bounds_and_recovery_cmd_allowlist_and_metachar_rejection() {
        // 1. Valid domain-bounded SLA inputs (including fp_rate_pct) parse accurately.
        let ok_sla = BridgeSlaSummary::from_input_json_value(&json!({
            "p50_latency_ms": 0.5,
            "p99_latency_ms": 2.25,
            "fp_rate_pct": 0.05,
            "rss_slope_kib_per_hour": -12.5,
            "disk_usage_pct": 42.15
        }))
        .expect("valid SLA input");
        assert_eq!(ok_sla.p50_latency_ms_x1000, 500);
        assert_eq!(ok_sla.p99_latency_ms_x1000, 2250);
        assert_eq!(ok_sla.fp_rate_ppm, 500);
        assert_eq!(ok_sla.rss_slope_kib_per_hour_x100, -1250);
        assert_eq!(ok_sla.disk_usage_pct_x100, 4215);

        // 2. Out-of-domain floats/integers rejected before saturating cast.
        for bad_sla in [
            json!({"p50_latency_ms": -0.1, "p99_latency_ms": 1.0, "fp_rate_ppm": 0, "rss_slope_kib_per_hour": 0.0, "disk_usage_pct": 10.0}),
            json!({"p50_latency_ms": 1.0, "p99_latency_ms": 600_000.1, "fp_rate_ppm": 0, "rss_slope_kib_per_hour": 0.0, "disk_usage_pct": 10.0}),
            json!({"p50_latency_ms": 10.0, "p99_latency_ms": 5.0, "fp_rate_ppm": 0, "rss_slope_kib_per_hour": 0.0, "disk_usage_pct": 10.0}),
            json!({"p50_latency_ms": 1.0, "p99_latency_ms": 2.0, "fp_rate_pct": 100.01, "rss_slope_kib_per_hour": 0.0, "disk_usage_pct": 10.0}),
            json!({"p50_latency_ms": 1.0, "p99_latency_ms": 2.0, "fp_rate_pct": -0.01, "rss_slope_kib_per_hour": 0.0, "disk_usage_pct": 10.0}),
            json!({"p50_latency_ms": 1.0, "p99_latency_ms": 2.0, "fp_rate_ppm": 1_000_001, "rss_slope_kib_per_hour": 0.0, "disk_usage_pct": 10.0}),
            json!({"p50_latency_ms": 1.0, "p99_latency_ms": 2.0, "fp_rate_ppm": 0, "rss_slope_kib_per_hour": 1.5e9, "disk_usage_pct": 10.0}),
            json!({"p50_latency_ms": 1.0, "p99_latency_ms": 2.0, "fp_rate_ppm": 0, "rss_slope_kib_per_hour": -1.5e9, "disk_usage_pct": 10.0}),
            json!({"p50_latency_ms": 1.0, "p99_latency_ms": 2.0, "fp_rate_ppm": 0, "rss_slope_kib_per_hour": 1.0e300, "disk_usage_pct": 10.0}),
            json!({"p50_latency_ms": 1.0, "p99_latency_ms": 2.0, "fp_rate_ppm": 0, "rss_slope_kib_per_hour": 0.0, "disk_usage_pct": 100.01}),
            json!({"p50_latency_ms": 1.0, "p99_latency_ms": 2.0, "fp_rate_ppm": 0, "rss_slope_kib_per_hour": 0.0, "disk_usage_pct": -1.0}),
        ] {
            assert!(
                BridgeSlaSummary::from_input_json_value(&bad_sla).is_err(),
                "out-of-domain SLA input {bad_sla} must be rejected"
            );
        }

        // 3. Explicit allowlist of 9 Veil CLIs + brace/glob/comment metacharacter rejection.
        for allowed_cli in ALLOWED_RECOVERY_VEIL_CLIS {
            let cmd = format!("{allowed_cli} --version");
            assert!(
                validate_recovery_one_action_cmd(&cmd).is_ok(),
                "allowlisted CLI `{cmd}` must pass"
            );
        }
        for rejected_cmd in [
            "veil-unknown-tool check --json",
            "veil-evil --pwn",
            "veil-status check {a,b}",
            "veil-status check {--json}",
            "veil-status check [a-z]",
            "veil-status check # trailing comment",
            "veil-status check !bang",
            "veil-status check ~user",
            "veil-status check *.json",
            "veil-status check file?.json",
        ] {
            assert!(
                validate_recovery_one_action_cmd(rejected_cmd).is_err(),
                "disallowed CLI or metacharacter in `{rejected_cmd}` must be rejected"
            );
        }
    }

    #[test]
    fn lv75_defense_scorecard_extension_preserves_v1_1_backward_compat_and_detects_tamper() {
        let now = 1_800_000_000u64;
        let sk = SigningKey::from_bytes(&[75u8; 32]);
        let vk = sk.verifying_key();
        let summary = sample_summary(now);

        // 1. Existing v1.1 without defense_scorecard omits the field in JSON and has no extension bytes.
        let snap_no_sc = export_home_bridge_snapshot_v1_1(
            &summary,
            sample_opts(),
            HomeBridgeTelemetryV1_1::default(),
            Some(&sk),
        )
        .unwrap();
        let json_no_sc = snap_no_sc.to_json_value();
        assert!(json_no_sc.get("defense_scorecard").is_none());
        assert!(validate_home_bridge_snapshot(&snap_no_sc, Some(&vk), now + 5, Some(300)).is_ok());

        // 2. With defense_scorecard populated, JSON includes summary and signature covers all fields.
        let sc = BridgeDefenseScorecardSummary {
            coverage_pct_x100: 9818,
            covered_threats: 54,
            total_threats: 55,
            tier1_count: 18,
            tier2_count: 18,
            tier3_count: 18,
            out_of_scope_count: 1,
            recent_locks: 4,
            recent_unlocks: 1,
            scorecard_sha256: "e".repeat(64),
        };
        let snap_with_sc = export_home_bridge_snapshot_v1_1(
            &summary,
            sample_opts(),
            HomeBridgeTelemetryV1_1 {
                defense_scorecard: Some(sc),
                ..Default::default()
            },
            Some(&sk),
        )
        .unwrap();
        assert_ne!(snap_with_sc.payload_sha256, snap_no_sc.payload_sha256);
        let json_with_sc = snap_with_sc.to_json_value();
        assert_eq!(json_with_sc["defense_scorecard"]["coverage_pct_x100"], 9818);
        let parsed = HomeBridgeSnapshotV1::from_json_value(&json_with_sc).unwrap();
        assert_eq!(parsed, snap_with_sc);
        assert!(validate_home_bridge_snapshot(&parsed, Some(&vk), now + 5, Some(300)).is_ok());

        // 3. Tampering any defense_scorecard field breaks payload_sha256 & signature.
        let mut tampered = parsed;
        tampered.defense_scorecard.as_mut().unwrap().recent_locks = 0;
        assert!(validate_home_bridge_snapshot(&tampered, Some(&vk), now + 5, Some(300)).is_err());

        // 4. Invalid scorecard bounds rejected fail-closed.
        let mut bad_json = json_with_sc;
        bad_json["defense_scorecard"]["tier1_count"] = json!(50);
        assert!(HomeBridgeSnapshotV1::from_json_value(&bad_json).is_err());
    }

    #[test]
    fn lv85_breakglass_ttl_and_v2_scorecard_preserve_backward_compat_and_bind_signature() {
        let now = 1_800_000_000u64;
        let sk = SigningKey::from_bytes(&[85u8; 32]);
        let vk = sk.verifying_key();
        let summary = sample_summary(now);

        // 1. Legacy BreakGlassSummary without TTL fields omits both keys in JSON.
        let legacy_snap = export_home_bridge_snapshot_v1_1(
            &summary,
            sample_opts(),
            HomeBridgeTelemetryV1_1 {
                breakglass: Some(BridgeBreakGlassSummary {
                    active_count: 1,
                    expired_count: 0,
                    revoked_count: 0,
                    chain_valid: true,
                    min_remaining_ttl_secs: None,
                    max_expires_at_unix: None,
                }),
                ..Default::default()
            },
            Some(&sk),
        )
        .unwrap();
        let legacy_json = legacy_snap.to_json_value();
        assert!(
            legacy_json["breakglass"]
                .get("min_remaining_ttl_secs")
                .is_none()
        );
        assert!(
            legacy_json["breakglass"]
                .get("max_expires_at_unix")
                .is_none()
        );

        // 2. Populated Break-Glass remaining TTL + v2 62-threat scorecard (61/62 = 98.39%).
        let ttl_snap = export_home_bridge_snapshot_v1_1(
            &summary,
            sample_opts(),
            HomeBridgeTelemetryV1_1 {
                breakglass: Some(BridgeBreakGlassSummary {
                    active_count: 2,
                    expired_count: 0,
                    revoked_count: 1,
                    chain_valid: true,
                    min_remaining_ttl_secs: Some(420),
                    max_expires_at_unix: Some(now + 600),
                }),
                defense_scorecard: Some(BridgeDefenseScorecardSummary {
                    coverage_pct_x100: 9839,
                    covered_threats: 61,
                    total_threats: 62,
                    tier1_count: 21,
                    tier2_count: 20,
                    tier3_count: 20,
                    out_of_scope_count: 1,
                    recent_locks: 2,
                    recent_unlocks: 0,
                    scorecard_sha256: "d".repeat(64),
                }),
                ..Default::default()
            },
            Some(&sk),
        )
        .unwrap();
        let ttl_json = ttl_snap.to_json_value();
        assert_eq!(ttl_json["breakglass"]["min_remaining_ttl_secs"], 420);
        assert_eq!(ttl_json["breakglass"]["max_expires_at_unix"], now + 600);
        assert_eq!(ttl_json["defense_scorecard"]["total_threats"], 62);
        assert_eq!(ttl_json["defense_scorecard"]["coverage_pct_x100"], 9839);

        let parsed = HomeBridgeSnapshotV1::from_json_value(&ttl_json).unwrap();
        assert_eq!(parsed, ttl_snap);
        validate_home_bridge_snapshot(&parsed, Some(&vk), now + 10, Some(300)).unwrap();

        // 3. Tampering min_remaining_ttl_secs breaks payload_sha256 & Ed25519 signature.
        let mut tampered = parsed;
        tampered.breakglass.as_mut().unwrap().min_remaining_ttl_secs = Some(900);
        assert!(validate_home_bridge_snapshot(&tampered, Some(&vk), now + 10, Some(300)).is_err());

        // 4. Forging min_remaining_ttl_secs when active_count == 0 fails closed.
        let bad_bg = export_home_bridge_snapshot_v1_1(
            &summary,
            sample_opts(),
            HomeBridgeTelemetryV1_1 {
                breakglass: Some(BridgeBreakGlassSummary {
                    active_count: 0,
                    expired_count: 1,
                    revoked_count: 0,
                    chain_valid: true,
                    min_remaining_ttl_secs: Some(60),
                    max_expires_at_unix: Some(now + 60),
                }),
                ..Default::default()
            },
            None,
        );
        assert!(bad_bg.is_err());
    }

    #[test]
    fn r1_16_breakglass_cross_field_ttl_invariants_enforced_fail_closed() {
        let now = 1_800_000_000u64;
        let summary = sample_summary(now);

        let export_bg = |bg: BridgeBreakGlassSummary| {
            export_home_bridge_snapshot_v1_1(
                &summary,
                sample_opts(),
                HomeBridgeTelemetryV1_1 {
                    breakglass: Some(bg),
                    ..Default::default()
                },
                None,
            )
        };

        // Valid boundary: ttl == 900, max_exp == now + 900, active_count == 1 -> Ok.
        assert!(
            export_bg(BridgeBreakGlassSummary {
                active_count: 1,
                expired_count: 0,
                revoked_count: 0,
                chain_valid: true,
                min_remaining_ttl_secs: Some(MAX_BREAKGLASS_TTL_SECS),
                max_expires_at_unix: Some(now + MAX_BREAKGLASS_TTL_SECS),
            })
            .is_ok()
        );

        // Violation 1: asymmetric presence (only one of min_remaining_ttl_secs / max_expires_at_unix).
        assert!(
            export_bg(BridgeBreakGlassSummary {
                active_count: 1,
                expired_count: 0,
                revoked_count: 0,
                chain_valid: true,
                min_remaining_ttl_secs: Some(60),
                max_expires_at_unix: None,
            })
            .is_err()
        );
        assert!(
            export_bg(BridgeBreakGlassSummary {
                active_count: 1,
                expired_count: 0,
                revoked_count: 0,
                chain_valid: true,
                min_remaining_ttl_secs: None,
                max_expires_at_unix: Some(now + 60),
            })
            .is_err()
        );

        // Violation 2: active_count == 0 with TTL/expiry set.
        assert!(
            export_bg(BridgeBreakGlassSummary {
                active_count: 0,
                expired_count: 1,
                revoked_count: 0,
                chain_valid: true,
                min_remaining_ttl_secs: Some(60),
                max_expires_at_unix: Some(now + 60),
            })
            .is_err()
        );

        // Violation 3: min_remaining_ttl_secs > 900 (MAX_BREAKGLASS_TTL_SECS).
        assert!(
            export_bg(BridgeBreakGlassSummary {
                active_count: 1,
                expired_count: 0,
                revoked_count: 0,
                chain_valid: true,
                min_remaining_ttl_secs: Some(MAX_BREAKGLASS_TTL_SECS + 1),
                max_expires_at_unix: Some(now + MAX_BREAKGLASS_TTL_SECS + 1),
            })
            .is_err()
        );

        // Violation 4: max_expires_at_unix <= generated_at_unix (already expired or zero).
        for bad_exp in [0, now - 1, now] {
            assert!(
                export_bg(BridgeBreakGlassSummary {
                    active_count: 1,
                    expired_count: 0,
                    revoked_count: 0,
                    chain_valid: true,
                    min_remaining_ttl_secs: Some(1),
                    max_expires_at_unix: Some(bad_exp),
                })
                .is_err(),
                "max_expires_at_unix={bad_exp} must fail closed"
            );
        }

        // Violation 5: generated_at_unix + min_remaining_ttl_secs > max_expires_at_unix.
        assert!(
            export_bg(BridgeBreakGlassSummary {
                active_count: 2,
                expired_count: 0,
                revoked_count: 0,
                chain_valid: true,
                min_remaining_ttl_secs: Some(600),
                max_expires_at_unix: Some(now + 300),
            })
            .is_err()
        );

        // Violation 6 (R2A-10): min_remaining_ttl_secs == 0 must fail closed.
        assert!(
            export_bg(BridgeBreakGlassSummary {
                active_count: 1,
                expired_count: 0,
                revoked_count: 0,
                chain_valid: true,
                min_remaining_ttl_secs: Some(0),
                max_expires_at_unix: Some(now + 60),
            })
            .is_err()
        );
        assert!(
            export_bg(BridgeBreakGlassSummary {
                active_count: 2,
                expired_count: 0,
                revoked_count: 0,
                chain_valid: true,
                min_remaining_ttl_secs: Some(0),
                max_expires_at_unix: Some(now + 60),
            })
            .is_err()
        );

        // Violation 7 (R2A-10): max_expires_at_unix > generated_at_unix + MAX_BREAKGLASS_TTL_SECS (900s).
        assert!(
            export_bg(BridgeBreakGlassSummary {
                active_count: 2,
                expired_count: 0,
                revoked_count: 0,
                chain_valid: true,
                min_remaining_ttl_secs: Some(300),
                max_expires_at_unix: Some(now + MAX_BREAKGLASS_TTL_SECS + 1),
            })
            .is_err()
        );

        // Violation 8 (R2A-10): active_count == 1 requires generated_at_unix + ttl == max_expires_at_unix.
        assert!(
            export_bg(BridgeBreakGlassSummary {
                active_count: 1,
                expired_count: 0,
                revoked_count: 0,
                chain_valid: true,
                min_remaining_ttl_secs: Some(300),
                max_expires_at_unix: Some(now + 600),
            })
            .is_err()
        );

        // Valid multi-grant boundary: active_count == 2 with ttl < (max_exp - now) <= 900 -> Ok.
        assert!(
            export_bg(BridgeBreakGlassSummary {
                active_count: 2,
                expired_count: 0,
                revoked_count: 0,
                chain_valid: true,
                min_remaining_ttl_secs: Some(300),
                max_expires_at_unix: Some(now + 600),
            })
            .is_ok()
        );
    }
}
