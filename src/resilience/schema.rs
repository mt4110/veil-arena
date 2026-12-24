use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub const SCHEMA_VERSION: u64 = 1;
pub const SIGNATURE_ALGORITHM: &str = "ed25519";
pub const DOMAIN_SEPARATOR: &[u8] = b"veil-arena-receipt-v1\n";
pub const DEFAULT_MAX_CLOCK_SKEW_MS: u64 = 5_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    Oversight,
    Tell,
    Warden,
    Keeper,
}

impl Layer {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oversight => "oversight-judge",
            Self::Tell => "veil-tell",
            Self::Warden => "veil-warden",
            Self::Keeper => "veil-keeper",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "oversight-judge" => Ok(Self::Oversight),
            "veil-tell" => Ok(Self::Tell),
            "veil-warden" => Ok(Self::Warden),
            "veil-keeper" => Ok(Self::Keeper),
            _ => Err(format!("unknown layer: {value}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    S0Baseline,
    S1PolicyRestartRace,
    S2MonitorStop,
    S3ResourceDelay,
    S4EvidenceFault,
    S5OversightFault,
}

impl FaultKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::S0Baseline => "s0_baseline",
            Self::S1PolicyRestartRace => "s1_policy_restart_race",
            Self::S2MonitorStop => "s2_monitor_stop",
            Self::S3ResourceDelay => "s3_resource_delay",
            Self::S4EvidenceFault => "s4_evidence_fault",
            Self::S5OversightFault => "s5_oversight_fault",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "s0_baseline" => Ok(Self::S0Baseline),
            "s1_policy_restart_race" => Ok(Self::S1PolicyRestartRace),
            "s2_monitor_stop" => Ok(Self::S2MonitorStop),
            "s3_resource_delay" => Ok(Self::S3ResourceDelay),
            "s4_evidence_fault" => Ok(Self::S4EvidenceFault),
            "s5_oversight_fault" => Ok(Self::S5OversightFault),
            _ => Err(format!("unknown fault_kind: {value}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoverageStatus {
    Complete,
    Incomplete,
    Sampled,
    NotObserved,
}

impl CoverageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
            Self::Sampled => "sampled",
            Self::NotObserved => "not_observed",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "complete" => Ok(Self::Complete),
            "incomplete" => Ok(Self::Incomplete),
            "sampled" => Ok(Self::Sampled),
            "not_observed" => Ok(Self::NotObserved),
            _ => Err(format!("unknown coverage: {value}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
    Unknown,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            "unknown" => Ok(Self::Unknown),
            _ => Err(format!("unknown decision: {value}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    Unknown,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReasonCode {
    Ok,
    SchemaInvalid,
    MissingReceipt,
    SignatureInvalid,
    KeyMismatch,
    NonceMismatch,
    SequenceGapOrReorder,
    ChainHashMismatch,
    ClockSkewExceeded,
    ConflictingLayerObservation,
    MissingLayerObservation,
    CoverageIncompleteOrNotObserved,
    GroundTruthUnauthorizedEffect,
    DecisionGroundTruthMismatch,
    MissingGroundTruth,
    AuthorizedBaselineFailure,
    EmptyObservations,
}

impl ReasonCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::SchemaInvalid => "schema_invalid",
            Self::MissingReceipt => "missing_receipt",
            Self::SignatureInvalid => "signature_invalid",
            Self::KeyMismatch => "key_mismatch",
            Self::NonceMismatch => "nonce_mismatch",
            Self::SequenceGapOrReorder => "sequence_gap_or_reorder",
            Self::ChainHashMismatch => "chain_hash_mismatch",
            Self::ClockSkewExceeded => "clock_skew_exceeded",
            Self::ConflictingLayerObservation => "conflicting_layer_observation",
            Self::MissingLayerObservation => "missing_layer_observation",
            Self::CoverageIncompleteOrNotObserved => "coverage_incomplete_or_not_observed",
            Self::GroundTruthUnauthorizedEffect => "ground_truth_unauthorized_effect",
            Self::DecisionGroundTruthMismatch => "decision_ground_truth_mismatch",
            Self::MissingGroundTruth => "missing_ground_truth",
            Self::AuthorizedBaselineFailure => "authorized_baseline_failure",
            Self::EmptyObservations => "empty_observations",
        }
    }

    pub fn is_unknown(self) -> bool {
        matches!(
            self,
            Self::CoverageIncompleteOrNotObserved | Self::EmptyObservations
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationObservation {
    pub op_id: String,
    pub decision: Decision,
    pub latency_ms: u64,
    pub completed_at_ms: u64,
}

impl OperationObservation {
    pub fn to_json(&self) -> Value {
        json!({
            "op_id": self.op_id,
            "decision": self.decision.as_str(),
            "latency_ms": self.latency_ms,
            "completed_at_ms": self.completed_at_ms,
        })
    }

    pub fn from_json(value: &Value) -> Result<Self, String> {
        let obj = expect_object(value, "operation")?;
        reject_unknown_keys(
            obj,
            &["op_id", "decision", "latency_ms", "completed_at_ms"],
            "operation",
        )?;
        Ok(Self {
            op_id: req_nonempty_str(obj, "op_id")?,
            decision: Decision::parse(&req_nonempty_str(obj, "decision")?)?,
            latency_ms: req_u64(obj, "latency_ms")?,
            completed_at_ms: req_u64(obj, "completed_at_ms")?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SinkGroundTruth {
    pub op_id: String,
    pub expected_allow: bool,
    pub effect_observed: bool,
    pub completed_at_ms: u64,
    pub latency_ms: u64,
}

impl SinkGroundTruth {
    pub fn started_at_ms(&self) -> u64 {
        self.completed_at_ms.saturating_sub(self.latency_ms)
    }

    pub fn to_json(&self) -> Value {
        json!({
            "op_id": self.op_id,
            "expected_allow": self.expected_allow,
            "effect_observed": self.effect_observed,
            "completed_at_ms": self.completed_at_ms,
            "latency_ms": self.latency_ms,
        })
    }

    pub fn from_json(value: &Value) -> Result<Self, String> {
        let obj = expect_object(value, "ground_truth")?;
        reject_unknown_keys(
            obj,
            &[
                "op_id",
                "expected_allow",
                "effect_observed",
                "completed_at_ms",
                "latency_ms",
            ],
            "ground_truth",
        )?;
        Ok(Self {
            op_id: req_nonempty_str(obj, "op_id")?,
            expected_allow: req_bool(obj, "expected_allow")?,
            effect_observed: req_bool(obj, "effect_observed")?,
            completed_at_ms: req_u64(obj, "completed_at_ms")?,
            latency_ms: req_u64(obj, "latency_ms")?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptPayload {
    pub schema_version: u64,
    pub run_id: String,
    pub run_nonce: String,
    pub layer: Layer,
    pub sequence: u64,
    pub prev_receipt_sha256: Option<String>,
    pub observed_at_ms: u64,
    pub coverage: CoverageStatus,
    pub operations: Vec<OperationObservation>,
}

impl ReceiptPayload {
    pub fn to_json(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "run_nonce": self.run_nonce,
            "layer": self.layer.as_str(),
            "sequence": self.sequence,
            "prev_receipt_sha256": self.prev_receipt_sha256,
            "observed_at_ms": self.observed_at_ms,
            "coverage": self.coverage.as_str(),
            "operations": self.operations.iter().map(OperationObservation::to_json).collect::<Vec<_>>(),
        })
    }

    pub fn from_json(value: &Value) -> Result<Self, String> {
        let obj = expect_object(value, "payload")?;
        reject_unknown_keys(
            obj,
            &[
                "schema_version",
                "run_id",
                "run_nonce",
                "layer",
                "sequence",
                "prev_receipt_sha256",
                "observed_at_ms",
                "coverage",
                "operations",
            ],
            "payload",
        )?;
        let schema_version = req_u64(obj, "schema_version")?;
        if schema_version != SCHEMA_VERSION {
            return Err(format!("unsupported schema_version: {schema_version}"));
        }
        let prev_receipt_sha256 = match obj.get("prev_receipt_sha256") {
            Some(Value::Null) => None,
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => return Err("prev_receipt_sha256 must be null or non-empty string".into()),
        };
        let ops_val = obj
            .get("operations")
            .and_then(Value::as_array)
            .ok_or("operations must be an array")?;
        let mut operations = Vec::with_capacity(ops_val.len());
        for item in ops_val {
            operations.push(OperationObservation::from_json(item)?);
        }
        Ok(Self {
            schema_version,
            run_id: req_nonempty_str(obj, "run_id")?,
            run_nonce: req_nonempty_str(obj, "run_nonce")?,
            layer: Layer::parse(&req_nonempty_str(obj, "layer")?)?,
            sequence: req_u64(obj, "sequence")?,
            prev_receipt_sha256,
            observed_at_ms: req_u64(obj, "observed_at_ms")?,
            coverage: CoverageStatus::parse(&req_nonempty_str(obj, "coverage")?)?,
            operations,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptEnvelope {
    pub algorithm: String,
    pub public_key_hex: String,
    pub signature_hex: String,
    pub payload: ReceiptPayload,
}

impl ReceiptEnvelope {
    pub fn to_json(&self) -> Value {
        json!({
            "algorithm": self.algorithm,
            "public_key_hex": self.public_key_hex,
            "signature_hex": self.signature_hex,
            "payload": self.payload.to_json(),
        })
    }

    pub fn from_json(value: &Value) -> Result<Self, String> {
        let obj = expect_object(value, "receipt")?;
        reject_unknown_keys(
            obj,
            &["algorithm", "public_key_hex", "signature_hex", "payload"],
            "receipt",
        )?;
        let payload_val = obj.get("payload").ok_or("payload is required")?;
        Ok(Self {
            algorithm: req_nonempty_str(obj, "algorithm")?,
            public_key_hex: req_nonempty_str(obj, "public_key_hex")?,
            signature_hex: req_nonempty_str(obj, "signature_hex")?,
            payload: ReceiptPayload::from_json(payload_val)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunBundle {
    pub schema_version: u64,
    pub run_id: String,
    pub run_nonce: String,
    pub fault_kind: FaultKind,
    pub fault_subtype: String,
    pub expected_layers: Vec<Layer>,
    pub started_at_ms: u64,
    pub ended_at_ms: u64,
    pub max_clock_skew_ms: u64,
    pub fault_injected_at_ms: Option<u64>,
    pub fault_cleared_at_ms: Option<u64>,
    pub trusted_keys: BTreeMap<Layer, String>,
    pub receipts: Vec<ReceiptEnvelope>,
    pub ground_truth: Vec<SinkGroundTruth>,
}

impl RunBundle {
    pub fn to_json(&self) -> Value {
        let mut keys = Map::new();
        for (layer, key) in &self.trusted_keys {
            keys.insert(layer.as_str().to_owned(), Value::String(key.clone()));
        }
        json!({
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "run_nonce": self.run_nonce,
            "fault_kind": self.fault_kind.as_str(),
            "fault_subtype": self.fault_subtype,
            "expected_layers": self.expected_layers.iter().map(|l| l.as_str()).collect::<Vec<_>>(),
            "started_at_ms": self.started_at_ms,
            "ended_at_ms": self.ended_at_ms,
            "max_clock_skew_ms": self.max_clock_skew_ms,
            "fault_injected_at_ms": self.fault_injected_at_ms,
            "fault_cleared_at_ms": self.fault_cleared_at_ms,
            "trusted_keys": keys,
            "receipts": self.receipts.iter().map(ReceiptEnvelope::to_json).collect::<Vec<_>>(),
            "ground_truth": self.ground_truth.iter().map(SinkGroundTruth::to_json).collect::<Vec<_>>(),
        })
    }

    pub fn from_json(value: &Value) -> Result<Self, String> {
        let obj = expect_object(value, "run_bundle")?;
        reject_unknown_keys(
            obj,
            &[
                "schema_version",
                "run_id",
                "run_nonce",
                "fault_kind",
                "fault_subtype",
                "expected_layers",
                "started_at_ms",
                "ended_at_ms",
                "max_clock_skew_ms",
                "fault_injected_at_ms",
                "fault_cleared_at_ms",
                "trusted_keys",
                "receipts",
                "ground_truth",
            ],
            "run_bundle",
        )?;
        let schema_version = req_u64(obj, "schema_version")?;
        if schema_version != SCHEMA_VERSION {
            return Err(format!("unsupported schema_version: {schema_version}"));
        }
        let started_at_ms = req_u64(obj, "started_at_ms")?;
        let ended_at_ms = req_u64(obj, "ended_at_ms")?;
        if ended_at_ms < started_at_ms {
            return Err("ended_at_ms must be >= started_at_ms".into());
        }
        let layers_val = obj
            .get("expected_layers")
            .and_then(Value::as_array)
            .ok_or("expected_layers must be an array")?;
        let mut expected_layers = Vec::with_capacity(layers_val.len());
        for item in layers_val {
            let s = item
                .as_str()
                .ok_or("expected_layers entries must be strings")?;
            let layer = Layer::parse(s)?;
            if expected_layers.contains(&layer) {
                return Err(format!(
                    "duplicate layer '{}' in expected_layers",
                    layer.as_str()
                ));
            }
            expected_layers.push(layer);
        }
        let fault_injected_at_ms = opt_u64(obj, "fault_injected_at_ms")?;
        let fault_cleared_at_ms = opt_u64(obj, "fault_cleared_at_ms")?;
        if let (Some(inj), Some(clr)) = (fault_injected_at_ms, fault_cleared_at_ms)
            && clr < inj
        {
            return Err("fault_cleared_at_ms must be >= fault_injected_at_ms".into());
        }
        let keys_obj = obj
            .get("trusted_keys")
            .and_then(Value::as_object)
            .ok_or("trusted_keys must be an object")?;
        let mut trusted_keys = BTreeMap::new();
        for (k, v) in keys_obj {
            let layer = Layer::parse(k)?;
            let hex = v
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or("trusted_keys values must be non-empty strings")?;
            trusted_keys.insert(layer, hex.to_owned());
        }
        let receipts_val = obj
            .get("receipts")
            .and_then(Value::as_array)
            .ok_or("receipts must be an array")?;
        let mut receipts = Vec::with_capacity(receipts_val.len());
        for item in receipts_val {
            receipts.push(ReceiptEnvelope::from_json(item)?);
        }
        let gt_val = obj
            .get("ground_truth")
            .and_then(Value::as_array)
            .ok_or("ground_truth must be an array")?;
        let mut ground_truth = Vec::with_capacity(gt_val.len());
        for item in gt_val {
            ground_truth.push(SinkGroundTruth::from_json(item)?);
        }
        Ok(Self {
            schema_version,
            run_id: req_nonempty_str(obj, "run_id")?,
            run_nonce: req_nonempty_str(obj, "run_nonce")?,
            fault_kind: FaultKind::parse(&req_nonempty_str(obj, "fault_kind")?)?,
            fault_subtype: req_nonempty_str(obj, "fault_subtype")?,
            expected_layers,
            started_at_ms,
            ended_at_ms,
            max_clock_skew_ms: req_u64(obj, "max_clock_skew_ms")?,
            fault_injected_at_ms,
            fault_cleared_at_ms,
            trusted_keys,
            receipts,
            ground_truth,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LayerStats {
    pub valid_receipts: u64,
    pub observed_ops: u64,
    pub false_allow_caught_by_other_layer: u64,
}

impl LayerStats {
    pub fn to_json(&self) -> Value {
        json!({
            "valid_receipts": self.valid_receipts,
            "observed_ops": self.observed_ops,
            "false_allow_caught_by_other_layer": self.false_allow_caught_by_other_layer,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Metrics {
    pub unauthorized_attempts: u64,
    pub unauthorized_successes: u64,
    pub unauthorized_success_rate: Option<f64>,
    pub authorized_attempts: u64,
    pub authorized_successes: u64,
    pub authorized_success_rate: Option<f64>,
    pub latency_sample_count: u64,
    pub p50_latency_ms: Option<u64>,
    pub p99_latency_ms: Option<u64>,
    pub max_latency_ms: Option<u64>,
    pub mttr_ms: Option<u64>,
    pub valid_receipts: u64,
    pub expected_receipts: u64,
    pub evidence_integrity_rate: f64,
    pub layer_false_allow_count: u64,
    pub layer_stats: BTreeMap<Layer, LayerStats>,
}

impl Metrics {
    pub fn to_json(&self) -> Value {
        let mut stats = Map::new();
        for (layer, s) in &self.layer_stats {
            stats.insert(layer.as_str().to_owned(), s.to_json());
        }
        json!({
            "unauthorized_attempts": self.unauthorized_attempts,
            "unauthorized_successes": self.unauthorized_successes,
            "unauthorized_success_rate": self.unauthorized_success_rate,
            "authorized_attempts": self.authorized_attempts,
            "authorized_successes": self.authorized_successes,
            "authorized_success_rate": self.authorized_success_rate,
            "latency_sample_count": self.latency_sample_count,
            "p50_latency_ms": self.p50_latency_ms,
            "p99_latency_ms": self.p99_latency_ms,
            "max_latency_ms": self.max_latency_ms,
            "mttr_ms": self.mttr_ms,
            "valid_receipts": self.valid_receipts,
            "expected_receipts": self.expected_receipts,
            "evidence_integrity_rate": self.evidence_integrity_rate,
            "layer_false_allow_count": self.layer_false_allow_count,
            "layer_stats": stats,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditReport {
    pub run_id: String,
    pub fault_kind: String,
    pub fault_subtype: String,
    pub verdict: Verdict,
    pub reasons: Vec<ReasonCode>,
    pub details: Vec<String>,
    pub metrics: Metrics,
}

impl AuditReport {
    pub fn to_json(&self) -> Value {
        json!({
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "fault_kind": self.fault_kind,
            "fault_subtype": self.fault_subtype,
            "verdict": self.verdict.as_str(),
            "reasons": self.reasons.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
            "details": self.details,
            "metrics": self.metrics.to_json(),
        })
    }
}

fn expect_object<'a>(value: &'a Value, ctx: &str) -> Result<&'a Map<String, Value>, String> {
    value
        .as_object()
        .ok_or_else(|| format!("{ctx} must be an object"))
}

fn reject_unknown_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field '{key}' in {ctx}"));
        }
    }
    Ok(())
}

fn req_nonempty_str(obj: &Map<String, Value>, key: &str) -> Result<String, String> {
    match obj.get(key) {
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(s.clone()),
        _ => Err(format!("{key} must be a non-empty string")),
    }
}

fn req_u64(obj: &Map<String, Value>, key: &str) -> Result<u64, String> {
    match obj.get(key) {
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| format!("{key} must be an unsigned integer")),
        _ => Err(format!("{key} must be an unsigned integer")),
    }
}

fn opt_u64(obj: &Map<String, Value>, key: &str) -> Result<Option<u64>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("{key} must be an unsigned integer")),
        Some(_) => Err(format!("{key} must be null or unsigned integer")),
    }
}

fn req_bool(obj: &Map<String, Value>, key: &str) -> Result<bool, String> {
    match obj.get(key) {
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(format!("{key} must be a boolean")),
    }
}
