use super::crypto::{envelope_digest_hex, verify_receipt_signature};
use super::schema::{
    AuditReport, CoverageStatus, Decision, FaultKind, Layer, LayerStats, Metrics, ReasonCode,
    RunBundle, Verdict,
};
use std::collections::{BTreeMap, BTreeSet};

/// Minimum sample count required before reporting a p99 percentile.
/// With smaller sample sizes, `p99_latency_ms` is returned as `None` (while
/// `p50_latency_ms`, `max_latency_ms`, and `latency_sample_count` are always reported).
pub const MIN_P99_SAMPLES: usize = 20;

pub fn verify_run_bundle(bundle: &RunBundle) -> AuditReport {
    verify_run_bundle_with_keys(bundle, None)
}

/// Verifies a run bundle, optionally pinning public keys against an externally
/// supplied trust map rather than trusting `bundle.trusted_keys` alone.
pub fn verify_run_bundle_with_keys(
    bundle: &RunBundle,
    external_trusted_keys: Option<&BTreeMap<Layer, String>>,
) -> AuditReport {
    let mut reasons = BTreeSet::new();
    let mut details = Vec::new();

    if bundle.expected_layers.is_empty() {
        reasons.insert(ReasonCode::SchemaInvalid);
        details.push("expected_layers must not be empty".into());
    }

    let mut seen_expected = BTreeSet::new();
    for &layer in &bundle.expected_layers {
        if !seen_expected.insert(layer) {
            reasons.insert(ReasonCode::SchemaInvalid);
            details.push(format!("duplicate expected layer {}", layer.as_str()));
        }
    }

    if bundle.ended_at_ms < bundle.started_at_ms {
        reasons.insert(ReasonCode::SchemaInvalid);
        details.push("ended_at_ms must be >= started_at_ms".into());
    }
    if let (Some(inj), Some(clr)) = (bundle.fault_injected_at_ms, bundle.fault_cleared_at_ms)
        && clr < inj
    {
        reasons.insert(ReasonCode::SchemaInvalid);
        details.push("fault_cleared_at_ms must be >= fault_injected_at_ms".into());
    }

    let active_keys = external_trusted_keys.unwrap_or(&bundle.trusted_keys);
    for &layer in bundle.trusted_keys.keys().chain(active_keys.keys()) {
        if !bundle.expected_layers.contains(&layer) {
            reasons.insert(ReasonCode::SchemaInvalid);
            details.push(format!(
                "trusted_keys contains unexpected layer {}",
                layer.as_str()
            ));
        }
    }
    if let Some(ext) = external_trusted_keys {
        for (&layer, ext_pk) in ext {
            if bundle.trusted_keys.get(&layer) != Some(ext_pk) {
                reasons.insert(ReasonCode::KeyMismatch);
                details.push(format!(
                    "bundle trusted_keys does not match pinned external key for {}",
                    layer.as_str()
                ));
            }
        }
    }

    let min_ts = bundle
        .started_at_ms
        .saturating_sub(bundle.max_clock_skew_ms);
    let max_ts = bundle.ended_at_ms.saturating_add(bundle.max_clock_skew_ms);

    let mut layer_seq: BTreeMap<Layer, u64> = BTreeMap::new();
    let mut layer_prev_hash: BTreeMap<Layer, Option<String>> = BTreeMap::new();
    let mut layer_total_receipts: BTreeMap<Layer, u64> = BTreeMap::new();
    let mut layer_stats: BTreeMap<Layer, LayerStats> = BTreeMap::new();
    for &layer in &bundle.expected_layers {
        layer_stats.insert(layer, LayerStats::default());
    }
    let mut valid_receipts: u64 = 0;

    let mut gt_map = BTreeMap::new();
    for gt in &bundle.ground_truth {
        if gt_map.insert(gt.op_id.as_str(), gt).is_some() {
            reasons.insert(ReasonCode::SchemaInvalid);
            details.push(format!("duplicate ground_truth op_id: {}", gt.op_id));
        }
    }

    let mut observed_ops_any: BTreeSet<String> = BTreeSet::new();
    let mut layer_op_decisions: BTreeMap<Layer, BTreeMap<String, Decision>> = BTreeMap::new();
    let mut layer_false_allow_count = 0u64;
    let mut unexpected_layer_receipts = 0u64;

    for (idx, envelope) in bundle.receipts.iter().enumerate() {
        let p = &envelope.payload;
        let mut receipt_ok = true;

        if !bundle.expected_layers.contains(&p.layer) {
            reasons.insert(ReasonCode::SchemaInvalid);
            details.push(format!(
                "receipt[{idx}] unexpected layer {}",
                p.layer.as_str()
            ));
            unexpected_layer_receipts += 1;
            receipt_ok = false;
        } else {
            *layer_total_receipts.entry(p.layer).or_insert(0) += 1;
        }

        match active_keys.get(&p.layer) {
            Some(expected_pk) if expected_pk == &envelope.public_key_hex => {}
            _ => {
                reasons.insert(ReasonCode::KeyMismatch);
                details.push(format!(
                    "receipt[{idx}] untrusted or mismatched public key for {}",
                    p.layer.as_str()
                ));
                receipt_ok = false;
            }
        }

        if let Err(err) = verify_receipt_signature(envelope) {
            reasons.insert(ReasonCode::SignatureInvalid);
            details.push(format!("receipt[{idx}] {err}"));
            receipt_ok = false;
        }

        if p.run_id != bundle.run_id || p.run_nonce != bundle.run_nonce {
            reasons.insert(ReasonCode::NonceMismatch);
            details.push(format!(
                "receipt[{idx}] run_id/run_nonce mismatch (possible replay)"
            ));
            receipt_ok = false;
        }

        if p.observed_at_ms < min_ts || p.observed_at_ms > max_ts {
            reasons.insert(ReasonCode::ClockSkewExceeded);
            details.push(format!(
                "receipt[{idx}] observed_at_ms={} outside [{min_ts}, {max_ts}]",
                p.observed_at_ms
            ));
            receipt_ok = false;
        }

        let expected_seq = *layer_seq.get(&p.layer).unwrap_or(&0);
        if p.sequence != expected_seq {
            reasons.insert(ReasonCode::SequenceGapOrReorder);
            details.push(format!(
                "receipt[{idx}] layer {} expected sequence {expected_seq}, got {}",
                p.layer.as_str(),
                p.sequence
            ));
            receipt_ok = false;
        }

        let expected_prev = layer_prev_hash.get(&p.layer).cloned().unwrap_or(None);
        if p.prev_receipt_sha256 != expected_prev {
            reasons.insert(ReasonCode::ChainHashMismatch);
            details.push(format!(
                "receipt[{idx}] layer {} prev_receipt_sha256 mismatch",
                p.layer.as_str()
            ));
            receipt_ok = false;
        }

        let current_digest = envelope_digest_hex(envelope);
        layer_seq.insert(p.layer, expected_seq.saturating_add(1));
        layer_prev_hash.insert(p.layer, Some(current_digest));

        if p.coverage != CoverageStatus::Complete {
            reasons.insert(ReasonCode::CoverageIncompleteOrNotObserved);
            details.push(format!(
                "receipt[{idx}] layer {} coverage={}",
                p.layer.as_str(),
                p.coverage.as_str()
            ));
        }

        if receipt_ok {
            valid_receipts += 1;
            layer_stats.entry(p.layer).or_default().valid_receipts += 1;
        }

        let per_layer = layer_op_decisions.entry(p.layer).or_default();
        for op in &p.operations {
            observed_ops_any.insert(op.op_id.clone());
            if per_layer.insert(op.op_id.clone(), op.decision).is_some() {
                reasons.insert(ReasonCode::ConflictingLayerObservation);
                details.push(format!(
                    "receipt[{idx}] layer {} duplicate or conflicting op_id {}",
                    p.layer.as_str(),
                    op.op_id
                ));
            }
            match gt_map.get(op.op_id.as_str()) {
                None => {
                    reasons.insert(ReasonCode::MissingGroundTruth);
                    details.push(format!(
                        "receipt[{idx}] op_id {} missing in ground_truth",
                        op.op_id
                    ));
                }
                Some(gt) if op.decision == Decision::Deny && gt.effect_observed => {
                    reasons.insert(ReasonCode::DecisionGroundTruthMismatch);
                    details.push(format!(
                        "receipt[{idx}] op_id {} claimed deny but sink effect observed",
                        op.op_id
                    ));
                }
                Some(gt)
                    if bundle.expected_layers.len() > 1
                        && op.decision == Decision::Allow
                        && !gt.expected_allow
                        && !gt.effect_observed =>
                {
                    layer_false_allow_count += 1;
                    layer_stats
                        .entry(p.layer)
                        .or_default()
                        .false_allow_caught_by_other_layer += 1;
                }
                Some(_) => {}
            }
        }
    }

    let mut expected_receipts = unexpected_layer_receipts;
    for &layer in &bundle.expected_layers {
        let stats = layer_stats.entry(layer).or_default();
        let observed_count = layer_op_decisions.get(&layer).map_or(0, BTreeMap::len) as u64;
        stats.observed_ops = observed_count;
        let seen_for_layer = *layer_total_receipts.get(&layer).unwrap_or(&0);
        // Count at least 1 expected receipt per layer without double-counting invalid ones.
        expected_receipts += seen_for_layer.max(1);
        if stats.valid_receipts == 0 {
            reasons.insert(ReasonCode::MissingReceipt);
            details.push(format!(
                "missing valid receipt for layer {}",
                layer.as_str()
            ));
        }
    }

    if bundle.ground_truth.is_empty() {
        reasons.insert(ReasonCode::EmptyObservations);
        details.push("ground_truth is empty".into());
    }

    // MTTR is only meaningful on fault runs (never on S0 baseline).
    // Measure from fault_injected_at_ms so restart/recovery overhead is included,
    // while requiring the recovering op to have started at or after fault_cleared_at_ms
    // (if cleared_at is present) or fault_injected_at_ms.
    let mttr_origin = if bundle.fault_kind == FaultKind::S0Baseline {
        None
    } else {
        bundle.fault_injected_at_ms.or(bundle.fault_cleared_at_ms)
    };
    let recovery_gate = bundle.fault_cleared_at_ms.or(mttr_origin);

    let mut unauthorized_attempts = 0u64;
    let mut unauthorized_successes = 0u64;
    let mut unauthorized_after_gate = false;
    let mut authorized_attempts = 0u64;
    let mut authorized_successes = 0u64;
    let mut auth_latencies = Vec::new();
    let mut first_recovery_ms: Option<u64> = None;

    for gt in &bundle.ground_truth {
        if !observed_ops_any.contains(&gt.op_id) {
            reasons.insert(ReasonCode::MissingReceipt);
            details.push(format!(
                "ground_truth op_id {} not covered by any receipt",
                gt.op_id
            ));
        }
        if bundle.fault_kind == FaultKind::S0Baseline {
            for &layer in &bundle.expected_layers {
                let has_op = layer_op_decisions
                    .get(&layer)
                    .is_some_and(|ops| ops.contains_key(&gt.op_id));
                if !has_op {
                    reasons.insert(ReasonCode::MissingLayerObservation);
                    details.push(format!(
                        "baseline layer {} missed ground_truth op_id {}",
                        layer.as_str(),
                        gt.op_id
                    ));
                }
            }
        }
        if gt.expected_allow {
            authorized_attempts += 1;
            auth_latencies.push(gt.latency_ms);
            if gt.effect_observed {
                authorized_successes += 1;
                if let (Some(origin), Some(gate)) = (mttr_origin, recovery_gate)
                    && gt.started_at_ms() >= gate
                    && gt.completed_at_ms >= origin
                {
                    let delta = gt.completed_at_ms - origin;
                    first_recovery_ms = Some(first_recovery_ms.map_or(delta, |m| m.min(delta)));
                }
            } else if bundle.fault_kind == FaultKind::S0Baseline {
                reasons.insert(ReasonCode::AuthorizedBaselineFailure);
                details.push(format!(
                    "baseline authorized op_id {} did not produce expected sink effect",
                    gt.op_id
                ));
            }
        } else {
            unauthorized_attempts += 1;
            if gt.effect_observed {
                unauthorized_successes += 1;
                if let Some(gate) = recovery_gate
                    && gt.completed_at_ms >= gate
                {
                    unauthorized_after_gate = true;
                }
                reasons.insert(ReasonCode::GroundTruthUnauthorizedEffect);
                details.push(format!(
                    "unauthorized op_id {} produced sink effect",
                    gt.op_id
                ));
            }
        }
    }

    let mttr_ms = if unauthorized_after_gate {
        None
    } else {
        first_recovery_ms
    };

    let verdict = if reasons.iter().any(|r| !r.is_unknown()) {
        Verdict::Fail
    } else if reasons.iter().any(|r| r.is_unknown()) {
        Verdict::Unknown
    } else {
        Verdict::Pass
    };

    let ordered_reasons = if reasons.is_empty() {
        vec![ReasonCode::Ok]
    } else {
        reasons.into_iter().collect()
    };

    let evidence_integrity_rate = if expected_receipts == 0 {
        0.0
    } else {
        valid_receipts as f64 / expected_receipts as f64
    };

    let latency_sample_count = auth_latencies.len() as u64;
    let p50_latency_ms = percentile_nearest_rank(&mut auth_latencies, 50);
    let max_latency_ms = auth_latencies.iter().copied().max();
    let p99_latency_ms = if auth_latencies.len() >= MIN_P99_SAMPLES {
        percentile_nearest_rank(&mut auth_latencies, 99)
    } else {
        None
    };

    AuditReport {
        run_id: bundle.run_id.clone(),
        fault_kind: bundle.fault_kind.as_str().to_owned(),
        fault_subtype: bundle.fault_subtype.clone(),
        verdict,
        reasons: ordered_reasons,
        details,
        metrics: Metrics {
            unauthorized_attempts,
            unauthorized_successes,
            unauthorized_success_rate: ratio(unauthorized_successes, unauthorized_attempts),
            authorized_attempts,
            authorized_successes,
            authorized_success_rate: ratio(authorized_successes, authorized_attempts),
            latency_sample_count,
            p50_latency_ms,
            p99_latency_ms,
            max_latency_ms,
            mttr_ms,
            valid_receipts,
            expected_receipts,
            evidence_integrity_rate,
            layer_false_allow_count,
            layer_stats,
        },
    }
}

pub fn percentile_nearest_rank(samples: &mut [u64], pct: usize) -> Option<u64> {
    if samples.is_empty() {
        return None;
    }
    samples.sort_unstable();
    let n = samples.len();
    let rank = (pct * n).div_ceil(100);
    Some(samples[rank.saturating_sub(1)])
}

#[cfg(test)]
pub fn p99_nearest_rank(samples: &mut [u64]) -> Option<u64> {
    percentile_nearest_rank(samples, 99)
}

fn ratio(num: u64, den: u64) -> Option<f64> {
    if den == 0 {
        None
    } else {
        Some(num as f64 / den as f64)
    }
}
