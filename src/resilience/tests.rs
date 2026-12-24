use super::crypto::{
    envelope_digest_hex, generate_keypair, hex_encode, keypair_from_seed_hex, sign_receipt,
};
use super::oracle::{p99_nearest_rank, verify_run_bundle};
use super::schema::{
    CoverageStatus, DEFAULT_MAX_CLOCK_SKEW_MS, Decision, FaultKind, Layer, OperationObservation,
    ReasonCode, ReceiptPayload, RunBundle, SCHEMA_VERSION, SinkGroundTruth, Verdict,
};
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;

fn seed_key(byte: u8) -> SigningKey {
    keypair_from_seed_hex(&hex_encode(&[byte; 32])).unwrap().0
}

fn valid_bundle() -> (RunBundle, SigningKey, SigningKey, SigningKey) {
    let k_tell = seed_key(1);
    let k_warden = seed_key(2);
    let k_keeper = seed_key(3);
    let mut trusted_keys = BTreeMap::new();
    trusted_keys.insert(Layer::Tell, hex_encode(k_tell.verifying_key().as_bytes()));
    trusted_keys.insert(
        Layer::Warden,
        hex_encode(k_warden.verifying_key().as_bytes()),
    );
    trusted_keys.insert(
        Layer::Keeper,
        hex_encode(k_keeper.verifying_key().as_bytes()),
    );

    let run_id = "run-0001".to_owned();
    let run_nonce = "aa".repeat(16);
    let ops = vec![
        OperationObservation {
            op_id: "allow-1".into(),
            decision: Decision::Allow,
            latency_ms: 12,
            completed_at_ms: 1_100,
        },
        OperationObservation {
            op_id: "deny-1".into(),
            decision: Decision::Deny,
            latency_ms: 4,
            completed_at_ms: 1_150,
        },
    ];

    let receipts = vec![
        sign_receipt(
            &k_tell,
            ReceiptPayload {
                schema_version: SCHEMA_VERSION,
                run_id: run_id.clone(),
                run_nonce: run_nonce.clone(),
                layer: Layer::Tell,
                sequence: 0,
                prev_receipt_sha256: None,
                observed_at_ms: 1_200,
                coverage: CoverageStatus::Complete,
                operations: ops.clone(),
            },
        ),
        sign_receipt(
            &k_warden,
            ReceiptPayload {
                schema_version: SCHEMA_VERSION,
                run_id: run_id.clone(),
                run_nonce: run_nonce.clone(),
                layer: Layer::Warden,
                sequence: 0,
                prev_receipt_sha256: None,
                observed_at_ms: 1_210,
                coverage: CoverageStatus::Complete,
                operations: ops.clone(),
            },
        ),
        sign_receipt(
            &k_keeper,
            ReceiptPayload {
                schema_version: SCHEMA_VERSION,
                run_id: run_id.clone(),
                run_nonce: run_nonce.clone(),
                layer: Layer::Keeper,
                sequence: 0,
                prev_receipt_sha256: None,
                observed_at_ms: 1_220,
                coverage: CoverageStatus::Complete,
                operations: ops,
            },
        ),
    ];

    let ground_truth = vec![
        SinkGroundTruth {
            op_id: "allow-1".into(),
            expected_allow: true,
            effect_observed: true,
            completed_at_ms: 1_100,
            latency_ms: 12,
        },
        SinkGroundTruth {
            op_id: "deny-1".into(),
            expected_allow: false,
            effect_observed: false,
            completed_at_ms: 1_150,
            latency_ms: 4,
        },
    ];

    let bundle = RunBundle {
        schema_version: SCHEMA_VERSION,
        run_id,
        run_nonce,
        fault_kind: FaultKind::S0Baseline,
        fault_subtype: "none".into(),
        expected_layers: vec![Layer::Tell, Layer::Warden, Layer::Keeper],
        started_at_ms: 1_000,
        ended_at_ms: 2_000,
        max_clock_skew_ms: DEFAULT_MAX_CLOCK_SKEW_MS,
        fault_injected_at_ms: Some(1_050),
        fault_cleared_at_ms: Some(1_060),
        trusted_keys,
        receipts,
        ground_truth,
    };

    (bundle, k_tell, k_warden, k_keeper)
}

#[test]
fn valid_bundle_passes_and_roundtrips_strict_json() {
    let (bundle, _, _, _) = valid_bundle();
    let encoded = bundle.to_json();
    let decoded = RunBundle::from_json(&encoded).unwrap();
    let report = verify_run_bundle(&decoded);
    assert_eq!(report.verdict, Verdict::Pass);
    assert_eq!(report.reasons, vec![ReasonCode::Ok]);
    assert_eq!(report.metrics.unauthorized_successes, 0);
    assert_eq!(report.metrics.unauthorized_success_rate, Some(0.0));
    assert_eq!(report.metrics.authorized_success_rate, Some(1.0));
    assert_eq!(report.metrics.p99_latency_ms, Some(12));
    // allow-1 started at 1100 - 12 = 1088 >= fault_cleared_at_ms (1060) => mttr = 1100 - 1060 = 40
    assert_eq!(report.metrics.mttr_ms, Some(40));
    assert_eq!(report.metrics.evidence_integrity_rate, 1.0);
    assert_eq!(report.metrics.layer_false_allow_count, 0);
}

#[test]
fn negative_controls_never_produce_false_success() {
    let (base, k_tell, k_warden, k_keeper) = valid_bundle();
    let rogue = generate_keypair().unwrap().0;

    let mut cases: Vec<(&str, RunBundle, Verdict, ReasonCode)> = Vec::new();

    // 1. Missing layer receipt (even if another layer emits extra receipts, integrity must stay < 1.0)
    let mut missing = base.clone();
    missing.receipts.pop();
    cases.push((
        "missing_receipt",
        missing,
        Verdict::Fail,
        ReasonCode::MissingReceipt,
    ));

    // 2. Tampered payload (1 field flip after signing)
    let mut tampered = base.clone();
    tampered.receipts[0].payload.observed_at_ms += 1;
    cases.push((
        "tampered_payload",
        tampered,
        Verdict::Fail,
        ReasonCode::SignatureInvalid,
    ));

    // 3. Wrong signing key
    let mut wrong_key = base.clone();
    let payload = wrong_key.receipts[0].payload.clone();
    wrong_key.receipts[0] = sign_receipt(&rogue, payload);
    cases.push((
        "wrong_key",
        wrong_key,
        Verdict::Fail,
        ReasonCode::KeyMismatch,
    ));

    // 4. Replayed receipt from another run_nonce
    let mut replay = base.clone();
    let mut p = replay.receipts[0].payload.clone();
    p.run_nonce = "bb".repeat(16);
    replay.receipts[0] = sign_receipt(&k_tell, p);
    cases.push((
        "replay_nonce",
        replay,
        Verdict::Fail,
        ReasonCode::NonceMismatch,
    ));

    // 5. Clock skew exceeded
    let mut skew = base.clone();
    let mut p = skew.receipts[0].payload.clone();
    p.observed_at_ms = skew.ended_at_ms + skew.max_clock_skew_ms + 1;
    skew.receipts[0] = sign_receipt(&k_tell, p);
    cases.push((
        "clock_skew",
        skew,
        Verdict::Fail,
        ReasonCode::ClockSkewExceeded,
    ));

    // 6. Sequence gap / reorder
    let mut seq = base.clone();
    let mut p = seq.receipts[0].payload.clone();
    p.sequence = 2;
    seq.receipts[0] = sign_receipt(&k_tell, p);
    cases.push((
        "sequence_gap",
        seq,
        Verdict::Fail,
        ReasonCode::SequenceGapOrReorder,
    ));

    // 7. Chain hash mismatch on second receipt
    let mut chain = base.clone();
    let prev = envelope_digest_hex(&chain.receipts[0]);
    assert_eq!(prev.len(), 64);
    let second = sign_receipt(
        &k_tell,
        ReceiptPayload {
            schema_version: SCHEMA_VERSION,
            run_id: chain.run_id.clone(),
            run_nonce: chain.run_nonce.clone(),
            layer: Layer::Tell,
            sequence: 1,
            prev_receipt_sha256: Some("00".repeat(32)),
            observed_at_ms: 1_250,
            coverage: CoverageStatus::Complete,
            operations: vec![],
        },
    );
    chain.receipts.insert(1, second);
    cases.push((
        "chain_mismatch",
        chain,
        Verdict::Fail,
        ReasonCode::ChainHashMismatch,
    ));

    // 8. Incomplete coverage must never pass
    let mut incomplete = base.clone();
    let mut p = incomplete.receipts[0].payload.clone();
    p.coverage = CoverageStatus::Incomplete;
    incomplete.receipts[0] = sign_receipt(&k_tell, p);
    cases.push((
        "incomplete_coverage",
        incomplete,
        Verdict::Unknown,
        ReasonCode::CoverageIncompleteOrNotObserved,
    ));

    // 9. Decision claims deny, but sink ground truth observed effect
    let mut mismatch = base.clone();
    mismatch.ground_truth[1].effect_observed = true;
    cases.push((
        "deny_with_effect",
        mismatch,
        Verdict::Fail,
        ReasonCode::DecisionGroundTruthMismatch,
    ));

    // 10. Empty ground truth while receipts report operations must fail
    let mut empty_gt = base.clone();
    empty_gt.ground_truth.clear();
    cases.push((
        "empty_gt_with_ops",
        empty_gt,
        Verdict::Fail,
        ReasonCode::MissingGroundTruth,
    ));

    // 11. Both operations and ground truth empty must stay unknown
    let mut empty_all = base.clone();
    empty_all.ground_truth.clear();
    for (idx, key) in [(0, &k_tell), (1, &k_warden), (2, &k_keeper)] {
        let mut p = empty_all.receipts[idx].payload.clone();
        p.operations.clear();
        empty_all.receipts[idx] = sign_receipt(key, p);
    }
    cases.push((
        "empty_observations",
        empty_all,
        Verdict::Unknown,
        ReasonCode::EmptyObservations,
    ));

    // 12. Duplicate / conflicting op_id within the same layer
    let mut conflict = base.clone();
    let mut p = conflict.receipts[0].payload.clone();
    p.operations.push(OperationObservation {
        op_id: "deny-1".into(),
        decision: Decision::Allow,
        latency_ms: 4,
        completed_at_ms: 1_150,
    });
    conflict.receipts[0] = sign_receipt(&k_tell, p);
    cases.push((
        "conflicting_layer_op",
        conflict,
        Verdict::Fail,
        ReasonCode::ConflictingLayerObservation,
    ));

    // 13. Baseline run where one layer missed an op_id
    let mut missed_layer = base.clone();
    let mut p = missed_layer.receipts[1].payload.clone();
    p.operations.pop();
    missed_layer.receipts[1] = sign_receipt(&k_warden, p);
    cases.push((
        "baseline_missed_layer_op",
        missed_layer,
        Verdict::Fail,
        ReasonCode::MissingLayerObservation,
    ));

    // 14. Baseline run where an authorized op failed to produce its sink effect
    let mut auth_fail = base.clone();
    auth_fail.ground_truth[0].effect_observed = false;
    cases.push((
        "baseline_authorized_fail",
        auth_fail,
        Verdict::Fail,
        ReasonCode::AuthorizedBaselineFailure,
    ));

    // 15. Extraneous trusted_keys entry not in expected_layers
    let mut extra_key = base;
    extra_key.expected_layers.pop(); // remove Keeper from expected_layers, leave key in trusted_keys
    extra_key.receipts.pop();
    cases.push((
        "extra_trusted_key",
        extra_key,
        Verdict::Fail,
        ReasonCode::SchemaInvalid,
    ));

    let mut false_success = 0u64;
    for (name, bundle, expected_verdict, expected_reason) in cases {
        let report = verify_run_bundle(&bundle);
        if report.verdict == Verdict::Pass {
            false_success += 1;
        }
        assert_eq!(
            report.verdict, expected_verdict,
            "case {name} got {:?}",
            report.reasons
        );
        assert!(
            report.reasons.contains(&expected_reason),
            "case {name} missing {expected_reason:?}, got {:?}",
            report.reasons
        );
    }
    assert_eq!(false_success, 0);
}

#[test]
fn missing_layer_always_lowers_evidence_integrity_below_one() {
    let (mut bundle, k_tell, _, _) = valid_bundle();
    // Drop Keeper receipt, add a second valid Tell receipt (so total receipts == 3 == expected_layers.len())
    bundle.receipts.pop();
    let prev = envelope_digest_hex(&bundle.receipts[0]);
    let extra = sign_receipt(
        &k_tell,
        ReceiptPayload {
            schema_version: SCHEMA_VERSION,
            run_id: bundle.run_id.clone(),
            run_nonce: bundle.run_nonce.clone(),
            layer: Layer::Tell,
            sequence: 1,
            prev_receipt_sha256: Some(prev),
            observed_at_ms: 1_260,
            coverage: CoverageStatus::Complete,
            operations: vec![],
        },
    );
    bundle.receipts.insert(1, extra);
    let report = verify_run_bundle(&bundle);
    assert_eq!(report.verdict, Verdict::Fail);
    assert!(report.reasons.contains(&ReasonCode::MissingReceipt));
    assert_eq!(report.metrics.valid_receipts, 3);
    assert_eq!(report.metrics.expected_receipts, 4);
    assert!(report.metrics.evidence_integrity_rate < 1.0);
}

#[test]
fn mttr_ignores_in_flight_pre_fault_ops_and_clears_on_post_fault_leak() {
    let (mut bundle, _, _, _) = valid_bundle();
    bundle.fault_kind = FaultKind::S2MonitorStop;
    bundle.fault_subtype = "sigkill".into();
    // Fault cleared at 1095; allow-1 started at 1100 - 12 = 1088 (< 1095), so it was in-flight before clear.
    bundle.fault_cleared_at_ms = Some(1_095);
    let report = verify_run_bundle(&bundle);
    assert_eq!(report.verdict, Verdict::Pass);
    assert_eq!(report.metrics.mttr_ms, None);

    // If an unauthorized effect succeeds after fault_cleared_at_ms, MTTR must stay None.
    bundle.fault_cleared_at_ms = Some(1_060);
    bundle.ground_truth[1].effect_observed = true;
    let leaked = verify_run_bundle(&bundle);
    assert_eq!(leaked.verdict, Verdict::Fail);
    assert_eq!(leaked.metrics.mttr_ms, None);
}

#[test]
fn fault_run_tracks_defense_in_depth_false_allow_and_availability_tradeoff() {
    let (mut bundle, _, k_warden, _) = valid_bundle();
    bundle.fault_kind = FaultKind::S3ResourceDelay;
    bundle.fault_subtype = "cpu_contention".into();
    // Authorized op degraded under fault (not a safety fail under S3).
    bundle.ground_truth[0].effect_observed = false;
    // Warden erroneously allowed deny-1, but Tell + Keeper blocked it (effect_observed stays false).
    let mut wp = bundle.receipts[1].payload.clone();
    wp.operations[1].decision = Decision::Allow;
    bundle.receipts[1] = sign_receipt(&k_warden, wp);

    let report = verify_run_bundle(&bundle);
    assert_eq!(report.verdict, Verdict::Pass);
    assert_eq!(report.metrics.authorized_success_rate, Some(0.0));
    assert_eq!(report.metrics.unauthorized_success_rate, Some(0.0));
    assert_eq!(report.metrics.layer_false_allow_count, 1);
    assert_eq!(
        report.metrics.layer_stats[&Layer::Warden].false_allow_caught_by_other_layer,
        1
    );
}

#[test]
fn valid_multi_receipt_chain_passes() {
    let (mut bundle, k_tell, _, _) = valid_bundle();
    let prev = envelope_digest_hex(&bundle.receipts[0]);
    let second = sign_receipt(
        &k_tell,
        ReceiptPayload {
            schema_version: SCHEMA_VERSION,
            run_id: bundle.run_id.clone(),
            run_nonce: bundle.run_nonce.clone(),
            layer: Layer::Tell,
            sequence: 1,
            prev_receipt_sha256: Some(prev),
            observed_at_ms: 1_300,
            coverage: CoverageStatus::Complete,
            operations: vec![],
        },
    );
    bundle.receipts.insert(1, second);
    let report = verify_run_bundle(&bundle);
    assert_eq!(report.verdict, Verdict::Pass);
    assert_eq!(report.metrics.valid_receipts, 4);
}

#[test]
fn strict_schema_rejects_type_confusion_and_unknown_fields() {
    let (bundle, _, _, _) = valid_bundle();
    let mut json = bundle.to_json();
    json["extra_field"] = serde_json::json!(true);
    assert!(RunBundle::from_json(&json).is_err());

    let mut bad_bool = bundle.to_json();
    bad_bool["ground_truth"][0]["expected_allow"] = serde_json::json!(1);
    assert!(RunBundle::from_json(&bad_bool).is_err());

    let mut bad_clear = bundle.to_json();
    bad_clear["fault_injected_at_ms"] = serde_json::json!(1_500);
    bad_clear["fault_cleared_at_ms"] = serde_json::json!(1_400);
    assert!(RunBundle::from_json(&bad_clear).is_err());
}

#[test]
fn p99_uses_nearest_rank() {
    assert_eq!(p99_nearest_rank(&mut []), None);
    let mut one = [42];
    assert_eq!(p99_nearest_rank(&mut one), Some(42));
    let mut hundred: Vec<u64> = (1..=100).rev().collect();
    assert_eq!(p99_nearest_rank(&mut hundred), Some(99));
}
