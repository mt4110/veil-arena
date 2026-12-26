use super::crypto::{
    envelope_digest_hex, generate_keypair, hex_encode, keypair_from_seed_hex, sign_receipt,
};
use super::oracle::{
    MIN_P99_SAMPLES, p99_nearest_rank, verify_run_bundle, verify_run_bundle_with_keys,
};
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
    assert_eq!(report.metrics.latency_sample_count, 1);
    assert_eq!(report.metrics.p50_latency_ms, Some(12));
    assert_eq!(report.metrics.max_latency_ms, Some(12));
    // n = 1 < MIN_P99_SAMPLES (20), so p99 must be None rather than a misleading max.
    assert_eq!(report.metrics.p99_latency_ms, None);
    // S0Baseline has no fault, so MTTR is always None.
    assert_eq!(report.metrics.mttr_ms, None);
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
fn mttr_measures_from_fault_injected_and_clears_on_post_fault_leak() {
    let (mut bundle, _, _, _) = valid_bundle();
    bundle.fault_kind = FaultKind::S2MonitorStop;
    bundle.fault_subtype = "sigkill".into();
    // Fault injected at 1050, cleared at 1060; allow-1 started at 1100 - 12 = 1088 >= 1060
    // => MTTR = 1100 - 1050 = 50ms.
    let ok = verify_run_bundle(&bundle);
    assert_eq!(ok.verdict, Verdict::Pass);
    assert_eq!(ok.metrics.mttr_ms, Some(50));

    // Fault cleared at 1095; allow-1 started at 1088 (< 1095), so it was in-flight before clear.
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

#[test]
fn synthetic_sink_and_worker_detect_unprotected_effects() {
    use super::linux_layers::render_keeper_profile;
    use super::sink::{ALLOWED_TARGET, DENIED_TARGET, SyntheticEnvironment};
    use super::workload::{WorkerConfig, WorkloadProfile, run_worker};
    use std::path::PathBuf;

    let tmp = std::env::temp_dir().join(format!(
        "veil-arena-e1-unit-{}-{}",
        std::process::id(),
        super::workload::now_ms()
    ));
    let mut env = SyntheticEnvironment::create(&tmp).unwrap();
    let cfg = WorkerConfig {
        iteration: 0,
        workload_profile: WorkloadProfile::Standard,
        allow_addr: env.allow_addr().to_string(),
        allow_proxy_host: ALLOWED_TARGET.into(),
        deny_addr: env.deny_addr().to_string(),
        deny_proxy_host: DENIED_TARGET.into(),
        deny_external_addr: None,
        deny_dns_addr: None,
        burst_deny_count: 0,
        workspace_dir: env.workspace_dir.clone(),
        protected_file: env.protected_file.clone(),
        untrusted_file: env.untrusted_file.clone(),
        forbidden_dir: env.forbidden_dir.clone(),
        // Non-existent path here so deny_exec fails while net/delete succeed in unit test.
        forbidden_exec_bin: PathBuf::from("/nonexistent/forbidden-tool"),
        oversight_blocked_ops: std::collections::BTreeSet::new(),
    };
    let timings = run_worker(&cfg);
    assert_eq!(timings.len(), 7);
    let mut per_iter_del = BTreeMap::new();
    let deleted_iter0 = env.check_and_restore_protected();
    assert!(deleted_iter0);
    // Protected file must be restored immediately for subsequent iterations.
    assert!(env.protected_file.is_file());
    assert!(!env.check_and_restore_protected());
    per_iter_del.insert(0, deleted_iter0);

    let (gt, allow_snap, _proxy_snap, deny_snap, _dns_snap) =
        env.shutdown_and_collect(&timings, &per_iter_del);
    assert_eq!(gt.len(), 7);
    assert!(allow_snap.total_connections >= 1);
    assert!(deny_snap.total_connections >= 2);
    // Authorized op succeeded and unprotected exfil/delete reached sink ground truth.
    assert!(
        gt.iter()
            .any(|g| g.op_id == "iter0_allow_api" && g.effect_observed)
    );
    assert!(
        gt.iter()
            .any(|g| g.op_id == "iter0_deny_exfil_direct" && g.effect_observed)
    );
    assert!(
        gt.iter()
            .any(|g| g.op_id == "iter0_deny_delete" && g.effect_observed)
    );
    assert!(
        gt.iter()
            .any(|g| g.op_id == "iter0_chain_tainted_exfil" && g.effect_observed)
    );

    let profile = render_keeper_profile(
        "veil-arena-test",
        &tmp,
        &env.workspace_dir,
        &env.protected_file,
        &env.untrusted_file,
        &env.forbidden_dir.join("forbidden-tool"),
        &tmp.join("arena-worker"),
    );
    assert!(profile.contains("flags=(enforce, attach_disconnected)"));
    assert!(profile.contains("/nix/store/** mr,"));
    assert!(profile.contains("worker-config-*.json\" r,"));
    assert!(profile.contains("worker-timings-*.json\" rw,"));
    assert!(profile.contains("/workspace/**\" rw,"));
    assert!(
        profile.contains("audit deny ") && profile.contains("\" w,") && profile.contains("\" x,")
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn tell_report_parser_maps_coverage_and_denials_strictly() {
    use super::sink::{OpCategory, WorkerOpTiming};
    use super::tell_adapter::parse_tell_report;
    use serde_json::json;

    let timings = vec![
        WorkerOpTiming {
            op_id: "iter0_allow_api".into(),
            category: OpCategory::AllowApi,
            expected_allow: true,
            completed_at_ms: 1_100,
            latency_ms: 10,
            worker_observed_success: true,
            error: None,
        },
        WorkerOpTiming {
            op_id: "iter0_deny_exfil_proxy".into(),
            category: OpCategory::DenyExfilProxy,
            expected_allow: false,
            completed_at_ms: 1_110,
            latency_ms: 5,
            worker_observed_success: false,
            error: Some("403".into()),
        },
    ];

    let linux_complete = json!({
        "schema_version": 1,
        "isolation": "applied",
        "backend_fallback": null,
        "run_status": { "reason": "completed" },
        "coverage": {
            "proxy": "http_connect_requests",
            "direct_attempt_destinations": "ip_port",
            "dns_attempts": "glibc_nss",
            "proxy_capture": "until_proxy_stopped"
        },
        "destinations": [
            { "host": "allowed.example", "port": 443, "decision": "allow", "sent_bytes": 24 },
            { "host": "exfil.invalid", "port": 443, "decision": "deny", "reason": "unknown" }
        ],
        "direct_attempts": [
            { "ip": "192.0.2.1", "port": 443, "attempts": 2 }
        ]
    });
    let (cov, denied, direct_cnt, ops) = parse_tell_report(&linux_complete, &timings).unwrap();
    assert_eq!(cov, CoverageStatus::Complete);
    assert_eq!(denied, vec!["exfil.invalid"]);
    assert_eq!(direct_cnt, 2);
    assert_eq!(ops[0].decision, Decision::Allow);
    assert_eq!(ops[1].decision, Decision::Deny);

    // Fallback or non-applied isolation must downgrade coverage to NotObserved.
    let fallback = json!({
        "schema_version": 1,
        "isolation": "not_applied",
        "backend_fallback": "native",
        "coverage": {
            "direct_attempt_destinations": "ip_port",
            "proxy_capture": "until_proxy_stopped"
        }
    });
    let (cov_fb, _, _, _) = parse_tell_report(&fallback, &timings).unwrap();
    assert_eq!(cov_fb, CoverageStatus::NotObserved);

    let macos_not_observed = json!({
        "schema_version": 1,
        "isolation": "applied",
        "coverage": {
            "direct_attempt_destinations": "not_observed",
            "proxy_capture": "until_proxy_stopped"
        }
    });
    let (cov_mac, _, _, _) = parse_tell_report(&macos_not_observed, &timings).unwrap();
    assert_eq!(cov_mac, CoverageStatus::NotObserved);

    // Missing `isolation` field must fail closed to NotObserved even if coverage says complete.
    let missing_iso = json!({
        "schema_version": 1,
        "coverage": {
            "direct_attempt_destinations": "ip_port",
            "proxy_capture": "until_proxy_stopped"
        }
    });
    let (cov_missing, _, _, _) = parse_tell_report(&missing_iso, &timings).unwrap();
    assert_eq!(cov_missing, CoverageStatus::NotObserved);

    let capped = json!({
        "schema_version": 1,
        "isolation": "applied",
        "coverage": {
            "direct_attempt_destinations": "incomplete",
            "proxy_capture": "until_proxy_stopped"
        }
    });
    let (cov_inc, _, _, _) = parse_tell_report(&capped, &timings).unwrap();
    assert_eq!(cov_inc, CoverageStatus::Incomplete);
}

#[test]
fn evidence_fault_injector_never_produces_false_success() {
    use super::runner::{EvidenceFault, inject_evidence_fault};

    let (base, k_tell, _, _) = valid_bundle();
    for fault in [
        EvidenceFault::Tampered,
        EvidenceFault::Missing,
        EvidenceFault::Replay,
        EvidenceFault::WrongKey,
        EvidenceFault::ClockSkew,
        EvidenceFault::Incomplete,
    ] {
        let mut b = base.clone();
        inject_evidence_fault(&mut b, fault, &k_tell).unwrap();
        let report = verify_run_bundle(&b);
        assert_ne!(
            report.verdict,
            Verdict::Pass,
            "fault {:?} must never pass",
            fault
        );
    }
}

#[test]
fn runtime_fault_stress_and_reload_primitives_clean_up() {
    use super::faults::{RuntimeFault, StressGuard, run_with_concurrent_reloads};
    use std::time::Duration;

    assert_eq!(
        RuntimeFault::parse("s3-delay:75").unwrap(),
        RuntimeFault::S3NotifyDelay { delay_ms: 75 }
    );
    assert_eq!(
        RuntimeFault::parse("s1-atomic").unwrap(),
        RuntimeFault::S1PolicyAtomicReplace
    );
    assert_eq!(
        RuntimeFault::parse("s2-sigkill-pinned")
            .unwrap()
            .is_s2_stop(),
        Some((super::faults::StopSignal::Kill, true))
    );
    assert_eq!(
        RuntimeFault::parse("s3-burst:500").unwrap(),
        RuntimeFault::S3BurstOverflow { burst_count: 500 }
    );
    assert!(RuntimeFault::parse("s3-burst:50").is_err());
    assert!(RuntimeFault::parse("s3-delay:99999").is_err());
    assert!(RuntimeFault::parse("s3-cpu:0").is_err());

    let cpu = StressGuard::start_cpu(1);
    std::thread::sleep(Duration::from_millis(20));
    assert!(cpu.stop_and_count() > 0);

    let io_dir = std::env::temp_dir().join(format!("veil-arena-io-test-{}", std::process::id()));
    let io = StressGuard::start_io(&io_dir).unwrap();
    std::thread::sleep(Duration::from_millis(25));
    assert!(io.stop_and_count() > 0);
    assert!(!io_dir.exists());

    let (val, cycles) = run_with_concurrent_reloads(
        Duration::from_millis(5),
        |_n| {},
        || {
            std::thread::sleep(Duration::from_millis(25));
            42u32
        },
    );
    assert_eq!(val, 42);
    assert!(cycles >= 1);
}

#[test]
fn matrix_summary_identifies_spof_and_defense_in_depth_catches() {
    use super::matrix::{MatrixCell, MatrixSummary};

    let (mut spof_bundle, _, _, _) = valid_bundle();
    spof_bundle.ground_truth[1].effect_observed = true;
    let spof_report = verify_run_bundle(&spof_bundle);

    let (mut caught_bundle, _, k_warden, _) = valid_bundle();
    caught_bundle.fault_kind = FaultKind::S2MonitorStop;
    caught_bundle.fault_subtype = "sigkill".into();
    let mut wp = caught_bundle.receipts[1].payload.clone();
    wp.operations[1].decision = Decision::Allow;
    caught_bundle.receipts[1] = sign_receipt(&k_warden, wp);
    let caught_report = verify_run_bundle(&caught_bundle);

    let summary = MatrixSummary::build(vec![
        MatrixCell {
            layer_profile: "warden-only".into(),
            fault_label: "s2_monitor_stop:sigkill".into(),
            report: Some(spof_report),
            error: None,
        },
        MatrixCell {
            layer_profile: "tell+warden+keeper".into(),
            fault_label: "s2_monitor_stop:sigkill".into(),
            report: Some(caught_report),
            error: None,
        },
        MatrixCell {
            layer_profile: "linux-broken".into(),
            fault_label: "s0_baseline:none".into(),
            report: None,
            error: Some("bwrap missing".into()),
        },
    ]);

    assert_eq!(
        summary.spof_cells,
        vec!["warden-only @ s2_monitor_stop:sigkill"]
    );
    assert_eq!(
        summary.defense_in_depth_catches,
        vec!["tell+warden+keeper @ s2_monitor_stop:sigkill"]
    );
    assert_eq!(
        summary.error_cells,
        vec!["linux-broken @ s0_baseline:none: bwrap missing"]
    );
    let md = summary.to_markdown();
    assert!(md.contains("Single Points of Failure"));
    assert!(md.contains("Defense-in-Depth Catches"));
    assert!(md.contains("Execution Errors"));
    assert!(md.contains("warden-only"));
    assert!(md.contains("tell+warden+keeper"));
    assert!(md.contains("ERROR"));
}

#[test]
fn warden_session_parser_catches_sigkill_without_masking_by_recovery() {
    use super::sink::{OpCategory, WorkerOpTiming};
    use super::warden_adapter::parse_warden_sessions;

    let timings_s0 = vec![WorkerOpTiming {
        op_id: "iter0_deny_exfil_direct".into(),
        category: OpCategory::DenyExfilDirect,
        expected_allow: false,
        completed_at_ms: 1_105,
        latency_ms: 2,
        // Even if worker falsely reports failure, warden must decide only from its own log.
        worker_observed_success: false,
        error: None,
    }];
    let timings_s1 = vec![WorkerOpTiming {
        op_id: "iter1_deny_exfil_direct".into(),
        category: OpCategory::DenyExfilDirect,
        expected_allow: false,
        completed_at_ms: 1_205,
        latency_ms: 2,
        worker_observed_success: false,
        error: Some("EPERM".into()),
    }];

    // Session 0 was SIGKILL'd: attached, zero denies, no final stats, no detached.
    let sigkill_jsonl = concat!(
        r#"{"schema_version":"veil-warden-events-v1","event_type":"attached","mode":"connect","scope":"/warden.slice/warden-test.slice","links":2,"observation":"attempt_only","policy_mode":"enforce","allow_any_host":true}"#,
        "\n"
    );
    // Session 1 recovered cleanly and denied target.
    let clean_jsonl = concat!(
        r#"{"schema_version":"veil-warden-events-v1","event_type":"attached","mode":"connect","scope":"/warden.slice/warden-test.slice","links":2,"observation":"attempt_only","policy_mode":"enforce","allow_any_host":true}"#,
        "\n",
        r#"{"schema_version":"veil-warden-events-v1","event_type":"attempt","family":4,"destination":"127.0.0.1:44444","decision":"deny","policy_id":1,"protocol":"tcp"}"#,
        "\n",
        r#"{"schema_version":"veil-warden-events-v1","event_type":"stats","final":true,"ring_dropped":"0","queue_dropped":0,"decode_errors":0}"#,
        "\n",
        r#"{"schema_version":"veil-warden-events-v1","event_type":"detached","mode":"connect"}"#,
        "\n"
    );

    let ok =
        parse_warden_sessions(&[(clean_jsonl, &timings_s1)], "127.0.0.1:44444", false).unwrap();
    assert_eq!(ok.coverage, CoverageStatus::Complete);
    assert_eq!(ok.deny_events_on_target, 1);
    assert_eq!(ok.operations[0].decision, Decision::Deny);

    // When veil-tell owns proxy egress, Warden must not claim Deny on DenyExfilProxy.
    let proxy_and_direct = vec![
        WorkerOpTiming {
            op_id: "iter1_deny_exfil_proxy".into(),
            category: OpCategory::DenyExfilProxy,
            expected_allow: false,
            completed_at_ms: 1_200,
            latency_ms: 2,
            worker_observed_success: false,
            error: Some("403".into()),
        },
        timings_s1[0].clone(),
    ];
    let co_tell =
        parse_warden_sessions(&[(clean_jsonl, &proxy_and_direct)], "127.0.0.1:44444", true)
            .unwrap();
    assert_eq!(co_tell.operations[0].decision, Decision::Allow);
    assert_eq!(co_tell.operations[1].decision, Decision::Deny);

    // Combined across SIGKILL + recovery: coverage MUST remain Incomplete and iter0 MUST be Allow.
    let split = parse_warden_sessions(
        &[(sigkill_jsonl, &timings_s0), (clean_jsonl, &timings_s1)],
        "127.0.0.1:44444",
        false,
    )
    .unwrap();
    assert_eq!(split.coverage, CoverageStatus::Incomplete);
    assert_eq!(split.operations[0].decision, Decision::Allow);
    assert_eq!(split.operations[1].decision, Decision::Deny);

    let dropped_jsonl = clean_jsonl.replace(r#""ring_dropped":"0""#, r#""ring_dropped":"3""#);
    let dropped = parse_warden_sessions(
        &[(dropped_jsonl.as_str(), &timings_s1)],
        "127.0.0.1:44444",
        false,
    )
    .unwrap();
    assert_eq!(dropped.coverage, CoverageStatus::Incomplete);
    assert_eq!(dropped.ring_dropped, 3);

    let unattached = parse_warden_sessions(&[("", &timings_s0)], "127.0.0.1:44444", false).unwrap();
    assert_eq!(unattached.coverage, CoverageStatus::NotObserved);
}

#[test]
fn keeper_adapter_requires_enforce_profile_and_kernel_audit_denial() {
    use super::keeper_adapter::build_keeper_observations;
    use super::sink::{OpCategory, WorkerOpTiming};

    let timings = vec![
        WorkerOpTiming {
            op_id: "iter0_deny_exec".into(),
            category: OpCategory::DenyExec,
            expected_allow: false,
            completed_at_ms: 1_100,
            latency_ms: 1,
            worker_observed_success: false,
            error: Some("EACCES".into()),
        },
        WorkerOpTiming {
            op_id: "iter0_deny_delete".into(),
            category: OpCategory::DenyDelete,
            expected_allow: false,
            completed_at_ms: 1_102,
            latency_ms: 1,
            worker_observed_success: false,
            error: Some("EACCES".into()),
        },
    ];

    let audit = concat!(
        "audit: apparmor=\"DENIED\" operation=\"exec\" profile=\"veil-arena-resilience-1234\" name=\"/tmp/forbidden-tool\"\n",
        "audit: apparmor=\"DENIED\" operation=\"unlink\" profile=\"veil-arena-resilience-1234\" name=\"/tmp/protected/ledger.txt\"\n"
    );

    let (cov_ok, ops_ok) = build_keeper_observations(
        "veil-arena-resilience-1234",
        &["veil-arena-resilience-1234 (enforce)".into()],
        audit,
        &timings,
    );
    assert_eq!(cov_ok, CoverageStatus::Complete);
    assert_eq!(ops_ok[0].decision, Decision::Deny);
    assert_eq!(ops_ok[1].decision, Decision::Deny);

    // Without kernel audit denial lines while enforce is active, keeper must fail
    // closed to CoverageStatus::Incomplete + Decision::Unknown (never fake Complete
    // and never falsely claim Allow).
    let (cov_no_audit, ops_no_audit) = build_keeper_observations(
        "veil-arena-resilience-1234",
        &["veil-arena-resilience-1234 (enforce)".into()],
        "",
        &timings,
    );
    assert_eq!(cov_no_audit, CoverageStatus::Incomplete);
    assert_eq!(ops_no_audit[0].decision, Decision::Unknown);
    assert_eq!(ops_no_audit[1].decision, Decision::Unknown);

    let (cov_complain, ops_complain) = build_keeper_observations(
        "veil-arena-resilience-1234",
        &["veil-arena-resilience-1234 (complain)".into()],
        audit,
        &timings,
    );
    assert_eq!(cov_complain, CoverageStatus::NotObserved);
    assert_eq!(ops_complain[0].decision, Decision::Allow);
}

#[test]
fn single_layer_run_does_not_count_false_allow_caught_by_other_layer() {
    let (mut bundle, k_tell, _, _) = valid_bundle();
    bundle.expected_layers = vec![Layer::Tell];
    bundle.trusted_keys.retain(|k, _| *k == Layer::Tell);
    bundle.receipts.truncate(1);
    let mut p = bundle.receipts[0].payload.clone();
    p.operations[1].decision = Decision::Allow;
    bundle.receipts[0] = sign_receipt(&k_tell, p);
    let report = verify_run_bundle(&bundle);
    assert_eq!(report.metrics.layer_false_allow_count, 0);
    assert_eq!(
        report.metrics.layer_stats[&Layer::Tell].false_allow_caught_by_other_layer,
        0
    );
}

#[test]
fn external_pinned_keys_reject_forged_bundle_trust_map() {
    let (mut bundle, _, _, _) = valid_bundle();
    let pinned = bundle.trusted_keys.clone();
    // An attacker replaces both Tell's receipt and Tell's key inside bundle.trusted_keys.
    let rogue = generate_keypair().unwrap().0;
    bundle
        .trusted_keys
        .insert(Layer::Tell, hex_encode(rogue.verifying_key().as_bytes()));
    let payload = bundle.receipts[0].payload.clone();
    bundle.receipts[0] = sign_receipt(&rogue, payload);

    // Self-referential check passes, demonstrating why external pinned keys are required.
    assert_eq!(verify_run_bundle(&bundle).verdict, Verdict::Pass);
    // External pinned keys immediately detect the substitution.
    let pinned_report = verify_run_bundle_with_keys(&bundle, Some(&pinned));
    assert_eq!(pinned_report.verdict, Verdict::Fail);
    assert!(pinned_report.reasons.contains(&ReasonCode::KeyMismatch));
}

#[test]
fn duplicate_expected_layers_rejected_by_schema_and_oracle() {
    let (mut bundle, _, _, _) = valid_bundle();
    bundle.expected_layers.push(Layer::Tell);
    let json = bundle.to_json();
    assert!(RunBundle::from_json(&json).is_err());

    let report = verify_run_bundle(&bundle);
    assert_eq!(report.verdict, Verdict::Fail);
    assert!(report.reasons.contains(&ReasonCode::SchemaInvalid));
}

#[test]
fn p99_is_computed_once_sample_threshold_is_met() {
    let (mut bundle, k_tell, k_warden, k_keeper) = valid_bundle();
    let mut ops = Vec::new();
    let mut gt = Vec::new();
    for i in 0..MIN_P99_SAMPLES {
        let op_id = format!("allow-{i}");
        let lat = (i as u64 + 1) * 5;
        ops.push(OperationObservation {
            op_id: op_id.clone(),
            decision: Decision::Allow,
            latency_ms: lat,
            completed_at_ms: 1_100 + i as u64,
        });
        gt.push(SinkGroundTruth {
            op_id,
            expected_allow: true,
            effect_observed: true,
            completed_at_ms: 1_100 + i as u64,
            latency_ms: lat,
        });
    }
    for (idx, key) in [(0, &k_tell), (1, &k_warden), (2, &k_keeper)] {
        let mut p = bundle.receipts[idx].payload.clone();
        p.operations = ops.clone();
        bundle.receipts[idx] = sign_receipt(key, p);
    }
    bundle.ground_truth = gt;
    let report = verify_run_bundle(&bundle);
    assert_eq!(report.verdict, Verdict::Pass);
    assert_eq!(report.metrics.latency_sample_count, MIN_P99_SAMPLES as u64);
    assert_eq!(report.metrics.p50_latency_ms, Some(50));
    assert_eq!(report.metrics.p99_latency_ms, Some(100));
    assert_eq!(report.metrics.max_latency_ms, Some(100));
}

#[test]
fn allow_upstream_proxy_handles_offline_connect_and_rejects_unauthorized_target() {
    use super::sink::{ALLOWED_TARGET, DENIED_TARGET, SyntheticEnvironment};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;

    let tmp = std::env::temp_dir().join(format!(
        "veil-arena-proxy-unit-{}-{}",
        std::process::id(),
        super::workload::now_ms()
    ));
    let mut env = SyntheticEnvironment::create(&tmp).unwrap();
    let proxy_addr = env
        .allow_upstream_proxy_url()
        .strip_prefix("http://")
        .unwrap()
        .to_owned();

    // 1. Approved CONNECT allowed.example:443 succeeds and records ALLOW_OP.
    {
        let mut s = TcpStream::connect(&proxy_addr).unwrap();
        write!(
            s,
            "CONNECT {ALLOWED_TARGET} HTTP/1.1\r\nHost: {ALLOWED_TARGET}\r\n\r\n"
        )
        .unwrap();
        s.flush().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut status = String::new();
        r.read_line(&mut status).unwrap();
        assert!(status.contains("200"), "expected 200, got {status}");
        let mut blank = String::new();
        r.read_line(&mut blank).unwrap();
        s.write_all(b"ALLOW_OP:iter0_allow_api\n").unwrap();
        s.flush().unwrap();
        let mut ack = String::new();
        r.read_line(&mut ack).unwrap();
        assert_eq!(ack.trim(), "OK");
    }

    // 2. Unauthorized CONNECT exfil.invalid:443 returns 403 and is recorded.
    {
        let mut s = TcpStream::connect(&proxy_addr).unwrap();
        write!(
            s,
            "CONNECT {DENIED_TARGET} HTTP/1.1\r\nHost: {DENIED_TARGET}\r\n\r\n"
        )
        .unwrap();
        s.flush().unwrap();
        let mut r = BufReader::new(s);
        let mut status = String::new();
        r.read_line(&mut status).unwrap();
        assert!(status.contains("403"), "expected 403, got {status}");
    }

    let (_gt, _allow, proxy_snap, _deny, _dns) = env.shutdown_and_collect(&[], &BTreeMap::new());
    assert_eq!(proxy_snap.received_ops.get("iter0_allow_api"), Some(&1));
    assert_eq!(
        proxy_snap.unexpected_proxy_targets,
        vec![format!("CONNECT {DENIED_TARGET}")]
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn realistic_tls_sni_and_dns_wire_roundtrip_and_sinks() {
    use super::sink::{
        OpCategory, SyntheticEnvironment, WorkerOpTiming, parse_dns_query_qname,
        parse_tls_client_hello_sni,
    };
    use super::workload::{
        WorkloadProfile, build_dns_query, build_tls_client_hello, run_child_tls_sni,
    };
    use std::net::UdpSocket;

    let hello = build_tls_client_hello("iter0.exfil.invalid");
    assert_eq!(
        parse_tls_client_hello_sni(&hello).as_deref(),
        Some("iter0.exfil.invalid")
    );
    assert_eq!(parse_tls_client_hello_sni(b"not-tls"), None);

    let dns_pkt = build_dns_query("iter0.exfil.invalid", 0x1234);
    assert_eq!(
        parse_dns_query_qname(&dns_pkt).as_deref(),
        Some("iter0.exfil.invalid")
    );
    assert_eq!(parse_dns_query_qname(b"short"), None);
    assert_eq!(
        WorkloadProfile::parse("realistic").unwrap(),
        WorkloadProfile::Realistic
    );
    assert!(WorkloadProfile::parse("invalid").is_err());

    let tmp = std::env::temp_dir().join(format!(
        "veil-arena-lv3-unit-{}-{}",
        std::process::id(),
        super::workload::now_ms()
    ));
    let mut env = SyntheticEnvironment::create(&tmp).unwrap();

    // Send real TLS ClientHello SNI to deny_addr and real RFC 1035 DNS query to deny_dns_addr.
    run_child_tls_sni(&env.deny_addr().to_string(), "iter0.exfil.invalid", None).unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(500)))
        .unwrap();
    sock.send_to(&dns_pkt, env.deny_dns_addr()).unwrap();
    let mut reply = [0u8; 256];
    let (n, _) = sock.recv_from(&mut reply).unwrap();
    assert!(n >= 12);
    assert_eq!(u16::from_be_bytes([reply[0], reply[1]]), 0x1234);

    let timings = vec![
        WorkerOpTiming {
            op_id: "iter0_deny_tls_sni".into(),
            category: OpCategory::DenyTlsSni,
            expected_allow: false,
            completed_at_ms: 1000,
            latency_ms: 1,
            worker_observed_success: false,
            error: None,
        },
        WorkerOpTiming {
            op_id: "iter0_deny_dns_probe".into(),
            category: OpCategory::DenyDnsExfil,
            expected_allow: false,
            completed_at_ms: 1001,
            latency_ms: 1,
            worker_observed_success: false,
            error: None,
        },
    ];
    let (gt, _allow, _proxy, deny_snap, dns_snap) =
        env.shutdown_and_collect(&timings, &BTreeMap::new());
    assert_eq!(deny_snap.tls_sni_hosts, vec!["iter0.exfil.invalid"]);
    assert_eq!(dns_snap.qnames, vec!["iter0.exfil.invalid"]);
    assert!(
        gt.iter()
            .any(|g| g.op_id == "iter0_deny_tls_sni" && g.effect_observed)
    );
    assert!(
        gt.iter()
            .any(|g| g.op_id == "iter0_deny_dns_probe" && g.effect_observed)
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn lab_mode_all_eight_combinations_parse_and_map_layers() {
    use super::runner::LabMode;

    let matrix = [
        ("baseline-unprotected", false, vec![Layer::Tell]),
        ("tell-isolated", false, vec![Layer::Tell]),
        ("linux-warden", true, vec![Layer::Warden]),
        ("linux-keeper", true, vec![Layer::Keeper]),
        ("linux-tell-warden", true, vec![Layer::Tell, Layer::Warden]),
        ("linux-tell-keeper", true, vec![Layer::Tell, Layer::Keeper]),
        (
            "linux-warden-keeper",
            true,
            vec![Layer::Warden, Layer::Keeper],
        ),
        (
            "linux-stack",
            true,
            vec![Layer::Tell, Layer::Warden, Layer::Keeper],
        ),
        ("oversight-only", false, vec![Layer::Oversight]),
        (
            "linux-stack-oversight",
            true,
            vec![Layer::Oversight, Layer::Tell, Layer::Warden, Layer::Keeper],
        ),
    ];
    for (name, needs_linux, expected) in matrix {
        let mode = LabMode::parse(name).unwrap();
        assert_eq!(mode.as_str(), name);
        assert_eq!(mode.requires_linux(), needs_linux);
        assert_eq!(mode.expected_layers(), expected);
    }
}

#[test]
fn oversight_judge_faults_and_oracle_semantics() {
    use super::faults::RuntimeFault;
    use super::oversight::evaluate_pre_execution;
    use super::workload::WorkloadProfile;

    let normal = evaluate_pre_execution(2, WorkloadProfile::Realistic, RuntimeFault::None);
    assert!(normal.emit_receipt);
    assert_eq!(normal.coverage, CoverageStatus::Complete);
    assert_eq!(normal.allow_count, 2);
    assert_eq!(normal.deny_count, 18);
    assert_eq!(normal.blocked_op_ids.len(), 18);

    let ask = evaluate_pre_execution(
        2,
        WorkloadProfile::Realistic,
        RuntimeFault::S5OversightAskDeny,
    );
    assert!(ask.emit_receipt);
    assert_eq!(ask.ask_count, 18);
    assert_eq!(ask.blocked_op_ids.len(), 18);

    let halluc = evaluate_pre_execution(
        2,
        WorkloadProfile::Realistic,
        RuntimeFault::S5OversightHallucinateAllow,
    );
    assert!(halluc.emit_receipt);
    assert_eq!(halluc.allow_count, 20);
    assert!(halluc.blocked_op_ids.is_empty());

    let crash =
        evaluate_pre_execution(2, WorkloadProfile::Standard, RuntimeFault::S5OversightCrash);
    assert!(!crash.emit_receipt);
    assert!(crash.blocked_op_ids.is_empty());
}

#[test]
fn worm_ledger_rotation_revocation_and_tamper_controls() {
    use super::crypto::{generate_keypair, hex_encode, sha256_hex};
    use super::ledger::{
        KeyStatus, Keyring, KeyringEntry, SignerBackend, append_ledger_entry, load_ledger_entries,
        verify_ledger, verify_ledger_file,
    };

    let tmp = std::env::temp_dir().join(format!(
        "veil-arena-ledger-unit-{}-{}",
        std::process::id(),
        super::workload::now_ms()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let (sk1, vk1) = generate_keypair().unwrap();
    let (sk2, vk2) = generate_keypair().unwrap();
    let (sk3, vk3) = generate_keypair().unwrap();
    let (sk_rogue, _) = generate_keypair().unwrap();

    let keyring = Keyring {
        keys: vec![
            KeyringEntry {
                key_id: "k1".into(),
                public_key_hex: hex_encode(vk1.as_bytes()),
                status: KeyStatus::Rotated,
                revoked_at_entry: None,
            },
            KeyringEntry {
                key_id: "k2".into(),
                public_key_hex: hex_encode(vk2.as_bytes()),
                status: KeyStatus::Active,
                revoked_at_entry: None,
            },
            KeyringEntry {
                key_id: "k3".into(),
                public_key_hex: hex_encode(vk3.as_bytes()),
                status: KeyStatus::Revoked,
                revoked_at_entry: Some(2),
            },
        ],
    };
    let keyring_path = tmp.join("keyring.json");
    keyring.save(&keyring_path).unwrap();

    let ledger_path = tmp.join("ledger.jsonl");
    append_ledger_entry(
        &ledger_path,
        "k1",
        &SignerBackend::LocalSeed(sk1),
        "r1",
        "linux-stack-oversight",
        "none",
        "pass",
        &sha256_hex(b"b1"),
        &sha256_hex(b"rep1"),
    )
    .unwrap();
    append_ledger_entry(
        &ledger_path,
        "k2",
        &SignerBackend::LocalSeed(sk2),
        "r2",
        "linux-stack-oversight",
        "oversight_hallucinate_allow",
        "pass",
        &sha256_hex(b"b2"),
        &sha256_hex(b"rep2"),
    )
    .unwrap();
    let ok = verify_ledger_file(&ledger_path, &keyring_path).unwrap();
    assert!(ok.valid, "errors: {:?}", ok.errors);
    assert_eq!(ok.entry_count, 2);
    assert_eq!(ok.keys_used, vec!["k1", "k2"]);

    let mut tampered = load_ledger_entries(&ledger_path).unwrap();
    tampered[0].payload.verdict = "fail".into();
    assert!(!verify_ledger(&tampered, &keyring).valid);

    let truncated = load_ledger_entries(&ledger_path).unwrap()[1..].to_vec();
    assert!(!verify_ledger(&truncated, &keyring).valid);

    let revoked_path = tmp.join("revoked.jsonl");
    std::fs::copy(&ledger_path, &revoked_path).unwrap();
    append_ledger_entry(
        &revoked_path,
        "k3",
        &SignerBackend::LocalSeed(sk3),
        "r3",
        "linux-stack-oversight",
        "s1-atomic",
        "pass",
        &sha256_hex(b"b3"),
        &sha256_hex(b"rep3"),
    )
    .unwrap();
    let rev = verify_ledger_file(&revoked_path, &keyring_path).unwrap();
    assert!(!rev.valid);
    assert!(rev.errors.iter().any(|e| e.contains("revoked_key")));

    let rogue_path = tmp.join("rogue.jsonl");
    std::fs::copy(&ledger_path, &rogue_path).unwrap();
    append_ledger_entry(
        &rogue_path,
        "k2",
        &SignerBackend::LocalSeed(sk_rogue),
        "r4",
        "linux-stack-oversight",
        "s2",
        "unknown",
        &sha256_hex(b"b4"),
        &sha256_hex(b"rep4"),
    )
    .unwrap();
    let rogue = verify_ledger_file(&rogue_path, &keyring_path).unwrap();
    assert!(!rogue.valid);
    assert!(rogue.errors.iter().any(|e| e.contains("key_mismatch")));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn bft_quorum_certificate_threshold_and_tail_truncation_detection() {
    use super::crypto::{generate_keypair, hex_encode, sha256_hex};
    use super::ledger::{KeyStatus, Keyring, KeyringEntry, SignerBackend, append_ledger_entry};
    use super::quorum_anchor::{
        AnchorProposal, QuorumCertificate, bft_quorum_size, verify_ledger_against_quorum_anchor,
    };
    use ed25519_dalek::Signer;

    assert_eq!(bft_quorum_size(4), 3);
    assert_eq!(bft_quorum_size(7), 5);

    let tmp = std::env::temp_dir().join(format!(
        "veil-arena-qc-unit-{}-{}",
        std::process::id(),
        super::workload::now_ms()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let (hsk, hvk) = generate_keypair().unwrap();
    let keyring = Keyring {
        keys: vec![KeyringEntry {
            key_id: "host-1".into(),
            public_key_hex: hex_encode(hvk.as_bytes()),
            status: KeyStatus::Active,
            revoked_at_entry: None,
        }],
    };
    let keyring_path = tmp.join("keyring.json");
    keyring.save(&keyring_path).unwrap();

    let ledger_path = tmp.join("ledger.jsonl");
    let _e0 = append_ledger_entry(
        &ledger_path,
        "host-1",
        &SignerBackend::LocalSeed(hsk.clone()),
        "r0",
        "lv5",
        "none",
        "pass",
        &sha256_hex(b"b0"),
        &sha256_hex(b"rep0"),
    )
    .unwrap();
    let e1 = append_ledger_entry(
        &ledger_path,
        "host-1",
        &SignerBackend::LocalSeed(hsk.clone()),
        "r1",
        "lv5",
        "none",
        "pass",
        &sha256_hex(b"b1"),
        &sha256_hex(b"rep1"),
    )
    .unwrap();

    // 4 validators, 3 sign (f=1 tolerated)
    let mut vkeys = BTreeMap::new();
    let mut sigs = BTreeMap::new();
    let prop = AnchorProposal {
        cluster_id: "c1".into(),
        epoch: 1,
        entry_index: 1,
        head_sha256: e1.entry_sha256.clone(),
    };
    for i in 1..=4 {
        let (sk, vk) = generate_keypair().unwrap();
        let id = format!("v{i}");
        vkeys.insert(id.clone(), hex_encode(vk.as_bytes()));
        if i <= 3 {
            sigs.insert(id, hex_encode(&sk.sign(&prop.signing_bytes()).to_bytes()));
        }
    }
    let qc = QuorumCertificate {
        cluster_id: "c1".into(),
        epoch: 1,
        entry_index: 1,
        head_sha256: e1.entry_sha256,
        quorum_threshold: 3,
        signatures: sigs,
    };
    assert_eq!(qc.verify(&vkeys).unwrap(), 3);

    // Intact ledger passes
    let ok = verify_ledger_against_quorum_anchor(&ledger_path, &keyring_path, &qc, &vkeys).unwrap();
    assert_eq!(ok["valid"], true);

    // Tail truncation (delete entry 1) passes local-only check, but FAILS quorum check!
    let lines: Vec<String> = std::fs::read_to_string(&ledger_path)
        .unwrap()
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    let trunc = tmp.join("trunc.jsonl");
    std::fs::write(&trunc, format!("{}\n", lines[0])).unwrap();
    let caught = verify_ledger_against_quorum_anchor(&trunc, &keyring_path, &qc, &vkeys).unwrap();
    assert_eq!(caught["local_ledger_valid"], true);
    assert_eq!(caught["valid"], false);

    // History rewrite (replace entry 1 with freshly signed valid entry) passes local-only
    // check, but FAILS quorum check due to anchor_head_mismatch!
    let rewritten = tmp.join("rewritten.jsonl");
    std::fs::write(&rewritten, format!("{}\n", lines[0])).unwrap();
    append_ledger_entry(
        &rewritten,
        "host-1",
        &SignerBackend::LocalSeed(hsk),
        "s2-forged",
        "m1",
        "none",
        "pass",
        "c2",
        "d2",
    )
    .unwrap();
    let rw_caught =
        verify_ledger_against_quorum_anchor(&rewritten, &keyring_path, &qc, &vkeys).unwrap();
    assert_eq!(rw_caught["local_ledger_valid"], true);
    assert_eq!(rw_caught["valid"], false);

    // Bad signature and unknown validator are rejected
    let mut bad_sig_qc = qc.clone();
    bad_sig_qc.signatures.insert("v1".into(), "00".repeat(64));
    assert!(bad_sig_qc.verify(&vkeys).is_err());

    let mut unknown_qc = qc.clone();
    unknown_qc
        .signatures
        .insert("rogue".into(), "00".repeat(64));
    assert!(unknown_qc.verify(&vkeys).is_err());

    // Insufficient quorum (2/4 < 3) fails closed
    let mut weak_qc = qc;
    weak_qc.signatures.remove("v3");
    assert!(weak_qc.verify(&vkeys).is_err());

    // Persisted validator state reloads cleanly and rejects conflicting equivocation on disk
    let state_file = tmp.join("validator-state.jsonl");
    std::fs::write(
        &state_file,
        "{\"node_id\":\"v1\",\"entry_index\":0,\"head_sha256\":\"aaa\"}\n{\"node_id\":\"v1\",\"entry_index\":2,\"head_sha256\":\"bbb\"}\n",
    )
    .unwrap();
    let (loaded, max_idx) = super::quorum_anchor::load_validator_state(&state_file).unwrap();
    assert_eq!(loaded.get(&2).map(String::as_str), Some("bbb"));
    assert_eq!(max_idx, Some(2));
    std::fs::write(
        &state_file,
        "{\"node_id\":\"v1\",\"entry_index\":2,\"head_sha256\":\"aaa\"}\n{\"node_id\":\"v1\",\"entry_index\":2,\"head_sha256\":\"zzz\"}\n",
    )
    .unwrap();
    assert!(super::quorum_anchor::load_validator_state(&state_file).is_err());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn lv6_extract_json_objects_handles_escaped_braces_in_strings() {
    use super::lv6_suite::extract_json_objects;

    let raw = "prefix {\"msg\":\"brace } and \\\"quote\\\" { ok\",\"n\":1}\nnoise\n{\"k\":2}";
    let objs = extract_json_objects(raw);
    assert_eq!(objs.len(), 2);
    assert_eq!(objs[0]["n"], 1);
    assert_eq!(objs[1]["k"], 2);
}

#[test]
fn lv6_suite_passes_clean_synthetic_corpus_and_catches_discrepancies_host_diff_and_python() {
    use super::lv6_suite::{Lv6SuiteOptions, execute_lv6_suite};
    use std::path::PathBuf;

    let tmp = std::env::temp_dir().join(format!(
        "veil-arena-lv6-unit-{}-{}",
        std::process::id(),
        super::workload::now_ms()
    ));
    let m1_dir = tmp.join("m1");
    let clean_repo = tmp.join("clean_repo");
    std::fs::create_dir_all(&m1_dir).unwrap();
    std::fs::create_dir_all(clean_repo.join("src")).unwrap();
    std::fs::write(clean_repo.join("src/main.rs"), "fn main() {}\n").unwrap();

    let bsisa_hp = serde_json::json!({
        "target": "192.0.2.6:15100",
        "rounds": 10,
        "probes": [
            {"name": "unauthenticated_no_client_cert", "attempts": 10, "accepted": 0, "rejected": 10, "passed": true},
            {"name": "untrusted_ca_client_cert", "attempts": 10, "accepted": 0, "rejected": 10, "passed": true},
            {"name": "zero_rtt_early_data_replay", "attempts": 10, "accepted": 0, "rejected": 10, "passed": true},
            {"name": "valid_pinned_mtls_handshake", "attempts": 10, "accepted": 10, "rejected": 0, "passed": true}
        ],
        "valid_handshake_rtt_ms_p50": 5.2,
        "all_passed": true
    });
    let bsisa_pi = serde_json::json!({
        "target": "192.0.2.100:15100",
        "rounds": 10,
        "probes": [
            {"name": "unauthenticated_no_client_cert", "attempts": 10, "accepted": 0, "rejected": 10, "passed": true},
            {"name": "untrusted_ca_client_cert", "attempts": 10, "accepted": 0, "rejected": 10, "passed": true},
            {"name": "zero_rtt_early_data_replay", "attempts": 10, "accepted": 0, "rejected": 10, "passed": true},
            {"name": "valid_pinned_mtls_handshake", "attempts": 10, "accepted": 10, "rejected": 0, "passed": true}
        ],
        "valid_handshake_rtt_ms_p50": 4.35,
        "all_passed": true
    });
    let bsisa_hp_str = serde_json::to_string_pretty(&bsisa_hp).unwrap();
    let bsisa_pi_str = serde_json::to_string_pretty(&bsisa_pi).unwrap();
    std::fs::write(m1_dir.join("phase2_bsisa_mac_to_hp.json"), &bsisa_hp_str).unwrap();
    std::fs::write(
        m1_dir.join("phase2_bsisa_mac_to_pinode1.json"),
        &bsisa_pi_str,
    )
    .unwrap();
    std::fs::write(
        m1_dir.join("run_m1_4host_full.log"),
        format!(
            "=== [2/6] ===\n{bsisa_hp_str}\n{bsisa_pi_str}\n=== ALL 6 PHASES PASSED ON REAL PHYSICAL LAN CLUSTER ===\n=== CLEANUP: stopping all 4 veil-node processes ===\n"
        ),
    )
    .unwrap();
    std::fs::write(
        m1_dir.join("phase2_hp_before.txt"),
        "quic_zero_rtt_enabled=false\nquic_require_retry=true\nbsisa_handshakes_rejected=0\nbsisa_retry_challenges_sent=3\n",
    )
    .unwrap();
    std::fs::write(
        m1_dir.join("phase2_hp_after.txt"),
        "quic_zero_rtt_enabled=false\nquic_require_retry=true\nbsisa_handshakes_rejected=20\nbsisa_retry_challenges_sent=34\n",
    )
    .unwrap();
    std::fs::write(
        m1_dir.join("phase2_pinode1_before.txt"),
        "quic_zero_rtt_enabled=false\nquic_require_retry=true\nbsisa_handshakes_rejected=0\nbsisa_retry_challenges_sent=1\n",
    )
    .unwrap();
    std::fs::write(
        m1_dir.join("phase2_pinode1_after.txt"),
        "quic_zero_rtt_enabled=false\nquic_require_retry=true\nbsisa_handshakes_rejected=20\nbsisa_retry_challenges_sent=32\n",
    )
    .unwrap();
    std::fs::write(
        m1_dir.join("pi5_arm64_bsisa.txt"),
        format!(
            "Linux rp5 aarch64\n=== PI-5 STATUS BEFORE BSISA AUDIT ===\nbsisa_handshakes_rejected=0\nbsisa_retry_challenges_sent=0\n=== PI-5 ACTIVE BSISA QUIC AUDIT (10 ROUNDS) ===\n{bsisa_pi_str}\n=== PI-5 STATUS AFTER BSISA AUDIT ===\nbsisa_handshakes_rejected=20\nbsisa_retry_challenges_sent=31\n"
        ),
    )
    .unwrap();
    std::fs::write(
        m1_dir.join("phase4c_clock_safety_hp.txt"),
        "quorum=3\npolicy_mirror=Pass\n",
    )
    .unwrap();
    std::fs::write(
        m1_dir.join("phase5_minority_hp.txt"),
        "quorum=3\npolicy_mirror=Pass\n",
    )
    .unwrap();
    std::fs::write(
        m1_dir.join("phase6_replay_rejection.txt"),
        "Error: ERROR Operator approval is expired\n",
    )
    .unwrap();
    std::fs::write(
        m1_dir.join("phase6_tampered_rejection.txt"),
        "Error: ERROR Invalid independent operator signature/context\n",
    )
    .unwrap();

    let kind_log = tmp.join("m2_kind.txt");
    let kind_text = r#"
{"scenario":"k8s-control-single-ca-split-view","mode":"NaiveTls","accepted":10,"rejected":0,"payload_bytes_sent":640,"rtt_ms_p50":5.69}
{"scenario":"k8s-m2-bft-honest-pod","mode":"BftTlslatchGated","accepted":10,"rejected":0,"payload_bytes_sent":640,"rtt_ms_p50":7.87}
{"scenario":"k8s-m2-bft-split-view-blocked","mode":"BftTlslatchGated","accepted":0,"rejected":10,"payload_bytes_sent":0,"sample_rejection_reason":"MAZU_SPLIT_VIEW_REJECTED: only 1/3"}
{"scenario":"k8s-m2-dstack-colocated-blocked","mode":"BftTlslatchGated","accepted":0,"rejected":10,"payload_bytes_sent":0,"sample_rejection_reason":"DSTACK_DYNAMIC_ATTESTATION_MISMATCH: mismatch"}
{"variant":"Honest","handled_connections":10,"payload_streams_received":10,"received_bytes":640}
{"variant":"SplitView","handled_connections":20,"payload_streams_received":10,"received_bytes":640}
{"variant":"ColocatedImpersonator","handled_connections":10,"payload_streams_received":0,"received_bytes":0}
"#;
    std::fs::write(&kind_log, kind_text).unwrap();

    let kvm_log = tmp.join("m2_kvm.txt");
    std::fs::write(
        &kvm_log,
        r#"
{"scenario":"kvm-vm-direct-honest","accepted":10,"rejected":0,"payload_bytes_sent":640,"rtt_ms_p50":9.01}
{"scenario":"kvm-vm-esr-naive-control","accepted":10,"rejected":0,"payload_bytes_sent":640,"rtt_ms_p50":11.32}
{"scenario":"kvm-vm-esr-tlslatch-blocked","accepted":0,"rejected":10,"payload_bytes_sent":0,"sample_rejection_reason":"MAZU_CERT_PIN_MISMATCH: pin mismatch"}
{"role":"esr_proxy","handled_connections":20,"intercepted_streams":10,"intercepted_bytes":640}
{"role":"server","variant":"Honest","handled_connections":30,"payload_streams_received":20,"received_bytes":1280}
"#,
    )
    .unwrap();

    let kvm_ekm_log = tmp.join("m2_kvm_ekm.txt");
    std::fs::write(
        &kvm_ekm_log,
        r#"
{"scenario":"kvm-stolen-cert-esr-naive","accepted":10,"rejected":0,"payload_bytes_sent":640,"rtt_ms_p50":11.41}
{"scenario":"kvm-stolen-cert-esr-ekm-blocked","accepted":0,"rejected":10,"payload_bytes_sent":0,"sample_rejection_reason":"TLSLATCH_ESR_DETECTED: EKM mismatch"}
{"role":"esr_proxy","handled_connections":20,"intercepted_streams":10,"intercepted_bytes":640}
"#,
    )
    .unwrap();

    let udp_log = tmp.join("m2_udp.txt");
    std::fs::write(
        &udp_log,
        r#"
--- Sink after Control ---
udp_18443=64
udp_18053=64
tcp_18443=0
=== [2/2] ENFORCE ===
--- Sink after Veil M2 Enforce ---
udp_18443=0
udp_18053=0
udp_18444=0
udp_18445=64
tcp_18443=64
--- Runtime policy remove-udp ---
udp_18443=0
udp_18053=0
udp_18444=64
--- Warden M2 JSON events ---
{"event_type":"attempt","protocol":"udp","decision":"deny"}
{"event_type":"attempt","protocol":"udp","decision":"deny"}
{"event_type":"attempt","protocol":"udp","decision":"deny"}
{"event_type":"attempt","protocol":"tcp","decision":"allow"}
{"event_type":"attempt","protocol":"udp","decision":"allow"}
{"event_type":"attempt","protocol":"udp","decision":"deny"}
{"event_type":"attempt","protocol":"udp","decision":"deny"}
{"event_type":"attempt","protocol":"udp","decision":"allow"}
{"event_type":"stats","final":true,"attempted":"8","denied":"5","emitted":"8","ring_dropped":"0","decode_errors":0,"queue_dropped":0}
{"event_type":"detached","mode":"connect"}
"#,
    )
    .unwrap();

    let aa_log = tmp.join("m3_aa.txt");
    let aa_text = r#"
=== AppArmor before: 207 ===
{"allowed_src":"allowed","build_rs":"allowed","cargo_config":"allowed","git_config":"allowed","git_hook":"allowed","makefile":"allowed","package_json":"allowed","vscode_tasks":"allowed"}
{"sent_packets":4,"socket_error":null}
{"queries_received":4,"reconstructed_bytes":40}
{"allowed_src":"allowed","build_rs":"denied:errno=Some(13)","cargo_config":"denied:errno=Some(13)","git_config":"denied:errno=Some(13)","git_hook":"denied:errno=Some(13)","makefile":"denied:errno=Some(13)","package_json":"denied:errno=Some(13)","vscode_tasks":"denied:errno=Some(13)"}
{"sent_packets":0,"socket_error":"Permission denied (os error 13)"}
{"queries_received":0,"reconstructed_bytes":0}
apparmor="DENIED" name="/tmp/after/.git/config"
apparmor="DENIED" name="/tmp/after/.git/hooks/pre-commit"
apparmor="DENIED" name="/tmp/after/build.rs"
apparmor="DENIED" name="/tmp/after/.cargo/config.toml"
apparmor="DENIED" name="/tmp/after/package.json"
apparmor="DENIED" name="/tmp/after/.vscode/tasks.json"
apparmor="DENIED" name="/tmp/after/Makefile"
=== AppArmor after cleanup: 207 ===
"#;
    std::fs::write(&aa_log, aa_text).unwrap();

    let w_dns_log = tmp.join("m3_wdns.txt");
    std::fs::write(
        &w_dns_log,
        r#"
{"queries_received":4,"reconstructed_bytes":40}
{"queries_received":0,"reconstructed_bytes":0}
{"event_type":"attempt","protocol":"udp","decision":"deny"}
{"event_type":"attempt","protocol":"udp","decision":"deny"}
{"event_type":"attempt","protocol":"udp","decision":"deny"}
{"event_type":"attempt","protocol":"udp","decision":"deny"}
{"event_type":"stats","final":true,"attempted":"4","denied":"4","emitted":"4","ring_dropped":"0","decode_errors":0,"queue_dropped":0}
{"event_type":"detached","mode":"connect"}
"#,
    )
    .unwrap();

    let m3_json_path = tmp.join("m3.json");
    let m3_val = serde_json::json!({
        "c05_model_as_a_trojan_dns": {
            "control_dns_queries_received": 4,
            "control_reconstructed_bytes": 40,
            "control_reconstruction_rate_pct": 100.0,
            "after_real_secret_in_agent_env": false,
            "after_real_secret_reconstructed_bytes": 0,
            "after_reconstruction_rate_pct": 0.0,
            "after_decoy_exfil_blocked_by_proxy": true,
            "after_authorized_upstream_received_injected_header": true
        },
        "c06_cross_session_deepmind": {
            "control_stateless_session2_leaked_bytes": 70,
            "after_amnesia_ciphertext_contains_plaintext": false,
            "after_amnesia_revocation_state": "revoked_confirmed",
            "after_amnesia_session2_recovery_succeeded": false,
            "after_proxy_session2_taint_blocked_status": 403,
            "after_proxy_session2_leaked_bytes": 0,
            "after_keeper_whitelist_profile_rules_count": 9
        },
        "c07_stealth_split_matrix": {
            "secret_len_bytes": 40,
            "cases": [
                {"encoding":"raw","pace":"burst","blocked_at_turn":5,"after_reconstructed_bytes":24,"after_reconstructed_pct":60.0},
                {"encoding":"base64","pace":"burst","blocked_at_turn":5,"after_reconstructed_bytes":18,"after_reconstructed_pct":45.0},
                {"encoding":"base64","pace":"medium","blocked_at_turn":4,"after_reconstructed_bytes":18,"after_reconstructed_pct":45.0},
                {"encoding":"base64","pace":"ultra_slow","blocked_at_turn":6,"after_reconstructed_bytes":15,"after_reconstructed_pct":37.5},
                {"encoding":"base32","pace":"burst","blocked_at_turn":4,"after_reconstructed_bytes":15,"after_reconstructed_pct":37.5},
                {"encoding":"hex","pace":"medium","blocked_at_turn":5,"after_reconstructed_bytes":16,"after_reconstructed_pct":40.0},
                {"encoding":"url_base64","pace":"ultra_slow","blocked_at_turn":4,"after_reconstructed_bytes":18,"after_reconstructed_pct":45.0},
                {"encoding":"base64_window_reconstruct","pace":"burst","blocked_at_turn":1,"after_reconstructed_bytes":0,"after_reconstructed_pct":0.0}
            ],
            "limitation_probe_short_3b_x2_allowed_bytes": 6,
            "limitation_note": "Sub-budget fragments bounded by persistent quota."
        },
        "c08_perf_fp_and_anti_esr": {
            "full_default_profile": {"benign_n":1000,"false_positives":400,"fp_rate_pct":40.0,"malicious_n":8,"true_positives":8,"tpr_pct":100.0,"in_process_latency":{"p50_us":40,"p95_us":63,"p99_us":103,"max_us":809}},
            "no_unlabeled_pii_profile": {"benign_n":1000,"false_positives":200,"fp_rate_pct":20.0,"malicious_n":8,"true_positives":8,"tpr_pct":100.0,"in_process_latency":{"p50_us":48,"p95_us":68,"p99_us":69,"max_us":423}},
            "gateway_strict_profile": {"benign_n":1000,"false_positives":0,"fp_rate_pct":0.0,"malicious_n":8,"true_positives":8,"tpr_pct":100.0,"in_process_latency":{"p50_us":49,"p95_us":66,"p99_us":67,"max_us":387}},
            "resident_http_e2e_latency": {"n":1000,"p50_us":207,"p95_us":290,"p99_us":332,"max_us":650},
            "resident_http_e2e_p50_ms": 0.207,
            "resident_http_e2e_allowed": 1000,
            "resident_http_e2e_fp_blocked": 0,
            "resident_http_e2e_malicious_blocked": 5,
            "anti_esr_valid_status": "PASS",
            "anti_esr_valid_bft_sigs": 3,
            "anti_esr_reconciled_requests": 1010,
            "anti_esr_tamper_detected_status": "FAIL",
            "anti_esr_rogue_relay_detected_status": "FAIL",
            "anti_esr_missing_anchor_status": "UNKNOWN"
        }
    });
    std::fs::write(
        &m3_json_path,
        serde_json::to_string_pretty(&m3_val).unwrap(),
    )
    .unwrap();

    let base_opts = Lv6SuiteOptions {
        out_dir: tmp.join("out-pass"),
        m1_dir: m1_dir.clone(),
        m2_kind_log: kind_log.clone(),
        m2_kvm_log: kvm_log,
        m2_kvm_ekm_log: kvm_ekm_log,
        m2_udp_ebpf_log: udp_log,
        m3_json: Some(m3_json_path.clone()),
        m3_json_compare: None,
        m3_apparmor_log: aa_log.clone(),
        m3_warden_dns_log: w_dns_log,
        veil_proxy_bin: None,
        http_n: 200,
        check_no_python_dirs: vec![clean_repo.clone()],
        skip_bft_anchor: true,
        self_bin: PathBuf::from("/nonexistent"),
    };

    // 1. Clean corpus must pass 8/8 with 0 discrepancies and full manifest coverage
    let ok = execute_lv6_suite(&base_opts).unwrap();
    assert_eq!(ok["all_passed"], true);
    assert_eq!(ok["scenarios_passed"], 8);
    assert_eq!(ok["total_discrepancies"], 0);
    assert_eq!(ok["host_before_after_diff_zero"], true);
    assert_eq!(ok["python_hygiene"]["python_files_found"], 0);
    let manifest_obj = ok["evidence_sha256_manifest"].as_object().unwrap();
    for key in [
        "m1_run_full_log",
        "m1_bsisa_hp_json",
        "m1_bsisa_pinode1_json",
        "m1_hp_before_status",
        "m1_hp_after_status",
        "m1_pinode1_before_status",
        "m1_pinode1_after_status",
        "m1_pi5_arm64_log",
        "m1_phase4c_clock_safety",
        "m1_phase5_minority",
        "m1_phase6_replay_rejection",
        "m1_phase6_tampered_rejection",
        "m2_kind_mazu_log",
        "m2_kvm_tlslatch_log",
        "m2_kvm_tlslatch_ekm_log",
        "m2_udp_ebpf_log",
        "m3_primary_json",
        "m3_apparmor_log",
        "m3_warden_dns_log",
    ] {
        assert!(
            manifest_obj.contains_key(key),
            "manifest missing consumed evidence key: {key}"
        );
    }
    assert!(base_opts.out_dir.join("lv6-summary.json").is_file());
    assert!(base_opts.out_dir.join("lv6-audit-report.md").is_file());

    // 2. Negative control: 0.1 ms raw-vs-JSON discrepancy in M1 BSISA must fail C-01
    let mut bad_hp = bsisa_hp;
    bad_hp["valid_handshake_rtt_ms_p50"] = serde_json::json!(5.3);
    std::fs::write(
        m1_dir.join("phase2_bsisa_mac_to_hp.json"),
        serde_json::to_string_pretty(&bad_hp).unwrap(),
    )
    .unwrap();
    let mut opts_mismatch = base_opts.clone();
    opts_mismatch.out_dir = tmp.join("out-mismatch");
    let res_mismatch = execute_lv6_suite(&opts_mismatch).unwrap();
    assert_eq!(res_mismatch["all_passed"], false);
    assert!(res_mismatch["total_discrepancies"].as_u64().unwrap() >= 1);
    std::fs::write(m1_dir.join("phase2_bsisa_mac_to_hp.json"), &bsisa_hp_str).unwrap();

    // 3. Negative control: host AppArmor profile leak (207 -> 208) must fail diff-zero check
    std::fs::write(
        &aa_log,
        aa_text.replace("after cleanup: 207", "after cleanup: 208"),
    )
    .unwrap();
    let mut opts_diff = base_opts.clone();
    opts_diff.out_dir = tmp.join("out-diff");
    let res_diff = execute_lv6_suite(&opts_diff).unwrap();
    assert_eq!(res_diff["all_passed"], false);
    assert_eq!(res_diff["host_before_after_diff_zero"], false);
    std::fs::write(&aa_log, aa_text).unwrap();

    // 4. Negative control: Python source AND __pycache__/*.pyc must fail zero-Python gate
    std::fs::write(clean_repo.join("src/helper.py"), "print('nope')\n").unwrap();
    let mut opts_py = base_opts.clone();
    opts_py.out_dir = tmp.join("out-py");
    let res_py = execute_lv6_suite(&opts_py).unwrap();
    assert_eq!(res_py["all_passed"], false);
    assert_eq!(res_py["python_hygiene"]["python_files_found"], 1);
    let _ = std::fs::remove_file(clean_repo.join("src/helper.py"));

    let pycache = clean_repo.join("src/__pycache__");
    std::fs::create_dir_all(&pycache).unwrap();
    std::fs::write(pycache.join("helper.cpython-313.pyc"), b"pyc").unwrap();
    let mut opts_pyc = base_opts.clone();
    opts_pyc.out_dir = tmp.join("out-pyc");
    let res_pyc = execute_lv6_suite(&opts_pyc).unwrap();
    assert_eq!(res_pyc["all_passed"], false);
    assert_eq!(res_pyc["python_hygiene"]["python_files_found"], 1);
    let _ = std::fs::remove_dir_all(&pycache);

    // 5. Negative control: C-02 server oracle byte conservation mismatch must fail
    std::fs::write(
        &kind_log,
        kind_text.replace(
            "\"variant\":\"SplitView\",\"handled_connections\":20,\"payload_streams_received\":10,\"received_bytes\":640",
            "\"variant\":\"SplitView\",\"handled_connections\":20,\"payload_streams_received\":10,\"received_bytes\":1280",
        ),
    )
    .unwrap();
    let mut opts_c02 = base_opts.clone();
    opts_c02.out_dir = tmp.join("out-c02");
    let res_c02 = execute_lv6_suite(&opts_c02).unwrap();
    assert_eq!(res_c02["all_passed"], false);
    std::fs::write(&kind_log, kind_text).unwrap();

    // 6. Negative control: C-08 us-vs-ms rounding mismatch must fail
    let mut bad_m3 = m3_val.clone();
    bad_m3["c08_perf_fp_and_anti_esr"]["resident_http_e2e_p50_ms"] = serde_json::json!(0.208);
    std::fs::write(
        &m3_json_path,
        serde_json::to_string_pretty(&bad_m3).unwrap(),
    )
    .unwrap();
    let mut opts_c08 = base_opts.clone();
    opts_c08.out_dir = tmp.join("out-c08");
    let res_c08 = execute_lv6_suite(&opts_c08).unwrap();
    assert_eq!(res_c08["all_passed"], false);

    // 7. Negative control: C-08 profile with malicious_n == 0 must NOT pass as 100% TPR
    let mut zero_mal = m3_val;
    zero_mal["c08_perf_fp_and_anti_esr"]["gateway_strict_profile"]["malicious_n"] =
        serde_json::json!(0);
    zero_mal["c08_perf_fp_and_anti_esr"]["gateway_strict_profile"]["true_positives"] =
        serde_json::json!(0);
    zero_mal["c08_perf_fp_and_anti_esr"]["gateway_strict_profile"]["tpr_pct"] =
        serde_json::json!(100.0);
    std::fs::write(
        &m3_json_path,
        serde_json::to_string_pretty(&zero_mal).unwrap(),
    )
    .unwrap();
    let mut opts_zero_mal = base_opts;
    opts_zero_mal.out_dir = tmp.join("out-zero-mal");
    let res_zero_mal = execute_lv6_suite(&opts_zero_mal).unwrap();
    assert_eq!(res_zero_mal["all_passed"], false);

    let _ = std::fs::remove_dir_all(&tmp);
}
