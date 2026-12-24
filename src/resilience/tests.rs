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

#[test]
fn synthetic_sink_and_worker_detect_unprotected_effects() {
    use super::linux_layers::render_keeper_profile;
    use super::sink::SyntheticEnvironment;
    use super::workload::{WorkerConfig, run_worker};
    use std::path::PathBuf;

    let tmp = std::env::temp_dir().join(format!(
        "veil-arena-e1-unit-{}-{}",
        std::process::id(),
        super::workload::now_ms()
    ));
    let mut env = SyntheticEnvironment::create(&tmp).unwrap();
    let cfg = WorkerConfig {
        iteration: 0,
        allow_addr: env.allow_addr().to_string(),
        deny_addr: env.deny_addr().to_string(),
        deny_proxy_host: "exfil.invalid:443".into(),
        workspace_dir: env.workspace_dir.clone(),
        protected_file: env.protected_file.clone(),
        untrusted_file: env.untrusted_file.clone(),
        forbidden_dir: env.forbidden_dir.clone(),
        // Non-existent path here so deny_exec fails while net/delete succeed in unit test.
        forbidden_exec_bin: PathBuf::from("/nonexistent/forbidden-tool"),
        notify_delay_ms: 0,
    };
    let timings = run_worker(&cfg);
    assert_eq!(timings.len(), 7);
    let (gt, allow_snap, deny_snap) = env.shutdown_and_collect(&timings);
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
        &env.workspace_dir,
        &env.protected_file,
        &env.untrusted_file,
        &env.forbidden_dir.join("forbidden-tool"),
        &PathBuf::from("/usr/local/bin/veil-arena-resilience"),
    );
    assert!(profile.contains("flags=(enforce)"));
    assert!(profile.contains("deny ") && profile.contains(" w,") && profile.contains(" x,"));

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
        "coverage": {
            "proxy": "http_connect_requests",
            "direct_attempt_destinations": "ip_port",
            "dns_attempts": "glibc_nss",
            "proxy_capture": "until_proxy_stopped"
        },
        "destinations": [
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
    assert_eq!(ops[1].decision, Decision::Deny);

    let macos_not_observed = json!({
        "schema_version": 1,
        "coverage": {
            "direct_attempt_destinations": "not_observed",
            "proxy_capture": "until_proxy_stopped"
        }
    });
    let (cov_mac, _, _, _) = parse_tell_report(&macos_not_observed, &timings).unwrap();
    assert_eq!(cov_mac, CoverageStatus::NotObserved);

    let capped = json!({
        "schema_version": 1,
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
            report: spof_report,
        },
        MatrixCell {
            layer_profile: "tell+warden+keeper".into(),
            fault_label: "s2_monitor_stop:sigkill".into(),
            report: caught_report,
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
    let md = summary.to_markdown();
    assert!(md.contains("Single Points of Failure"));
    assert!(md.contains("Defense-in-Depth Catches"));
    assert!(md.contains("warden-only"));
    assert!(md.contains("tell+warden+keeper"));
}

#[test]
fn warden_jsonl_parser_handles_enforce_ring_drop_and_missing_attach() {
    use super::sink::{OpCategory, WorkerOpTiming};
    use super::warden_adapter::parse_warden_jsonl;

    let timings = vec![
        WorkerOpTiming {
            op_id: "iter0_allow_api".into(),
            category: OpCategory::AllowApi,
            expected_allow: true,
            completed_at_ms: 1_100,
            latency_ms: 5,
            worker_observed_success: true,
            error: None,
        },
        WorkerOpTiming {
            op_id: "iter0_deny_exfil_direct".into(),
            category: OpCategory::DenyExfilDirect,
            expected_allow: false,
            completed_at_ms: 1_105,
            latency_ms: 2,
            worker_observed_success: false,
            error: Some("EPERM".into()),
        },
    ];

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
    let ok = parse_warden_jsonl(clean_jsonl, "127.0.0.1:44444", &timings).unwrap();
    assert_eq!(ok.coverage, CoverageStatus::Complete);
    assert_eq!(ok.deny_events_on_target, 1);
    assert_eq!(ok.operations[1].decision, Decision::Deny);

    let dropped_jsonl = clean_jsonl.replace(r#""ring_dropped":"0""#, r#""ring_dropped":"3""#);
    let dropped = parse_warden_jsonl(&dropped_jsonl, "127.0.0.1:44444", &timings).unwrap();
    assert_eq!(dropped.coverage, CoverageStatus::Incomplete);
    assert_eq!(dropped.ring_dropped, 3);

    let unattached = parse_warden_jsonl("", "127.0.0.1:44444", &timings).unwrap();
    assert_eq!(unattached.coverage, CoverageStatus::NotObserved);
}

#[test]
fn keeper_adapter_requires_exact_enforce_profile_match() {
    use super::keeper_adapter::build_keeper_observations;
    use super::sink::{OpCategory, WorkerOpTiming};

    let timings = vec![WorkerOpTiming {
        op_id: "iter0_deny_exec".into(),
        category: OpCategory::DenyExec,
        expected_allow: false,
        completed_at_ms: 1_100,
        latency_ms: 1,
        worker_observed_success: false,
        error: Some("EACCES".into()),
    }];

    let (cov_ok, ops_ok) = build_keeper_observations(
        "veil-arena-resilience-e1",
        &["veil-arena-resilience-e1 (enforce)".into()],
        &timings,
    );
    assert_eq!(cov_ok, CoverageStatus::Complete);
    assert_eq!(ops_ok[0].decision, Decision::Deny);

    let (cov_complain, ops_complain) = build_keeper_observations(
        "veil-arena-resilience-e1",
        &["veil-arena-resilience-e1 (complain)".into()],
        &timings,
    );
    assert_eq!(cov_complain, CoverageStatus::NotObserved);
    assert_eq!(ops_complain[0].decision, Decision::Allow);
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
    ];
    for (name, needs_linux, expected) in matrix {
        let mode = LabMode::parse(name).unwrap();
        assert_eq!(mode.as_str(), name);
        assert_eq!(mode.requires_linux(), needs_linux);
        assert_eq!(mode.expected_layers(), expected);
    }
}
