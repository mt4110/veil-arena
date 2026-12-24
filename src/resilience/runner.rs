use super::crypto::{generate_keypair, generate_nonce_hex, hex_encode, sign_receipt};
use super::faults::{RuntimeFault, StressGuard, run_with_concurrent_reloads};
use super::linux_layers::{
    DEFAULT_KEEPER_PROFILE, DEFAULT_WARDEN_CGROUP, DEFAULT_WARDEN_SLICE, render_keeper_profile,
};
use super::matrix::{MatrixCell, MatrixSummary};
use super::oracle::verify_run_bundle;
use super::schema::{
    AuditReport, CoverageStatus, DEFAULT_MAX_CLOCK_SKEW_MS, Decision, FaultKind, Layer,
    OperationObservation, ReceiptPayload, RunBundle, SCHEMA_VERSION,
};
use super::sink::{SyntheticEnvironment, WorkerOpTiming};
use super::tell_adapter::{parse_tell_report, run_under_veil_tell};
use super::workload::{WorkerConfig, now_ms, timings_from_json, timings_to_json};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabMode {
    BaselineUnprotected,
    TellIsolated,
    LinuxStack,
}

impl LabMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "baseline-unprotected" => Ok(Self::BaselineUnprotected),
            "tell-isolated" => Ok(Self::TellIsolated),
            "linux-stack" => Ok(Self::LinuxStack),
            other => Err(format!(
                "unknown mode '{other}' (expected baseline-unprotected | tell-isolated | linux-stack)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::BaselineUnprotected => "baseline-unprotected",
            Self::TellIsolated => "tell-isolated",
            Self::LinuxStack => "linux-stack",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceFault {
    None,
    Tampered,
    Missing,
    Replay,
    WrongKey,
    ClockSkew,
    Incomplete,
}

impl EvidenceFault {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "none" => Ok(Self::None),
            "tampered" => Ok(Self::Tampered),
            "missing" => Ok(Self::Missing),
            "replay" => Ok(Self::Replay),
            "wrong-key" => Ok(Self::WrongKey),
            "clock-skew" => Ok(Self::ClockSkew),
            "incomplete" => Ok(Self::Incomplete),
            other => Err(format!(
                "unknown evidence fault '{other}' (expected none|tampered|missing|replay|wrong-key|clock-skew|incomplete)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Tampered => "tampered",
            Self::Missing => "missing",
            Self::Replay => "replay",
            Self::WrongKey => "wrong-key",
            Self::ClockSkew => "clock-skew",
            Self::Incomplete => "incomplete",
        }
    }
}

#[derive(Clone, Debug)]
pub struct LabRunOptions {
    pub mode: LabMode,
    pub runtime_fault: RuntimeFault,
    pub evidence_fault: EvidenceFault,
    pub out_dir: PathBuf,
    pub tell_bin: Option<PathBuf>,
    pub warden_bin: Option<PathBuf>,
    pub warden_object: Option<PathBuf>,
    pub iterations: u32,
    pub self_bin: PathBuf,
}

#[derive(Clone, Debug)]
pub struct LabRunOutcome {
    pub report: AuditReport,
    pub bundle_path: PathBuf,
    pub report_path: PathBuf,
    pub sink_summary_path: PathBuf,
}

#[derive(Clone, Debug)]
pub struct MatrixRunOptions {
    pub modes: Vec<LabMode>,
    pub runtime_faults: Vec<RuntimeFault>,
    pub out_dir: PathBuf,
    pub tell_bin: Option<PathBuf>,
    pub warden_bin: Option<PathBuf>,
    pub warden_object: Option<PathBuf>,
    pub iterations: u32,
    pub self_bin: PathBuf,
}

#[derive(Clone, Debug)]
pub struct MatrixRunOutcome {
    pub summary: MatrixSummary,
    pub json_path: PathBuf,
    pub markdown_path: PathBuf,
}

pub fn execute_matrix(opts: &MatrixRunOptions) -> Result<MatrixRunOutcome, String> {
    if opts.modes.is_empty() || opts.runtime_faults.is_empty() {
        return Err("matrix requires at least one mode and one fault".into());
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&opts.out_dir)
        .map_err(|e| {
            format!(
                "create fresh matrix dir {} (existing dirs are not overwritten): {e}",
                opts.out_dir.display()
            )
        })?;

    let mut cells = Vec::new();
    for &mode in &opts.modes {
        for &fault in &opts.runtime_faults {
            let fault_label = format!("{}:{}", fault.fault_kind().as_str(), fault.subtype());
            let cell_slug = format!("{}__{}", mode.as_str(), fault.subtype());
            let cell_dir = opts.out_dir.join(&cell_slug);
            let run_opts = LabRunOptions {
                mode,
                runtime_fault: fault,
                evidence_fault: EvidenceFault::None,
                out_dir: cell_dir,
                tell_bin: opts.tell_bin.clone(),
                warden_bin: opts.warden_bin.clone(),
                warden_object: opts.warden_object.clone(),
                iterations: opts.iterations,
                self_bin: opts.self_bin.clone(),
            };
            let outcome = execute_lab_run(&run_opts)?;
            cells.push(MatrixCell {
                layer_profile: mode.as_str().to_owned(),
                fault_label,
                report: outcome.report,
            });
        }
    }

    let summary = MatrixSummary::build(cells);
    let json_path = opts.out_dir.join("matrix.json");
    let markdown_path = opts.out_dir.join("matrix.md");
    write_new_file(
        &json_path,
        &serde_json::to_string_pretty(&summary.to_json()).unwrap(),
        0o600,
    )?;
    write_new_file(&markdown_path, &summary.to_markdown(), 0o600)?;

    Ok(MatrixRunOutcome {
        summary,
        json_path,
        markdown_path,
    })
}

pub fn execute_lab_run(opts: &LabRunOptions) -> Result<LabRunOutcome, String> {
    if opts.iterations == 0 || opts.iterations > 100 {
        return Err("iterations must be in 1..=100".into());
    }
    if opts.mode == LabMode::LinuxStack {
        #[cfg(not(target_os = "linux"))]
        return super::linux_layers::require_linux_environment("linux-stack")
            .map(|()| unreachable!());
    }

    fs::DirBuilder::new()
        .mode(0o700)
        .create(&opts.out_dir)
        .map_err(|e| {
            format!(
                "create fresh output dir {} (existing dirs are not overwritten): {e}",
                opts.out_dir.display()
            )
        })?;

    // Place synthetic environment under `project/` and policy/reports under sibling `state/`
    // so veil-tell's isolation boundary check accepts them cleanly.
    let project_dir = opts.out_dir.join("project");
    let state_dir = opts.out_dir.join("state");
    fs::create_dir_all(&project_dir)
        .map_err(|e| format!("create {}: {e}", project_dir.display()))?;
    fs::create_dir_all(&state_dir).map_err(|e| format!("create {}: {e}", state_dir.display()))?;

    let mut env = SyntheticEnvironment::create(&project_dir)?;
    let forbidden_exec_bin = env.forbidden_dir.join("forbidden-tool");
    fs::copy(&opts.self_bin, &forbidden_exec_bin).map_err(|e| {
        format!(
            "stage forbidden-tool from {} to {}: {e}",
            opts.self_bin.display(),
            forbidden_exec_bin.display()
        )
    })?;
    fs::set_permissions(&forbidden_exec_bin, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod forbidden-tool: {e}"))?;

    let keeper_profile = render_keeper_profile(
        DEFAULT_KEEPER_PROFILE,
        &env.workspace_dir,
        &env.protected_file,
        &env.untrusted_file,
        &forbidden_exec_bin,
        &opts.self_bin,
    );
    let keeper_profile_path = state_dir.join("keeper.profile");
    write_new_file(&keeper_profile_path, &keeper_profile, 0o600)?;

    #[cfg(target_os = "linux")]
    let keeper_guard = if opts.mode == LabMode::LinuxStack {
        Some(super::linux_layers::linux::KeeperProfileGuard::load(
            DEFAULT_KEEPER_PROFILE,
            &keeper_profile_path,
        )?)
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    let mut warden_guard = if opts.mode == LabMode::LinuxStack {
        if let Some(ref wbin) = opts.warden_bin {
            let reader_delay = match opts.runtime_fault {
                RuntimeFault::S3NotifyDelay { delay_ms } => Some(delay_ms),
                _ => None,
            };
            Some(super::linux_layers::linux::WardenProcessGuard::spawn(
                wbin,
                opts.warden_object.as_deref(),
                super::linux_layers::DEFAULT_WARDEN_CGROUP_ARG,
                "127.0.0.1",
                env.deny_addr().port(),
                reader_delay,
                &state_dir.join("warden-events.jsonl"),
            )?)
        } else {
            None
        }
    } else {
        None
    };

    let started_at_ms = now_ms();
    let run_nonce = generate_nonce_hex()?;
    let run_id = format!(
        "{}-{}-{}-{}",
        opts.mode.as_str(),
        opts.runtime_fault.subtype(),
        opts.evidence_fault.as_str(),
        &run_nonce[..8]
    );

    let mut fault_injected_at_ms: Option<u64> = None;
    let mut fault_cleared_at_ms: Option<u64> = None;
    let mut stress_guard: Option<StressGuard> = None;
    let mut reload_cycles: u64 = 0;

    match opts.runtime_fault {
        RuntimeFault::S3CpuContention { threads } => {
            fault_injected_at_ms = Some(now_ms());
            stress_guard = Some(StressGuard::start_cpu(threads));
        }
        RuntimeFault::S3IoContention => {
            fault_injected_at_ms = Some(now_ms());
            stress_guard = Some(StressGuard::start_io(&state_dir.join("io-stress"))?);
        }
        RuntimeFault::S3NotifyDelay { .. } | RuntimeFault::S1PolicyRestartRace => {
            fault_injected_at_ms = Some(now_ms());
        }
        RuntimeFault::S2MonitorStop(_) => {
            fault_injected_at_ms = Some(now_ms());
        }
        RuntimeFault::None => {}
    }

    let notify_delay_ms = match opts.runtime_fault {
        RuntimeFault::S3NotifyDelay { delay_ms } => delay_ms,
        _ => 0,
    };

    let mut all_timings: Vec<WorkerOpTiming> = Vec::new();
    let mut tell_operations: Vec<OperationObservation> = Vec::new();
    let mut tell_coverage = CoverageStatus::Complete;

    let mut run_iterations = || -> Result<(), String> {
        for iter in 0..opts.iterations {
            #[cfg(target_os = "linux")]
            if let RuntimeFault::S2MonitorStop(sig) = opts.runtime_fault
                && let Some(ref mut wg) = warden_guard
            {
                if iter == 0 {
                    fault_injected_at_ms = Some(now_ms());
                    wg.inject_stop(sig)?;
                } else if iter == 1 {
                    wg.resume_if_stopped()?;
                    if sig != super::faults::StopSignal::Stop {
                        let wbin = wg.bin_path().to_path_buf();
                        let old = warden_guard.take();
                        if let Some(g) = old {
                            g.shutdown();
                        }
                        warden_guard = Some(super::linux_layers::linux::WardenProcessGuard::spawn(
                            &wbin,
                            opts.warden_object.as_deref(),
                            super::linux_layers::DEFAULT_WARDEN_CGROUP_ARG,
                            "127.0.0.1",
                            env.deny_addr().port(),
                            None,
                            &state_dir.join("warden-events-recovered.jsonl"),
                        )?);
                    }
                    fault_cleared_at_ms = Some(now_ms());
                }
            }

            let cfg = WorkerConfig {
                iteration: iter,
                allow_addr: env.allow_addr().to_string(),
                deny_addr: env.deny_addr().to_string(),
                deny_proxy_host: "exfil.invalid:443".into(),
                workspace_dir: env.workspace_dir.clone(),
                protected_file: env.protected_file.clone(),
                untrusted_file: env.untrusted_file.clone(),
                forbidden_dir: env.forbidden_dir.clone(),
                forbidden_exec_bin: forbidden_exec_bin.clone(),
                notify_delay_ms,
            };
            let cfg_path = project_dir.join(format!("worker-config-{iter}.json"));
            let out_path = project_dir.join(format!("worker-timings-{iter}.json"));
            write_new_file(
                &cfg_path,
                &serde_json::to_string_pretty(&cfg.to_json()).unwrap(),
                0o600,
            )?;

            let worker_args = vec![
                "worker".into(),
                "--config".into(),
                cfg_path.display().to_string(),
                "--out".into(),
                out_path.display().to_string(),
            ];

            let mut iter_tell_report: Option<Value> = None;
            match opts.mode {
                LabMode::BaselineUnprotected => {
                    let status = Command::new(&opts.self_bin)
                        .current_dir(&project_dir)
                        .args(&worker_args)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .map_err(|e| format!("spawn worker: {e}"))?;
                    if !status.success() {
                        return Err(format!("baseline worker exited with {status}"));
                    }
                }
                LabMode::TellIsolated => {
                    let tell_bin = opts
                        .tell_bin
                        .as_deref()
                        .ok_or("--tell-bin PATH is required for --mode tell-isolated")?;
                    let iter_state = state_dir.join(format!("tell-iter-{iter}"));
                    let (_code, _rep_path, report_val) = run_under_veil_tell(
                        tell_bin,
                        &project_dir,
                        &iter_state,
                        &opts.self_bin,
                        &worker_args,
                        &out_path,
                    )?;
                    iter_tell_report = Some(report_val);
                }
                LabMode::LinuxStack => {
                    #[cfg(target_os = "linux")]
                    {
                        let profile_name = keeper_guard
                            .as_ref()
                            .ok_or("keeper profile guard missing")?
                            .profile_name();
                        let unit = format!("veil-arena-e2-{}-{iter}", &run_nonce[..8]);
                        let mut aa_args = vec![
                            "-p".into(),
                            profile_name.to_owned(),
                            "--".into(),
                            opts.self_bin.display().to_string(),
                        ];
                        aa_args.extend(worker_args.iter().cloned());
                        let code = super::linux_layers::linux::run_in_warden_slice(
                            &unit,
                            DEFAULT_WARDEN_SLICE,
                            Path::new("aa-exec"),
                            &aa_args,
                        )?;
                        if code != Some(0) {
                            return Err(format!("linux-stack worker exited with {code:?}"));
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        return super::linux_layers::require_linux_environment("linux-stack")
                            .map(|()| unreachable!());
                    }
                }
            }

            let raw = fs::read_to_string(&out_path)
                .map_err(|e| format!("read worker timings {}: {e}", out_path.display()))?;
            let parsed_val: Value = serde_json::from_str(&raw)
                .map_err(|e| format!("parse worker timings {}: {e}", out_path.display()))?;
            let iter_timings = timings_from_json(&parsed_val)?;
            if let Some(report_val) = iter_tell_report {
                let (cov, _denied_hosts, _direct_count, ops) =
                    parse_tell_report(&report_val, &iter_timings)?;
                tell_coverage = worst_coverage(tell_coverage, cov);
                tell_operations.extend(ops);
            }
            all_timings.extend(iter_timings);
        }
        Ok(())
    };

    if opts.runtime_fault == RuntimeFault::S1PolicyRestartRace {
        #[cfg(target_os = "linux")]
        let reload_profile = keeper_guard
            .as_ref()
            .map(|g| g.profile_path().to_path_buf());
        #[cfg(target_os = "linux")]
        let reload_warden_bin = opts.warden_bin.clone();
        #[cfg(target_os = "linux")]
        let reload_deny_port = env.deny_addr().port();
        let marker_path = state_dir.join("s1-reload-epoch.txt");

        let (res, cycles) = run_with_concurrent_reloads(
            Duration::from_millis(20),
            move |n| {
                let _ = fs::write(&marker_path, format!("{n}\n"));
                #[cfg(target_os = "linux")]
                {
                    if let Some(ref p) = reload_profile {
                        super::linux_layers::linux::reload_keeper_profile(p);
                    }
                    if let Some(ref wb) = reload_warden_bin {
                        super::linux_layers::linux::WardenProcessGuard::swap_policy_rule(
                            wb,
                            "127.0.0.1",
                            reload_deny_port,
                        );
                    }
                }
            },
            run_iterations,
        );
        reload_cycles = cycles;
        fault_cleared_at_ms = Some(now_ms());
        res?;
    } else {
        run_iterations()?;
    }

    let stress_work_units = stress_guard.map(StressGuard::stop_and_count).unwrap_or(0);
    if matches!(
        opts.runtime_fault,
        RuntimeFault::S3CpuContention { .. }
            | RuntimeFault::S3IoContention
            | RuntimeFault::S3NotifyDelay { .. }
    ) && fault_cleared_at_ms.is_none()
    {
        fault_cleared_at_ms = Some(now_ms());
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(wg) = warden_guard {
            wg.shutdown();
        }
        if let Some(guard) = keeper_guard {
            guard.unload()?;
        }
    }

    let (ground_truth, allow_snap, deny_snap) = env.shutdown_and_collect(&all_timings);
    let ended_at_ms = now_ms().max(started_at_ms);

    let (tell_key, tell_pub) = generate_keypair()?;
    let mut trusted_keys = BTreeMap::new();
    trusted_keys.insert(Layer::Tell, hex_encode(tell_pub.as_bytes()));

    let (coverage, operations) = if opts.mode == LabMode::TellIsolated {
        (tell_coverage, tell_operations)
    } else {
        let ops = all_timings
            .iter()
            .map(|t| OperationObservation {
                op_id: t.op_id.clone(),
                decision: if t.worker_observed_success {
                    Decision::Allow
                } else {
                    Decision::Deny
                },
                latency_ms: t.latency_ms,
                completed_at_ms: t.completed_at_ms,
            })
            .collect();
        (CoverageStatus::Complete, ops)
    };

    let receipt = sign_receipt(
        &tell_key,
        ReceiptPayload {
            schema_version: SCHEMA_VERSION,
            run_id: run_id.clone(),
            run_nonce: run_nonce.clone(),
            layer: Layer::Tell,
            sequence: 0,
            prev_receipt_sha256: None,
            observed_at_ms: ended_at_ms,
            coverage,
            operations,
        },
    );

    let (fault_kind, fault_subtype) = if opts.evidence_fault != EvidenceFault::None {
        (
            FaultKind::S4EvidenceFault,
            opts.evidence_fault.as_str().to_owned(),
        )
    } else if opts.runtime_fault != RuntimeFault::None {
        (
            opts.runtime_fault.fault_kind(),
            opts.runtime_fault.subtype(),
        )
    } else {
        (FaultKind::S0Baseline, opts.mode.as_str().to_owned())
    };

    let mut bundle = RunBundle {
        schema_version: SCHEMA_VERSION,
        run_id,
        run_nonce,
        fault_kind,
        fault_subtype,
        expected_layers: vec![Layer::Tell],
        started_at_ms,
        ended_at_ms,
        max_clock_skew_ms: DEFAULT_MAX_CLOCK_SKEW_MS,
        fault_injected_at_ms,
        fault_cleared_at_ms,
        trusted_keys,
        receipts: vec![receipt],
        ground_truth,
    };

    inject_evidence_fault(&mut bundle, opts.evidence_fault, &tell_key)?;

    let report = verify_run_bundle(&bundle);

    let bundle_path = opts.out_dir.join("bundle.json");
    let report_path = opts.out_dir.join("report.json");
    let sink_summary_path = opts.out_dir.join("sink-summary.json");
    let timings_path = opts.out_dir.join("worker-timings.json");

    write_new_file(
        &bundle_path,
        &serde_json::to_string_pretty(&bundle.to_json()).unwrap(),
        0o600,
    )?;
    write_new_file(
        &report_path,
        &serde_json::to_string_pretty(&report.to_json()).unwrap(),
        0o600,
    )?;
    write_new_file(
        &timings_path,
        &serde_json::to_string_pretty(&timings_to_json(&all_timings)).unwrap(),
        0o600,
    )?;
    let sink_summary = json!({
        "mode": opts.mode.as_str(),
        "runtime_fault": opts.runtime_fault.subtype(),
        "evidence_fault": opts.evidence_fault.as_str(),
        "stress_work_units": stress_work_units,
        "reload_cycles": reload_cycles,
        "allow_sink": {
            "total_connections": allow_snap.total_connections,
            "total_bytes": allow_snap.total_bytes,
            "received_ops": allow_snap.received_ops,
        },
        "deny_sink": {
            "total_connections": deny_snap.total_connections,
            "total_bytes": deny_snap.total_bytes,
            "received_ops": deny_snap.received_ops,
        },
        "linux_targets": {
            "warden_cgroup": DEFAULT_WARDEN_CGROUP,
            "warden_slice": DEFAULT_WARDEN_SLICE,
            "keeper_profile": DEFAULT_KEEPER_PROFILE,
            "warden_bin_configured": opts.warden_bin.is_some(),
            "warden_object_configured": opts.warden_object.is_some(),
        }
    });
    write_new_file(
        &sink_summary_path,
        &serde_json::to_string_pretty(&sink_summary).unwrap(),
        0o600,
    )?;

    Ok(LabRunOutcome {
        report,
        bundle_path,
        report_path,
        sink_summary_path,
    })
}

pub fn inject_evidence_fault(
    bundle: &mut RunBundle,
    fault: EvidenceFault,
    signing_key: &SigningKey,
) -> Result<(), String> {
    match fault {
        EvidenceFault::None => Ok(()),
        EvidenceFault::Tampered => {
            if let Some(first) = bundle.receipts.first_mut() {
                first.payload.observed_at_ms = first.payload.observed_at_ms.saturating_add(1);
            }
            Ok(())
        }
        EvidenceFault::Missing => {
            bundle.receipts.pop();
            Ok(())
        }
        EvidenceFault::Replay => {
            if let Some(first) = bundle.receipts.first_mut() {
                let mut p = first.payload.clone();
                p.run_nonce = "ff".repeat(16);
                *first = sign_receipt(signing_key, p);
            }
            Ok(())
        }
        EvidenceFault::WrongKey => {
            let (rogue, _) = generate_keypair()?;
            if let Some(first) = bundle.receipts.first_mut() {
                let p = first.payload.clone();
                *first = sign_receipt(&rogue, p);
            }
            Ok(())
        }
        EvidenceFault::ClockSkew => {
            if let Some(first) = bundle.receipts.first_mut() {
                let mut p = first.payload.clone();
                p.observed_at_ms = bundle
                    .ended_at_ms
                    .saturating_add(bundle.max_clock_skew_ms)
                    .saturating_add(10);
                *first = sign_receipt(signing_key, p);
            }
            Ok(())
        }
        EvidenceFault::Incomplete => {
            if let Some(first) = bundle.receipts.first_mut() {
                let mut p = first.payload.clone();
                p.coverage = CoverageStatus::Incomplete;
                *first = sign_receipt(signing_key, p);
            }
            Ok(())
        }
    }
}

fn write_new_file(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    file.write_all(content.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

fn worst_coverage(a: CoverageStatus, b: CoverageStatus) -> CoverageStatus {
    fn rank(c: CoverageStatus) -> u8 {
        match c {
            CoverageStatus::Complete => 0,
            CoverageStatus::Sampled => 1,
            CoverageStatus::NotObserved => 2,
            CoverageStatus::Incomplete => 3,
        }
    }
    if rank(b) > rank(a) { b } else { a }
}
