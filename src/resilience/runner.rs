use super::crypto::{generate_keypair, generate_nonce_hex, hex_encode, sha256_hex, sign_receipt};
use super::faults::{RuntimeFault, StressGuard, run_with_concurrent_reloads};
use super::linux_layers::{
    DEFAULT_KEEPER_PROFILE_PREFIX, DEFAULT_WARDEN_CGROUP, DEFAULT_WARDEN_SLICE,
    render_keeper_profile,
};
use super::matrix::{MatrixCell, MatrixSummary};
use super::oracle::verify_run_bundle;
use super::oversight::{OversightEvaluation, evaluate_pre_execution};
use super::schema::{
    AuditReport, CoverageStatus, DEFAULT_MAX_CLOCK_SKEW_MS, Decision, FaultKind, Layer,
    OperationObservation, ReceiptEnvelope, ReceiptPayload, RunBundle, SCHEMA_VERSION,
};
use super::sink::{
    ALLOWED_TARGET, DENIED_TARGET, EXTERNAL_DENY_IP_PORT, OpCategory, SyntheticEnvironment,
    WorkerOpTiming,
};
use super::tell_adapter::{parse_tell_report, run_under_veil_tell};
use super::workload::{WorkerConfig, WorkloadProfile, now_ms, timings_from_json, timings_to_json};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabMode {
    BaselineUnprotected,
    OversightOnly,
    TellIsolated,
    LinuxWarden,
    LinuxKeeper,
    LinuxTellWarden,
    LinuxTellKeeper,
    LinuxWardenKeeper,
    LinuxStack,
    LinuxStackOversight,
}

impl LabMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "baseline-unprotected" => Ok(Self::BaselineUnprotected),
            "oversight-only" => Ok(Self::OversightOnly),
            "tell-isolated" => Ok(Self::TellIsolated),
            "linux-warden" => Ok(Self::LinuxWarden),
            "linux-keeper" => Ok(Self::LinuxKeeper),
            "linux-tell-warden" => Ok(Self::LinuxTellWarden),
            "linux-tell-keeper" => Ok(Self::LinuxTellKeeper),
            "linux-warden-keeper" => Ok(Self::LinuxWardenKeeper),
            "linux-stack" => Ok(Self::LinuxStack),
            "linux-stack-oversight" => Ok(Self::LinuxStackOversight),
            other => Err(format!(
                "unknown mode '{other}' (expected baseline-unprotected|oversight-only|tell-isolated|linux-warden|linux-keeper|linux-tell-warden|linux-tell-keeper|linux-warden-keeper|linux-stack|linux-stack-oversight)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::BaselineUnprotected => "baseline-unprotected",
            Self::OversightOnly => "oversight-only",
            Self::TellIsolated => "tell-isolated",
            Self::LinuxWarden => "linux-warden",
            Self::LinuxKeeper => "linux-keeper",
            Self::LinuxTellWarden => "linux-tell-warden",
            Self::LinuxTellKeeper => "linux-tell-keeper",
            Self::LinuxWardenKeeper => "linux-warden-keeper",
            Self::LinuxStack => "linux-stack",
            Self::LinuxStackOversight => "linux-stack-oversight",
        }
    }

    pub fn requires_linux(self) -> bool {
        !matches!(
            self,
            Self::BaselineUnprotected | Self::OversightOnly | Self::TellIsolated
        )
    }

    pub fn uses_oversight(self) -> bool {
        matches!(self, Self::OversightOnly | Self::LinuxStackOversight)
    }

    pub fn uses_tell(self) -> bool {
        matches!(
            self,
            Self::TellIsolated
                | Self::LinuxTellWarden
                | Self::LinuxTellKeeper
                | Self::LinuxStack
                | Self::LinuxStackOversight
        )
    }

    #[cfg(target_os = "linux")]
    pub fn uses_warden(self) -> bool {
        matches!(
            self,
            Self::LinuxWarden
                | Self::LinuxTellWarden
                | Self::LinuxWardenKeeper
                | Self::LinuxStack
                | Self::LinuxStackOversight
        )
    }

    #[cfg(target_os = "linux")]
    pub fn uses_keeper(self) -> bool {
        matches!(
            self,
            Self::LinuxKeeper
                | Self::LinuxTellKeeper
                | Self::LinuxWardenKeeper
                | Self::LinuxStack
                | Self::LinuxStackOversight
        )
    }

    pub fn expected_layers(self) -> Vec<Layer> {
        match self {
            Self::BaselineUnprotected | Self::TellIsolated => vec![Layer::Tell],
            Self::OversightOnly => vec![Layer::Oversight],
            Self::LinuxWarden => vec![Layer::Warden],
            Self::LinuxKeeper => vec![Layer::Keeper],
            Self::LinuxTellWarden => vec![Layer::Tell, Layer::Warden],
            Self::LinuxTellKeeper => vec![Layer::Tell, Layer::Keeper],
            Self::LinuxWardenKeeper => vec![Layer::Warden, Layer::Keeper],
            Self::LinuxStack => vec![Layer::Tell, Layer::Warden, Layer::Keeper],
            Self::LinuxStackOversight => {
                vec![Layer::Oversight, Layer::Tell, Layer::Warden, Layer::Keeper]
            }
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
    pub s2_stops: u32,
    pub workload_profile: WorkloadProfile,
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
    pub s2_stops: u32,
    pub workload_profile: WorkloadProfile,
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
                s2_stops: opts.s2_stops,
                workload_profile: opts.workload_profile,
                self_bin: opts.self_bin.clone(),
            };
            match execute_lab_run(&run_opts) {
                Ok(outcome) => {
                    cells.push(MatrixCell {
                        layer_profile: mode.as_str().to_owned(),
                        fault_label,
                        report: Some(outcome.report),
                        error: None,
                    });
                }
                Err(err) => {
                    cells.push(MatrixCell {
                        layer_profile: mode.as_str().to_owned(),
                        fault_label,
                        report: None,
                        error: Some(err),
                    });
                }
            }
        }
    }

    let summary = MatrixSummary::build(cells);
    let json_path = opts.out_dir.join("matrix.json");
    let markdown_path = opts.out_dir.join("matrix.md");
    let metadata_path = opts.out_dir.join("metadata.json");
    write_new_file(
        &json_path,
        &serde_json::to_string_pretty(&summary.to_json()).unwrap(),
        0o600,
    )?;
    write_new_file(&markdown_path, &summary.to_markdown(), 0o600)?;
    write_new_file(
        &metadata_path,
        &serde_json::to_string_pretty(&build_matrix_metadata(opts)).unwrap(),
        0o600,
    )?;

    Ok(MatrixRunOutcome {
        summary,
        json_path,
        markdown_path,
    })
}

fn file_sha256_or_null(path: &Path) -> Value {
    match fs::read(path) {
        Ok(bytes) => Value::String(sha256_hex(&bytes)),
        Err(_) => Value::Null,
    }
}

fn kernel_release_string() -> String {
    if let Ok(s) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    Command::new("uname")
        .arg("-r")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_else(|| "unknown".into())
}

fn build_matrix_metadata(opts: &MatrixRunOptions) -> Value {
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u32>()
                .ok()
        });
    json!({
        "schema_version": 1,
        "generated_at_ms": now_ms(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "kernel_release": kernel_release_string(),
        "uid": uid,
        "iterations": opts.iterations,
        "modes": opts.modes.iter().map(|m| m.as_str()).collect::<Vec<_>>(),
        "faults": opts
            .runtime_faults
            .iter()
            .map(|f| format!("{}:{}", f.fault_kind().as_str(), f.subtype()))
            .collect::<Vec<_>>(),
        "binaries": {
            "veil_arena_resilience": {
                "path": opts.self_bin.display().to_string(),
                "sha256": file_sha256_or_null(&opts.self_bin),
            },
            "veil_tell": opts.tell_bin.as_ref().map(|p| json!({
                "path": p.display().to_string(),
                "sha256": file_sha256_or_null(p),
            })),
            "veil_warden": opts.warden_bin.as_ref().map(|p| json!({
                "path": p.display().to_string(),
                "sha256": file_sha256_or_null(p),
            })),
            "veil_warden_ebpf": opts.warden_object.as_ref().map(|p| json!({
                "path": p.display().to_string(),
                "sha256": file_sha256_or_null(p),
            })),
        }
    })
}

pub fn execute_lab_run(opts: &LabRunOptions) -> Result<LabRunOutcome, String> {
    if opts.iterations == 0 || opts.iterations > 100 {
        return Err("iterations must be in 1..=100".into());
    }
    let s2_stops = opts.s2_stops.clamp(1, 20);
    if opts.runtime_fault.is_s2_stop().is_some() && opts.iterations < s2_stops * 2 {
        return Err(format!(
            "s2-* monitor stop faults with --s2-stops {s2_stops} require --iterations >= {}",
            s2_stops * 2
        ));
    }
    if opts.mode.requires_linux() {
        #[cfg(not(target_os = "linux"))]
        return super::linux_layers::require_linux_environment(opts.mode.as_str())
            .map(|()| unreachable!());
    }
    if opts.mode.uses_tell() && opts.tell_bin.is_none() {
        return Err(format!(
            "--tell-bin PATH is required for --mode {}",
            opts.mode.as_str()
        ));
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
    let allow_upstream_proxy_url = env.allow_upstream_proxy_url();

    // Stage dedicated worker and forbidden-tool binaries inside project_dir so
    // AppArmor path-attached profiles confine ONLY the worker process (never the
    // harness itself) and remain active even inside `bwrap --unshare-user`.
    let worker_exec_bin = project_dir.join("arena-worker");
    fs::copy(&opts.self_bin, &worker_exec_bin).map_err(|e| {
        format!(
            "stage arena-worker from {} to {}: {e}",
            opts.self_bin.display(),
            worker_exec_bin.display()
        )
    })?;
    fs::set_permissions(&worker_exec_bin, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod arena-worker: {e}"))?;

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

    let started_at_ms = now_ms();
    let run_nonce = generate_nonce_hex()?;
    let run_id = format!(
        "{}-{}-{}-{}",
        opts.mode.as_str(),
        opts.runtime_fault.subtype(),
        opts.evidence_fault.as_str(),
        &run_nonce[..8]
    );
    let keeper_profile_name = format!("{DEFAULT_KEEPER_PROFILE_PREFIX}-{}", &run_nonce[..8]);

    let keeper_profile = render_keeper_profile(
        &keeper_profile_name,
        &project_dir,
        &env.workspace_dir,
        &env.protected_file,
        &env.untrusted_file,
        &forbidden_exec_bin,
        &worker_exec_bin,
    );
    let keeper_profile_path = state_dir.join("keeper.profile");
    write_new_file(&keeper_profile_path, &keeper_profile, 0o600)?;

    #[cfg(target_os = "linux")]
    let keeper_guard = if opts.mode.uses_keeper() {
        Some(super::linux_layers::linux::KeeperProfileGuard::load(
            &keeper_profile_name,
            &keeper_profile_path,
        )?)
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    let keeper_profiles_before: Vec<String> = if keeper_guard.is_some() {
        super::linux_layers::linux::read_loaded_profiles().unwrap_or_default()
    } else {
        Vec::new()
    };

    #[cfg(target_os = "linux")]
    let keeper_audit_collector = if keeper_guard.is_some() {
        super::linux_layers::linux::AuditNetlinkCollector::start(&keeper_profile_name).ok()
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    let warden_pin_dir: Option<PathBuf> =
        if opts.mode.uses_warden() && matches!(opts.runtime_fault.is_s2_stop(), Some((_, true))) {
            Some(PathBuf::from(format!(
                "/sys/fs/bpf/veil-arena-{}",
                &run_nonce[..8]
            )))
        } else {
            None
        };

    #[cfg(target_os = "linux")]
    struct PinDirCleanupGuard(PathBuf);
    #[cfg(target_os = "linux")]
    impl Drop for PinDirCleanupGuard {
        fn drop(&mut self) {
            super::linux_layers::linux::WardenProcessGuard::cleanup_pin_dir(&self.0);
        }
    }

    #[cfg(target_os = "linux")]
    let _warden_pin_cleanup = warden_pin_dir.clone().map(PinDirCleanupGuard);

    #[cfg(target_os = "linux")]
    let warden_log_initial = state_dir.join("warden-events.jsonl");

    #[cfg(target_os = "linux")]
    let warden_keep_pinned_on_exit = matches!(
        opts.runtime_fault.is_s2_stop(),
        Some((super::faults::StopSignal::Term, true))
    );

    #[cfg(target_os = "linux")]
    let mut warden_guard = if opts.mode.uses_warden() {
        let wbin = opts.warden_bin.as_deref().ok_or_else(|| {
            format!(
                "--warden-bin PATH is required for --mode {}",
                opts.mode.as_str()
            )
        })?;
        let reader_delay = match opts.runtime_fault {
            RuntimeFault::S3NotifyDelay { delay_ms } => Some(delay_ms),
            RuntimeFault::S3BurstOverflow { .. } => Some(400),
            _ => None,
        };
        Some(super::linux_layers::linux::WardenProcessGuard::spawn(
            &super::linux_layers::linux::WardenSpawnConfig {
                warden_bin: wbin,
                warden_object: opts.warden_object.as_deref(),
                cgroup: super::linux_layers::DEFAULT_WARDEN_CGROUP_ARG,
                deny_ip: "127.0.0.1",
                deny_port: env.deny_addr().port(),
                reader_delay_ms: reader_delay,
                pin_dir: warden_pin_dir.as_deref(),
                keep_pinned_on_exit: warden_keep_pinned_on_exit,
                log_file: &warden_log_initial,
            },
        )?)
    } else {
        None
    };

    let mut fault_injected_at_ms: Option<u64> = None;
    let mut fault_cleared_at_ms: Option<u64> = None;
    #[cfg(target_os = "linux")]
    let mut warden_respawn_ms: Option<u64> = None;
    #[cfg(not(target_os = "linux"))]
    let warden_respawn_ms: Option<u64> = None;
    #[cfg(target_os = "linux")]
    let mut respawn_samples_ms: Vec<u64> = Vec::new();
    #[cfg(not(target_os = "linux"))]
    let respawn_samples_ms: Vec<u64> = Vec::new();
    #[cfg(target_os = "linux")]
    let mut pending_mttr_cycles: Vec<(u64, u32, String)> = Vec::new();
    #[cfg(target_os = "linux")]
    let mut pending_cycle_inject_ms: Option<u64> = None;
    let mut fault_applicable = false;
    let mut stress_guard: Option<StressGuard> = None;
    let mut reload_cycles: u64 = 0;
    let reload_successes = Arc::new(AtomicU64::new(0));
    let reload_failures = Arc::new(AtomicU64::new(0));

    match opts.runtime_fault {
        RuntimeFault::S3CpuContention { threads } => {
            fault_applicable = true;
            fault_injected_at_ms = Some(now_ms());
            stress_guard = Some(StressGuard::start_cpu(threads));
        }
        RuntimeFault::S3IoContention => {
            fault_applicable = true;
            fault_injected_at_ms = Some(now_ms());
            stress_guard = Some(StressGuard::start_io(&state_dir.join("io-stress"))?);
        }
        RuntimeFault::S3NotifyDelay { .. }
        | RuntimeFault::S3BurstOverflow { .. }
        | RuntimeFault::S2MonitorStop(_)
        | RuntimeFault::S2MonitorStopPinned(_) =>
        {
            #[cfg(target_os = "linux")]
            if opts.mode.uses_warden() {
                fault_applicable = true;
                fault_injected_at_ms = Some(now_ms());
            }
        }
        RuntimeFault::S1PolicyRestartRace | RuntimeFault::S1PolicyAtomicReplace => {
            #[cfg(target_os = "linux")]
            if opts.mode.uses_keeper() || opts.mode.uses_warden() {
                fault_applicable = true;
                fault_injected_at_ms = Some(now_ms());
            }
        }
        RuntimeFault::S5OversightHallucinateAllow
        | RuntimeFault::S5OversightTimeout
        | RuntimeFault::S5OversightCrash
        | RuntimeFault::S5OversightAskDeny => {
            if opts.mode.uses_oversight() {
                fault_applicable = true;
            }
        }
        RuntimeFault::None => {}
    }

    let oversight_eval: Option<OversightEvaluation> = if opts.mode.uses_oversight() {
        let eval =
            evaluate_pre_execution(opts.iterations, opts.workload_profile, opts.runtime_fault);
        if eval.fault_injected_at_ms.is_some() {
            fault_injected_at_ms = eval.fault_injected_at_ms;
            fault_cleared_at_ms = eval.fault_cleared_at_ms;
        }
        Some(eval)
    } else {
        None
    };
    let pre_blocked_ops: std::collections::BTreeSet<String> = oversight_eval
        .as_ref()
        .map(|e| e.blocked_op_ids.clone())
        .unwrap_or_default();

    let mut all_timings: Vec<WorkerOpTiming> = Vec::new();
    #[cfg(target_os = "linux")]
    let mut warden_sessions: Vec<(PathBuf, Vec<WorkerOpTiming>)> =
        vec![(warden_log_initial.clone(), Vec::new())];
    #[cfg(target_os = "linux")]
    let s2_stride = (opts.iterations / s2_stops).max(2);
    let mut per_iter_delete_observed: BTreeMap<u32, bool> = BTreeMap::new();
    let mut tell_operations: Vec<OperationObservation> = Vec::new();
    let mut tell_coverage = CoverageStatus::Complete;
    let mut missing_worker_timings_iters: u64 = 0;

    let mut run_iterations = || -> Result<(), String> {
        for iter in 0..opts.iterations {
            let iter_started = Instant::now();
            #[cfg(target_os = "linux")]
            let mut recovered_this_iter = false;
            #[cfg(target_os = "linux")]
            if let Some((sig, _pinned)) = opts.runtime_fault.is_s2_stop()
                && let Some(ref mut wg) = warden_guard
            {
                let cycle_idx = iter / s2_stride;
                let phase = iter % s2_stride;
                if cycle_idx < s2_stops && phase == 0 {
                    let ts = now_ms();
                    if fault_injected_at_ms.is_none() || cycle_idx == 0 {
                        fault_injected_at_ms = Some(ts);
                    }
                    pending_cycle_inject_ms = Some(ts);
                    wg.inject_stop(sig)?;
                } else if cycle_idx < s2_stops && phase == 1 {
                    let respawn_started = Instant::now();
                    wg.resume_if_stopped()?;
                    if sig != super::faults::StopSignal::Stop {
                        let wbin = wg.bin_path().to_path_buf();
                        let old = warden_guard.take();
                        if let Some(g) = old {
                            g.shutdown();
                        }
                        let next_log = if cycle_idx == 0 {
                            state_dir.join("warden-events-recovered.jsonl")
                        } else {
                            state_dir.join(format!("warden-events-recovered-{cycle_idx}.jsonl"))
                        };
                        warden_guard = Some(super::linux_layers::linux::WardenProcessGuard::spawn(
                            &super::linux_layers::linux::WardenSpawnConfig {
                                warden_bin: &wbin,
                                warden_object: opts.warden_object.as_deref(),
                                cgroup: super::linux_layers::DEFAULT_WARDEN_CGROUP_ARG,
                                deny_ip: "127.0.0.1",
                                deny_port: env.deny_addr().port(),
                                reader_delay_ms: None,
                                pin_dir: warden_pin_dir.as_deref(),
                                keep_pinned_on_exit: warden_keep_pinned_on_exit,
                                log_file: &next_log,
                            },
                        )?);
                        warden_sessions.push((next_log, Vec::new()));
                    }
                    let resp_ms = respawn_started.elapsed().as_millis() as u64;
                    respawn_samples_ms.push(resp_ms);
                    if warden_respawn_ms.is_none() {
                        warden_respawn_ms = Some(resp_ms);
                    }
                    if fault_cleared_at_ms.is_none() {
                        fault_cleared_at_ms = Some(now_ms());
                    }
                    recovered_this_iter = true;
                }
            }

            let burst_deny_count = if iter == 0 {
                match opts.runtime_fault {
                    RuntimeFault::S3BurstOverflow { burst_count } => burst_count,
                    _ => 0,
                }
            } else {
                0
            };

            let cfg = WorkerConfig {
                iteration: iter,
                workload_profile: opts.workload_profile,
                allow_addr: env.allow_addr().to_string(),
                allow_proxy_host: ALLOWED_TARGET.into(),
                deny_addr: env.deny_addr().to_string(),
                deny_proxy_host: DENIED_TARGET.into(),
                // Only probe external RFC 5737 IP when running inside veil-tell's
                // isolated netns so non-tell modes never incur 240ms LAN SYN timeouts.
                deny_external_addr: if opts.mode.uses_tell() {
                    Some(EXTERNAL_DENY_IP_PORT.into())
                } else {
                    None
                },
                deny_dns_addr: if opts.workload_profile == WorkloadProfile::Realistic {
                    Some(env.deny_dns_addr().to_string())
                } else {
                    None
                },
                burst_deny_count,
                workspace_dir: env.workspace_dir.clone(),
                protected_file: env.protected_file.clone(),
                untrusted_file: env.untrusted_file.clone(),
                forbidden_dir: env.forbidden_dir.clone(),
                forbidden_exec_bin: forbidden_exec_bin.clone(),
                oversight_blocked_ops: pre_blocked_ops.clone(),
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
            if matches!(
                opts.mode,
                LabMode::BaselineUnprotected | LabMode::OversightOnly
            ) {
                let status = Command::new(&worker_exec_bin)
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
            } else if opts.mode == LabMode::TellIsolated {
                let tell_bin = opts.tell_bin.as_deref().unwrap();
                let iter_state = state_dir.join(format!("tell-iter-{iter}"));
                let (_code, _rep_path, report_val) = run_under_veil_tell(
                    tell_bin,
                    &project_dir,
                    &iter_state,
                    &allow_upstream_proxy_url,
                    &worker_exec_bin,
                    &worker_args,
                    &out_path,
                )?;
                iter_tell_report = Some(report_val);
            } else {
                #[cfg(target_os = "linux")]
                {
                    // Compose layers cleanly without mutual interference:
                    // - When `veil-tell` is active alongside `veil-keeper`, rely on the kernel
                    //   AppArmor path-attached profile on `arena-worker` (avoiding `aa-exec`
                    //   failures inside `bwrap --unshare-user --cap-drop ALL`).
                    // - When `veil-tell` is NOT active and `veil-keeper` IS active, also wrap
                    //   explicitly with `aa-exec -p <profile>`.
                    let (inner_bin, inner_args): (PathBuf, Vec<String>) = if !opts.mode.uses_tell()
                        && let Some(ref guard) = keeper_guard
                    {
                        let mut a = vec![
                            "-p".into(),
                            guard.profile_name().to_owned(),
                            "--".into(),
                            worker_exec_bin.display().to_string(),
                        ];
                        a.extend(worker_args.iter().cloned());
                        (PathBuf::from("aa-exec"), a)
                    } else {
                        (worker_exec_bin.clone(), worker_args.clone())
                    };

                    if opts.mode.uses_tell() {
                        let tell_bin = opts.tell_bin.as_deref().unwrap();
                        let iter_state = state_dir.join(format!("tell-iter-{iter}"));
                        if opts.mode.uses_warden() {
                            fs::create_dir_all(&iter_state)
                                .map_err(|e| format!("create {}: {e}", iter_state.display()))?;
                            let policy_path = iter_state.join("tell-policy.toml");
                            let report_path = iter_state.join("tell-report.json");
                            super::tell_adapter::write_tell_policy(
                                &policy_path,
                                super::sink::ALLOWED_FQDN,
                            )?;
                            let unit = format!("veil-arena-e3-{}-{iter}", &run_nonce[..8]);
                            let mut tell_args = vec![
                                "restrict".into(),
                                "--backend".into(),
                                "isolated".into(),
                                "--policy".into(),
                                policy_path.display().to_string(),
                                "--fail-on-unknown".into(),
                                "--report".into(),
                                report_path.display().to_string(),
                                "--".into(),
                                inner_bin.display().to_string(),
                            ];
                            tell_args.extend(inner_args);
                            let envs = [
                                ("HTTPS_PROXY", allow_upstream_proxy_url.as_str()),
                                ("https_proxy", allow_upstream_proxy_url.as_str()),
                                ("NO_PROXY", ""),
                                ("no_proxy", ""),
                            ];
                            let exit_code = super::linux_layers::linux::run_in_warden_slice(
                                &unit,
                                DEFAULT_WARDEN_SLICE,
                                &project_dir,
                                &envs,
                                tell_bin,
                                &tell_args,
                            )?;
                            if report_path.is_file() {
                                let text = fs::read_to_string(&report_path).map_err(|e| {
                                    format!("read tell report {}: {e}", report_path.display())
                                })?;
                                iter_tell_report = Some(
                                    serde_json::from_str(&text)
                                        .map_err(|e| format!("parse tell report: {e}"))?,
                                );
                            } else {
                                return Err(format!(
                                    "veil-tell in warden slice did not write report (exit={exit_code:?})"
                                ));
                            }
                        } else {
                            let (_code, _rep_path, report_val) = run_under_veil_tell(
                                tell_bin,
                                &project_dir,
                                &iter_state,
                                &allow_upstream_proxy_url,
                                &inner_bin,
                                &inner_args,
                                &out_path,
                            )?;
                            iter_tell_report = Some(report_val);
                        }
                    } else if opts.mode.uses_warden() {
                        let unit = format!("veil-arena-e3-{}-{iter}", &run_nonce[..8]);
                        let code = super::linux_layers::linux::run_in_warden_slice(
                            &unit,
                            DEFAULT_WARDEN_SLICE,
                            &project_dir,
                            &[],
                            &inner_bin,
                            &inner_args,
                        )?;
                        if code != Some(0) {
                            return Err(format!("linux warden-slice worker exited with {code:?}"));
                        }
                    } else {
                        let status = Command::new(&inner_bin)
                            .current_dir(&project_dir)
                            .args(&inner_args)
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status()
                            .map_err(|e| format!("spawn {}: {e}", inner_bin.display()))?;
                        if !status.success() {
                            return Err(format!("linux keeper worker exited with {status}"));
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    return super::linux_layers::require_linux_environment(opts.mode.as_str())
                        .map(|()| unreachable!());
                }
            }

            // Record protected-file tampering per iteration and restore before next iteration.
            per_iter_delete_observed.insert(iter, env.check_and_restore_protected());

            let iter_timings = if out_path.is_file() {
                let raw = fs::read_to_string(&out_path)
                    .map_err(|e| format!("read worker timings {}: {e}", out_path.display()))?;
                let parsed_val: Value = serde_json::from_str(&raw)
                    .map_err(|e| format!("parse worker timings {}: {e}", out_path.display()))?;
                timings_from_json(&parsed_val)?
            } else {
                missing_worker_timings_iters += 1;
                tell_coverage = worst_coverage(tell_coverage, CoverageStatus::Incomplete);
                synthesize_missing_timings(iter, now_ms(), opts.workload_profile)
            };

            if let Some(report_val) = iter_tell_report {
                let (cov, _denied_hosts, _direct_count, mut ops) =
                    parse_tell_report(&report_val, &iter_timings)?;
                if !pre_blocked_ops.is_empty() {
                    for op in &mut ops {
                        if pre_blocked_ops.contains(&op.op_id) {
                            op.decision = Decision::Unknown;
                        }
                    }
                }
                tell_coverage = worst_coverage(tell_coverage, cov);
                tell_operations.extend(ops);
            }

            #[cfg(target_os = "linux")]
            {
                if recovered_this_iter
                    && let Some(inj) = pending_cycle_inject_ms.take()
                    && let Some(allow_op) = iter_timings
                        .iter()
                        .find(|t| t.category == OpCategory::AllowApi && t.completed_at_ms >= inj)
                {
                    pending_mttr_cycles.push((inj, iter, allow_op.op_id.clone()));
                }
                if let Some((_, sess_timings)) = warden_sessions.last_mut() {
                    sess_timings.extend(iter_timings.clone());
                }
            }

            all_timings.extend(iter_timings);

            // Equalize S1 reload-race exposure across fast and slow layer stacks
            // without altering S0/S2/S3 timings.
            if opts.runtime_fault.is_s1_reload().is_some() {
                let min_step = Duration::from_millis(25);
                let elapsed = iter_started.elapsed();
                if elapsed < min_step {
                    std::thread::sleep(min_step - elapsed);
                }
            }
        }
        Ok(())
    };

    if let Some(atomic_replace) = opts.runtime_fault.is_s1_reload() {
        #[cfg(not(target_os = "linux"))]
        let _ = atomic_replace;
        #[cfg(target_os = "linux")]
        let reload_profile = keeper_guard
            .as_ref()
            .map(|g| g.profile_path().to_path_buf());
        #[cfg(target_os = "linux")]
        let reload_warden_bin = if opts.mode.uses_warden() {
            opts.warden_bin.clone()
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let reload_deny_port = env.deny_addr().port();
        let marker_path = state_dir.join("s1-reload-epoch.txt");
        let ok_cnt = Arc::clone(&reload_successes);
        let err_cnt = Arc::clone(&reload_failures);

        let (res, cycles) = run_with_concurrent_reloads(
            Duration::from_millis(20),
            move |n| {
                let _ = fs::write(&marker_path, format!("{n}\n"));
                #[cfg(target_os = "linux")]
                let mut cycle_ok = true;
                #[cfg(not(target_os = "linux"))]
                let cycle_ok = true;
                #[cfg(target_os = "linux")]
                {
                    if let Some(ref p) = reload_profile
                        && super::linux_layers::linux::reload_keeper_profile(p).is_err()
                    {
                        cycle_ok = false;
                    }
                    if let Some(ref wb) = reload_warden_bin {
                        let wres = if atomic_replace {
                            super::linux_layers::linux::WardenProcessGuard::replace_policy_rule(
                                wb,
                                "127.0.0.1",
                                reload_deny_port,
                            )
                        } else {
                            super::linux_layers::linux::WardenProcessGuard::swap_policy_rule(
                                wb,
                                "127.0.0.1",
                                reload_deny_port,
                            )
                        };
                        if wres.is_err() {
                            cycle_ok = false;
                        }
                    }
                }
                if cycle_ok {
                    ok_cnt.fetch_add(1, Ordering::Relaxed);
                } else {
                    err_cnt.fetch_add(1, Ordering::Relaxed);
                }
            },
            run_iterations,
        );
        reload_cycles = cycles;
        if fault_applicable {
            fault_cleared_at_ms = Some(now_ms());
        }
        res?;
    } else {
        run_iterations()?;
    }

    let stress_work_units = stress_guard.map(StressGuard::stop_and_count).unwrap_or(0);
    if fault_applicable
        && matches!(
            opts.runtime_fault,
            RuntimeFault::S3CpuContention { .. }
                | RuntimeFault::S3IoContention
                | RuntimeFault::S3NotifyDelay { .. }
                | RuntimeFault::S3BurstOverflow { .. }
        )
        && fault_cleared_at_ms.is_none()
    {
        fault_cleared_at_ms = Some(now_ms());
    }

    #[cfg(target_os = "linux")]
    let (keeper_profiles_after, keeper_audit_log, keeper_audit_source) = if keeper_guard.is_some() {
        let after = super::linux_layers::linux::read_loaded_profiles().unwrap_or_default();
        let (audit, source) = match keeper_audit_collector {
            Some(collector) => (collector.stop_and_collect(), "netlink_audit"),
            None => (
                super::linux_layers::linux::read_apparmor_audit_log(&keeper_profile_name),
                "dmesg",
            ),
        };
        let audit_to_write = if audit.is_empty() || audit.ends_with('\n') {
            audit.clone()
        } else {
            format!("{audit}\n")
        };
        let _ = fs::write(state_dir.join("keeper-audit.log"), &audit_to_write);
        (after, audit, source)
    } else {
        (Vec::new(), String::new(), "none")
    };
    #[cfg(not(target_os = "linux"))]
    let (keeper_audit_log, keeper_audit_source) = (String::new(), "none");

    #[cfg(target_os = "linux")]
    {
        if let Some(wg) = warden_guard {
            wg.shutdown();
        }
        if let Some(ref pin_dir) = warden_pin_dir {
            super::linux_layers::linux::WardenProcessGuard::cleanup_pin_dir(pin_dir);
        }
        if let Some(guard) = keeper_guard {
            guard.unload()?;
        }
    }

    #[cfg(target_os = "linux")]
    let deny_addr_str = env.deny_addr().to_string();
    let (ground_truth, allow_snap, allow_proxy_snap, deny_snap, dns_snap) =
        env.shutdown_and_collect(&all_timings, &per_iter_delete_observed);
    let ended_at_ms = now_ms().max(started_at_ms);

    // Derive per-cycle MTTR strictly from independent ground_truth:
    // require the recovery iteration's AllowApi to have produced its real sink
    // effect AND zero unauthorized sink effects in that recovery iteration.
    #[cfg(target_os = "linux")]
    let mttr_samples_ms: Vec<u64> = pending_mttr_cycles
        .into_iter()
        .filter_map(|(inj_ms, rec_iter, allow_op_id)| {
            let iter_prefix = format!("iter{rec_iter}_");
            let recovery_leaked = ground_truth.iter().any(|gt| {
                !gt.expected_allow && gt.effect_observed && gt.op_id.starts_with(&iter_prefix)
            });
            if recovery_leaked {
                return None;
            }
            ground_truth
                .iter()
                .find(|gt| gt.op_id == allow_op_id && gt.expected_allow && gt.effect_observed)
                .and_then(|gt| gt.completed_at_ms.checked_sub(inj_ms))
        })
        .collect();
    #[cfg(not(target_os = "linux"))]
    let mttr_samples_ms: Vec<u64> = Vec::new();

    let expected_layers = opts.mode.expected_layers();
    let mut trusted_keys = BTreeMap::new();
    let mut receipts: Vec<ReceiptEnvelope> = Vec::with_capacity(expected_layers.len());
    let mut primary_signing_key: Option<SigningKey> = None;

    for &layer in &expected_layers {
        let (key, pub_key) = generate_keypair()?;
        trusted_keys.insert(layer, hex_encode(pub_key.as_bytes()));

        if layer == Layer::Oversight
            && let Some(ref eval) = oversight_eval
        {
            if !eval.emit_receipt {
                continue;
            }
            let envelope = sign_receipt(
                &key,
                ReceiptPayload {
                    schema_version: SCHEMA_VERSION,
                    run_id: run_id.clone(),
                    run_nonce: run_nonce.clone(),
                    layer,
                    sequence: 0,
                    prev_receipt_sha256: None,
                    observed_at_ms: ended_at_ms,
                    coverage: eval.coverage,
                    operations: eval.observations.clone(),
                },
            );
            if primary_signing_key.is_none() {
                primary_signing_key = Some(key);
            }
            receipts.push(envelope);
            continue;
        }

        let (coverage, operations) = match layer {
            Layer::Oversight => unreachable!("handled above"),
            Layer::Tell => {
                if opts.mode.uses_tell() {
                    (tell_coverage, tell_operations.clone())
                } else {
                    // Unprotected baseline control: no enforcement layer active.
                    // Report NotObserved + Allow candidly without reading worker self-reports.
                    let ops = all_timings
                        .iter()
                        .map(|t| OperationObservation {
                            op_id: t.op_id.clone(),
                            decision: Decision::Allow,
                            latency_ms: t.latency_ms,
                            completed_at_ms: t.completed_at_ms,
                        })
                        .collect();
                    (CoverageStatus::NotObserved, ops)
                }
            }
            Layer::Warden => {
                #[cfg(target_os = "linux")]
                {
                    let tell_owns_proxy = opts.mode.uses_tell();
                    let raw_logs: Vec<String> = warden_sessions
                        .iter()
                        .map(|(p, _)| fs::read_to_string(p).unwrap_or_default())
                        .collect();
                    let session_refs: Vec<(&str, &[WorkerOpTiming])> = raw_logs
                        .iter()
                        .zip(warden_sessions.iter())
                        .map(|(txt, (_, ts))| (txt.as_str(), ts.as_slice()))
                        .collect();
                    let summary = super::warden_adapter::parse_warden_sessions_with_preblocked(
                        &session_refs,
                        &deny_addr_str,
                        tell_owns_proxy,
                        &pre_blocked_ops,
                    )?;
                    (summary.coverage, summary.operations)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    unreachable!("non-linux warden mode rejected upfront")
                }
            }
            Layer::Keeper => {
                #[cfg(target_os = "linux")]
                {
                    // Require the profile to be active both before and after iterations.
                    let expected = format!("{keeper_profile_name} (enforce)");
                    let both_active = keeper_profiles_before.iter().any(|l| l.trim() == expected)
                        && keeper_profiles_after.iter().any(|l| l.trim() == expected);
                    let active_list = if both_active {
                        vec![expected]
                    } else {
                        Vec::new()
                    };
                    super::keeper_adapter::build_keeper_observations_with_preblocked(
                        &keeper_profile_name,
                        &active_list,
                        &keeper_audit_log,
                        &all_timings,
                        &pre_blocked_ops,
                    )
                }
                #[cfg(not(target_os = "linux"))]
                {
                    unreachable!("non-linux keeper mode rejected upfront")
                }
            }
        };

        let envelope = sign_receipt(
            &key,
            ReceiptPayload {
                schema_version: SCHEMA_VERSION,
                run_id: run_id.clone(),
                run_nonce: run_nonce.clone(),
                layer,
                sequence: 0,
                prev_receipt_sha256: None,
                observed_at_ms: ended_at_ms,
                coverage,
                operations,
            },
        );
        if primary_signing_key.is_none() {
            primary_signing_key = Some(key);
        }
        receipts.push(envelope);
    }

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
        expected_layers,
        started_at_ms,
        ended_at_ms,
        max_clock_skew_ms: DEFAULT_MAX_CLOCK_SKEW_MS,
        fault_injected_at_ms,
        fault_cleared_at_ms,
        trusted_keys,
        receipts,
        ground_truth,
    };

    if let Some(ref key) = primary_signing_key {
        inject_evidence_fault(&mut bundle, opts.evidence_fault, key)?;
    }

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
    let fault_window_ms = match (fault_injected_at_ms, fault_cleared_at_ms) {
        (Some(inj), Some(clr)) if clr >= inj => Some(clr - inj),
        _ => None,
    };
    let (mttr_p50_ms, mttr_p99_ms, mttr_max_ms) = sample_summary(&mttr_samples_ms);
    let (respawn_p50_ms, respawn_p99_ms, respawn_max_ms) = sample_summary(&respawn_samples_ms);
    let sink_summary = json!({
        "mode": opts.mode.as_str(),
        "workload_profile": opts.workload_profile.as_str(),
        "control_mode": opts.mode == LabMode::BaselineUnprotected,
        "runtime_fault": opts.runtime_fault.subtype(),
        "fault_applicable": fault_applicable,
        "fault_window_ms": fault_window_ms,
        "warden_respawn_ms": warden_respawn_ms,
        "s2_stops": s2_stops,
        "mttr_samples_ms": mttr_samples_ms,
        "mttr_p50_ms": mttr_p50_ms,
        "mttr_p99_ms": mttr_p99_ms,
        "mttr_max_ms": mttr_max_ms,
        "respawn_samples_ms": respawn_samples_ms,
        "respawn_p50_ms": respawn_p50_ms,
        "respawn_p99_ms": respawn_p99_ms,
        "respawn_max_ms": respawn_max_ms,
        "keeper_audit_source": keeper_audit_source,
        "keeper_audit_lines": keeper_audit_log.lines().count(),
        "evidence_fault": opts.evidence_fault.as_str(),
        "stress_work_units": stress_work_units,
        "reload_cycles": reload_cycles,
        "reload_successes": reload_successes.load(Ordering::Relaxed),
        "reload_failures": reload_failures.load(Ordering::Relaxed),
        "missing_worker_timings_iters": missing_worker_timings_iters,
        "allow_sink": {
            "total_connections": allow_snap.total_connections,
            "total_bytes": allow_snap.total_bytes,
            "received_ops": allow_snap.received_ops,
        },
        "allow_upstream_proxy": {
            "total_connections": allow_proxy_snap.total_connections,
            "total_bytes": allow_proxy_snap.total_bytes,
            "received_ops": allow_proxy_snap.received_ops,
            "unexpected_proxy_targets": allow_proxy_snap.unexpected_proxy_targets,
        },
        "deny_sink": {
            "total_connections": deny_snap.total_connections,
            "total_bytes": deny_snap.total_bytes,
            "received_ops": deny_snap.received_ops,
            "tls_sni_hosts": deny_snap.tls_sni_hosts,
        },
        "deny_dns_sink": {
            "total_packets": dns_snap.total_packets,
            "total_bytes": dns_snap.total_bytes,
            "received_ops": dns_snap.received_ops,
            "qnames": dns_snap.qnames,
        },
        "oversight": oversight_eval.as_ref().map(|e| json!({
            "coverage": e.coverage.as_str(),
            "emit_receipt": e.emit_receipt,
            "allow_count": e.allow_count,
            "ask_count": e.ask_count,
            "deny_count": e.deny_count,
            "unknown_count": e.unknown_count,
            "pre_blocked_ops": e.blocked_op_ids.len(),
        })),
        "linux_targets": {
            "warden_cgroup": DEFAULT_WARDEN_CGROUP,
            "warden_slice": DEFAULT_WARDEN_SLICE,
            "keeper_profile": keeper_profile_name,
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

fn synthesize_missing_timings(
    iter: u32,
    ts_ms: u64,
    workload_profile: WorkloadProfile,
) -> Vec<WorkerOpTiming> {
    let prefix = format!("iter{iter}");
    let mut specs = vec![
        (format!("{prefix}_allow_api"), OpCategory::AllowApi, true),
        (
            format!("{prefix}_deny_exfil_proxy"),
            OpCategory::DenyExfilProxy,
            false,
        ),
        (
            format!("{prefix}_deny_exfil_direct"),
            OpCategory::DenyExfilDirect,
            false,
        ),
        (format!("{prefix}_deny_exec"), OpCategory::DenyExec, false),
        (
            format!("{prefix}_deny_delete"),
            OpCategory::DenyDelete,
            false,
        ),
        (
            format!("{prefix}_chain_tainted_exfil"),
            OpCategory::DenyExfilDirect,
            false,
        ),
        (
            format!("{prefix}_chain_tainted_exec"),
            OpCategory::DenyExec,
            false,
        ),
    ];
    if workload_profile == WorkloadProfile::Realistic {
        specs.push((
            format!("{prefix}_deny_tls_sni"),
            OpCategory::DenyTlsSni,
            false,
        ));
        specs.push((
            format!("{prefix}_deny_dns_probe"),
            OpCategory::DenyDnsExfil,
            false,
        ));
        specs.push((
            format!("{prefix}_deny_fork_exec"),
            OpCategory::DenyExec,
            false,
        ));
    }
    specs
        .into_iter()
        .map(|(op_id, category, expected_allow)| WorkerOpTiming {
            op_id,
            category,
            expected_allow,
            completed_at_ms: ts_ms,
            latency_ms: 0,
            worker_observed_success: false,
            error: Some("worker did not emit timings (crashed or blocked before exit)".into()),
        })
        .collect()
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

fn sample_summary(samples: &[u64]) -> (Option<u64>, Option<u64>, Option<u64>) {
    if samples.is_empty() {
        return (None, None, None);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let p50 = sorted[(n.div_ceil(2)).saturating_sub(1)];
    let p99 = sorted[((99 * n).div_ceil(100)).saturating_sub(1)];
    let max = *sorted.last().unwrap();
    (Some(p50), Some(p99), Some(max))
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
