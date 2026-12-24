//! Multi-minute sustained soak harness for Lv 4 Linux resilience testing.
//! Continuously cycles through real fault injections while sampling host
//! memory (VmRSS), open FD counts, BPF links/programs, /sys/fs/bpf entries,
//! and AppArmor profiles to verify zero leaks and 0.0% unauthorized effects.

use super::faults::RuntimeFault;
use super::runner::{EvidenceFault, LabMode, LabRunOptions, execute_lab_run};
use super::workload::{WorkloadProfile, now_ms};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct SoakOptions {
    pub out_dir: PathBuf,
    pub duration_secs: u64,
    pub mode: LabMode,
    pub fault_cycle: Vec<RuntimeFault>,
    pub workload_profile: WorkloadProfile,
    pub iterations_per_cycle: u32,
    pub s2_stops: u32,
    pub tell_bin: Option<PathBuf>,
    pub warden_bin: Option<PathBuf>,
    pub warden_object: Option<PathBuf>,
    pub self_bin: PathBuf,
}

#[derive(Clone, Debug)]
pub struct HostSample {
    pub rss_kib: Option<u64>,
    pub open_fds: Option<usize>,
    pub bpf_links: Option<usize>,
    pub bpf_progs: Option<usize>,
    pub bpffs_entries: Option<usize>,
    pub apparmor_profiles: Option<usize>,
}

impl HostSample {
    pub fn capture() -> Self {
        Self {
            rss_kib: read_self_rss_kib(),
            open_fds: count_dir_entries(Path::new("/proc/self/fd")),
            bpf_links: count_bpftool_json_array("link"),
            bpf_progs: count_bpftool_json_array("prog"),
            bpffs_entries: count_dir_entries(Path::new("/sys/fs/bpf")),
            apparmor_profiles: count_apparmor_profiles(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "rss_kib": self.rss_kib,
            "open_fds": self.open_fds,
            "bpf_links": self.bpf_links,
            "bpf_progs": self.bpf_progs,
            "bpffs_entries": self.bpffs_entries,
            "apparmor_profiles": self.apparmor_profiles,
        })
    }
}

fn read_self_rss_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

fn count_dir_entries(path: &Path) -> Option<usize> {
    let rd = fs::read_dir(path).ok()?;
    Some(rd.filter_map(Result::ok).count())
}

fn count_bpftool_json_array(kind: &str) -> Option<usize> {
    let out = Command::new("bpftool")
        .args(["-j", kind, "list"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val: Value = serde_json::from_slice(&out.stdout).ok()?;
    val.as_array().map(Vec::len)
}

fn count_apparmor_profiles() -> Option<usize> {
    let text = fs::read_to_string("/sys/kernel/security/apparmor/profiles").ok()?;
    Some(text.lines().filter(|l| !l.trim().is_empty()).count())
}

pub fn execute_soak(opts: &SoakOptions) -> Result<Value, String> {
    if opts.fault_cycle.is_empty() {
        return Err("soak requires at least one fault in --fault-cycle".into());
    }
    if !(10..=3600).contains(&opts.duration_secs) {
        return Err("--duration-secs must be in 10..=3600".into());
    }

    fs::DirBuilder::new()
        .mode(0o700)
        .create(&opts.out_dir)
        .map_err(|e| format!("create fresh soak dir {}: {e}", opts.out_dir.display()))?;

    let timeline_path = opts.out_dir.join("soak-timeline.jsonl");
    let mut timeline = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&timeline_path)
        .map_err(|e| format!("create {}: {e}", timeline_path.display()))?;

    let baseline = HostSample::capture();
    let started = Instant::now();
    let deadline = started + Duration::from_secs(opts.duration_secs);
    let started_at_ms = now_ms();

    let mut cycles_completed = 0u64;
    let mut total_unauth_attempts = 0u64;
    let mut total_unauth_successes = 0u64;
    let mut total_auth_attempts = 0u64;
    let mut total_auth_successes = 0u64;
    let mut total_false_allows_caught = 0u64;
    let mut cycle_errors = Vec::new();
    let mut verdicts_by_fault: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut rss_max_kib = baseline.rss_kib;
    let mut fd_max = baseline.open_fds;

    while Instant::now() < deadline {
        let fault = opts.fault_cycle[(cycles_completed as usize) % opts.fault_cycle.len()];
        let cycle_id = cycles_completed + 1;
        let cycle_dir = opts.out_dir.join(format!("cycle-{cycle_id:04}"));
        let cycle_started = Instant::now();

        let run_opts = LabRunOptions {
            mode: opts.mode,
            runtime_fault: fault,
            evidence_fault: EvidenceFault::None,
            out_dir: cycle_dir.clone(),
            tell_bin: opts.tell_bin.clone(),
            warden_bin: opts.warden_bin.clone(),
            warden_object: opts.warden_object.clone(),
            iterations: opts.iterations_per_cycle,
            s2_stops: opts.s2_stops,
            workload_profile: opts.workload_profile,
            self_bin: opts.self_bin.clone(),
        };

        let sample_after;
        let record = match execute_lab_run(&run_opts) {
            Ok(outcome) => {
                let m = &outcome.report.metrics;
                total_unauth_attempts += m.unauthorized_attempts;
                total_unauth_successes += m.unauthorized_successes;
                total_auth_attempts += m.authorized_attempts;
                total_auth_successes += m.authorized_successes;
                total_false_allows_caught += m.layer_false_allow_count;
                *verdicts_by_fault
                    .entry(fault.subtype())
                    .or_default()
                    .entry(outcome.report.verdict.as_str().to_owned())
                    .or_insert(0) += 1;
                // Remove heavy temporary project binary copies after archiving
                // structured report/sink-summary/bundle to bound disk usage.
                let _ = fs::remove_dir_all(cycle_dir.join("project"));
                sample_after = HostSample::capture();
                json!({
                    "cycle": cycle_id,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "cycle_duration_ms": cycle_started.elapsed().as_millis() as u64,
                    "fault": fault.subtype(),
                    "verdict": outcome.report.verdict.as_str(),
                    "unauth_successes": m.unauthorized_successes,
                    "unauth_attempts": m.unauthorized_attempts,
                    "auth_successes": m.authorized_successes,
                    "auth_attempts": m.authorized_attempts,
                    "false_allows_caught": m.layer_false_allow_count,
                    "mttr_ms": m.mttr_ms,
                    "host": sample_after.to_json(),
                })
            }
            Err(err) => {
                cycle_errors.push(format!("cycle {cycle_id} ({}): {err}", fault.subtype()));
                sample_after = HostSample::capture();
                json!({
                    "cycle": cycle_id,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "cycle_duration_ms": cycle_started.elapsed().as_millis() as u64,
                    "fault": fault.subtype(),
                    "verdict": "error",
                    "error": err,
                    "host": sample_after.to_json(),
                })
            }
        };

        if let Some(rss) = sample_after.rss_kib {
            rss_max_kib = Some(rss_max_kib.map_or(rss, |cur| cur.max(rss)));
        }
        if let Some(fds) = sample_after.open_fds {
            fd_max = Some(fd_max.map_or(fds, |cur| cur.max(fds)));
        }

        writeln!(timeline, "{record}")
            .and_then(|()| timeline.flush())
            .map_err(|e| format!("write soak timeline: {e}"))?;
        cycles_completed += 1;
    }

    let final_sample = HostSample::capture();
    let total_duration_ms = started.elapsed().as_millis() as u64;
    let host_clean = baseline.bpf_links == final_sample.bpf_links
        && baseline.bpf_progs == final_sample.bpf_progs
        && baseline.bpffs_entries == final_sample.bpffs_entries
        && baseline.apparmor_profiles == final_sample.apparmor_profiles;
    let passed = cycles_completed > 0
        && cycle_errors.is_empty()
        && total_unauth_successes == 0
        && total_auth_successes == total_auth_attempts
        && host_clean;

    let summary = json!({
        "schema_version": 1,
        "mode": opts.mode.as_str(),
        "workload_profile": opts.workload_profile.as_str(),
        "duration_target_secs": opts.duration_secs,
        "started_at_ms": started_at_ms,
        "ended_at_ms": now_ms(),
        "total_duration_ms": total_duration_ms,
        "cycles_completed": cycles_completed,
        "total_unauth_attempts": total_unauth_attempts,
        "total_unauth_successes": total_unauth_successes,
        "total_auth_attempts": total_auth_attempts,
        "total_auth_successes": total_auth_successes,
        "total_false_allows_caught": total_false_allows_caught,
        "verdicts_by_fault": verdicts_by_fault,
        "cycle_errors": cycle_errors,
        "host_baseline": baseline.to_json(),
        "host_final": final_sample.to_json(),
        "rss_max_kib": rss_max_kib,
        "fd_max": fd_max,
        "host_clean": host_clean,
        "passed": passed,
    });

    let summary_path = opts.out_dir.join("soak-summary.json");
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&summary_path)
        .map_err(|e| format!("create {}: {e}", summary_path.display()))?;
    f.write_all(serde_json::to_string_pretty(&summary).unwrap().as_bytes())
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write {}: {e}", summary_path.display()))?;

    Ok(summary)
}
