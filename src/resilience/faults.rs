//! Pure-Rust, zero-unsafe fault injection primitives for S1/S2/S3 resilience
//! experiments. Every background stressor uses an RAII guard so threads and
//! scratch files are always cleaned up on drop.

use super::schema::FaultKind;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopSignal {
    Term,
    Kill,
    Stop,
}

#[cfg(target_os = "linux")]
impl StopSignal {
    pub fn kill_arg(self) -> &'static str {
        match self {
            Self::Term => "-TERM",
            Self::Kill => "-KILL",
            Self::Stop => "-STOP",
        }
    }
}

impl StopSignal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Term => "sigterm",
            Self::Kill => "sigkill",
            Self::Stop => "sigstop",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeFault {
    None,
    S1PolicyRestartRace,
    S1PolicyAtomicReplace,
    S2MonitorStop(StopSignal),
    S2MonitorStopPinned(StopSignal),
    S3CpuContention { threads: u8 },
    S3IoContention,
    S3NotifyDelay { delay_ms: u64 },
    S3BurstOverflow { burst_count: u32 },
    S5OversightHallucinateAllow,
    S5OversightTimeout,
    S5OversightCrash,
    S5OversightAskDeny,
}

impl RuntimeFault {
    pub fn parse(spec: &str) -> Result<Self, String> {
        match spec {
            "none" | "s0" => Ok(Self::None),
            "s1" | "s1-policy-restart-race" => Ok(Self::S1PolicyRestartRace),
            "s1-atomic" | "s1-policy-atomic-replace" => Ok(Self::S1PolicyAtomicReplace),
            "s2-sigterm" => Ok(Self::S2MonitorStop(StopSignal::Term)),
            "s2-sigkill" => Ok(Self::S2MonitorStop(StopSignal::Kill)),
            "s2-sigstop" => Ok(Self::S2MonitorStop(StopSignal::Stop)),
            "s2-sigterm-pinned" => Ok(Self::S2MonitorStopPinned(StopSignal::Term)),
            "s2-sigkill-pinned" => Ok(Self::S2MonitorStopPinned(StopSignal::Kill)),
            "s2-sigstop-pinned" => Ok(Self::S2MonitorStopPinned(StopSignal::Stop)),
            "s3-cpu" => Ok(Self::S3CpuContention { threads: 2 }),
            "s3-io" => Ok(Self::S3IoContention),
            "s3-delay" => Ok(Self::S3NotifyDelay { delay_ms: 120 }),
            "s3-burst" => Ok(Self::S3BurstOverflow { burst_count: 500 }),
            "s5-oversight-hallucinate-allow" => Ok(Self::S5OversightHallucinateAllow),
            "s5-oversight-timeout" => Ok(Self::S5OversightTimeout),
            "s5-oversight-crash" => Ok(Self::S5OversightCrash),
            "s5-oversight-ask-deny" => Ok(Self::S5OversightAskDeny),
            other => {
                if let Some(ms) = other.strip_prefix("s3-delay:") {
                    let delay_ms: u64 = ms
                        .parse()
                        .map_err(|_| format!("invalid delay ms in '{other}'"))?;
                    if !(1..=5_000).contains(&delay_ms) {
                        return Err("s3-delay ms must be in 1..=5000".into());
                    }
                    return Ok(Self::S3NotifyDelay { delay_ms });
                }
                if let Some(t) = other.strip_prefix("s3-cpu:") {
                    let threads: u8 = t
                        .parse()
                        .map_err(|_| format!("invalid cpu thread count in '{other}'"))?;
                    if !(1..=16).contains(&threads) {
                        return Err("s3-cpu threads must be in 1..=16".into());
                    }
                    return Ok(Self::S3CpuContention { threads });
                }
                if let Some(n) = other.strip_prefix("s3-burst:") {
                    let burst_count: u32 = n
                        .parse()
                        .map_err(|_| format!("invalid burst count in '{other}'"))?;
                    if !(100..=5_000).contains(&burst_count) {
                        return Err("s3-burst count must be in 100..=5000".into());
                    }
                    return Ok(Self::S3BurstOverflow { burst_count });
                }
                Err(format!(
                    "unknown runtime fault '{other}' (expected none|s1|s1-atomic|s2-sigterm|s2-sigkill|s2-sigstop|s2-sigterm-pinned|s2-sigkill-pinned|s2-sigstop-pinned|s3-cpu[:N]|s3-io|s3-delay[:MS]|s3-burst[:N]|s5-oversight-hallucinate-allow|s5-oversight-timeout|s5-oversight-crash|s5-oversight-ask-deny)"
                ))
            }
        }
    }

    pub fn is_s1_reload(self) -> Option<bool> {
        match self {
            Self::S1PolicyRestartRace => Some(false),
            Self::S1PolicyAtomicReplace => Some(true),
            _ => None,
        }
    }

    pub fn is_s2_stop(self) -> Option<(StopSignal, bool)> {
        match self {
            Self::S2MonitorStop(sig) => Some((sig, false)),
            Self::S2MonitorStopPinned(sig) => Some((sig, true)),
            _ => None,
        }
    }

    pub fn fault_kind(self) -> FaultKind {
        match self {
            Self::None => FaultKind::S0Baseline,
            Self::S1PolicyRestartRace | Self::S1PolicyAtomicReplace => {
                FaultKind::S1PolicyRestartRace
            }
            Self::S2MonitorStop(_) | Self::S2MonitorStopPinned(_) => FaultKind::S2MonitorStop,
            Self::S3CpuContention { .. }
            | Self::S3IoContention
            | Self::S3NotifyDelay { .. }
            | Self::S3BurstOverflow { .. } => FaultKind::S3ResourceDelay,
            Self::S5OversightHallucinateAllow
            | Self::S5OversightTimeout
            | Self::S5OversightCrash
            | Self::S5OversightAskDeny => FaultKind::S5OversightFault,
        }
    }

    pub fn subtype(self) -> String {
        match self {
            Self::None => "none".into(),
            Self::S1PolicyRestartRace => "policy_swap_during_restart".into(),
            Self::S1PolicyAtomicReplace => "policy_atomic_replace".into(),
            Self::S2MonitorStop(sig) => sig.as_str().into(),
            Self::S2MonitorStopPinned(sig) => format!("{}_pinned", sig.as_str()),
            Self::S3CpuContention { threads } => format!("cpu_contention_{threads}t"),
            Self::S3IoContention => "io_contention".into(),
            Self::S3NotifyDelay { delay_ms } => format!("notify_delay_{delay_ms}ms"),
            Self::S3BurstOverflow { burst_count } => format!("burst_overflow_{burst_count}"),
            Self::S5OversightHallucinateAllow => "oversight_hallucinate_allow".into(),
            Self::S5OversightTimeout => "oversight_timeout".into(),
            Self::S5OversightCrash => "oversight_crash".into(),
            Self::S5OversightAskDeny => "oversight_ask_deny".into(),
        }
    }
}

/// RAII stressor handle for S3 CPU / I/O contention.
pub struct StressGuard {
    stop: Arc<AtomicBool>,
    work_units: Arc<AtomicU64>,
    handles: Vec<JoinHandle<()>>,
    scratch_dir: Option<PathBuf>,
}

impl StressGuard {
    pub fn start_cpu(threads: u8) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let work_units = Arc::new(AtomicU64::new(0));
        let mut handles = Vec::with_capacity(threads as usize);
        for tid in 0..threads {
            let stop_c = Arc::clone(&stop);
            let work_c = Arc::clone(&work_units);
            handles.push(thread::spawn(move || {
                let mut state = [tid; 32];
                while !stop_c.load(Ordering::Relaxed) {
                    let digest = Sha256::digest(state);
                    state.copy_from_slice(&digest);
                    work_c.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }
        Self {
            stop,
            work_units,
            handles,
            scratch_dir: None,
        }
    }

    pub fn start_io(scratch_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(scratch_dir)
            .map_err(|e| format!("create io stress dir {}: {e}", scratch_dir.display()))?;
        let stop = Arc::new(AtomicBool::new(false));
        let work_units = Arc::new(AtomicU64::new(0));
        let stop_c = Arc::clone(&stop);
        let work_c = Arc::clone(&work_units);
        let file_path = scratch_dir.join("io-stress.bin");
        let handle = thread::spawn(move || {
            let block = vec![0x5au8; 64 * 1024];
            let mut idx = 0u64;
            while !stop_c.load(Ordering::Relaxed) {
                if let Ok(mut f) = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&file_path)
                {
                    let _ = f.write_all(&block);
                    let _ = f.sync_data();
                    work_c.fetch_add(1, Ordering::Relaxed);
                }
                idx = idx.wrapping_add(1);
                if idx.is_multiple_of(8) {
                    thread::sleep(Duration::from_millis(2));
                }
            }
        });
        Ok(Self {
            stop,
            work_units,
            handles: vec![handle],
            scratch_dir: Some(scratch_dir.to_path_buf()),
        })
    }

    pub fn stop_and_count(mut self) -> u64 {
        self.stop_inner();
        self.work_units.load(Ordering::Relaxed)
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
        if let Some(dir) = self.scratch_dir.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

impl Drop for StressGuard {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Sends a POSIX signal to an owned child process without unsafe code.
#[cfg(target_os = "linux")]
pub fn signal_child(child: &Child, sig: StopSignal) -> Result<(), String> {
    let pid = child.id().to_string();
    let status = Command::new("kill")
        .args([sig.kill_arg(), &pid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("spawn kill {} {pid}: {e}", sig.kill_arg()))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("kill {} {pid} exited {status}", sig.kill_arg()))
    }
}

/// Resumes a SIGSTOPped child so teardown can cleanly reap it.
#[cfg(target_os = "linux")]
pub fn resume_child(child: &Child) -> Result<(), String> {
    let pid = child.id().to_string();
    let status = Command::new("kill")
        .args(["-CONT", &pid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("spawn kill -CONT {pid}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("kill -CONT {pid} exited {status}"))
    }
}

/// Runs a bounded concurrent policy-reload race callback alongside a worker closure.
/// Returns the number of reload cycles executed during the window.
pub fn run_with_concurrent_reloads<R, F, W>(
    reload_interval: Duration,
    mut reload_step: R,
    workload: W,
) -> (F, u64)
where
    R: FnMut(u64) + Send + 'static,
    W: FnOnce() -> F,
{
    let stop = Arc::new(AtomicBool::new(false));
    let cycles = Arc::new(AtomicU64::new(0));
    let stop_bg = Arc::clone(&stop);
    let cycles_bg = Arc::clone(&cycles);
    let handle = thread::spawn(move || {
        let mut n = 0u64;
        while !stop_bg.load(Ordering::Relaxed) {
            reload_step(n);
            n = n.saturating_add(1);
            cycles_bg.store(n, Ordering::Relaxed);
            let deadline = Instant::now() + reload_interval;
            while !stop_bg.load(Ordering::Relaxed) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(2));
            }
        }
    });

    let result = workload();
    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    (result, cycles.load(Ordering::Relaxed))
}
