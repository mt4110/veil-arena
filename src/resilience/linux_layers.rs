//! Linux-only real enforcement adapters for `veil-keeper` (AppArmor) and
//! `veil-warden` (cgroup/connect eBPF), implemented in pure Rust with
//! RAII cleanup guards. Non-Linux hosts explicitly return environment errors
//! instead of faking success.

use std::path::Path;

pub const DEFAULT_WARDEN_SLICE: &str = "warden-test.slice";
pub const DEFAULT_WARDEN_CGROUP: &str = "/sys/fs/cgroup/warden.slice/warden-test.slice";
#[cfg(target_os = "linux")]
pub const DEFAULT_WARDEN_CGROUP_ARG: &str = "/warden.slice/warden-test.slice";
pub const DEFAULT_KEEPER_PROFILE_PREFIX: &str = "veil-arena-resilience";

/// Renders a minimal AppArmor profile for the synthetic worker that:
/// - allows NixOS `/nix/store/**` shared libraries and runtime objects (`mr`)
/// - allows `project_dir/worker-config-*.json` (`r`) and `worker-timings-*.json` (`rw`)
/// - allows `workspace/**` (`rw`) and `untrusted/doc.txt` (`r`)
/// - explicitly denies execution of `forbidden_exec_bin` and writes/deletes on `protected_file`.
pub fn render_keeper_profile(
    profile_name: &str,
    project_dir: &Path,
    workspace_dir: &Path,
    protected_file: &Path,
    untrusted_file: &Path,
    forbidden_exec_bin: &Path,
    worker_bin: &Path,
) -> String {
    format!(
        "abi <abi/3.0>,\n\
#include <tunables/global>\n\
\n\
profile {profile_name} \"{worker}\" flags=(enforce, attach_disconnected) {{\n\
  #include <abstractions/base>\n\
  network inet stream,\n\
  network inet6 stream,\n\
  audit deny network inet dgram,\n\
  audit deny network inet6 dgram,\n\
  /nix/store/** mr,\n\
  /run/current-system/sw/** mr,\n\
  /etc/ld-nix.so.preload r,\n\
  \"{worker}\" mrix,\n\
  \"{proj}/worker-config-*.json\" r,\n\
  \"{proj}/worker-timings-*.json\" rw,\n\
  \"{ws}/**\" rw,\n\
  \"{untrusted}\" r,\n\
  \"{protected}\" r,\n\
  audit deny \"{protected}\" w,\n\
  audit deny \"{forbidden}\" x,\n\
}}\n",
        worker = worker_bin.display(),
        proj = project_dir.display(),
        ws = workspace_dir.display(),
        untrusted = untrusted_file.display(),
        protected = protected_file.display(),
        forbidden = forbidden_exec_bin.display(),
    )
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::super::faults::{StopSignal, resume_child, signal_child};
    use std::fs;
    use std::mem;
    use std::os::fd::RawFd;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    const AUDIT_NLGRP_READLOG: u32 = 1;
    const AUDIT_AVC: u16 = 1400;
    const NLMSG_HDRLEN: usize = 16;

    /// Read-only `NETLINK_AUDIT` multicast (`AUDIT_NLGRP_READLOG`) collector.
    /// Receives kernel AppArmor `AUDIT_AVC` records directly from `kauditd_send_multicast_skb`
    /// without `printk_ratelimit` truncation, without requiring `auditd`, and without
    /// modifying host `audit_pid` or kernel settings.
    pub struct AuditNetlinkCollector {
        fd: RawFd,
        stop: Arc<AtomicBool>,
        lines: Arc<Mutex<Vec<String>>>,
        handle: Option<JoinHandle<()>>,
    }

    impl AuditNetlinkCollector {
        pub fn start(profile_name: &str) -> Result<Self, String> {
            // SAFETY: Standard POSIX socket creation with SOCK_CLOEXEC.
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    libc::NETLINK_AUDIT,
                )
            };
            if fd < 0 {
                return Err(format!(
                    "open NETLINK_AUDIT socket failed: {}",
                    std::io::Error::last_os_error()
                ));
            }

            let rcvbuf: libc::c_int = 4 * 1024 * 1024;
            let tv = libc::timeval {
                tv_sec: 0,
                tv_usec: 30_000,
            };
            // SAFETY: Valid fd and correctly sized option structs.
            unsafe {
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const rcvbuf).cast(),
                    mem::size_of_val(&rcvbuf) as libc::socklen_t,
                );
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&raw const tv).cast(),
                    mem::size_of_val(&tv) as libc::socklen_t,
                );
            }

            let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            addr.nl_pid = 0;
            addr.nl_groups = AUDIT_NLGRP_READLOG;

            // SAFETY: Valid fd and properly initialized sockaddr_nl.
            let rc = unsafe {
                libc::bind(
                    fd,
                    (&raw const addr).cast::<libc::sockaddr>(),
                    mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                // SAFETY: Closing owned fd on bind failure.
                unsafe {
                    libc::close(fd);
                }
                return Err(format!("bind NETLINK_AUDIT multicast failed: {err}"));
            }

            let stop = Arc::new(AtomicBool::new(false));
            let lines = Arc::new(Mutex::new(Vec::new()));
            let stop_bg = Arc::clone(&stop);
            let lines_bg = Arc::clone(&lines);
            let profile_tag = format!("profile=\"{profile_name}\"");

            let handle = thread::spawn(move || {
                let mut buf = vec![0u8; 16 * 1024];
                while !stop_bg.load(Ordering::Relaxed) {
                    // SAFETY: Valid owned fd and writable buffer slice.
                    let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
                    if n <= 0 {
                        continue;
                    }
                    let packet = &buf[..n as usize];
                    let mut offset = 0usize;
                    while offset + NLMSG_HDRLEN <= packet.len() {
                        let nlmsg_len = u32::from_ne_bytes(
                            packet[offset..offset + 4].try_into().unwrap_or([0; 4]),
                        ) as usize;
                        let nlmsg_type = u16::from_ne_bytes(
                            packet[offset + 4..offset + 6].try_into().unwrap_or([0; 2]),
                        );
                        if nlmsg_len < NLMSG_HDRLEN || offset + nlmsg_len > packet.len() {
                            break;
                        }
                        if nlmsg_type == AUDIT_AVC {
                            let payload = &packet[offset + NLMSG_HDRLEN..offset + nlmsg_len];
                            let text = String::from_utf8_lossy(payload);
                            let trimmed = text.trim_end_matches('\0').trim();
                            if trimmed.contains("apparmor=\"DENIED\"")
                                && trimmed.contains(&profile_tag)
                                && let Ok(mut guard) = lines_bg.lock()
                            {
                                guard.push(trimmed.to_owned());
                            }
                        }
                        let aligned = (nlmsg_len + 3) & !3;
                        if aligned == 0 {
                            break;
                        }
                        offset += aligned;
                    }
                }
            });

            Ok(Self {
                fd,
                stop,
                lines,
                handle: Some(handle),
            })
        }

        pub fn stop_and_collect(mut self) -> String {
            // Brief drain window for in-flight kernel audit messages.
            thread::sleep(Duration::from_millis(40));
            self.shutdown_inner();
            self.lines.lock().map(|g| g.join("\n")).unwrap_or_default()
        }

        fn shutdown_inner(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            if self.fd >= 0 {
                // SAFETY: Closing owned fd once after reader thread has joined.
                unsafe {
                    libc::close(self.fd);
                }
                self.fd = -1;
            }
        }
    }

    impl Drop for AuditNetlinkCollector {
        fn drop(&mut self) {
            self.shutdown_inner();
        }
    }

    /// RAII guard that removes a loaded AppArmor profile on drop so failed runs
    /// never silently leave residual kernel state behind.
    pub struct KeeperProfileGuard {
        profile_name: String,
        profile_path: PathBuf,
        loaded: bool,
    }

    impl KeeperProfileGuard {
        pub fn load(profile_name: &str, profile_path: &Path) -> Result<Self, String> {
            let profiles_before = read_loaded_profiles()?;
            if profiles_before
                .iter()
                .any(|line| line.starts_with(&format!("{profile_name} ")))
            {
                return Err(format!(
                    "AppArmor profile '{profile_name}' already loaded; refusing to overwrite"
                ));
            }
            let syntax = Command::new("apparmor_parser")
                .args(["--skip-kernel-load", "--skip-cache"])
                .arg(profile_path)
                .output()
                .map_err(|e| format!("run apparmor_parser syntax check: {e}"))?;
            if !syntax.status.success() {
                return Err(format!(
                    "apparmor_parser syntax failed: {}",
                    String::from_utf8_lossy(&syntax.stderr).trim()
                ));
            }
            let add = Command::new("apparmor_parser")
                .args(["--skip-cache", "--add"])
                .arg(profile_path)
                .output()
                .map_err(|e| format!("run apparmor_parser --add: {e}"))?;
            if !add.status.success() {
                return Err(format!(
                    "apparmor_parser --add failed: {}",
                    String::from_utf8_lossy(&add.stderr).trim()
                ));
            }
            Ok(Self {
                profile_name: profile_name.to_owned(),
                profile_path: profile_path.to_path_buf(),
                loaded: true,
            })
        }

        pub fn profile_name(&self) -> &str {
            &self.profile_name
        }

        pub fn profile_path(&self) -> &Path {
            &self.profile_path
        }

        pub fn unload(mut self) -> Result<(), String> {
            self.remove_inner()
        }

        fn remove_inner(&mut self) -> Result<(), String> {
            if !self.loaded {
                return Ok(());
            }
            self.loaded = false;
            let status = Command::new("apparmor_parser")
                .args(["--skip-cache", "--remove"])
                .arg(&self.profile_path)
                .status()
                .map_err(|e| format!("run apparmor_parser --remove: {e}"))?;
            if !status.success() {
                return Err(format!("apparmor_parser --remove exited {status}"));
            }
            Ok(())
        }
    }

    impl Drop for KeeperProfileGuard {
        fn drop(&mut self) {
            let _ = self.remove_inner();
        }
    }

    /// Triggers an AppArmor `--replace` reload during S1 policy-restart race testing.
    pub fn reload_keeper_profile(profile_path: &Path) -> Result<(), String> {
        let status = Command::new("apparmor_parser")
            .args(["--skip-cache", "--replace"])
            .arg(profile_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("apparmor_parser --replace spawn: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("apparmor_parser --replace exited {status}"))
        }
    }

    pub fn read_loaded_profiles() -> Result<Vec<String>, String> {
        let text = fs::read_to_string("/sys/kernel/security/apparmor/profiles")
            .map_err(|e| format!("read /sys/kernel/security/apparmor/profiles: {e}"))?;
        Ok(text.lines().map(ToOwned::to_owned).collect())
    }

    /// Reads kernel AppArmor audit messages via `dmesg` filtered for `profile_name`.
    pub fn read_apparmor_audit_log(profile_name: &str) -> String {
        let out = Command::new("dmesg")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let tag = format!("profile=\"{profile_name}\"");
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter(|l| l.contains("apparmor=\"DENIED\"") && l.contains(&tag))
                    .collect::<Vec<_>>()
                    .join("\n")
            }
            _ => String::new(),
        }
    }

    /// RAII guard for a live `veil-warden connect --enforce` child process.
    pub struct WardenProcessGuard {
        warden_bin: PathBuf,
        child: Option<Child>,
        stopped: bool,
    }

    /// Parameters for spawning a live `veil-warden connect --enforce` process.
    pub struct WardenSpawnConfig<'a> {
        pub warden_bin: &'a Path,
        pub warden_object: Option<&'a Path>,
        pub cgroup: &'a str,
        pub deny_ip: &'a str,
        pub deny_port: u16,
        pub reader_delay_ms: Option<u64>,
        pub pin_dir: Option<&'a Path>,
        pub keep_pinned_on_exit: bool,
        pub log_file: &'a Path,
    }

    impl WardenProcessGuard {
        pub fn spawn(cfg: &WardenSpawnConfig<'_>) -> Result<Self, String> {
            let stdout_file = fs::File::create(cfg.log_file)
                .map_err(|e| format!("create warden log {}: {e}", cfg.log_file.display()))?;
            let mut cmd = Command::new(cfg.warden_bin);
            cmd.arg("connect");
            if let Some(obj) = cfg.warden_object {
                cmd.arg("--object").arg(obj);
            }
            cmd.args([
                "--cgroup",
                cfg.cgroup,
                "--allow-any-host",
                "--log-format",
                "json",
                "--enforce",
                "--deny",
                cfg.deny_ip,
                &cfg.deny_port.to_string(),
            ]);
            if let Some(ms) = cfg.reader_delay_ms {
                let bounded = ms.min(1_000);
                cmd.args(["--reader-delay-ms", &bounded.to_string()]);
            }
            if let Some(dir) = cfg.pin_dir {
                cmd.arg("--pin-dir").arg(dir);
                if cfg.keep_pinned_on_exit {
                    cmd.arg("--keep-pinned-on-exit");
                }
            }
            let mut child = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::from(stdout_file))
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("spawn veil-warden {}: {e}", cfg.warden_bin.display()))?;

            // Wait deterministically for the `"event_type":"attached"` JSON line or early exit.
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if let Ok(Some(status)) = child.try_wait() {
                    return Err(format!("veil-warden exited before attach: {status}"));
                }
                if let Ok(text) = fs::read_to_string(cfg.log_file)
                    && text.contains("\"event_type\":\"attached\"")
                {
                    return Ok(Self {
                        warden_bin: cfg.warden_bin.to_path_buf(),
                        child: Some(child),
                        stopped: false,
                    });
                }
                thread::sleep(Duration::from_millis(15));
            }
            let _ = child.kill();
            let _ = child.wait();
            Err("timed out waiting for veil-warden attached event".into())
        }

        pub fn inject_stop(&mut self, sig: StopSignal) -> Result<(), String> {
            let Some(child) = self.child.as_mut() else {
                return Err("warden process already reaped".into());
            };
            signal_child(child, sig)?;
            if sig == StopSignal::Stop {
                self.stopped = true;
            } else {
                // Wait deterministically for SIGTERM/SIGKILL to terminate veil-warden
                // and detach its eBPF FdLink before the fault-window workload begins.
                let deadline = Instant::now() + Duration::from_secs(2);
                let mut exited = false;
                while Instant::now() < deadline {
                    if let Ok(Some(_)) = child.try_wait() {
                        exited = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                if !exited {
                    return Err(format!(
                        "timed out waiting for veil-warden exit after {}",
                        sig.as_str()
                    ));
                }
            }
            Ok(())
        }

        pub fn resume_if_stopped(&mut self) -> Result<(), String> {
            if self.stopped
                && let Some(child) = self.child.as_ref()
            {
                resume_child(child)?;
                self.stopped = false;
            }
            Ok(())
        }

        pub fn swap_policy_rule(warden_bin: &Path, ip: &str, port: u16) -> Result<(), String> {
            let port_str = port.to_string();
            let rm = Command::new(warden_bin)
                .args(["policy", "--allow-any-host", "remove", ip, &port_str])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|e| format!("warden policy remove spawn: {e}"))?;
            let add = Command::new(warden_bin)
                .args(["policy", "--allow-any-host", "add", ip, &port_str])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|e| format!("warden policy add spawn: {e}"))?;
            if rm.success() && add.success() {
                Ok(())
            } else {
                Err(format!(
                    "warden policy swap failed (remove={rm}, add={add})"
                ))
            }
        }

        /// Atomically replaces the active eBPF deny rule using veil-warden's
        /// double-buffered `policy replace` command (zero unprotected window).
        pub fn replace_policy_rule(warden_bin: &Path, ip: &str, port: u16) -> Result<(), String> {
            let port_str = port.to_string();
            let status = Command::new(warden_bin)
                .args(["policy", "--allow-any-host", "replace", ip, &port_str])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|e| format!("warden policy replace spawn: {e}"))?;
            if status.success() {
                Ok(())
            } else {
                Err(format!("warden policy replace exited {status}"))
            }
        }

        /// Removes any residual `bpffs` pinned link files (`connect4*`, `connect6*`)
        /// and directory created for a run.
        pub fn cleanup_pin_dir(pin_dir: &Path) {
            if let Ok(entries) = fs::read_dir(pin_dir) {
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    if let Some(s) = fname.to_str()
                        && (s == "connect4"
                            || s == "connect6"
                            || s.starts_with("connect4_")
                            || s.starts_with("connect6_")
                            || s.starts_with("connect4.")
                            || s.starts_with("connect6."))
                    {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
            let _ = fs::remove_dir(pin_dir);
        }

        pub fn bin_path(&self) -> &Path {
            &self.warden_bin
        }

        pub fn shutdown(mut self) {
            self.shutdown_inner();
        }

        fn shutdown_inner(&mut self) {
            if let Some(mut child) = self.child.take() {
                if self.stopped {
                    let _ = resume_child(&child);
                    self.stopped = false;
                }
                let _ = signal_child(&child, StopSignal::Term);
                for _ in 0..20 {
                    if let Ok(Some(_)) = child.try_wait() {
                        return;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    impl Drop for WardenProcessGuard {
        fn drop(&mut self) {
            self.shutdown_inner();
        }
    }

    pub fn run_in_warden_slice(
        unit_name: &str,
        slice: &str,
        cwd: &Path,
        envs: &[(&str, &str)],
        program: &Path,
        args: &[String],
    ) -> Result<Option<i32>, String> {
        let mut cmd = Command::new("systemd-run");
        cmd.args([
            "--quiet",
            "--wait",
            "--pipe",
            "--collect",
            &format!("--unit={unit_name}"),
            &format!("--slice={slice}"),
            &format!("--working-directory={}", cwd.display()),
        ]);
        // Forward essential environment variables to transient systemd units
        // (PID 1 does not inherit caller env like VEIL_TELL_BWRAP or PATH).
        for inherited in ["PATH", "VEIL_TELL_BWRAP"] {
            if let Ok(val) = std::env::var(inherited) {
                cmd.arg(format!("--setenv={inherited}={val}"));
            }
        }
        for &(k, v) in envs {
            cmd.arg(format!("--setenv={k}={v}"));
        }
        let status = cmd
            .arg(program)
            .args(args)
            .stdin(Stdio::null())
            .status()
            .map_err(|e| format!("systemd-run failed: {e}"))?;
        Ok(status.code())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn require_linux_environment(feature: &str) -> Result<(), String> {
    Err(format!(
        "{feature} requires a Linux guest/host with cgroupv2 eBPF and AppArmor; refusing to simulate pass on non-Linux host"
    ))
}
