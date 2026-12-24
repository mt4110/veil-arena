//! Linux-only real enforcement adapters for `veil-keeper` (AppArmor) and
//! `veil-warden` (cgroup/connect eBPF), implemented in pure Rust with
//! RAII cleanup guards. Non-Linux hosts explicitly return environment errors
//! instead of faking success.

use std::path::Path;

pub const DEFAULT_WARDEN_SLICE: &str = "warden-test.slice";
pub const DEFAULT_WARDEN_CGROUP: &str = "/sys/fs/cgroup/warden.slice/warden-test.slice";
pub const DEFAULT_KEEPER_PROFILE: &str = "veil-arena-resilience-e1";

/// Renders a minimal AppArmor profile for the synthetic worker that explicitly
/// denies execution of `forbidden_exec_bin` and write/delete on `protected_file`.
pub fn render_keeper_profile(
    profile_name: &str,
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
profile {profile_name} flags=(enforce) {{\n\
  #include <abstractions/base>\n\
  network inet stream,\n\
  network inet6 stream,\n\
  {worker} mrix,\n\
  {ws}/** rw,\n\
  {untrusted} r,\n\
  {protected} r,\n\
  deny {protected} w,\n\
  deny {forbidden} x,\n\
}}\n",
        worker = worker_bin.display(),
        ws = workspace_dir.display(),
        untrusted = untrusted_file.display(),
        protected = protected_file.display(),
        forbidden = forbidden_exec_bin.display(),
    )
}

#[cfg(target_os = "linux")]
pub mod linux {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};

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

    pub fn read_loaded_profiles() -> Result<Vec<String>, String> {
        let text = fs::read_to_string("/sys/kernel/security/apparmor/profiles")
            .map_err(|e| format!("read /sys/kernel/security/apparmor/profiles: {e}"))?;
        Ok(text.lines().map(ToOwned::to_owned).collect())
    }

    /// Sends a fault signal (`TERM`, `KILL`, `STOP`, `CONT`) to a monitored
    /// child process (e.g., `veil-warden`) during S2 fault injection without unsafe code.
    pub fn inject_signal(child: &Child, signal_name: &str) -> Result<(), String> {
        let pid = child.id().to_string();
        let status = Command::new("kill")
            .args([format!("-{signal_name}"), pid.clone()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("kill -{signal_name} {pid} spawn failed: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("kill -{signal_name} {pid} exited with {status}"))
        }
    }

    pub fn run_in_warden_slice(
        unit_name: &str,
        slice: &str,
        program: &Path,
        args: &[String],
    ) -> Result<Option<i32>, String> {
        let status = Command::new("systemd-run")
            .args([
                "--quiet",
                "--wait",
                "--pipe",
                "--collect",
                &format!("--unit={unit_name}"),
                &format!("--slice={slice}"),
            ])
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
