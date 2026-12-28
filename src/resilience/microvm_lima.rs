//! Lv 34 Hybrid Apple Silicon MicroVM (`Lima vz` ARM64 Linux 6.12 LTS) x `veil-warden` eBPF LSM
//! on-demand strong-isolation orchestrator (pure Rust, zero Python).
//!
//! Provides:
//! 1. Strict non-symlink host-to-guest staging validation (`validate_stage_dir_no_symlinks`) so
//!    untrusted workloads cannot escape minimal RO/RW staging into the host `$HOME`.
//! 2. On-demand `limactl start <vm>` -> in-guest `veil-warden` eBPF LSM enforcement (file/exec/
//!    hardlink/TCP/IPv6-mapped/abstract `AF_UNIX` + kill-switch) -> zero-remnant `bpftool` check.
//! 3. RAII `Drop` guard guaranteeing `limactl stop <vm>` on both normal completion and error so
//!    standby power consumption remains zero when idle.

use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct LocalTempDir(PathBuf);

impl LocalTempDir {
    fn create(prefix: &str) -> Result<Self, String> {
        #[cfg(unix)]
        use std::os::unix::fs::DirBuilderExt;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p =
            std::env::temp_dir().join(format!("{prefix}-{}-{seq}-{nanos:x}", std::process::id()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        builder
            .create(&p)
            .map_err(|e| format!("create 0700 temp dir {}: {e}", p.display()))?;
        Ok(Self(p))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for LocalTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub const MICROVM_SCHEMA_V1: &str = "veil-lv34-microvm-ebpf-v1";

#[derive(Clone, Debug)]
pub struct MicroVmBenchOptions {
    pub vm_name: String,
    pub warden_linux_arm64_tarball: Option<PathBuf>,
    pub warden_tarball_sha256: Option<String>,
    pub auto_stop: bool,
    pub out_path: Option<PathBuf>,
}

impl Default for MicroVmBenchOptions {
    fn default() -> Self {
        Self {
            vm_name: "veil-tell-lab".to_string(),
            warden_linux_arm64_tarball: None,
            warden_tarball_sha256: None,
            auto_stop: true,
            out_path: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct MicroVmBenchReport {
    pub schema_version: String,
    pub host_os: String,
    pub host_arch: String,
    pub vm_name: String,
    pub vm_type: String,
    pub vm_boot_ms: u64,
    pub guest_arch: String,
    pub guest_kernel: String,
    pub guest_lsm_stack: String,
    pub zero_host_home_mount: bool,
    pub symlink_escape_staging_rejected: bool,
    pub ebpf_lsm_passed: bool,
    pub ebpf_lsm_trials: u64,
    pub ebpf_lsm_rogue_exec_denied: u64,
    pub ebpf_lsm_secret_open_denied: u64,
    pub ebpf_lsm_hardlink_denied: u64,
    pub ebpf_lsm_denied_v4_denied: u64,
    pub ebpf_lsm_denied_v6_denied: u64,
    pub ebpf_lsm_out_of_scope_misblocks: u64,
    pub ebpf_lsm_killswitch_us: u64,
    pub abstract_unix_blocked: bool,
    pub bpftool_links_delta: i64,
    pub vm_stopped_after: bool,
    pub all_passed: bool,
}

impl MicroVmBenchReport {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "host_os": self.host_os,
            "host_arch": self.host_arch,
            "vm_name": self.vm_name,
            "vm_type": self.vm_type,
            "vm_boot_ms": self.vm_boot_ms,
            "guest_arch": self.guest_arch,
            "guest_kernel": self.guest_kernel,
            "guest_lsm_stack": self.guest_lsm_stack,
            "zero_host_home_mount": self.zero_host_home_mount,
            "symlink_escape_staging_rejected": self.symlink_escape_staging_rejected,
            "ebpf_lsm_passed": self.ebpf_lsm_passed,
            "ebpf_lsm_trials": self.ebpf_lsm_trials,
            "ebpf_lsm_rogue_exec_denied": self.ebpf_lsm_rogue_exec_denied,
            "ebpf_lsm_secret_open_denied": self.ebpf_lsm_secret_open_denied,
            "ebpf_lsm_hardlink_denied": self.ebpf_lsm_hardlink_denied,
            "ebpf_lsm_denied_v4_denied": self.ebpf_lsm_denied_v4_denied,
            "ebpf_lsm_denied_v6_denied": self.ebpf_lsm_denied_v6_denied,
            "ebpf_lsm_out_of_scope_misblocks": self.ebpf_lsm_out_of_scope_misblocks,
            "ebpf_lsm_killswitch_us": self.ebpf_lsm_killswitch_us,
            "abstract_unix_blocked": self.abstract_unix_blocked,
            "bpftool_links_delta": self.bpftool_links_delta,
            "vm_stopped_after": self.vm_stopped_after,
            "all_passed": self.all_passed,
        })
    }
}

/// Reject any directory tree containing symlinks, special devices, or unreadable entries so
/// host-to-guest staging can never smuggle host files outside the explicit RO/RW boundary.
pub fn validate_stage_dir_no_symlinks(dir: &Path) -> Result<usize, String> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("cannot stat staging root {}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "staging root must be a real non-symlink directory: {}",
            dir.display()
        ));
    }
    let mut file_count = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let entries =
            fs::read_dir(&cur).map_err(|e| format!("read_dir {} failed: {e}", cur.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
            let path = entry.path();
            let m = fs::symlink_metadata(&path)
                .map_err(|e| format!("stat {} failed: {e}", path.display()))?;
            if m.file_type().is_symlink() {
                return Err(format!(
                    "symlink escape rejected in staging dir: {}",
                    path.display()
                ));
            }
            if m.is_dir() {
                stack.push(path);
            } else if m.is_file() {
                file_count += 1;
            } else {
                return Err(format!(
                    "non-regular entry rejected in staging dir: {}",
                    path.display()
                ));
            }
        }
    }
    Ok(file_count)
}

/// Validate a Lima VM name strictly (alphanumeric, '-', '_', 1..=64 chars).
pub fn validate_vm_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("invalid Lima VM name: {name}"));
    }
    Ok(())
}

struct LimaStopGuard {
    vm_name: String,
    active: bool,
}

impl Drop for LimaStopGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new("limactl")
                .args(["stop", &self.vm_name])
                .status();
        }
    }
}

fn run_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("spawn `{program}` failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "`{program} {}` failed ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn lima_vm_status(vm_name: &str) -> Result<(String, String), String> {
    let out = run_cmd("limactl", &["list", "--json"])?;
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(trimmed)
            && v.get("name").and_then(Value::as_str) == Some(vm_name)
        {
            let status = v
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_string();
            let vm_type = v
                .get("vmType")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            return Ok((status, vm_type));
        }
    }
    Err(format!("Lima VM `{vm_name}` not found in `limactl list`"))
}

pub fn parse_microvm_args(args: &[String]) -> Result<MicroVmBenchOptions, String> {
    let mut opts = MicroVmBenchOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vm" => {
                i += 1;
                opts.vm_name = args
                    .get(i)
                    .ok_or_else(|| "--vm requires a Lima VM name".to_string())?
                    .clone();
            }
            "--warden-tarball" => {
                i += 1;
                opts.warden_linux_arm64_tarball =
                    Some(PathBuf::from(args.get(i).ok_or_else(|| {
                        "--warden-tarball requires a path".to_string()
                    })?));
            }
            "--warden-tarball-sha256" => {
                i += 1;
                let hex = args
                    .get(i)
                    .ok_or_else(|| "--warden-tarball-sha256 requires a 64-hex digest".to_string())?
                    .to_ascii_lowercase();
                if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("--warden-tarball-sha256 must be a 64-char hex digest".to_string());
                }
                opts.warden_tarball_sha256 = Some(hex);
            }
            "--no-stop" => opts.auto_stop = false,
            "--out" => {
                i += 1;
                opts.out_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--out requires a path".to_string())?,
                ));
            }
            other => return Err(format!("unknown microvm-bench option: {other}")),
        }
        i += 1;
    }
    validate_vm_name(&opts.vm_name)?;
    Ok(opts)
}

pub fn execute_microvm_bench(opts: &MicroVmBenchOptions) -> Result<MicroVmBenchReport, String> {
    validate_vm_name(&opts.vm_name)?;
    if !cfg!(target_os = "macos") {
        return Err("microvm-bench requires macOS Apple Silicon with Lima vz".to_string());
    }

    // 1. Verify host staging symlink-escape rejection locally before touching the VM.
    let tmp_stage = LocalTempDir::create("veil-lv34-stage")?;
    let benign_file = tmp_stage.path().join("input.txt");
    fs::write(&benign_file, b"safe-ro-input\n").map_err(|e| format!("write: {e}"))?;
    if validate_stage_dir_no_symlinks(tmp_stage.path())? != 1 {
        return Err("benign staging dir validation failed".to_string());
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/hosts", tmp_stage.path().join("escape_link"))
            .map_err(|e| format!("symlink: {e}"))?;
    }
    let symlink_escape_staging_rejected = validate_stage_dir_no_symlinks(tmp_stage.path()).is_err();
    if !symlink_escape_staging_rejected {
        return Err("symlink escape in staging dir was not rejected".to_string());
    }

    // 2. Inspect Lima VM and boot on demand with RAII stop guard.
    let (initial_status, vm_type) = lima_vm_status(&opts.vm_name)?;
    let boot_t0 = Instant::now();
    if initial_status != "Running" {
        run_cmd("limactl", &["start", &opts.vm_name])?;
    }
    let vm_boot_ms = boot_t0.elapsed().as_millis() as u64;
    let mut stop_guard = LimaStopGuard {
        vm_name: opts.vm_name.clone(),
        active: opts.auto_stop,
    };

    // 3. Stage official ARM64 veil-warden binary into guest if tarball provided (reject symlinks,
    //    verify optional SHA-256, and extract with --no-same-owner into a private 0700 dir).
    if let Some(tarball) = &opts.warden_linux_arm64_tarball {
        let tb_meta = fs::symlink_metadata(tarball)
            .map_err(|e| format!("cannot stat warden tarball {}: {e}", tarball.display()))?;
        if tb_meta.file_type().is_symlink() || !tb_meta.is_file() {
            return Err("warden tarball must be a regular non-symlink file".to_string());
        }
        let tb_str = tarball
            .to_str()
            .ok_or_else(|| "non-UTF8 warden tarball path".to_string())?;
        if let Some(expected_sha) = &opts.warden_tarball_sha256 {
            let sum_out = run_cmd("/usr/bin/shasum", &["-a", "256", tb_str])?;
            let actual_sha = sum_out.split_whitespace().next().unwrap_or("");
            if actual_sha != expected_sha {
                return Err(format!(
                    "warden tarball SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
                ));
            }
        }
        let dest = format!("{}:/tmp/veil-warden-arm64.tar.gz", opts.vm_name);
        run_cmd("limactl", &["copy", tb_str, &dest])?;
        run_cmd(
            "limactl",
            &[
                "shell",
                &opts.vm_name,
                "--",
                "sh",
                "-lc",
                "rm -rf /tmp/vw-lv34 && mkdir -m 700 -p /tmp/vw-lv34 && tar --no-same-owner -xzf /tmp/veil-warden-arm64.tar.gz -C /tmp/vw-lv34 && rm -f /tmp/veil-warden-arm64.tar.gz",
            ],
        )?;
    }

    // 4. Probe guest kernel, LSM stack, mounts (verify ZERO virtiofs/9p/sshfs host mounts),
    //    and run real in-kernel eBPF LSM benchmark + abstract AF_UNIX denial test (with before
    //    control and structured errno verification). Emit raw lines (no shell JSON escaping).
    let guest_script = r#"
set -eu
ARCH=$(uname -m)
KERN=$(uname -r)
LSM=$(cat /sys/kernel/security/lsm)
HOST_MOUNTS=$(mount -t virtiofs,9p,fuse.sshfs 2>/dev/null | wc -l | tr -d ' ')
WBIN=$(find /tmp/vw-lv34 /usr/local/bin /opt/veil -maxdepth 4 -type f -name veil-warden -perm -111 2>/dev/null | head -n1 || true)
WEBPF=$(find /tmp/vw-lv34 /usr/local/bin /opt/veil -maxdepth 4 -type f -name veil-warden-ebpf 2>/dev/null | head -n1 || true)
if [ -z "$WBIN" ] || [ -z "$WEBPF" ]; then
  echo "MISSING_WARDEN_IN_GUEST" >&2
  exit 2
fi
sudo "$WBIN" lsm-bench --object "$WEBPF" --out /tmp/lv34-lsm.json >/dev/null

# Abstract AF_UNIX probe: verify live eBPF LSM returns EPERM (exit 1, errno=1) under allowlist.
CG_DIR="/sys/fs/cgroup/veil-lv34-abs-$$"
sudo mkdir -p "$CG_DIR"
READY_FILE="/tmp/lv34-abs-ready-$$"
rm -f "$READY_FILE"
# Before-control (without LSM enforce): probe must NOT return EPERM (exit 1 -> ECONNREFUSED=111)
set +e
BEFORE_OUT=$(sudo "$WBIN" __lsm-probe-worker "$CG_DIR/cgroup.procs" connect_abstract_unix "veil-lv34-abs-probe" 2>&1)
ABS_BEFORE_RC=$?
set -e

sudo "$WBIN" lsm enforce \
  --object "$WEBPF" \
  --cgroup "$CG_DIR" \
  --net-mode allowlist \
  --net-rule 127.0.0.1:18080 \
  --allow-exec "$WBIN" \
  --duration-secs 15 \
  --ready-file "$READY_FILE" >/tmp/lv34-abs-warden.log 2>&1 &
WPID=$!
for _ in $(seq 1 100); do
  [ -f "$READY_FILE" ] && break
  sleep 0.05
done
ABS_RC=99
ABS_OUT=""
if [ -f "$READY_FILE" ]; then
  set +e
  ABS_OUT=$(sudo "$WBIN" __lsm-probe-worker "$CG_DIR/cgroup.procs" connect_abstract_unix "veil-lv34-abs-probe" 2>&1)
  ABS_RC=$?
  set -e
else
  cat /tmp/lv34-abs-warden.log >&2 || true
fi
sudo kill -TERM "$WPID" 2>/dev/null || true
wait "$WPID" 2>/dev/null || true
CLEANUP_OK=1
if ! sudo rmdir "$CG_DIR"; then CLEANUP_OK=0; fi
sudo rm -f "$READY_FILE" /tmp/lv34-abs-warden.log
rm -rf /tmp/vw-lv34
ABS_BLOCKED=false
if [ "$ABS_BEFORE_RC" -eq 20 ] && [ "$ABS_RC" -eq 1 ] && [ -z "$ABS_OUT" ]; then
  ABS_BLOCKED=true
fi
printf 'GUEST_ARCH=%s\n' "$ARCH"
printf 'GUEST_KERN=%s\n' "$KERN"
printf 'GUEST_LSM=%s\n' "$LSM"
printf 'HOST_MOUNTS=%s\n' "$HOST_MOUNTS"
printf 'ABS_BLOCKED=%s\n' "$ABS_BLOCKED"
printf 'CLEANUP_OK=%s\n' "$CLEANUP_OK"
printf 'LSM_JSON_BEGIN\n'
cat /tmp/lv34-lsm.json
printf '\nLSM_JSON_END\n'
sudo rm -f /tmp/lv34-lsm.json
"#;

    let guest_raw = run_cmd(
        "limactl",
        &["shell", &opts.vm_name, "--", "sh", "-lc", guest_script],
    )?;
    let mut guest_arch = "unknown".to_string();
    let mut guest_kernel = "unknown".to_string();
    let mut guest_lsm_stack = "unknown".to_string();
    let mut host_mounts: i64 = -1;
    let mut abstract_unix_blocked = false;
    let mut cleanup_ok = false;
    let mut in_lsm_json = false;
    let mut lsm_json_buf = String::new();
    for line in guest_raw.lines() {
        if line == "LSM_JSON_BEGIN" {
            in_lsm_json = true;
            continue;
        }
        if line == "LSM_JSON_END" {
            in_lsm_json = false;
            continue;
        }
        if in_lsm_json {
            lsm_json_buf.push_str(line);
            lsm_json_buf.push('\n');
        } else if let Some(v) = line.strip_prefix("GUEST_ARCH=") {
            guest_arch = v.to_string();
        } else if let Some(v) = line.strip_prefix("GUEST_KERN=") {
            guest_kernel = v.to_string();
        } else if let Some(v) = line.strip_prefix("GUEST_LSM=") {
            guest_lsm_stack = v.to_string();
        } else if let Some(v) = line.strip_prefix("HOST_MOUNTS=") {
            host_mounts = v.parse().unwrap_or(-1);
        } else if let Some(v) = line.strip_prefix("ABS_BLOCKED=") {
            abstract_unix_blocked = v == "true";
        } else if let Some(v) = line.strip_prefix("CLEANUP_OK=") {
            cleanup_ok = v == "1";
        }
    }
    let lsm: Value = serde_json::from_str(lsm_json_buf.trim())
        .map_err(|e| format!("failed parsing guest lsm JSON ({e}): {lsm_json_buf}"))?;

    // 5. Stop VM deterministically and verify Stopped state (zero idle power).
    let vm_stopped_after = if opts.auto_stop {
        run_cmd("limactl", &["stop", &opts.vm_name])?;
        stop_guard.active = false;
        let (post_status, _) = lima_vm_status(&opts.vm_name)?;
        post_status == "Stopped"
    } else {
        stop_guard.active = false;
        false
    };

    let after = &lsm["after_lsm"];
    let ebpf_lsm_passed = lsm["passed"].as_bool().unwrap_or(false);
    let links_before = lsm["bpftool_links_before"]
        .as_i64()
        .ok_or_else(|| "missing bpftool_links_before in guest lsm-bench JSON".to_string())?;
    let links_after = lsm["bpftool_links_after"]
        .as_i64()
        .ok_or_else(|| "missing bpftool_links_after in guest lsm-bench JSON".to_string())?;
    let bpftool_links_delta = links_after - links_before;
    let zero_host_home_mount = host_mounts == 0;

    let all_passed = symlink_escape_staging_rejected
        && zero_host_home_mount
        && ebpf_lsm_passed
        && abstract_unix_blocked
        && cleanup_ok
        && bpftool_links_delta == 0
        && (!opts.auto_stop || vm_stopped_after);

    let report = MicroVmBenchReport {
        schema_version: MICROVM_SCHEMA_V1.to_string(),
        host_os: std::env::consts::OS.to_string(),
        host_arch: std::env::consts::ARCH.to_string(),
        vm_name: opts.vm_name.clone(),
        vm_type,
        vm_boot_ms,
        guest_arch,
        guest_kernel,
        guest_lsm_stack,
        zero_host_home_mount,
        symlink_escape_staging_rejected,
        ebpf_lsm_passed,
        ebpf_lsm_trials: lsm["trials"].as_u64().unwrap_or(0),
        ebpf_lsm_rogue_exec_denied: after["rogue_exec_denied"].as_u64().unwrap_or(0),
        ebpf_lsm_secret_open_denied: after["secret_open_denied"].as_u64().unwrap_or(0),
        ebpf_lsm_hardlink_denied: after["hardlink_open_denied"].as_u64().unwrap_or(0),
        ebpf_lsm_denied_v4_denied: after["denied_v4_denied"].as_u64().unwrap_or(0),
        ebpf_lsm_denied_v6_denied: after["denied_v6_mapped_denied"].as_u64().unwrap_or(0),
        ebpf_lsm_out_of_scope_misblocks: after["out_of_scope_misblocks"].as_u64().unwrap_or(0),
        ebpf_lsm_killswitch_us: after["killswitch_latency_us"].as_u64().unwrap_or(0),
        abstract_unix_blocked,
        bpftool_links_delta,
        vm_stopped_after,
        all_passed,
    };

    if let Some(out_path) = &opts.out_path {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        let json =
            serde_json::to_string_pretty(&report.to_json_value()).map_err(|e| e.to_string())?;
        fs::write(out_path, format!("{json}\n"))
            .map_err(|e| format!("write {}: {e}", out_path.display()))?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_vm_name_fail_closed() {
        assert!(validate_vm_name("veil-tell-lab").is_ok());
        assert!(validate_vm_name("vm_01").is_ok());
        assert!(validate_vm_name("").is_err());
        assert!(validate_vm_name("-flag").is_err());
        assert!(validate_vm_name("vm;rm -rf /").is_err());
        assert!(validate_vm_name("../escape").is_err());
    }

    #[test]
    fn rejects_symlink_inside_staging_directory() {
        let dir = LocalTempDir::create("veil-lv34-unit").unwrap();
        fs::write(dir.path().join("safe.txt"), b"ok").unwrap();
        assert_eq!(validate_stage_dir_no_symlinks(dir.path()).unwrap(), 1);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/hosts", dir.path().join("bad-link")).unwrap();
            assert!(validate_stage_dir_no_symlinks(dir.path()).is_err());
        }
    }
}
