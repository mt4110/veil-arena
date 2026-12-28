//! Lv 20 M20-0 Unified 30-second UX Diagnostics (`veil-arena-resilience doctor`).
//!
//! Performs honest, zero-fabrication probes of host OS isolation capabilities,
//! Veil Suite tool binaries (version + SHA-256), and optional zero-Python
//! workspace hygiene, emitting either structured JSON or an actionable EN/JA
//! quickstart report.

use super::provenance::{
    audit_zero_python_files, probe_current_runner_provenance, sha256_file_hex,
};
use serde_json::{Value, json};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DOCTOR_SCHEMA_VERSION: &str = "veil-arena-doctor.v1";
const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const VERSION_PROBE_MAX_BYTES: u64 = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorLang {
    En,
    Ja,
}

impl DoctorLang {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "en" => Ok(Self::En),
            "ja" => Ok(Self::Ja),
            other => Err(format!(
                "unsupported --lang `{other}` (expected `en` or `ja`)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Ja => "ja",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorOptions {
    pub lang: DoctorLang,
    pub json_output: bool,
    pub strict: bool,
    pub workspace_root: Option<PathBuf>,
    pub presign_bin: Option<PathBuf>,
    pub tell_bin: Option<PathBuf>,
    pub warden_bin: Option<PathBuf>,
    pub amnesia_bin: Option<PathBuf>,
    pub proxy_bin: Option<PathBuf>,
    pub leak_fence_bin: Option<PathBuf>,
    pub veil_rs_bin: Option<PathBuf>,
    pub secrets_bin: Option<PathBuf>,
    pub mesh_bin: Option<PathBuf>,
}

impl Default for DoctorOptions {
    fn default() -> Self {
        Self {
            lang: DoctorLang::En,
            json_output: false,
            strict: false,
            workspace_root: None,
            presign_bin: None,
            tell_bin: None,
            warden_bin: None,
            amnesia_bin: None,
            proxy_bin: None,
            leak_fence_bin: None,
            veil_rs_bin: None,
            secrets_bin: None,
            mesh_bin: None,
        }
    }
}

pub fn parse_doctor_args(args: &[String]) -> Result<DoctorOptions, String> {
    let mut opts = DoctorOptions::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                opts.json_output = true;
                i += 1;
            }
            "--strict" => {
                opts.strict = true;
                i += 1;
            }
            flag @ ("--lang" | "--workspace-root" | "--presign-bin" | "--tell-bin"
            | "--warden-bin" | "--amnesia-bin" | "--proxy-bin" | "--leak-fence-bin"
            | "--veil-rs-bin" | "--secrets-bin" | "--mesh-bin") => {
                let Some(val) = args.get(i + 1) else {
                    return Err(format!("missing value for {flag}"));
                };
                match flag {
                    "--lang" => opts.lang = DoctorLang::parse(val)?,
                    "--workspace-root" => opts.workspace_root = Some(PathBuf::from(val)),
                    "--presign-bin" => opts.presign_bin = Some(PathBuf::from(val)),
                    "--tell-bin" => opts.tell_bin = Some(PathBuf::from(val)),
                    "--warden-bin" => opts.warden_bin = Some(PathBuf::from(val)),
                    "--amnesia-bin" => opts.amnesia_bin = Some(PathBuf::from(val)),
                    "--proxy-bin" => opts.proxy_bin = Some(PathBuf::from(val)),
                    "--leak-fence-bin" => opts.leak_fence_bin = Some(PathBuf::from(val)),
                    "--veil-rs-bin" => opts.veil_rs_bin = Some(PathBuf::from(val)),
                    "--secrets-bin" => opts.secrets_bin = Some(PathBuf::from(val)),
                    "--mesh-bin" => opts.mesh_bin = Some(PathBuf::from(val)),
                    _ => unreachable!(),
                }
                i += 2;
            }
            other => return Err(format!("unknown doctor option: {other}")),
        }
    }
    Ok(opts)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityProbe {
    pub name: String,
    /// `"available"` | `"unavailable"` | `"os_not_applicable"`
    pub status: String,
    pub detail: String,
}

impl CapabilityProbe {
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolProbe {
    pub name: String,
    pub core: bool,
    /// `"available"` | `"unavailable"`
    pub status: String,
    pub source: Option<String>,
    pub version: Option<String>,
    pub sha256: Option<String>,
    pub detail: String,
}

impl ToolProbe {
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "core": self.core,
            "status": self.status,
            "source": self.source,
            "version": self.version,
            "sha256": self.sha256,
            "detail": self.detail,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub schema_version: String,
    pub generated_at_ms: u64,
    pub lang: DoctorLang,
    pub os: String,
    pub arch: String,
    pub runner_version: String,
    pub runner_binary_sha256: String,
    /// `"ready"` | `"degraded"`
    pub status: String,
    pub core_available: usize,
    pub core_total: usize,
    pub optional_available: usize,
    pub optional_total: usize,
    pub capabilities: Vec<CapabilityProbe>,
    pub tools: Vec<ToolProbe>,
    pub zero_python_clean: Option<bool>,
    pub zero_python_detail: Option<String>,
}

impl DoctorReport {
    pub fn is_ready(&self) -> bool {
        self.status == "ready"
    }

    pub fn to_json(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "generated_at_ms": self.generated_at_ms,
            "lang": self.lang.as_str(),
            "os": self.os,
            "arch": self.arch,
            "runner_version": self.runner_version,
            "runner_binary_sha256": self.runner_binary_sha256,
            "status": self.status,
            "core_available": self.core_available,
            "core_total": self.core_total,
            "optional_available": self.optional_available,
            "optional_total": self.optional_total,
            "capabilities": self.capabilities.iter().map(CapabilityProbe::to_json).collect::<Vec<_>>(),
            "tools": self.tools.iter().map(ToolProbe::to_json).collect::<Vec<_>>(),
            "zero_python_clean": self.zero_python_clean,
            "zero_python_detail": self.zero_python_detail,
        })
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn probe_host_capabilities() -> Vec<CapabilityProbe> {
    let os = std::env::consts::OS;
    let mut caps = Vec::new();
    match os {
        "macos" => {
            let seatbelt = Path::new("/usr/bin/sandbox-exec").is_file();
            caps.push(CapabilityProbe {
                name: "macos_seatbelt".into(),
                status: if seatbelt { "available" } else { "unavailable" }.into(),
                detail: if seatbelt {
                    "/usr/bin/sandbox-exec present".into()
                } else {
                    "/usr/bin/sandbox-exec missing".into()
                },
            });
            let keychain = Path::new("/usr/bin/security").is_file();
            caps.push(CapabilityProbe {
                name: "macos_keychain".into(),
                status: if keychain { "available" } else { "unavailable" }.into(),
                detail: if keychain {
                    "/usr/bin/security present".into()
                } else {
                    "/usr/bin/security missing".into()
                },
            });
            for (name, reason) in [
                ("landlock", "Linux-only kernel LSM"),
                ("ebpf_lsm", "Linux-only eBPF LSM"),
                ("cgroups_v2", "Linux-only cgroups v2 hierarchy"),
                ("fuse", "Linux-only /dev/fuse device"),
                ("unprivileged_userns", "Linux-only user namespaces"),
            ] {
                caps.push(CapabilityProbe {
                    name: name.into(),
                    status: "os_not_applicable".into(),
                    detail: reason.into(),
                });
            }
        }
        "linux" => {
            for (name, reason) in [
                ("macos_seatbelt", "macOS-only Seatbelt sandbox"),
                ("macos_keychain", "macOS-only Keychain CLI"),
            ] {
                caps.push(CapabilityProbe {
                    name: name.into(),
                    status: "os_not_applicable".into(),
                    detail: reason.into(),
                });
            }
            let lsm_raw = fs::read_to_string("/sys/kernel/security/lsm").ok();
            let lsm_tokens: Vec<&str> = lsm_raw
                .as_deref()
                .map(|s| s.trim().split(',').filter(|t| !t.is_empty()).collect())
                .unwrap_or_default();

            let has_landlock = lsm_tokens.contains(&"landlock");
            caps.push(CapabilityProbe {
                name: "landlock".into(),
                status: if has_landlock {
                    "available"
                } else {
                    "unavailable"
                }
                .into(),
                detail: if has_landlock {
                    "landlock active in /sys/kernel/security/lsm".into()
                } else if lsm_raw.is_some() {
                    "landlock not listed in /sys/kernel/security/lsm".into()
                } else {
                    "/sys/kernel/security/lsm unreadable".into()
                },
            });

            let has_bpf = lsm_tokens.contains(&"bpf");
            caps.push(CapabilityProbe {
                name: "ebpf_lsm".into(),
                status: if has_bpf { "available" } else { "unavailable" }.into(),
                detail: if has_bpf {
                    "bpf active in /sys/kernel/security/lsm".into()
                } else if lsm_raw.is_some() {
                    "bpf not listed in /sys/kernel/security/lsm".into()
                } else {
                    "/sys/kernel/security/lsm unreadable".into()
                },
            });

            let cgroups_v2 = Path::new("/sys/fs/cgroup/cgroup.controllers").is_file();
            caps.push(CapabilityProbe {
                name: "cgroups_v2".into(),
                status: if cgroups_v2 {
                    "available"
                } else {
                    "unavailable"
                }
                .into(),
                detail: if cgroups_v2 {
                    "/sys/fs/cgroup/cgroup.controllers present".into()
                } else {
                    "/sys/fs/cgroup/cgroup.controllers missing".into()
                },
            });

            let fuse = Path::new("/dev/fuse").exists();
            caps.push(CapabilityProbe {
                name: "fuse".into(),
                status: if fuse { "available" } else { "unavailable" }.into(),
                detail: if fuse {
                    "/dev/fuse present".into()
                } else {
                    "/dev/fuse missing".into()
                },
            });

            let userns_probe = fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
                .ok()
                .map(|s| s.trim().to_string());
            let (userns_status, userns_detail) = match userns_probe.as_deref() {
                Some("1") => (
                    "available",
                    "/proc/sys/kernel/unprivileged_userns_clone=1".to_string(),
                ),
                Some(v) => (
                    "unavailable",
                    format!("/proc/sys/kernel/unprivileged_userns_clone={v}"),
                ),
                None => {
                    match fs::read_to_string("/proc/sys/user/max_user_namespaces")
                        .ok()
                        .and_then(|s| s.trim().parse::<u64>().ok())
                    {
                        Some(n) if n > 0 => (
                            "available",
                            format!("/proc/sys/user/max_user_namespaces={n}"),
                        ),
                        Some(0) => (
                            "unavailable",
                            "/proc/sys/user/max_user_namespaces=0".to_string(),
                        ),
                        _ => (
                            "unavailable",
                            "/proc/sys/kernel/unprivileged_userns_clone unreadable".to_string(),
                        ),
                    }
                }
            };
            caps.push(CapabilityProbe {
                name: "unprivileged_userns".into(),
                status: userns_status.into(),
                detail: userns_detail,
            });
        }
        other => {
            for name in [
                "macos_seatbelt",
                "macos_keychain",
                "landlock",
                "ebpf_lsm",
                "cgroups_v2",
                "fuse",
                "unprivileged_userns",
            ] {
                caps.push(CapabilityProbe {
                    name: name.into(),
                    status: "os_not_applicable".into(),
                    detail: format!("not applicable on OS `{other}`"),
                });
            }
        }
    }
    caps
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

fn find_in_path(bin_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin_name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn find_in_workspace(
    workspace_root: &Path,
    repo_candidates: &[&str],
    bin_name: &str,
) -> Option<PathBuf> {
    for repo in repo_candidates {
        for profile in ["release", "debug"] {
            let candidate = workspace_root
                .join(repo)
                .join("target")
                .join(profile)
                .join(bin_name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    for profile in ["release", "debug"] {
        let candidate = workspace_root.join("target").join(profile).join(bin_name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn probe_version_bounded(path: &Path) -> Result<String, String> {
    let mut last_err = "failed to spawn binary".to_string();
    for flag in ["--version", "-V"] {
        let mut child = match Command::new(path)
            .arg(flag)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                last_err = format!("spawn {flag} failed: {e}");
                continue;
            }
        };

        let deadline = Instant::now() + VERSION_PROBE_TIMEOUT;

        let (out_tx, out_rx) = mpsc::channel();
        if let Some(out) = child.stdout.take() {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = out.take(VERSION_PROBE_MAX_BYTES).read_to_end(&mut buf);
                let _ = out_tx.send(buf);
            });
        } else {
            let _ = out_tx.send(Vec::new());
        }

        let (err_tx, err_rx) = mpsc::channel();
        if let Some(err) = child.stderr.take() {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = err.take(VERSION_PROBE_MAX_BYTES).read_to_end(&mut buf);
                let _ = err_tx.send(buf);
            });
        } else {
            let _ = err_tx.send(Vec::new());
        }

        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    thread::sleep(Duration::from_millis(15));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };

        let Some(st) = status else {
            return Err(format!("timed out running {flag}"));
        };
        if !st.success() {
            last_err = format!("{flag} exited with {:?}", st.code());
            continue;
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if let Ok(stdout_buf) = out_rx.recv_timeout(remaining) {
            let stdout_s = String::from_utf8_lossy(&stdout_buf);
            if let Some(line) = stdout_s.lines().map(str::trim).find(|l| !l.is_empty()) {
                return Ok(line.chars().take(160).collect());
            }
        } else {
            return Err(format!("timed out draining stdout for {flag}"));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if let Ok(stderr_buf) = err_rx.recv_timeout(remaining) {
            let stderr_s = String::from_utf8_lossy(&stderr_buf);
            if let Some(line) = stderr_s.lines().map(str::trim).find(|l| !l.is_empty()) {
                return Ok(line.chars().take(160).collect());
            }
        } else {
            return Err(format!("timed out draining stderr for {flag}"));
        }
        return Ok("(no version output)".to_string());
    }
    Err(last_err)
}

struct ToolSpec<'a> {
    name: &'a str,
    core: bool,
    repo_candidates: &'a [&'a str],
    override_path: Option<&'a Path>,
}

fn probe_tool(spec: &ToolSpec<'_>, workspace_root: Option<&Path>) -> ToolProbe {
    let resolved: Option<(PathBuf, &'static str)> = if let Some(ov) = spec.override_path {
        if is_executable_file(ov) {
            Some((ov.to_path_buf(), "override"))
        } else {
            return ToolProbe {
                name: spec.name.to_string(),
                core: spec.core,
                status: "unavailable".into(),
                source: Some("override".into()),
                version: None,
                sha256: None,
                detail: "override path not found or not executable".into(),
            };
        }
    } else if let Some(p) = find_in_path(spec.name) {
        Some((p, "path"))
    } else if let Some(root) = workspace_root {
        find_in_workspace(root, spec.repo_candidates, spec.name).map(|p| (p, "workspace"))
    } else {
        None
    };

    let Some((path, source)) = resolved else {
        return ToolProbe {
            name: spec.name.to_string(),
            core: spec.core,
            status: "unavailable".into(),
            source: None,
            version: None,
            sha256: None,
            detail: "binary not found in PATH or workspace".into(),
        };
    };

    let sha = sha256_file_hex(&path).ok();
    match probe_version_bounded(&path) {
        Ok(version) => ToolProbe {
            name: spec.name.to_string(),
            core: spec.core,
            status: "available".into(),
            source: Some(source.into()),
            version: Some(version),
            sha256: sha,
            detail: format!("resolved via {source}"),
        },
        Err(reason) => ToolProbe {
            name: spec.name.to_string(),
            core: spec.core,
            status: "unavailable".into(),
            source: Some(source.into()),
            version: None,
            sha256: sha,
            detail: format!("resolved via {source}, but execution probe failed: {reason}"),
        },
    }
}

pub fn audit_zero_python_dirs(dirs: &[PathBuf]) -> Result<(), String> {
    for dir in dirs {
        if dir.join(".git").exists() {
            audit_zero_python_files(dir)?;
            continue;
        }
        if !dir.is_dir() {
            return Err(format!("directory not found: {}", dir.display()));
        }
        let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        let mut child_dirs = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry {}: {e}", dir.display()))?;
            let path = entry.path();
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if name_s == ".git" || name_s == "target" || name_s == "node_modules" {
                continue;
            }
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("metadata {}: {e}", path.display()))?;
            if (meta.is_file() || meta.file_type().is_symlink())
                && path.extension().and_then(|e| e.to_str()) == Some("py")
            {
                return Err(format!(
                    "python file detected in {}: {}",
                    dir.display(),
                    name_s
                ));
            }
            if meta.is_dir() {
                child_dirs.push(path);
            }
        }
        child_dirs.sort();
        for child in child_dirs {
            audit_zero_python_files(&child)?;
        }
    }
    Ok(())
}

pub fn execute_doctor(opts: &DoctorOptions) -> Result<DoctorReport, String> {
    let (runner_version, runner_binary_sha256) =
        probe_current_runner_provenance("veil-arena-resilience", None)?;
    let capabilities = probe_host_capabilities();

    let specs = [
        ToolSpec {
            name: "veil-presign",
            core: true,
            repo_candidates: &["veil-gate", "veil-presign"],
            override_path: opts.presign_bin.as_deref(),
        },
        ToolSpec {
            name: "veil-tell",
            core: true,
            repo_candidates: &["veil-tell"],
            override_path: opts.tell_bin.as_deref(),
        },
        ToolSpec {
            name: "veil-warden",
            core: true,
            repo_candidates: &["veil-warden"],
            override_path: opts.warden_bin.as_deref(),
        },
        ToolSpec {
            name: "veil-rs",
            core: true,
            repo_candidates: &["veil-rs"],
            override_path: opts.veil_rs_bin.as_deref(),
        },
        ToolSpec {
            name: "leak-fence",
            core: true,
            repo_candidates: &["veil-rs", "veil-proxy"],
            override_path: opts.leak_fence_bin.as_deref(),
        },
        ToolSpec {
            name: "veil-amnesia",
            core: false,
            repo_candidates: &["veil-drop", "veil-amnesia"],
            override_path: opts.amnesia_bin.as_deref(),
        },
        ToolSpec {
            name: "veil-proxy",
            core: false,
            repo_candidates: &["veil-proxy"],
            override_path: opts.proxy_bin.as_deref(),
        },
        ToolSpec {
            name: "veil-secrets",
            core: false,
            repo_candidates: &["veil-secrets", "veil-vault"],
            override_path: opts.secrets_bin.as_deref(),
        },
        ToolSpec {
            name: "veil-tools",
            core: false,
            repo_candidates: &["veil-mesh-consensus", "veil-tools"],
            override_path: opts.mesh_bin.as_deref(),
        },
    ];

    let tools: Vec<ToolProbe> = specs
        .iter()
        .map(|s| probe_tool(s, opts.workspace_root.as_deref()))
        .collect();

    let core_total = tools.iter().filter(|t| t.core).count();
    let core_available = tools
        .iter()
        .filter(|t| t.core && t.status == "available")
        .count();
    let optional_total = tools.iter().filter(|t| !t.core).count();
    let optional_available = tools
        .iter()
        .filter(|t| !t.core && t.status == "available")
        .count();

    let (zero_python_clean, zero_python_detail) = match opts.workspace_root.as_deref() {
        Some(root) => match audit_zero_python_dirs(&[root.to_path_buf()]) {
            Ok(()) => (
                Some(true),
                Some("0 .py files detected in workspace".to_string()),
            ),
            Err(e) => (Some(false), Some(e)),
        },
        None => (None, None),
    };

    let all_core_ok = core_available == core_total;
    let py_ok = zero_python_clean.unwrap_or(true);
    let status = if all_core_ok && py_ok {
        "ready"
    } else {
        "degraded"
    };

    Ok(DoctorReport {
        schema_version: DOCTOR_SCHEMA_VERSION.to_string(),
        generated_at_ms: now_unix_ms(),
        lang: opts.lang,
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        runner_version,
        runner_binary_sha256,
        status: status.to_string(),
        core_available,
        core_total,
        optional_available,
        optional_total,
        capabilities,
        tools,
        zero_python_clean,
        zero_python_detail,
    })
}

pub fn render_doctor_text(report: &DoctorReport) -> String {
    let short_sha = &report.runner_binary_sha256[..report.runner_binary_sha256.len().min(16)];
    let mut out = String::new();
    match report.lang {
        DoctorLang::En => {
            out.push_str("=== Veil Suite Doctor (30-Second Readiness Check) ===\n");
            out.push_str(&format!(
                "Status : {} (core tools: {}/{}, optional: {}/{})\n",
                report.status.to_uppercase(),
                report.core_available,
                report.core_total,
                report.optional_available,
                report.optional_total
            ));
            out.push_str(&format!(
                "Host   : {}/{} | Runner: {} (sha256:{short_sha})\n",
                report.os, report.arch, report.runner_version
            ));
            if let Some(clean) = report.zero_python_clean {
                out.push_str(&format!(
                    "Python : {} ({})\n",
                    if clean { "CLEAN" } else { "DETECTED" },
                    report.zero_python_detail.as_deref().unwrap_or("")
                ));
            }
            out.push_str("\n[Host Isolation Capabilities]\n");
            for cap in &report.capabilities {
                out.push_str(&format!(
                    "  - {:20} {:18} ({})\n",
                    cap.name, cap.status, cap.detail
                ));
            }
            out.push_str("\n[Veil Tool Binaries]\n");
            for tool in &report.tools {
                let tier = if tool.core { "core" } else { "opt " };
                let ver = tool.version.as_deref().unwrap_or("-");
                let sha_short = tool
                    .sha256
                    .as_deref()
                    .map(|s| &s[..s.len().min(12)])
                    .unwrap_or("-");
                out.push_str(&format!(
                    "  - [{tier}] {:14} {:11} sha256={sha_short} ver={ver}\n",
                    tool.name, tool.status
                ));
            }
            out.push_str("\n[30-Second Quickstart Commands]\n");
            out.push_str("  1. Isolate an AI agent / CLI command:\n");
            out.push_str("     veil-tell env-run -- <your-agent-command>\n");
            out.push_str("  2. Run adversarial red-team evasion suite:\n");
            out.push_str("     veil-arena-resilience redteam-suite --out ./out/redteam\n");
            out.push_str("  3. Build & verify an air-gapped signed audit pack:\n");
            out.push_str("     veil-arena-resilience pack --out ./out/audit.tar.gz --pinned-keys-out ./out/pinned-keys.v1.json --include redteam=./out/redteam/redteam-report.json\n");
            out.push_str("     veil-arena-resilience verify-pack --pack ./out/audit.tar.gz --pinned-keys ./out/pinned-keys.v1.json --json\n");
            out.push_str("  4. Generate signed Lv 20 Capstone Certificate:\n");
            out.push_str("     veil-arena-resilience lv20-suite --out ./out/lv20 --lv16-batch BATCH.json --lv17-report LV17.json --lv18-mesh-evidence LV18.json --lv19-redteam-report RT.json --lv19-audit-pack PACK.tar.gz --lv19-pinned-keys KEYS.json --kani-verified-count 46 --fuzz-repos-count 7 --check-no-python-dir .\n");
        }
        DoctorLang::Ja => {
            out.push_str("=== Veil Suite Doctor (30秒レディネス診断) ===\n");
            out.push_str(&format!(
                "状態     : {} (必須ツール: {}/{}, 任意ツール: {}/{})\n",
                report.status.to_uppercase(),
                report.core_available,
                report.core_total,
                report.optional_available,
                report.optional_total
            ));
            out.push_str(&format!(
                "環境     : {}/{} | ランナー: {} (sha256:{short_sha})\n",
                report.os, report.arch, report.runner_version
            ));
            if let Some(clean) = report.zero_python_clean {
                out.push_str(&format!(
                    "Python   : {} ({})\n",
                    if clean {
                        "ゼロ確認済"
                    } else {
                        "検出あり"
                    },
                    report.zero_python_detail.as_deref().unwrap_or("")
                ));
            }
            out.push_str("\n[ホスト隔離機能プローブ]\n");
            for cap in &report.capabilities {
                out.push_str(&format!(
                    "  - {:20} {:18} ({})\n",
                    cap.name, cap.status, cap.detail
                ));
            }
            out.push_str("\n[Veil ツールバイナリ一覧]\n");
            for tool in &report.tools {
                let tier = if tool.core { "必須" } else { "任意" };
                let ver = tool.version.as_deref().unwrap_or("-");
                let sha_short = tool
                    .sha256
                    .as_deref()
                    .map(|s| &s[..s.len().min(12)])
                    .unwrap_or("-");
                out.push_str(&format!(
                    "  - [{tier}] {:14} {:11} sha256={sha_short} ver={ver}\n",
                    tool.name, tool.status
                ));
            }
            out.push_str("\n[30秒クイックスタート手順]\n");
            out.push_str("  1. AIエージェント / CLI コマンドを隔離実行:\n");
            out.push_str("     veil-tell env-run -- <実行コマンド>\n");
            out.push_str("  2. レッドチーム回避テストスイートを実行:\n");
            out.push_str("     veil-arena-resilience redteam-suite --out ./out/redteam\n");
            out.push_str("  3. オフライン監査パックを作成・検証:\n");
            out.push_str("     veil-arena-resilience pack --out ./out/audit.tar.gz --pinned-keys-out ./out/pinned-keys.v1.json --include redteam=./out/redteam/redteam-report.json\n");
            out.push_str("     veil-arena-resilience verify-pack --pack ./out/audit.tar.gz --pinned-keys ./out/pinned-keys.v1.json --json\n");
            out.push_str("  4. 署名付き Lv 20 キャップストーン証明書を発行:\n");
            out.push_str("     veil-arena-resilience lv20-suite --out ./out/lv20 --lv16-batch BATCH.json --lv17-report LV17.json --lv18-mesh-evidence LV18.json --lv19-redteam-report RT.json --lv19-audit-pack PACK.tar.gz --lv19-pinned-keys KEYS.json --kani-verified-count 46 --fuzz-repos-count 7 --check-no-python-dir .\n");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_doctor_args_supports_en_ja_json_strict_and_rejects_invalid() {
        let args: Vec<String> = vec![
            "--lang".into(),
            "ja".into(),
            "--json".into(),
            "--strict".into(),
            "--workspace-root".into(),
            "/tmp/ws".into(),
            "--tell-bin".into(),
            "/usr/local/bin/veil-tell".into(),
        ];
        let opts = parse_doctor_args(&args).unwrap();
        assert_eq!(opts.lang, DoctorLang::Ja);
        assert!(opts.json_output);
        assert!(opts.strict);
        assert_eq!(opts.workspace_root, Some(PathBuf::from("/tmp/ws")));
        assert_eq!(
            opts.tell_bin,
            Some(PathBuf::from("/usr/local/bin/veil-tell"))
        );

        assert!(parse_doctor_args(&["--lang".into(), "fr".into()]).is_err());
        assert!(parse_doctor_args(&["--unknown-flag".into()]).is_err());
        assert!(parse_doctor_args(&["--lang".into()]).is_err());
    }

    #[test]
    fn host_capability_probe_is_honest_for_current_os() {
        let caps = probe_host_capabilities();
        assert_eq!(caps.len(), 7);
        let find = |name: &str| {
            caps.iter()
                .find(|c| c.name == name)
                .map(|c| c.status.as_str())
                .unwrap()
        };
        if std::env::consts::OS == "macos" {
            assert_ne!(find("macos_seatbelt"), "os_not_applicable");
            assert_ne!(find("macos_keychain"), "os_not_applicable");
            assert_eq!(find("landlock"), "os_not_applicable");
            assert_eq!(find("ebpf_lsm"), "os_not_applicable");
            assert_eq!(find("cgroups_v2"), "os_not_applicable");
            assert_eq!(find("fuse"), "os_not_applicable");
        } else if std::env::consts::OS == "linux" {
            assert_eq!(find("macos_seatbelt"), "os_not_applicable");
            assert_eq!(find("macos_keychain"), "os_not_applicable");
            assert_ne!(find("landlock"), "os_not_applicable");
        }
    }

    #[test]
    fn missing_core_binary_reports_degraded_and_renders_en_and_ja() {
        let missing = PathBuf::from("/nonexistent-veil-doctor-bin-99999");
        let opts = DoctorOptions {
            lang: DoctorLang::En,
            json_output: false,
            strict: true,
            presign_bin: Some(missing.clone()),
            tell_bin: Some(missing.clone()),
            warden_bin: Some(missing.clone()),
            veil_rs_bin: Some(missing.clone()),
            leak_fence_bin: Some(missing),
            ..DoctorOptions::default()
        };
        let report = execute_doctor(&opts).unwrap();
        assert_eq!(report.status, "degraded");
        assert!(!report.is_ready());
        assert_eq!(report.core_available, 0);
        assert_eq!(report.core_total, 5);

        let json_val = report.to_json();
        assert_eq!(json_val["schema_version"], DOCTOR_SCHEMA_VERSION);
        assert_eq!(json_val["status"], "degraded");
        assert_eq!(json_val["tools"].as_array().unwrap().len(), 9);
        assert_eq!(json_val["capabilities"].as_array().unwrap().len(), 7);

        let en_txt = render_doctor_text(&report);
        assert!(en_txt.contains("veil-tell env-run"));
        assert!(en_txt.contains("redteam-suite"));
        assert!(en_txt.contains("verify-pack"));
        assert!(en_txt.contains("lv20-suite"));

        let mut ja_report = report;
        ja_report.lang = DoctorLang::Ja;
        let ja_txt = render_doctor_text(&ja_report);
        assert!(ja_txt.contains("30秒レディネス診断"));
        assert!(ja_txt.contains("lv20-suite"));
    }

    #[test]
    fn workspace_zero_python_audit_detects_py_file() {
        let tmp = std::env::temp_dir().join(format!(
            "veil-doctor-py-test-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("subrepo")).unwrap();

        audit_zero_python_dirs(std::slice::from_ref(&tmp)).unwrap();

        fs::write(tmp.join("subrepo/bad.py"), "print(1)\n").unwrap();
        assert!(audit_zero_python_dirs(std::slice::from_ref(&tmp)).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn probe_version_bounded_does_not_hang_on_orphaned_descendant_holding_pipes() {
        let tmp = std::env::temp_dir().join(format!(
            "veil-doctor-orphan-test-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let script = tmp.join("orphan-tool.sh");
        fs::write(
            &script,
            "#!/bin/sh\nsleep 4 &\nprintf 'tool 1.0.0\\n'\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let start = Instant::now();
        let res = probe_version_bounded(&script);
        let elapsed = start.elapsed();

        let _ = fs::remove_dir_all(&tmp);
        assert!(
            elapsed < Duration::from_millis(2600),
            "probe_version_bounded blocked for {:?} (res={res:?})",
            elapsed
        );
        assert!(
            res.is_err() || res.as_deref() == Ok("tool 1.0.0"),
            "unexpected version probe result: {res:?}"
        );
    }

    #[test]
    fn broken_executable_is_marked_unavailable_by_probe_tool() {
        let tmp = std::env::temp_dir().join(format!(
            "veil-doctor-broken-bin-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let broken = tmp.join("broken-tool");
        fs::write(&broken, "#!/bin/sh\nexit 127\n").unwrap();
        fs::set_permissions(&broken, fs::Permissions::from_mode(0o755)).unwrap();

        let spec = ToolSpec {
            name: "veil-presign",
            core: true,
            repo_candidates: &[],
            override_path: Some(&broken),
        };
        let probe = probe_tool(&spec, None);
        let _ = fs::remove_dir_all(&tmp);
        assert_eq!(probe.status, "unavailable");
        assert!(probe.version.is_none());
        assert!(probe.detail.contains("execution probe failed"));
    }
}
