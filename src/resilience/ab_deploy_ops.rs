//! Lv 66 — Atomic A/B Binary Deployment, `<= 10s` Automatic Health-Gated Rollback, and
//! Boot-Loop Circuit Breaker (`veil-ab-deploy-state.v1` / `veil-ab-deploy-report.v1`).
//!
//! Safety boundaries:
//! - Pure Rust, zero external crate additions, zero Python, zero `unsafe`.
//! - Never mutates protected host directories (`~/.local/bin`, `/usr/local/bin`, `/usr/bin`,
//!   `/bin`, `/sbin`, `/usr/sbin`, `/etc/systemd/system`, `/lib/systemd`, `/Library/LaunchDaemons`,
//!   `/Library/LaunchAgents`, `/System`); all operations target an explicit `--root` directory.
//! - Pre-verifies candidate binary SHA-256 (`O_NOFOLLOW` bounded regular file) BEFORE staging.
//! - Stages candidate into an isolated temporary file, verifies pre-switch health within bounded
//!   timeout (`<= 5000 ms`), atomically swaps `<root>/current` symlink via unique sibling temp
//!   symlink + `rename`, and runs post-switch live health verification through `<root>/current`.
//! - On ANY failure (SHA-256 mismatch, corrupt/non-executable binary, crash/non-zero exit, timeout,
//!   or post-switch degradation), atomically restores `<root>/current` to the previous active slot
//!   in `< 10s`, removes all staging remnants (`0` remnants), and trips `boot_loop_tripped` after
//!   `max_consecutive_rollbacks` (default `3`) consecutive failures.

use super::home_bridge::contains_local_path_leak;
use super::status_ops::{MAX_STATE_FILE_BYTES, contains_secret_like_token, encode_hex_lower};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};

pub const AB_DEPLOY_STATE_SCHEMA_V1: &str = "veil-ab-deploy-state.v1";
pub const AB_DEPLOY_REPORT_SCHEMA_V1: &str = "veil-ab-deploy-report.v1";

pub const DEFAULT_MAX_CONSECUTIVE_ROLLBACKS: u32 = 3;
pub const DEFAULT_HEALTH_TIMEOUT_MS: u64 = 2_000;
pub const MAX_HEALTH_TIMEOUT_MS: u64 = 5_000;
pub const AUTO_ROLLBACK_SLO_MS: u64 = 10_000;
pub const MAX_CANDIDATE_BINARY_BYTES: u64 = 128 * 1024 * 1024;

static TMP_AB_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbSlot {
    SlotA,
    SlotB,
}

impl AbSlot {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SlotA => "slot_a",
            Self::SlotB => "slot_b",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "slot_a" => Ok(Self::SlotA),
            "slot_b" => Ok(Self::SlotB),
            other => Err(format!(
                "invalid A/B slot `{other}` (expected: slot_a|slot_b)"
            )),
        }
    }

    pub const fn other(self) -> Self {
        match self {
            Self::SlotA => Self::SlotB,
            Self::SlotB => Self::SlotA,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbDeployStateV1 {
    pub schema_version: String,
    pub bin_name: String,
    pub active_slot: AbSlot,
    pub active_version: String,
    pub active_sha256: String,
    pub previous_slot: Option<AbSlot>,
    pub previous_version: Option<String>,
    pub previous_sha256: Option<String>,
    pub rollback_count: u64,
    pub consecutive_rollbacks: u32,
    pub max_consecutive_rollbacks: u32,
    pub last_rollback_ms: Option<u64>,
    pub boot_loop_tripped: bool,
}

impl AbDeployStateV1 {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "bin_name": self.bin_name,
            "active_slot": self.active_slot.as_str(),
            "active_version": self.active_version,
            "active_sha256": self.active_sha256,
            "previous_slot": self.previous_slot.map(AbSlot::as_str),
            "previous_version": self.previous_version,
            "previous_sha256": self.previous_sha256,
            "rollback_count": self.rollback_count,
            "consecutive_rollbacks": self.consecutive_rollbacks,
            "max_consecutive_rollbacks": self.max_consecutive_rollbacks,
            "last_rollback_ms": self.last_rollback_ms,
            "boot_loop_tripped": self.boot_loop_tripped,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "A/B deploy state root must be a JSON object".to_owned())?;
        const ALLOWED: &[&str] = &[
            "schema_version",
            "bin_name",
            "active_slot",
            "active_version",
            "active_sha256",
            "previous_slot",
            "previous_version",
            "previous_sha256",
            "rollback_count",
            "consecutive_rollbacks",
            "max_consecutive_rollbacks",
            "last_rollback_ms",
            "boot_loop_tripped",
        ];
        for k in obj.keys() {
            if !ALLOWED.contains(&k.as_str()) {
                return Err(format!("unexpected A/B deploy state field `{k}`"));
            }
        }
        let get_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("missing or non-string field `{k}`"))
        };
        let get_opt_str = |k: &str| -> Result<Option<String>, String> {
            match obj.get(k) {
                Some(Value::Null) | None => Ok(None),
                Some(val) => val
                    .as_str()
                    .map(|s| Some(s.to_owned()))
                    .ok_or_else(|| format!("field `{k}` must be string or null")),
            }
        };
        let get_u64 = |k: &str| -> Result<u64, String> {
            obj.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("missing or non-u64 field `{k}`"))
        };

        let schema_version = get_str("schema_version")?;
        if schema_version != AB_DEPLOY_STATE_SCHEMA_V1 {
            return Err(format!(
                "unsupported A/B deploy state schema_version `{schema_version}`"
            ));
        }
        let bin_name = get_str("bin_name")?;
        validate_bin_name(&bin_name)?;
        let active_slot = AbSlot::parse_str(&get_str("active_slot")?)?;
        let active_version = get_str("active_version")?;
        validate_version_str(&active_version)?;
        let active_sha256 = get_str("active_sha256")?;
        if !is_lower_hex_64(&active_sha256) {
            return Err("active_sha256 must be 64 lowercase hex chars".to_owned());
        }
        let previous_slot = match get_opt_str("previous_slot")? {
            Some(s) => Some(AbSlot::parse_str(&s)?),
            None => None,
        };
        let previous_version = get_opt_str("previous_version")?;
        if let Some(pv) = &previous_version {
            validate_version_str(pv)?;
        }
        let previous_sha256 = get_opt_str("previous_sha256")?;
        if let Some(ps) = &previous_sha256
            && !is_lower_hex_64(ps)
        {
            return Err("previous_sha256 must be 64 lowercase hex chars".to_owned());
        }
        let rollback_count = get_u64("rollback_count")?;
        let consecutive_rollbacks = u32::try_from(get_u64("consecutive_rollbacks")?)
            .map_err(|_| "consecutive_rollbacks overflow".to_owned())?;
        let max_consecutive_rollbacks = u32::try_from(get_u64("max_consecutive_rollbacks")?)
            .map_err(|_| "max_consecutive_rollbacks overflow".to_owned())?;
        if max_consecutive_rollbacks == 0 || max_consecutive_rollbacks > 100 {
            return Err("max_consecutive_rollbacks must be in 1..=100".to_owned());
        }
        let last_rollback_ms = match obj.get("last_rollback_ms") {
            Some(Value::Null) | None => None,
            Some(val) => Some(
                val.as_u64()
                    .ok_or_else(|| "last_rollback_ms must be u64 or null".to_owned())?,
            ),
        };
        let boot_loop_tripped = obj
            .get("boot_loop_tripped")
            .and_then(Value::as_bool)
            .ok_or_else(|| "missing or non-bool field `boot_loop_tripped`".to_owned())?;

        Ok(Self {
            schema_version,
            bin_name,
            active_slot,
            active_version,
            active_sha256,
            previous_slot,
            previous_version,
            previous_sha256,
            rollback_count,
            consecutive_rollbacks,
            max_consecutive_rollbacks,
            last_rollback_ms,
            boot_loop_tripped,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbDeployReport {
    pub schema_version: String,
    pub deployed: bool,
    pub rolled_back: bool,
    pub active_slot: AbSlot,
    pub active_version: String,
    pub active_sha256: String,
    pub attempted_version: String,
    pub attempted_slot: Option<AbSlot>,
    pub rollback_duration_ms: Option<u64>,
    pub total_duration_ms: u64,
    pub failure_reason: Option<String>,
    pub remnants_cleaned: bool,
    pub rollback_count: u64,
    pub consecutive_rollbacks: u32,
    pub boot_loop_tripped: bool,
}

impl AbDeployReport {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "deployed": self.deployed,
            "rolled_back": self.rolled_back,
            "active_slot": self.active_slot.as_str(),
            "active_version": self.active_version,
            "active_sha256": self.active_sha256,
            "attempted_version": self.attempted_version,
            "attempted_slot": self.attempted_slot.map(AbSlot::as_str),
            "rollback_duration_ms": self.rollback_duration_ms,
            "total_duration_ms": self.total_duration_ms,
            "failure_reason": self.failure_reason,
            "remnants_cleaned": self.remnants_cleaned,
            "rollback_count": self.rollback_count,
            "consecutive_rollbacks": self.consecutive_rollbacks,
            "boot_loop_tripped": self.boot_loop_tripped,
        })
    }
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_bin_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('.')
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid binary name `{name}` (expected 1..=64 ASCII [A-Za-z0-9._-] without leading `.` or `..`)"
        ));
    }
    Ok(())
}

fn validate_version_str(ver: &str) -> Result<(), String> {
    if ver.is_empty()
        || ver.len() > 64
        || ver.contains("..")
        || !ver
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid version `{ver}` (expected 1..=64 ASCII [A-Za-z0-9.+_-] without `..`)"
        ));
    }
    if contains_secret_like_token(ver) || contains_local_path_leak(ver) {
        return Err("version string must not contain secret-like or path tokens".to_owned());
    }
    Ok(())
}

pub fn is_protected_host_deploy_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return true;
    }
    let lower = trimmed.trim_end_matches('/').to_ascii_lowercase();
    if lower.is_empty() || lower.starts_with("~/") || lower == "~" {
        return true;
    }
    const FORBIDDEN_PREFIXES: &[&str] = &[
        "/usr/local/bin",
        "/usr/local/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
        "/etc",
        "/private/etc",
        "/etc/systemd",
        "/lib/systemd",
        "/usr/lib/systemd",
        "/run/systemd",
        "/library/launchdaemons",
        "/library/launchagents",
        "/system",
    ];
    for prefix in FORBIDDEN_PREFIXES {
        if lower == *prefix
            || lower
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return true;
        }
    }
    if lower.ends_with("/.local/bin") || lower.contains("/.local/bin/") {
        return true;
    }
    if let Ok(home) = env::var("HOME") {
        let home_clean = home.trim_end_matches('/');
        if !home_clean.is_empty() {
            let home_bin = format!("{home_clean}/.local/bin").to_ascii_lowercase();
            let home_agents = format!("{home_clean}/Library/LaunchAgents").to_ascii_lowercase();
            for guarded in [&home_bin, &home_agents] {
                if &lower == guarded
                    || lower
                        .strip_prefix(guarded.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn is_macos_system_dir_alias(prefix: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        if prefix == Path::new("/tmp") {
            return fs::read_link(prefix).is_ok_and(|t| t == Path::new("private/tmp"));
        }
        if prefix == Path::new("/var") {
            return fs::read_link(prefix).is_ok_and(|t| t == Path::new("private/var"));
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = prefix;
    false
}

fn ensure_safe_deploy_root(root: &Path, create_if_missing: bool) -> Result<(), String> {
    if root.as_os_str().is_empty() {
        return Err("deploy root path must not be empty".to_owned());
    }
    if root.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "refusing deploy root containing parent traversal `..`: {}",
            root.display()
        ));
    }
    if is_protected_host_deploy_path(root) {
        return Err(format!(
            "refusing protected host directory as deploy root: {}",
            root.display()
        ));
    }

    // Walk upward to the deepest existing ancestor BEFORE `create_dir_all`, verifying every
    // existing prefix component for symlinks and checking the canonical ancestor fail-closed.
    let mut existing_ancestor = root.to_path_buf();
    loop {
        match fs::symlink_metadata(&existing_ancestor) {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = existing_ancestor.parent() {
                    if parent.as_os_str().is_empty() {
                        existing_ancestor = PathBuf::from(".");
                        break;
                    }
                    existing_ancestor = parent.to_path_buf();
                } else {
                    return Err(format!(
                        "unable to locate existing ancestor for deploy root {}",
                        root.display()
                    ));
                }
            }
            Err(e) => {
                return Err(format!(
                    "stat deploy root ancestor {} of {}: {e}",
                    existing_ancestor.display(),
                    root.display()
                ));
            }
        }
    }
    let mut prefix = PathBuf::new();
    for comp in existing_ancestor.components() {
        prefix.push(comp.as_os_str());
        let pmeta = fs::symlink_metadata(&prefix)
            .map_err(|e| format!("stat deploy root component {}: {e}", prefix.display()))?;
        if pmeta.file_type().is_symlink() && !is_macos_system_dir_alias(&prefix) {
            return Err(format!(
                "refusing symlink component {} in deploy root {}",
                prefix.display(),
                root.display()
            ));
        }
        if !pmeta.is_dir() && !is_macos_system_dir_alias(&prefix) {
            return Err(format!(
                "refusing non-directory component {} in deploy root {}",
                prefix.display(),
                root.display()
            ));
        }
    }
    let ancestor_canon = fs::canonicalize(&existing_ancestor).map_err(|e| {
        format!(
            "canonicalize deploy root ancestor {}: {e}",
            existing_ancestor.display()
        )
    })?;
    if is_protected_host_deploy_path(&ancestor_canon) {
        return Err(format!(
            "refusing canonicalized protected host ancestor directory {}",
            ancestor_canon.display()
        ));
    }

    if !root.exists() {
        if !create_if_missing {
            return Err(format!("deploy root does not exist: {}", root.display()));
        }
        fs::create_dir_all(root)
            .map_err(|e| format!("create deploy root {}: {e}", root.display()))?;
        #[cfg(unix)]
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {}: {e}", root.display()))?;
    }
    let meta = fs::symlink_metadata(root)
        .map_err(|e| format!("stat deploy root {}: {e}", root.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "refusing symlink or non-directory deploy root {}",
            root.display()
        ));
    }
    let canon = fs::canonicalize(root)
        .map_err(|e| format!("canonicalize deploy root {}: {e}", root.display()))?;
    if is_protected_host_deploy_path(&canon) {
        return Err(format!(
            "refusing canonicalized protected host directory {}",
            canon.display()
        ));
    }
    Ok(())
}

fn next_unique_suffix() -> String {
    let seq = TMP_AB_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}.{}.{nanos:x}", std::process::id(), seq)
}

fn read_regular_binary_bounded(path: &Path) -> Result<(Vec<u8>, String), String> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "refusing candidate binary path with `..`: {}",
            path.display()
        ));
    }
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("stat binary {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing symlink or non-regular binary {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("open binary {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat binary {}: {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!("refusing non-regular binary {}", path.display()));
    }
    if fmeta.len() == 0 {
        return Err("refusing empty 0-byte binary".to_owned());
    }
    if fmeta.len() > MAX_CANDIDATE_BINARY_BYTES {
        return Err(format!(
            "binary exceeds {MAX_CANDIDATE_BINARY_BYTES} B limit"
        ));
    }
    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    file.take(MAX_CANDIDATE_BINARY_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read binary {}: {e}", path.display()))?;
    if buf.is_empty() || buf.len() as u64 > MAX_CANDIDATE_BINARY_BYTES {
        return Err("binary size out of allowed bounds".to_owned());
    }
    let digest = encode_hex_lower(&Sha256::digest(&buf));
    Ok((buf, digest))
}

fn write_atomic_regular(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("missing parent directory for {}", path.display()))?;
    let pmeta = fs::symlink_metadata(parent)
        .map_err(|e| format!("stat parent {}: {e}", parent.display()))?;
    if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
        return Err(format!(
            "refusing symlink or non-directory parent {}",
            parent.display()
        ));
    }
    if let Ok(existing) = fs::symlink_metadata(path)
        && (existing.file_type().is_symlink() || !existing.is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular target {}",
            path.display()
        ));
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid filename {}", path.display()))?;
    let tmp = parent.join(format!(".{fname}.{}.tmp", next_unique_suffix()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("create temp file {}: {e}", tmp.display()))?;
    let write_res = (|| -> Result<(), String> {
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {:04o} {}: {e}", mode, tmp.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("atomic rename -> {}: {err}", path.display()));
    }
    Ok(())
}

#[cfg(unix)]
fn atomic_swap_symlink(link_path: &Path, relative_target: &Path) -> Result<(), String> {
    let parent = link_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("missing parent for symlink {}", link_path.display()))?;
    let pmeta = fs::symlink_metadata(parent)
        .map_err(|e| format!("stat symlink parent {}: {e}", parent.display()))?;
    if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
        return Err(format!(
            "refusing symlink or non-directory parent {}",
            parent.display()
        ));
    }
    if let Ok(existing) = fs::symlink_metadata(link_path)
        && existing.is_dir()
        && !existing.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to replace directory {} with symlink",
            link_path.display()
        ));
    }
    let tmp_link = parent.join(format!(".current.{}.tmp", next_unique_suffix()));
    symlink(relative_target, &tmp_link)
        .map_err(|e| format!("create temp symlink {}: {e}", tmp_link.display()))?;
    if let Err(err) = fs::rename(&tmp_link, link_path) {
        let _ = fs::remove_file(&tmp_link);
        return Err(format!(
            "atomic symlink rename -> {}: {err}",
            link_path.display()
        ));
    }
    Ok(())
}

fn slot_relative_bin_path(slot: AbSlot, bin_name: &str) -> PathBuf {
    Path::new("slots").join(slot.as_str()).join(bin_name)
}

fn slot_dir_path(root: &Path, slot: AbSlot) -> PathBuf {
    root.join("slots").join(slot.as_str())
}

fn deploy_state_path(root: &Path) -> PathBuf {
    root.join("deploy-state.json")
}

fn current_symlink_path(root: &Path) -> PathBuf {
    root.join("current")
}

fn save_deploy_state(root: &Path, state: &AbDeployStateV1) -> Result<(), String> {
    let serialized = serde_json::to_string_pretty(&state.to_json_value())
        .map_err(|e| format!("serialize deploy state: {e}"))?;
    write_atomic_regular(
        &deploy_state_path(root),
        format!("{serialized}\n").as_bytes(),
        0o600,
    )
}

/// Load `deploy-state.json` from an initialized A/B deploy root fail-closed, verifying that
/// `<root>/current` is a symlink matching `state.active_slot`.
pub fn load_ab_deploy_state(root: &Path) -> Result<AbDeployStateV1, String> {
    ensure_safe_deploy_root(root, false)?;
    let path = deploy_state_path(root);
    let meta = fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("refusing symlink or non-regular deploy-state.json".to_owned());
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(&path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !fmeta.is_file() || fmeta.len() > MAX_STATE_FILE_BYTES {
        return Err("deploy-state.json invalid or exceeds size limit".to_owned());
    }
    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    file.take(MAX_STATE_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err("deploy-state.json exceeds size limit".to_owned());
    }
    let raw = String::from_utf8(buf).map_err(|e| format!("UTF-8 error: {e}"))?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse deploy-state.json: {e}"))?;
    let state = AbDeployStateV1::from_json_value(&val)?;

    let link_path = current_symlink_path(root);
    let link_meta = fs::symlink_metadata(&link_path)
        .map_err(|e| format!("stat current symlink {}: {e}", link_path.display()))?;
    if !link_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing non-symlink `current` pointer at {}",
            link_path.display()
        ));
    }
    let actual_target =
        fs::read_link(&link_path).map_err(|e| format!("read_link {}: {e}", link_path.display()))?;
    let expected_target = slot_relative_bin_path(state.active_slot, &state.bin_name);
    if actual_target != expected_target {
        return Err(format!(
            "A/B deploy current symlink desync: current -> `{}`, deploy-state active_slot expects `{}`",
            actual_target.display(),
            expected_target.display()
        ));
    }
    Ok(state)
}

/// Remove temporary dotfile staging remnants (`.tmp`) under `root`, `root/slots`, `slot_a`, `slot_b`.
fn clean_temp_remnants(root: &Path) -> bool {
    let dirs = [
        root.to_path_buf(),
        root.join("slots"),
        slot_dir_path(root, AbSlot::SlotA),
        slot_dir_path(root, AbSlot::SlotB),
    ];
    let mut all_clean = true;
    for dir in &dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with('.') && s.ends_with(".tmp") && fs::remove_file(entry.path()).is_err() {
                all_clean = false;
            }
        }
    }
    all_clean
}

/// Count temporary `.tmp` remnants across `root` and `slots/*` (used by self-verification & tests).
pub fn count_staging_remnants(root: &Path) -> usize {
    let dirs = [
        root.to_path_buf(),
        root.join("slots"),
        slot_dir_path(root, AbSlot::SlotA),
        slot_dir_path(root, AbSlot::SlotB),
    ];
    let mut count = 0usize;
    for dir in &dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with('.') && s.ends_with(".tmp") {
                count += 1;
            }
        }
    }
    count
}

fn is_executable_file_busy(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::ExecutableFileBusy {
        return true;
    }
    #[cfg(unix)]
    {
        if err.raw_os_error() == Some(libc::ETXTBSY) {
            return true;
        }
    }
    false
}

fn run_health_probe_bounded(
    bin_path: &Path,
    health_args: &[String],
    timeout_ms: u64,
) -> Result<(), String> {
    if timeout_ms == 0 || timeout_ms > MAX_HEALTH_TIMEOUT_MS {
        return Err(format!(
            "health_timeout_ms {timeout_ms} must be within 1..={MAX_HEALTH_TIMEOUT_MS} ms"
        ));
    }
    const MAX_ETXTBSY_ATTEMPTS: usize = 5;
    let mut attempt = 0usize;
    let mut child = loop {
        attempt += 1;
        match Command::new(bin_path)
            .args(health_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => break c,
            Err(e) if is_executable_file_busy(&e) && attempt < MAX_ETXTBSY_ATTEMPTS => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(e) => return Err(format!("health_probe_exec_failed:{e}")),
        }
    };

    let start = Instant::now();
    let deadline = Duration::from_millis(timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return match status.code() {
                    Some(code) => Err(format!("health_probe_nonzero_exit:code={code}")),
                    None => Err("health_probe_killed_by_signal".to_owned()),
                };
            }
            Ok(None) => {
                if start.elapsed() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("health_probe_timeout:exceeded_{timeout_ms}ms"));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("health_probe_wait_error:{e}"));
            }
        }
    }
}

/// Initialize an isolated A/B deployment root with `slots/slot_a/<bin_name>` (`0755`), atomic
/// `current -> slots/slot_a/<bin_name>` symlink, and `deploy-state.json` (`0600`).
pub fn init_ab_root(
    root: &Path,
    bin_name: &str,
    initial_bin_path: &Path,
    version: &str,
    expected_sha256: &str,
) -> Result<AbDeployStateV1, String> {
    validate_bin_name(bin_name)?;
    validate_version_str(version)?;
    if !is_lower_hex_64(expected_sha256) {
        return Err("expected_sha256 must be 64 lowercase hex characters".to_owned());
    }
    ensure_safe_deploy_root(root, true)?;
    if deploy_state_path(root).exists() {
        return Err(format!(
            "A/B deploy root {} is already initialized",
            root.display()
        ));
    }

    let (bin_bytes, actual_sha256) = read_regular_binary_bounded(initial_bin_path)?;
    if actual_sha256 != expected_sha256 {
        return Err(format!(
            "initial binary sha256 mismatch: expected={expected_sha256} actual={actual_sha256}"
        ));
    }

    let slots_root = root.join("slots");
    let slot_a_dir = slot_dir_path(root, AbSlot::SlotA);
    let slot_b_dir = slot_dir_path(root, AbSlot::SlotB);
    for dir in [&slots_root, &slot_a_dir, &slot_b_dir] {
        if !dir.exists() {
            fs::create_dir_all(dir)
                .map_err(|e| format!("create slot dir {}: {e}", dir.display()))?;
        }
        let dmeta = fs::symlink_metadata(dir)
            .map_err(|e| format!("stat slot dir {}: {e}", dir.display()))?;
        if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
            return Err(format!(
                "refusing symlink or non-directory slot dir {}",
                dir.display()
            ));
        }
        #[cfg(unix)]
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod 0755 {}: {e}", dir.display()))?;
    }

    let slot_a_bin = slot_a_dir.join(bin_name);
    write_atomic_regular(&slot_a_bin, &bin_bytes, 0o755)?;
    atomic_swap_symlink(
        &current_symlink_path(root),
        &slot_relative_bin_path(AbSlot::SlotA, bin_name),
    )?;

    let state = AbDeployStateV1 {
        schema_version: AB_DEPLOY_STATE_SCHEMA_V1.to_owned(),
        bin_name: bin_name.to_owned(),
        active_slot: AbSlot::SlotA,
        active_version: version.to_owned(),
        active_sha256: actual_sha256,
        previous_slot: None,
        previous_version: None,
        previous_sha256: None,
        rollback_count: 0,
        consecutive_rollbacks: 0,
        max_consecutive_rollbacks: DEFAULT_MAX_CONSECUTIVE_ROLLBACKS,
        last_rollback_ms: None,
        boot_loop_tripped: false,
    };
    save_deploy_state(root, &state)?;
    let _ = clean_temp_remnants(root);
    Ok(state)
}

/// Explicitly clear a tripped boot-loop circuit breaker after operator root-cause remediation.
pub fn reset_boot_loop_breaker(root: &Path) -> Result<AbDeployStateV1, String> {
    let mut state = load_ab_deploy_state(root)?;
    state.consecutive_rollbacks = 0;
    state.boot_loop_tripped = false;
    save_deploy_state(root, &state)?;
    Ok(state)
}

/// Deploy a candidate binary into the inactive A/B slot with pre-switch and post-switch health
/// probes and automatic `< 10s` atomic rollback on any failure.
pub fn deploy_candidate(
    root: &Path,
    bin_name: &str,
    candidate_bin_path: &Path,
    version: &str,
    expected_sha256: &str,
    health_args: &[String],
    health_timeout_ms: u64,
) -> Result<AbDeployReport, String> {
    deploy_candidate_with_options(
        root,
        bin_name,
        candidate_bin_path,
        version,
        expected_sha256,
        health_args,
        health_timeout_ms,
        false,
    )
}

/// Deploy a candidate binary with explicit `clear_boot_loop` option.
/// When `clear_boot_loop == true`, all inputs, the regular-file candidate binary, and SHA-256
/// are validated BEFORE clearing/persisting `boot_loop_tripped = false`.
#[allow(clippy::too_many_arguments)]
pub fn deploy_candidate_with_options(
    root: &Path,
    bin_name: &str,
    candidate_bin_path: &Path,
    version: &str,
    expected_sha256: &str,
    health_args: &[String],
    health_timeout_ms: u64,
    clear_boot_loop: bool,
) -> Result<AbDeployReport, String> {
    deploy_candidate_internal(
        root,
        bin_name,
        candidate_bin_path,
        version,
        expected_sha256,
        health_args,
        health_timeout_ms,
        None,
        clear_boot_loop,
        0,
    )
}

pub type PostSwitchCheckFn<'a> = &'a dyn Fn(&Path) -> Result<(), String>;

enum InactiveSlotRecovery<'a> {
    Untouched,
    Restore(Option<&'a [u8]>),
}

/// Deploy a candidate binary with an optional post-switch live verification callback (invoked
/// after `<root>/current` is swapped to the candidate slot and passes its CLI health probe).
#[allow(clippy::too_many_arguments)]
pub fn deploy_candidate_with_post_check(
    root: &Path,
    bin_name: &str,
    candidate_bin_path: &Path,
    version: &str,
    expected_sha256: &str,
    health_args: &[String],
    health_timeout_ms: u64,
    post_switch_check: Option<PostSwitchCheckFn<'_>>,
) -> Result<AbDeployReport, String> {
    deploy_candidate_internal(
        root,
        bin_name,
        candidate_bin_path,
        version,
        expected_sha256,
        health_args,
        health_timeout_ms,
        post_switch_check,
        false,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn deploy_candidate_internal(
    root: &Path,
    bin_name: &str,
    candidate_bin_path: &Path,
    version: &str,
    expected_sha256: &str,
    health_args: &[String],
    health_timeout_ms: u64,
    post_switch_check: Option<PostSwitchCheckFn<'_>>,
    clear_boot_loop: bool,
    simulated_min_rollback_ms: u64,
) -> Result<AbDeployReport, String> {
    let deploy_start = Instant::now();
    validate_bin_name(bin_name)?;
    validate_version_str(version)?;
    if !is_lower_hex_64(expected_sha256) {
        return Err("expected_sha256 must be 64 lowercase hex characters".to_owned());
    }
    if health_timeout_ms == 0 || health_timeout_ms > MAX_HEALTH_TIMEOUT_MS {
        return Err(format!(
            "health_timeout_ms {health_timeout_ms} must be within 1..={MAX_HEALTH_TIMEOUT_MS} ms"
        ));
    }

    let mut state = load_ab_deploy_state(root)?;
    if state.bin_name != bin_name {
        return Err(format!(
            "bin_name mismatch: root initialized for `{}`, requested `{bin_name}`",
            state.bin_name
        ));
    }
    if state.boot_loop_tripped && !clear_boot_loop {
        return Err(format!(
            "boot_loop_circuit_breaker_tripped: consecutive_rollbacks={} (max={}); clear explicitly before deploying",
            state.consecutive_rollbacks, state.max_consecutive_rollbacks
        ));
    }

    // Reject symlink/non-regular candidate paths before touching slots or clearing breaker state.
    let (candidate_bytes, actual_sha256) = read_regular_binary_bounded(candidate_bin_path)?;

    // When clearing a tripped boot-loop circuit breaker, verify candidate SHA-256 BEFORE
    // clearing/persisting `boot_loop_tripped = false` so invalid candidates never clear the breaker.
    if state.boot_loop_tripped && clear_boot_loop {
        if actual_sha256 != expected_sha256 {
            return Err(format!(
                "boot_loop_circuit_breaker_tripped: refusing to clear breaker on candidate sha256_mismatch (expected={expected_sha256}, actual={actual_sha256})"
            ));
        }
        state.consecutive_rollbacks = 0;
        state.boot_loop_tripped = false;
        save_deploy_state(root, &state)?;
    }

    let prev_active_slot = state.active_slot;
    let target_slot = prev_active_slot.other();
    let target_dir = slot_dir_path(root, target_slot);
    let target_bin = target_dir.join(bin_name);
    let current_link = current_symlink_path(root);
    let prev_rel_target = slot_relative_bin_path(prev_active_slot, bin_name);

    let record_rollback = |state: &mut AbDeployStateV1,
                           reason: String,
                           rb_start: Instant,
                           slot_recovery: InactiveSlotRecovery<'_>|
     -> Result<AbDeployReport, String> {
        // 1. Atomically ensure `<root>/current` points back to previous active slot if swapped.
        if fs::read_link(&current_link).ok().as_deref() != Some(prev_rel_target.as_path()) {
            atomic_swap_symlink(&current_link, &prev_rel_target)?;
        }
        // 2. Restore prior inactive slot binary only if `target_bin` was promoted/mutated.
        match slot_recovery {
            InactiveSlotRecovery::Untouched => {}
            InactiveSlotRecovery::Restore(Some(prior)) => {
                let _ = write_atomic_regular(&target_bin, prior, 0o755);
            }
            InactiveSlotRecovery::Restore(None) => {
                let _ = fs::remove_file(&target_bin);
            }
        }
        // 3. Clean all temporary `.tmp` staging remnants across root & slots.
        let cleaned = clean_temp_remnants(root) && count_staging_remnants(root) == 0;
        let rb_ms = u64::try_from(rb_start.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .max(simulated_min_rollback_ms);

        // 4. ALWAYS update rollback counters & boot-loop circuit breaker and persist state
        //    BEFORE enforcing the auto-rollback SLO check so slow rollbacks still trip the breaker.
        state.rollback_count = state.rollback_count.saturating_add(1);
        state.consecutive_rollbacks = state.consecutive_rollbacks.saturating_add(1);
        state.last_rollback_ms = Some(rb_ms);
        if state.consecutive_rollbacks >= state.max_consecutive_rollbacks {
            state.boot_loop_tripped = true;
        }
        save_deploy_state(root, state)?;

        if rb_ms >= AUTO_ROLLBACK_SLO_MS {
            return Err(format!(
                "auto-rollback exceeded {AUTO_ROLLBACK_SLO_MS}ms SLO (took {rb_ms}ms)"
            ));
        }

        let total_ms = u64::try_from(deploy_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(AbDeployReport {
            schema_version: AB_DEPLOY_REPORT_SCHEMA_V1.to_owned(),
            deployed: false,
            rolled_back: true,
            active_slot: state.active_slot,
            active_version: state.active_version.clone(),
            active_sha256: state.active_sha256.clone(),
            attempted_version: version.to_owned(),
            attempted_slot: Some(target_slot),
            rollback_duration_ms: Some(rb_ms),
            total_duration_ms: total_ms,
            failure_reason: Some(reason),
            remnants_cleaned: cleaned,
            rollback_count: state.rollback_count,
            consecutive_rollbacks: state.consecutive_rollbacks,
            boot_loop_tripped: state.boot_loop_tripped,
        })
    };

    // Step 1: Pre-verify SHA-256 BEFORE staging into inactive slot.
    // Leave `target_bin` in the inactive slot 100% untouched (no read, rewrite, or delete).
    if actual_sha256 != expected_sha256 {
        let rb_start = Instant::now();
        return record_rollback(
            &mut state,
            format!("sha256_mismatch:expected={expected_sha256},actual={actual_sha256}"),
            rb_start,
            InactiveSlotRecovery::Untouched,
        );
    }

    // Step 2: Stage candidate into inactive slot temp file (`0755` atomic write & fsync, fd closed before exec).
    let stage_tmp = target_dir.join(format!(".stage.{bin_name}.{}.tmp", next_unique_suffix()));
    if let Err(err) = write_atomic_regular(&stage_tmp, &candidate_bytes, 0o755) {
        let rb_start = Instant::now();
        return record_rollback(
            &mut state,
            format!("staging_write_failed:{err}"),
            rb_start,
            InactiveSlotRecovery::Untouched,
        );
    }

    // Step 3: Pre-switch health probe on staged candidate BEFORE touching `target_bin` or `<root>/current`.
    if let Err(probe_err) = run_health_probe_bounded(&stage_tmp, health_args, health_timeout_ms) {
        let rb_start = Instant::now();
        let _ = fs::remove_file(&stage_tmp);
        return record_rollback(
            &mut state,
            format!("pre_switch_{probe_err}"),
            rb_start,
            InactiveSlotRecovery::Untouched,
        );
    }

    // Preserve prior inactive slot binary in bounded regular-file memory right before slot promotion.
    let prior_inactive_bytes = match fs::symlink_metadata(&target_bin) {
        Ok(_) => match read_regular_binary_bounded(&target_bin) {
            Ok((bytes, _)) => Some(bytes),
            Err(err) => {
                let _ = fs::remove_file(&stage_tmp);
                return Err(format!("invalid existing inactive slot binary: {err}"));
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            let _ = fs::remove_file(&stage_tmp);
            return Err(format!(
                "stat inactive slot binary {}: {e}",
                target_bin.display()
            ));
        }
    };

    // Move verified staged binary into `slots/<target_slot>/<bin_name>`.
    if let Err(err) = fs::rename(&stage_tmp, &target_bin) {
        let rb_start = Instant::now();
        let _ = fs::remove_file(&stage_tmp);
        return record_rollback(
            &mut state,
            format!("slot_promote_failed:{err}"),
            rb_start,
            InactiveSlotRecovery::Untouched,
        );
    }

    // Step 4: Atomic symlink swap `<root>/current -> slots/<target_slot>/<bin_name>`.
    let target_rel = slot_relative_bin_path(target_slot, bin_name);
    if let Err(err) = atomic_swap_symlink(&current_link, &target_rel) {
        let rb_start = Instant::now();
        return record_rollback(
            &mut state,
            format!("symlink_swap_failed:{err}"),
            rb_start,
            InactiveSlotRecovery::Restore(prior_inactive_bytes.as_deref()),
        );
    }

    // Step 5: Post-switch live health probe via `<root>/current` + optional `post_switch_check`.
    if let Err(live_err) = run_health_probe_bounded(&current_link, health_args, health_timeout_ms) {
        let rb_start = Instant::now();
        return record_rollback(
            &mut state,
            format!("post_switch_{live_err}"),
            rb_start,
            InactiveSlotRecovery::Restore(prior_inactive_bytes.as_deref()),
        );
    }
    if let Some(check_fn) = post_switch_check
        && let Err(custom_err) = check_fn(&current_link)
    {
        let rb_start = Instant::now();
        return record_rollback(
            &mut state,
            format!("post_switch_check_failed:{custom_err}"),
            rb_start,
            InactiveSlotRecovery::Restore(prior_inactive_bytes.as_deref()),
        );
    }

    // Step 6: Clean success — update active/previous slots, reset `consecutive_rollbacks = 0`.
    state.previous_slot = Some(prev_active_slot);
    state.previous_version = Some(state.active_version.clone());
    state.previous_sha256 = Some(state.active_sha256.clone());
    state.active_slot = target_slot;
    state.active_version = version.to_owned();
    state.active_sha256 = actual_sha256;
    state.consecutive_rollbacks = 0;
    state.boot_loop_tripped = false;
    save_deploy_state(root, &state)?;
    let cleaned = clean_temp_remnants(root) && count_staging_remnants(root) == 0;
    let total_ms = u64::try_from(deploy_start.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(AbDeployReport {
        schema_version: AB_DEPLOY_REPORT_SCHEMA_V1.to_owned(),
        deployed: true,
        rolled_back: false,
        active_slot: state.active_slot,
        active_version: state.active_version,
        active_sha256: state.active_sha256,
        attempted_version: version.to_owned(),
        attempted_slot: Some(target_slot),
        rollback_duration_ms: None,
        total_duration_ms: total_ms,
        failure_reason: None,
        remnants_cleaned: cleaned,
        rollback_count: state.rollback_count,
        consecutive_rollbacks: state.consecutive_rollbacks,
        boot_loop_tripped: state.boot_loop_tripped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_test_executable(path: &Path, body: &[u8]) -> String {
        write_atomic_regular(path, body, 0o755).expect("write test executable");
        encode_hex_lower(&Sha256::digest(body))
    }

    #[test]
    fn ab_deploy_happy_path_four_faults_post_switch_rollback_and_boot_loop_breaker() {
        let base = env::temp_dir().join(format!("veil-ab-deploy-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let root = base.join("deploy-root");
        let bins = base.join("candidates");
        fs::create_dir_all(&bins).unwrap();

        // Protected host directories must always be rejected fail-closed.
        let v1_bin = bins.join("veil-svc-v1");
        let v1_sha = write_test_executable(
            &v1_bin,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"1.0.0\"; exit 0; fi\nexit 0\n",
        );
        for forbidden in [
            Path::new("/usr/local/bin"),
            Path::new("/etc/systemd/system"),
            Path::new("/Library/LaunchDaemons"),
            Path::new("~/.local/bin"),
        ] {
            assert!(
                init_ab_root(forbidden, "veil-svc", &v1_bin, "1.0.0", &v1_sha).is_err(),
                "protected path {} must be rejected",
                forbidden.display()
            );
        }

        // 1. Initialize slot_a with v1.0.0.
        let init_state = init_ab_root(&root, "veil-svc", &v1_bin, "1.0.0", &v1_sha).unwrap();
        assert_eq!(init_state.active_slot, AbSlot::SlotA);
        assert_eq!(init_state.active_version, "1.0.0");
        assert_eq!(
            fs::read_link(root.join("current")).unwrap(),
            PathBuf::from("slots/slot_a/veil-svc")
        );

        // 2. Happy-path upgrade to v1.1.0 -> switches atomically to slot_b.
        let v2_bin = bins.join("veil-svc-v2");
        let v2_sha = write_test_executable(
            &v2_bin,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"1.1.0\"; exit 0; fi\nexit 0\n",
        );
        let health_args = vec!["--version".to_owned()];
        let ok_rep = deploy_candidate(
            &root,
            "veil-svc",
            &v2_bin,
            "1.1.0",
            &v2_sha,
            &health_args,
            1500,
        )
        .unwrap();
        assert!(ok_rep.deployed && !ok_rep.rolled_back);
        assert_eq!(ok_rep.active_slot, AbSlot::SlotB);
        assert_eq!(ok_rep.active_version, "1.1.0");
        assert!(ok_rep.remnants_cleaned);
        assert_eq!(count_staging_remnants(&root), 0);
        assert_eq!(
            fs::read_link(root.join("current")).unwrap(),
            PathBuf::from("slots/slot_b/veil-svc")
        );

        // 3. Failure injection #1: SHA-256 mismatch (rejected BEFORE staging, rolled back < 10s, 0 remnants).
        let wrong_sha = "f".repeat(64);
        let f1 = deploy_candidate(
            &root,
            "veil-svc",
            &v1_bin,
            "1.2.0-badsha",
            &wrong_sha,
            &health_args,
            1500,
        )
        .unwrap();
        assert!(!f1.deployed && f1.rolled_back);
        assert!(f1.rollback_duration_ms.unwrap() < AUTO_ROLLBACK_SLO_MS);
        assert!(
            f1.failure_reason
                .as_deref()
                .unwrap()
                .contains("sha256_mismatch")
        );
        assert!(f1.remnants_cleaned && count_staging_remnants(&root) == 0);
        assert_eq!(f1.active_slot, AbSlot::SlotB);
        assert_eq!(f1.active_version, "1.1.0");
        assert_eq!(f1.consecutive_rollbacks, 1);
        assert!(!f1.boot_loop_tripped);

        // 4. Failure injection #2: Corrupt non-executable binary (valid SHA-256, garbage header).
        let corrupt_bin = bins.join("veil-svc-corrupt");
        let corrupt_sha =
            write_test_executable(&corrupt_bin, b"\x00\xff\xfe\xfdCORRUPT_NOT_ELF_OR_MACHO");
        let f2 = deploy_candidate(
            &root,
            "veil-svc",
            &corrupt_bin,
            "1.2.0-corrupt",
            &corrupt_sha,
            &health_args,
            1500,
        )
        .unwrap();
        assert!(!f2.deployed && f2.rolled_back);
        assert!(f2.rollback_duration_ms.unwrap() < AUTO_ROLLBACK_SLO_MS);
        assert!(f2.remnants_cleaned && count_staging_remnants(&root) == 0);
        assert_eq!(f2.active_slot, AbSlot::SlotB);
        assert_eq!(f2.consecutive_rollbacks, 2);
        assert!(!f2.boot_loop_tripped);

        // 5. Failure injection #3: Startup crash (`exit 1`) -> trips boot-loop circuit breaker on 3rd consecutive failure!
        let crash_bin = bins.join("veil-svc-crash");
        let crash_sha = write_test_executable(&crash_bin, b"#!/bin/sh\nexit 1\n");
        let f3 = deploy_candidate(
            &root,
            "veil-svc",
            &crash_bin,
            "1.2.0-crash",
            &crash_sha,
            &health_args,
            1500,
        )
        .unwrap();
        assert!(!f3.deployed && f3.rolled_back);
        assert!(f3.rollback_duration_ms.unwrap() < AUTO_ROLLBACK_SLO_MS);
        assert!(
            f3.failure_reason
                .as_deref()
                .unwrap()
                .contains("nonzero_exit")
        );
        assert!(f3.remnants_cleaned && count_staging_remnants(&root) == 0);
        assert_eq!(f3.consecutive_rollbacks, 3);
        assert!(f3.boot_loop_tripped);

        // While boot-loop circuit breaker is tripped, any further deploy attempt is rejected immediately!
        let blocked = deploy_candidate(
            &root,
            "veil-svc",
            &v2_bin,
            "1.2.1",
            &v2_sha,
            &health_args,
            1500,
        );
        assert!(blocked.is_err());
        assert!(
            blocked
                .unwrap_err()
                .contains("boot_loop_circuit_breaker_tripped")
        );

        // Explicitly reset boot-loop circuit breaker and test Failure injection #4: Health timeout.
        let cleared = reset_boot_loop_breaker(&root).unwrap();
        assert!(!cleared.boot_loop_tripped && cleared.consecutive_rollbacks == 0);

        let hang_bin = bins.join("veil-svc-hang");
        let hang_sha = write_test_executable(&hang_bin, b"#!/bin/sh\nsleep 10\n");
        let f4 = deploy_candidate(
            &root,
            "veil-svc",
            &hang_bin,
            "1.2.0-hang",
            &hang_sha,
            &health_args,
            150,
        )
        .unwrap();
        assert!(!f4.deployed && f4.rolled_back);
        assert!(f4.rollback_duration_ms.unwrap() < AUTO_ROLLBACK_SLO_MS);
        assert!(f4.failure_reason.as_deref().unwrap().contains("timeout"));
        assert!(f4.remnants_cleaned && count_staging_remnants(&root) == 0);
        assert_eq!(f4.active_slot, AbSlot::SlotB);
        assert_eq!(f4.active_version, "1.1.0");
        // Verify previous slot_a binary (v1.0.0) was preserved intact despite slot_a staging attempts!
        assert_eq!(
            read_regular_binary_bounded(&root.join("slots/slot_a/veil-svc"))
                .unwrap()
                .1,
            v1_sha
        );

        // 6. Post-switch live check failure after symlink swap -> atomically restores `current -> slot_b` in < 10s!
        let v3_bin = bins.join("veil-svc-v3");
        let v3_sha = write_test_executable(
            &v3_bin,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"1.3.0\"; exit 0; fi\nexit 0\n",
        );
        let f5 = deploy_candidate_with_post_check(
            &root,
            "veil-svc",
            &v3_bin,
            "1.3.0",
            &v3_sha,
            &health_args,
            1500,
            Some(&|_live_link| Err("synthetic_post_switch_degradation".to_owned())),
        )
        .unwrap();
        assert!(!f5.deployed && f5.rolled_back);
        assert!(f5.rollback_duration_ms.unwrap() < AUTO_ROLLBACK_SLO_MS);
        assert_eq!(
            fs::read_link(root.join("current")).unwrap(),
            PathBuf::from("slots/slot_b/veil-svc")
        );
        assert_eq!(f5.rollback_count, 5);
        assert_eq!(f5.consecutive_rollbacks, 2);

        // 7. Subsequent clean deploy resets `consecutive_rollbacks` back to 0 while preserving total `rollback_count`.
        let ok_v3 = deploy_candidate(
            &root,
            "veil-svc",
            &v3_bin,
            "1.3.0",
            &v3_sha,
            &health_args,
            1500,
        )
        .unwrap();
        assert!(ok_v3.deployed && !ok_v3.rolled_back);
        assert_eq!(ok_v3.active_slot, AbSlot::SlotA);
        assert_eq!(ok_v3.active_version, "1.3.0");
        assert_eq!(ok_v3.consecutive_rollbacks, 0);
        assert_eq!(ok_v3.rollback_count, 5);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r1_10_pre_staging_sha_mismatch_preserves_inactive_inode_slow_rollback_persists_breaker_and_symlink_desync_fails_closed()
     {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;

        let base = env::temp_dir().join(format!("veil-ab-r1-10-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let root = base.join("deploy-root");
        let bins = base.join("candidates");
        fs::create_dir_all(&bins).unwrap();
        let health_args = vec!["--version".to_owned()];

        let v1_bin = bins.join("veil-svc-v1");
        let v1_sha = write_test_executable(&v1_bin, b"#!/bin/sh\nexit 0\n");
        let v2_bin = bins.join("veil-svc-v2");
        let v2_sha = write_test_executable(&v2_bin, b"#!/bin/sh\necho v2; exit 0\n");
        let crash_bin = bins.join("veil-svc-crash");
        let crash_sha = write_test_executable(&crash_bin, b"#!/bin/sh\nexit 1\n");

        init_ab_root(&root, "veil-svc", &v1_bin, "1.0.0", &v1_sha).unwrap();
        deploy_candidate(
            &root,
            "veil-svc",
            &v2_bin,
            "1.1.0",
            &v2_sha,
            &health_args,
            1500,
        )
        .unwrap();

        // Active slot is now slot_b; inactive slot_a holds v1.0.0.
        let slot_a_bin = root.join("slots/slot_a/veil-svc");
        let before_meta = fs::symlink_metadata(&slot_a_bin).unwrap();
        let before_bytes = fs::read(&slot_a_bin).unwrap();

        // 1. Pre-staging SHA-256 mismatch must leave inactive slot_a 100% untouched (exact inode, mtime, bytes).
        let bad_sha = "0".repeat(64);
        let mismatch_rep = deploy_candidate(
            &root,
            "veil-svc",
            &v1_bin,
            "1.2.0-badsha",
            &bad_sha,
            &health_args,
            1500,
        )
        .unwrap();
        assert!(mismatch_rep.rolled_back && !mismatch_rep.deployed);
        let after_meta = fs::symlink_metadata(&slot_a_bin).unwrap();
        let after_bytes = fs::read(&slot_a_bin).unwrap();
        assert_eq!(before_bytes, after_bytes);
        #[cfg(unix)]
        assert_eq!(
            before_meta.ino(),
            after_meta.ino(),
            "inactive slot binary inode must not be rewritten or replaced on pre-staging SHA mismatch"
        );

        // 2. Slow rollback exceeding AUTO_ROLLBACK_SLO_MS returns Err, yet STILL increments counters and trips boot-loop state on disk!
        for expected_consec in 2..=3 {
            let slow_err = deploy_candidate_internal(
                &root,
                "veil-svc",
                &crash_bin,
                &format!("1.2.{expected_consec}-slow"),
                &crash_sha,
                &health_args,
                1500,
                None,
                false,
                AUTO_ROLLBACK_SLO_MS + 250,
            );
            assert!(slow_err.is_err());
            assert!(slow_err.unwrap_err().contains("exceeded 10000ms SLO"));
            let persisted = load_ab_deploy_state(&root).unwrap();
            assert_eq!(persisted.consecutive_rollbacks, expected_consec);
            assert_eq!(persisted.rollback_count, u64::from(expected_consec));
            assert_eq!(
                persisted.boot_loop_tripped,
                expected_consec >= persisted.max_consecutive_rollbacks
            );
        }

        // Subsequent deploy must be blocked by the persisted boot-loop breaker!
        let blocked = deploy_candidate(
            &root,
            "veil-svc",
            &v2_bin,
            "1.2.4",
            &v2_sha,
            &health_args,
            1500,
        );
        assert!(blocked.is_err());
        assert!(
            blocked
                .unwrap_err()
                .contains("boot_loop_circuit_breaker_tripped")
        );

        reset_boot_loop_breaker(&root).unwrap();

        // 3. Symlink/state desync (`current` pointing to slot_a while state says slot_b) fails closed!
        atomic_swap_symlink(
            &root.join("current"),
            &slot_relative_bin_path(AbSlot::SlotA, "veil-svc"),
        )
        .unwrap();
        let desync_load = load_ab_deploy_state(&root);
        assert!(desync_load.is_err());
        assert!(desync_load.unwrap_err().contains("desync"));

        let desync_deploy = deploy_candidate(
            &root,
            "veil-svc",
            &v1_bin,
            "1.3.0",
            &v1_sha,
            &health_args,
            1500,
        );
        assert!(desync_deploy.is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r2b_06_nested_symlink_ancestor_and_r2b_08_invalid_candidate_does_not_clear_boot_loop() {
        let base = env::temp_dir().join(format!("veil-ab-r2-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let bins = base.join("candidates");
        fs::create_dir_all(&bins).unwrap();
        let v1_bin = bins.join("veil-svc-v1");
        let v1_sha = write_test_executable(&v1_bin, b"#!/bin/sh\nexit 0\n");
        let crash_bin = bins.join("veil-svc-crash");
        let crash_sha = write_test_executable(&crash_bin, b"#!/bin/sh\nexit 1\n");

        // R2B-06: Multi-level missing-child symlink traversal (`/tmp/.../evil_link/sub/child`)
        // fails closed BEFORE creating `sub/child` inside the symlink target.
        let real_target = base.join("real_target");
        fs::create_dir_all(&real_target).unwrap();
        let evil_link = base.join("evil_link");
        #[cfg(unix)]
        symlink(&real_target, &evil_link).unwrap();
        let nested_root = evil_link.join("sub").join("child");
        assert!(
            init_ab_root(&nested_root, "veil-svc", &v1_bin, "1.0.0", &v1_sha).is_err(),
            "multi-level missing child under symlink ancestor must fail closed"
        );
        assert!(
            !real_target.join("sub").exists(),
            "symlink target must not have sub/child created"
        );

        // R2B-08: Trip boot-loop breaker, then attempt `--clear-boot-loop` with invalid inputs,
        // missing/symlink candidate, and SHA-256 mismatch -> breaker MUST stay tripped!
        let root = base.join("deploy-root");
        init_ab_root(&root, "veil-svc", &v1_bin, "1.0.0", &v1_sha).unwrap();
        let health_args = vec!["--version".to_owned()];
        for attempt in 1..=3 {
            let rep = deploy_candidate(
                &root,
                "veil-svc",
                &crash_bin,
                &format!("1.0.{attempt}-bad"),
                &crash_sha,
                &health_args,
                1000,
            )
            .unwrap();
            assert!(rep.rolled_back);
        }
        assert!(load_ab_deploy_state(&root).unwrap().boot_loop_tripped);

        // 1. Missing binary with clear_boot_loop=true -> Err, breaker stays tripped.
        assert!(
            deploy_candidate_with_options(
                &root,
                "veil-svc",
                &bins.join("nonexistent"),
                "1.1.0",
                &v1_sha,
                &health_args,
                1000,
                true,
            )
            .is_err()
        );
        assert!(load_ab_deploy_state(&root).unwrap().boot_loop_tripped);

        // 2. Symlink candidate with clear_boot_loop=true -> Err, breaker stays tripped.
        let sym_bin = bins.join("sym-bin");
        #[cfg(unix)]
        symlink(&v1_bin, &sym_bin).unwrap();
        assert!(
            deploy_candidate_with_options(
                &root,
                "veil-svc",
                &sym_bin,
                "1.1.0",
                &v1_sha,
                &health_args,
                1000,
                true,
            )
            .is_err()
        );
        assert!(load_ab_deploy_state(&root).unwrap().boot_loop_tripped);

        // 3. Wrong SHA-256 with clear_boot_loop=true -> Err, breaker stays tripped!
        let wrong_sha = "f".repeat(64);
        assert!(
            deploy_candidate_with_options(
                &root,
                "veil-svc",
                &v1_bin,
                "1.1.0",
                &wrong_sha,
                &health_args,
                1000,
                true,
            )
            .is_err()
        );
        let st_after_bad = load_ab_deploy_state(&root).unwrap();
        assert!(
            st_after_bad.boot_loop_tripped,
            "invalid candidate SHA-256 must NOT clear boot_loop_tripped"
        );
        assert_eq!(st_after_bad.consecutive_rollbacks, 3);

        // 4. Valid candidate with matching SHA-256 and clear_boot_loop=true clears breaker and deploys!
        let ok_rep = deploy_candidate_with_options(
            &root,
            "veil-svc",
            &v1_bin,
            "1.1.0",
            &v1_sha,
            &health_args,
            1000,
            true,
        )
        .unwrap();
        assert!(ok_rep.deployed && !ok_rep.boot_loop_tripped);
        assert!(!load_ab_deploy_state(&root).unwrap().boot_loop_tripped);

        let _ = fs::remove_dir_all(&base);
    }
}
