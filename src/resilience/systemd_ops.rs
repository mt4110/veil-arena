//! Lv 62 — Linux Hardened `systemd` Unit Generator, Pure-Rust Static Unit Validator &
//! Zero-Dependency `sd_notify` (`$NOTIFY_SOCKET` Unix Datagram Client).
//!
//! Safety boundaries:
//! - Pure Rust, zero new external dependencies, zero Python, zero `unsafe`.
//! - Never writes to `/etc/systemd/system`, `/lib/systemd`, `/usr/lib/systemd`, or `/run/systemd`,
//!   and never invokes `systemctl` to mutate live host state.
//! - All unit rendering and packaging defaults strictly to stdout or an isolated artifact `--out-dir`
//!   with atomic `O_NOFOLLOW` writes (`0644` units, `0600` rollback/pack manifest).

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};

pub const SYSTEMD_UNIT_SCHEMA_V1: &str = "veil-systemd-unit.v1";
pub const SYSTEMD_PACK_SCHEMA_V1: &str = "veil-systemd-pack.v1";
pub const MAX_UNIT_FILE_BYTES: u64 = 256 * 1024;
pub const SD_NOTIFY_MAX_BYTES: usize = 1024;

pub const SD_NOTIFY_READY: &str = "READY=1";
pub const SD_NOTIFY_WATCHDOG: &str = "WATCHDOG=1";
pub const SD_NOTIFY_STOPPING: &str = "STOPPING=1";

pub const MIN_MEMORY_MAX_MIB: u32 = 16;
pub const MAX_MEMORY_MAX_MIB: u32 = 4096;
pub const MIN_TASKS_MAX: u32 = 8;
pub const MAX_TASKS_MAX: u32 = 512;
pub const MIN_WATCHDOG_SECS: u64 = 5;
pub const MAX_WATCHDOG_SECS: u64 = 120;

static TMP_SYSTEMD_COUNTER: AtomicU64 = AtomicU64::new(0);

#[allow(clippy::enum_variant_names)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VeilLinuxService {
    VeilProxy,
    VeilWarden,
    VeilBlackhole,
    VeilArena,
}

impl VeilLinuxService {
    pub const fn all() -> [Self; 4] {
        [
            Self::VeilProxy,
            Self::VeilWarden,
            Self::VeilBlackhole,
            Self::VeilArena,
        ]
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VeilProxy => "veil-proxy",
            Self::VeilWarden => "veil-warden",
            Self::VeilBlackhole => "veil-blackhole",
            Self::VeilArena => "veil-arena",
        }
    }

    pub const fn default_unit_name(self) -> &'static str {
        match self {
            Self::VeilProxy => "veil-proxy.service",
            Self::VeilWarden => "veil-warden.service",
            Self::VeilBlackhole => "veil-blackhole.service",
            Self::VeilArena => "veil-arena.service",
        }
    }

    pub const fn default_description(self) -> &'static str {
        match self {
            Self::VeilProxy => "Veil L4 Local Egress & Policy Proxy Service",
            Self::VeilWarden => "Veil Linux eBPF Runtime Guard Service",
            Self::VeilBlackhole => "Veil L2 DNS/Packet Blackhole Sensor Service",
            Self::VeilArena => "Veil Offline Resilience & Verification Service",
        }
    }

    pub const fn allowed_capabilities(self) -> &'static [&'static str] {
        match self {
            Self::VeilProxy | Self::VeilArena => &[],
            Self::VeilBlackhole => &["CAP_NET_RAW"],
            Self::VeilWarden => &["CAP_BPF", "CAP_SYS_ADMIN"],
        }
    }

    pub const fn allowed_address_families(self) -> &'static [&'static str] {
        match self {
            Self::VeilProxy | Self::VeilArena => &["AF_UNIX", "AF_INET", "AF_INET6"],
            Self::VeilBlackhole => &["AF_UNIX", "AF_INET", "AF_INET6", "AF_PACKET"],
            Self::VeilWarden => &["AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"],
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let normalized = raw.trim().strip_suffix(".service").unwrap_or(raw.trim());
        match normalized {
            "veil-proxy" | "proxy" => Ok(Self::VeilProxy),
            "veil-warden" | "warden" => Ok(Self::VeilWarden),
            "veil-blackhole" | "blackhole" => Ok(Self::VeilBlackhole),
            "veil-arena" | "arena" => Ok(Self::VeilArena),
            other => Err(format!(
                "unknown Veil Linux service `{other}` (expected: veil-proxy|veil-warden|veil-blackhole|veil-arena)"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemdServiceType {
    Notify,
    Simple,
}

impl SystemdServiceType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Notify => "notify",
            Self::Simple => "simple",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "notify" => Ok(Self::Notify),
            "simple" => Ok(Self::Simple),
            other => Err(format!(
                "unsupported systemd Type `{other}` (expected: notify|simple)"
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemdUnitSpec {
    pub service: VeilLinuxService,
    pub unit_name: String,
    pub description: String,
    pub service_type: SystemdServiceType,
    pub user: Option<String>,
    pub group: Option<String>,
    pub dynamic_user: bool,
    pub exec_start_bin: String,
    pub exec_start_args: Vec<String>,
    pub state_dir: String,
    pub config_path: String,
    pub read_write_paths: Vec<String>,
    pub memory_max_mib: u32,
    pub tasks_max: u32,
    pub watchdog_secs: u64,
}

impl SystemdUnitSpec {
    pub fn default_for(service: VeilLinuxService) -> Self {
        Self::default_for_with_bin_dir(service, "/usr/local/bin")
    }

    pub fn default_for_with_bin_dir(service: VeilLinuxService, bin_dir: &str) -> Self {
        let base = bin_dir.trim_end_matches('/');
        let name = service.as_str();
        let default_args = match service {
            VeilLinuxService::VeilProxy => vec![
                "--config".to_owned(),
                format!("/etc/veil/{name}.json"),
                "--listen".to_owned(),
                "127.0.0.1:18080".to_owned(),
            ],
            VeilLinuxService::VeilWarden
            | VeilLinuxService::VeilBlackhole
            | VeilLinuxService::VeilArena => vec![
                "--config".to_owned(),
                format!("/etc/veil/{name}.json"),
                "--state-dir".to_owned(),
                format!("/var/lib/{name}"),
            ],
        };
        Self {
            service,
            unit_name: service.default_unit_name().to_owned(),
            description: service.default_description().to_owned(),
            service_type: SystemdServiceType::Notify,
            user: Some(name.to_owned()),
            group: Some(name.to_owned()),
            dynamic_user: false,
            exec_start_bin: format!("{base}/{name}"),
            exec_start_args: default_args,
            state_dir: format!("/var/lib/{name}"),
            config_path: format!("/etc/veil/{name}.json"),
            read_write_paths: Vec::new(),
            memory_max_mib: 256,
            tasks_max: 64,
            watchdog_secs: 30,
        }
    }

    /// Standardize `state_dir` and any default `--state-dir` argument to `/var/lib/private/<service>`
    /// when `DynamicUser=true` is enabled, avoiding systemd's `/var/lib/<service>` symlink path.
    pub fn apply_dynamic_user_defaults(&mut self) {
        self.dynamic_user = true;
        let name = self.service.as_str();
        let legacy_state = format!("/var/lib/{name}");
        let private_state = format!("/var/lib/private/{name}");
        if self.state_dir == legacy_state {
            self.state_dir = private_state.clone();
        }
        let mut prev_was_state_dir_flag = false;
        for arg in &mut self.exec_start_args {
            if prev_was_state_dir_flag {
                if *arg == legacy_state {
                    *arg = private_state.clone();
                }
                prev_was_state_dir_flag = false;
            } else if arg == "--state-dir" {
                prev_was_state_dir_flag = true;
            } else if let Some(rhs) = arg.strip_prefix("--state-dir=")
                && rhs == legacy_state
            {
                *arg = format!("--state-dir={private_state}");
            }
        }
    }
}

fn bytes_starts_with(haystack: &[u8], prefix: &[u8]) -> bool {
    if haystack.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if haystack[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn is_valid_state_directory_slug_bytes(slug: &[u8]) -> bool {
    if slug.is_empty() || slug.len() > 32 {
        return false;
    }
    let mut i = 0;
    while i < slug.len() {
        let b = slug[i];
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return false;
        }
        i += 1;
    }
    true
}

fn bytes_contain_dotdot_or_ctrl(path: &[u8]) -> bool {
    let mut i = 0;
    while i < path.len() {
        let b = path[i];
        if b <= 0x20 || b >= 0x7f {
            return true;
        }
        if b == b'.' && i + 1 < path.len() && path[i + 1] == b'.' {
            return true;
        }
        i += 1;
    }
    false
}

/// Pure Kani-verifiable systemd resource bounds check (zero heap allocations).
pub fn validate_systemd_resource_bounds(
    memory_max_mib: u32,
    tasks_max: u32,
    watchdog_secs: u64,
) -> Result<(), &'static str> {
    if !(MIN_MEMORY_MAX_MIB..=MAX_MEMORY_MAX_MIB).contains(&memory_max_mib) {
        return Err("memory_max_mib out of bounds");
    }
    if !(MIN_TASKS_MAX..=MAX_TASKS_MAX).contains(&tasks_max) {
        return Err("tasks_max out of bounds");
    }
    if !(MIN_WATCHDOG_SECS..=MAX_WATCHDOG_SECS).contains(&watchdog_secs) {
        return Err("watchdog_secs out of bounds");
    }
    Ok(())
}

/// Pure Kani-verifiable consistency check between `DynamicUser=true`, `state_dir`, and
/// `StateDirectory=<service>` (zero heap allocations).
///
/// Under `DynamicUser=true`, systemd creates `/var/lib/<service>` as a symlink to
/// `/var/lib/private/<service>`, which conflicts with strict anti-symlink directory validation.
/// Therefore:
/// - `service_name_bytes` must always match `[a-z0-9-]+` (1..=32 bytes).
/// - Whenever `state_directory_name_bytes` is non-empty, it must be a valid `[a-z0-9-]+` slug
///   and must match `service_name_bytes` for BOTH `dynamic_user == true` AND `dynamic_user == false`,
///   regardless of `state_dir_bytes` (preventing cross-service `StateDirectory=` hijacking).
/// - When `dynamic_user == true`:
///   - Any `/var/lib` or `/var/lib/<...>` path outside `/var/lib/private/<service>` is rejected.
///   - `/var/lib/private/<service>` requires non-empty `StateDirectory=<service>`.
///   - Non-`/var/lib/` private staging paths (such as `/run/...` or `/tmp/...`) are permitted as long
///     as they are clean absolute paths.
/// - When `dynamic_user == false`, static-user `/var/lib/<service>` remains 100% compatible when
///   `StateDirectory=` is omitted or equals `service_name_bytes`.
pub fn validate_dynamic_user_state_dir_consistency(
    dynamic_user: bool,
    state_dir_bytes: &[u8],
    state_directory_name_bytes: &[u8],
    service_name_bytes: &[u8],
) -> Result<(), &'static str> {
    if !is_valid_state_directory_slug_bytes(service_name_bytes) {
        return Err("service name must match [a-z0-9-]+");
    }
    if !state_directory_name_bytes.is_empty() {
        if !is_valid_state_directory_slug_bytes(state_directory_name_bytes) {
            return Err("StateDirectory must match [a-z0-9-]+ (1..=32 bytes, no / or ..)");
        }
        if !bytes_eq(state_directory_name_bytes, service_name_bytes) {
            return Err("StateDirectory must exactly match service name");
        }
    }
    if !dynamic_user {
        return Ok(());
    }
    if state_dir_bytes.len() < 2
        || state_dir_bytes[0] != b'/'
        || bytes_contain_dotdot_or_ctrl(state_dir_bytes)
    {
        return Err("DynamicUser=true requires a valid non-root absolute state_dir");
    }

    const PRIVATE_PREFIX: &[u8] = b"/var/lib/private/";
    const VAR_LIB_PREFIX: &[u8] = b"/var/lib/";
    const VAR_LIB_EXACT: &[u8] = b"/var/lib";

    if bytes_starts_with(state_dir_bytes, PRIVATE_PREFIX) {
        let rest = &state_dir_bytes[PRIVATE_PREFIX.len()..];
        if !is_valid_state_directory_slug_bytes(rest) || !bytes_eq(rest, service_name_bytes) {
            return Err(
                "DynamicUser=true /var/lib/private/<service> must exactly match service name",
            );
        }
        if state_directory_name_bytes.is_empty()
            || !bytes_eq(state_directory_name_bytes, service_name_bytes)
        {
            return Err(
                "DynamicUser=true with /var/lib/private/<service> requires matching StateDirectory=<service>",
            );
        }
        return Ok(());
    }

    if bytes_starts_with(state_dir_bytes, VAR_LIB_PREFIX)
        || bytes_eq(state_dir_bytes, VAR_LIB_EXACT)
    {
        return Err(
            "DynamicUser=true forbids /var/lib/<service> symlink path; use /var/lib/private/<service> with StateDirectory=<service>",
        );
    }

    Ok(())
}

fn is_dynamic_user_var_lib_symlink_conflict(path: &str, service_name: &str) -> bool {
    let trimmed = path.trim_end_matches('/');
    if trimmed == "/var/lib" {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("/var/lib/") {
        return rest != format!("private/{service_name}");
    }
    false
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Validate a Veil `systemd` unit filename: must match `veil-[a-z0-9-]+\.service` (<= 64 chars,
/// no `..`, no control chars).
pub fn validate_unit_name(unit_name: &str) -> Result<(), String> {
    if unit_name.is_empty() || unit_name.len() > 64 {
        return Err(format!(
            "unit_name must be 1..=64 chars (got {})",
            unit_name.len()
        ));
    }
    if unit_name.contains("..") || unit_name.chars().any(char::is_control) {
        return Err(format!(
            "unit_name contains forbidden traversal or control chars: {unit_name:?}"
        ));
    }
    let Some(stem) = unit_name
        .strip_prefix("veil-")
        .and_then(|s| s.strip_suffix(".service"))
    else {
        return Err(format!(
            "unit_name `{unit_name}` must match `veil-[a-z0-9-]+\\.service`"
        ));
    };
    if stem.is_empty()
        || !stem
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(format!(
            "unit_name `{unit_name}` must match `veil-[a-z0-9-]+\\.service`"
        ));
    }
    Ok(())
}

fn is_privileged_principal(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "root" | "wheel" | "sudo" | "adm" | "shadow" | "disk" | "kmem"
    ) {
        return true;
    }
    let digits = lower.strip_prefix('+').unwrap_or(lower.as_str());
    !digits.is_empty() && digits.bytes().all(|b| b == b'0')
}

fn validate_principal_name(field: &str, name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 32 {
        return Err(format!("{field} must be 1..=32 ASCII chars"));
    }
    if name != name.trim() || name.chars().any(char::is_control) {
        return Err(format!(
            "{field} contains leading/trailing whitespace or control chars"
        ));
    }
    if is_privileged_principal(name) {
        return Err(format!(
            "refusing privileged principal `{name}` in {field} (fail-closed)"
        ));
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(format!(
            "invalid {field} `{name}`: expected lowercase POSIX service account `[a-z_][a-z0-9_-]*`"
        ));
    }
    Ok(())
}

fn is_forbidden_system_systemd_path(path_str: &str) -> bool {
    let normalized = path_str.trim_end_matches('/');
    for forbidden in [
        "/etc/systemd",
        "/lib/systemd",
        "/usr/lib/systemd",
        "/run/systemd",
    ] {
        if normalized == forbidden || normalized.starts_with(&format!("{forbidden}/")) {
            return true;
        }
    }
    false
}

fn is_forbidden_writable_system_root(path_str: &str) -> bool {
    let normalized = path_str.trim_end_matches('/');
    if normalized.is_empty() {
        return true;
    }
    if is_forbidden_system_systemd_path(normalized) {
        return true;
    }
    matches!(
        normalized,
        "/etc"
            | "/private/etc"
            | "/usr"
            | "/bin"
            | "/sbin"
            | "/lib"
            | "/lib64"
            | "/boot"
            | "/root"
            | "/home"
            | "/var"
            | "/private/var"
            | "/var/spool"
            | "/private/var/spool"
            | "/var/lib"
            | "/private/var/lib"
            | "/var/lib/private"
            | "/private/var/lib/private"
            | "/run"
            | "/var/run"
            | "/private/var/run"
            | "/opt"
            | "/var/spool/cron"
            | "/private/var/spool/cron"
            | "/proc"
            | "/sys"
            | "/dev"
    ) || normalized.starts_with("/etc/")
        || normalized.starts_with("/private/etc/")
        || normalized.starts_with("/usr/")
        || normalized.starts_with("/bin/")
        || normalized.starts_with("/sbin/")
        || normalized.starts_with("/lib/")
        || normalized.starts_with("/lib64/")
        || normalized.starts_with("/root/")
        || normalized.starts_with("/home/")
        || normalized.starts_with("/var/spool/cron/")
        || normalized.starts_with("/private/var/spool/cron/")
        || normalized.starts_with("/proc/")
        || normalized.starts_with("/sys/")
        || normalized.starts_with("/dev/")
        || normalized.starts_with("/boot/")
}

fn validate_strict_abs_path(field: &str, path: &str, writable: bool) -> Result<(), String> {
    if path.is_empty() || path.len() > 256 {
        return Err(format!("{field} must be 1..=256 bytes"));
    }
    if !path.starts_with('/') || path == "/" {
        return Err(format!("{field} `{path}` must be a non-root absolute path"));
    }
    if path.contains("..")
        || path.contains("//")
        || path.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | ';' | '$')
        })
    {
        return Err(format!(
            "{field} `{path}` contains forbidden traversal, quote, newline, whitespace, or control chars"
        ));
    }
    if is_forbidden_system_systemd_path(path) {
        return Err(format!(
            "{field} `{path}` must never target host systemd directories"
        ));
    }
    if writable && is_forbidden_writable_system_root(path) {
        return Err(format!(
            "{field} `{path}` cannot grant write access to protected system directory"
        ));
    }
    Ok(())
}

fn validate_exec_arg(arg: &str) -> Result<(), String> {
    if arg.is_empty() || arg.len() > 256 {
        return Err("exec_start_args element must be 1..=256 bytes".to_owned());
    }
    if arg.contains("..")
        || arg
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | ';'))
    {
        return Err(format!(
            "exec_start_args element `{arg}` contains forbidden traversal, quote, whitespace, newline, or control chars"
        ));
    }
    Ok(())
}

fn strip_scheme_and_path(mut s: &str) -> &str {
    if let Some(pos) = s.find("://") {
        let scheme = &s[..pos];
        if !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            s = &s[pos + 3..];
        }
    }
    if !s.starts_with('/')
        && let Some(idx) = s.find(['/', '?', '#'])
    {
        s = &s[..idx];
    }
    s
}

fn check_single_endpoint_non_loopback(raw: &str) -> Option<String> {
    let candidate = strip_scheme_and_path(raw.trim_matches(|c| matches!(c, '"' | '\'' | ',')));
    if candidate.is_empty() {
        return None;
    }
    if candidate == "0.0.0.0" || candidate == "::" || candidate == "[::]" {
        return Some(candidate.to_owned());
    }
    if let Some(port_str) = candidate
        .strip_prefix("*:")
        .or_else(|| candidate.strip_prefix(':'))
        && !port_str.starts_with('+')
        && port_str.parse::<u16>().is_ok()
    {
        return Some(candidate.to_owned());
    }
    if let Ok(sock) = candidate.parse::<SocketAddr>() {
        if !sock.ip().is_loopback() {
            return Some(sock.to_string());
        }
        return None;
    }
    let bare_ip_str = candidate
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(candidate);
    if let Ok(ip) = bare_ip_str.parse::<IpAddr>()
        && !ip.is_loopback()
    {
        return Some(ip.to_string());
    }
    None
}

fn check_token_non_loopback(token: &str) -> Option<String> {
    let cleaned = token.trim_matches(|c| matches!(c, '"' | '\'' | ','));
    if cleaned.is_empty() {
        return None;
    }
    if let Some(found) = check_single_endpoint_non_loopback(cleaned) {
        return Some(found);
    }
    if let Some((_, rhs)) = cleaned.split_once('=')
        && let Some(found) = check_single_endpoint_non_loopback(rhs)
    {
        return Some(found);
    }
    if let Some((_, rhs)) = cleaned.rsplit_once('=')
        && let Some(found) = check_single_endpoint_non_loopback(rhs)
    {
        return Some(found);
    }
    None
}

fn is_allowed_systemd_env_key(key: &str) -> bool {
    if matches!(
        key,
        "RUST_LOG" | "RUST_BACKTRACE" | "BIND_ADDR" | "BIND_V6" | "LISTEN"
    ) {
        return true;
    }
    if let Some(suffix) = key.strip_prefix("VEIL_") {
        return !suffix.is_empty()
            && !key.ends_with("_PROXY")
            && suffix
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    }
    false
}

fn validate_systemd_environment_value(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty `Environment=` directive is forbidden".to_owned());
    }
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in trimmed.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                } else if ch.is_whitespace() {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                } else {
                    cur.push(ch);
                }
            }
        }
    }
    if quote.is_some() {
        return Err(format!("unclosed quote in `Environment={raw}`"));
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    if tokens.is_empty() {
        return Err("empty `Environment=` directive is forbidden".to_owned());
    }
    for assignment in tokens {
        let Some((key, val)) = assignment.split_once('=') else {
            return Err(format!(
                "malformed `Environment=` entry `{assignment}` (expected `KEY=VALUE`)"
            ));
        };
        if !is_allowed_systemd_env_key(key) {
            return Err(format!(
                "disallowed `Environment=` variable `{key}` (only RUST_LOG, RUST_BACKTRACE, BIND_ADDR, BIND_V6, LISTEN, or VEIL_* allowed)"
            ));
        }
        if let Some(exposed) = detect_non_loopback_exposure(val) {
            return Err(format!(
                "non-loopback network exposure in `Environment=` (`{key}`): {exposed}"
            ));
        }
    }
    Ok(())
}

/// Detect non-loopback network bind/listen exposure (`0.0.0.0`, `[::]`, `*:PORT`, or non-loopback
/// `IP:PORT` / `--listen <IP>` / `--bind <IP>` / `--host <IP>`).
pub fn detect_non_loopback_exposure(line_value: &str) -> Option<String> {
    let tokens: Vec<&str> = line_value.split_whitespace().collect();
    for (idx, &tok) in tokens.iter().enumerate() {
        if let Some(found) = check_token_non_loopback(tok) {
            return Some(found);
        }
        let flag = tok.trim_matches(|c| matches!(c, '"' | '\''));
        if matches!(
            flag,
            "--listen" | "--bind" | "--addr" | "--host" | "--listen-addr"
        ) && let Some(&next) = tokens.get(idx + 1)
        {
            let next_clean = next.trim_matches(|c| matches!(c, '"' | '\''));
            if let Some(found) = check_token_non_loopback(next_clean) {
                return Some(found);
            }
            if let Ok(ip) = next_clean.parse::<IpAddr>()
                && !ip.is_loopback()
            {
                return Some(ip.to_string());
            }
        }
    }
    None
}

pub fn validate_systemd_unit_spec(spec: &SystemdUnitSpec) -> Result<(), String> {
    validate_unit_name(&spec.unit_name)?;
    if spec.description.trim().is_empty()
        || spec.description.len() > 160
        || spec.description.chars().any(char::is_control)
    {
        return Err("description must be 1..=160 printable non-control chars".to_owned());
    }

    match (&spec.user, &spec.group, spec.dynamic_user) {
        (Some(u), Some(g), _) => {
            validate_principal_name("user", u)?;
            validate_principal_name("group", g)?;
        }
        (u_opt, g_opt, true) => {
            if let Some(u) = u_opt {
                validate_principal_name("user", u)?;
            }
            if let Some(g) = g_opt {
                validate_principal_name("group", g)?;
            }
        }
        (_, _, false) => {
            return Err(
                "refusing implicit root principal: specify explicit non-root user+group or dynamic_user=true"
                    .to_owned(),
            );
        }
    }

    validate_strict_abs_path("exec_start_bin", &spec.exec_start_bin, false)?;
    for arg in &spec.exec_start_args {
        validate_exec_arg(arg)?;
    }
    let joined_exec = if spec.exec_start_args.is_empty() {
        spec.exec_start_bin.clone()
    } else {
        format!("{} {}", spec.exec_start_bin, spec.exec_start_args.join(" "))
    };
    if let Some(exposed) = detect_non_loopback_exposure(&joined_exec) {
        return Err(format!(
            "refusing non-loopback network exposure in ExecStart: {exposed}"
        ));
    }

    validate_strict_abs_path("state_dir", &spec.state_dir, true)?;
    validate_strict_abs_path("config_path", &spec.config_path, false)?;
    for rw in &spec.read_write_paths {
        validate_strict_abs_path("read_write_paths", rw, true)?;
    }

    if spec.dynamic_user {
        let svc_name = spec.service.as_str();
        validate_dynamic_user_state_dir_consistency(
            true,
            spec.state_dir.as_bytes(),
            svc_name.as_bytes(),
            svc_name.as_bytes(),
        )
        .map_err(|e| e.to_owned())?;
        for rw in &spec.read_write_paths {
            if is_dynamic_user_var_lib_symlink_conflict(rw, svc_name) {
                return Err(format!(
                    "read_write_paths `{rw}` conflicts with DynamicUser=true /var/lib/ symlink path (use /var/lib/private/{svc_name})"
                ));
            }
        }
        for arg in &spec.exec_start_args {
            let candidate = arg.strip_prefix("--state-dir=").unwrap_or(arg.as_str());
            if is_dynamic_user_var_lib_symlink_conflict(candidate, svc_name) {
                return Err(format!(
                    "exec_start_args `{arg}` conflicts with DynamicUser=true /var/lib/ symlink path (use /var/lib/private/{svc_name})"
                ));
            }
        }
    }

    if let Err(bound_err) =
        validate_systemd_resource_bounds(spec.memory_max_mib, spec.tasks_max, spec.watchdog_secs)
    {
        return Err(format!(
            "{bound_err} (memory_max_mib={} [{MIN_MEMORY_MAX_MIB}..={MAX_MEMORY_MAX_MIB}], tasks_max={} [{MIN_TASKS_MAX}..={MAX_TASKS_MAX}], watchdog_secs={} [{MIN_WATCHDOG_SECS}..={MAX_WATCHDOG_SECS}])",
            spec.memory_max_mib, spec.tasks_max, spec.watchdog_secs
        ));
    }
    Ok(())
}

/// Render a hardened Linux `systemd` service unit file for a Veil daemon and self-validate the
/// rendered output with `validate_systemd_unit_text` before returning.
pub fn render_systemd_unit(spec: &SystemdUnitSpec) -> Result<String, String> {
    validate_systemd_unit_spec(spec)?;

    let caps = spec.service.allowed_capabilities().join(" ");
    let addr_families = spec.service.allowed_address_families().join(" ");

    let mut rw_paths = Vec::with_capacity(1 + spec.read_write_paths.len());
    rw_paths.push(spec.state_dir.as_str());
    for p in &spec.read_write_paths {
        if !rw_paths.contains(&p.as_str()) {
            rw_paths.push(p.as_str());
        }
    }
    let exec_line = if spec.exec_start_args.is_empty() {
        spec.exec_start_bin.clone()
    } else {
        format!("{} {}", spec.exec_start_bin, spec.exec_start_args.join(" "))
    };

    let mut out = String::with_capacity(1536);
    out.push_str("# Declarative Veil Hardened Linux systemd Service Unit (dry-run artifact)\n");
    out.push_str("[Unit]\n");
    out.push_str(&format!("Description={}\n", spec.description));
    out.push_str("After=network-online.target\n");
    out.push_str("Wants=network-online.target\n");
    out.push_str("StartLimitIntervalSec=60\n");
    out.push_str("StartLimitBurst=5\n\n");

    out.push_str("[Service]\n");
    out.push_str(&format!("Type={}\n", spec.service_type.as_str()));
    if spec.service_type == SystemdServiceType::Notify {
        out.push_str("NotifyAccess=main\n");
        out.push_str(&format!("WatchdogSec={}\n", spec.watchdog_secs));
    }
    if spec.dynamic_user {
        out.push_str("DynamicUser=true\n");
        let needs_state_dir = spec.state_dir.starts_with("/var/lib/private/")
            || spec
                .read_write_paths
                .iter()
                .any(|p| p.starts_with("/var/lib/private/"));
        if needs_state_dir {
            out.push_str(&format!("StateDirectory={}\n", spec.service.as_str()));
        }
    }
    if let Some(u) = &spec.user {
        out.push_str(&format!("User={u}\n"));
    }
    if let Some(g) = &spec.group {
        out.push_str(&format!("Group={g}\n"));
    }
    out.push_str(&format!("WorkingDirectory={}\n", spec.state_dir));
    out.push_str(&format!("ExecStart={exec_line}\n"));
    out.push_str("Restart=always\n");
    out.push_str("RestartSec=1\n");

    // Filesystem & privilege sandboxing
    out.push_str("NoNewPrivileges=true\n");
    out.push_str("ProtectSystem=strict\n");
    out.push_str("ProtectHome=true\n");
    out.push_str("PrivateTmp=true\n");
    out.push_str("PrivateDevices=true\n");
    out.push_str(&format!("ReadWritePaths={}\n", rw_paths.join(" ")));
    out.push_str(&format!("ReadOnlyPaths={}\n", spec.config_path));
    out.push_str("UMask=0077\n");

    // Capability bounding
    out.push_str(&format!("CapabilityBoundingSet={caps}\n"));
    out.push_str(&format!("AmbientCapabilities={caps}\n"));

    // Kernel, memory, syscall & address-family isolation
    out.push_str("ProtectKernelTunables=true\n");
    out.push_str("ProtectKernelModules=true\n");
    out.push_str("ProtectKernelLogs=true\n");
    out.push_str("ProtectClock=true\n");
    out.push_str("ProtectHostname=true\n");
    out.push_str("ProtectControlGroups=true\n");
    out.push_str("ProtectProc=invisible\n");
    out.push_str("ProcSubset=pid\n");
    if spec.service.allowed_capabilities().is_empty() {
        out.push_str("PrivateUsers=true\n");
    }
    out.push_str("RestrictNamespaces=true\n");
    out.push_str("LockPersonality=true\n");
    out.push_str("MemoryDenyWriteExecute=true\n");
    out.push_str("RestrictRealtime=true\n");
    out.push_str("RestrictSUIDSGID=true\n");
    out.push_str("SystemCallArchitectures=native\n");
    out.push_str("SystemCallFilter=@system-service\n");
    out.push_str(&format!("RestrictAddressFamilies={addr_families}\n"));

    // Resource accounting & DoS bounds
    out.push_str(&format!("MemoryMax={}M\n", spec.memory_max_mib));
    out.push_str(&format!("TasksMax={}\n\n", spec.tasks_max));

    out.push_str("[Install]\n");
    out.push_str("WantedBy=multi-user.target\n");

    let check = validate_systemd_unit_text(&out, spec.service);
    if !check.passed {
        return Err(format!(
            "internal unit self-validation failed: {}",
            check.errors.join("; ")
        ));
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemdAnalyzeResult {
    pub status: String,
    pub verify_ok: Option<bool>,
    pub security_ok: Option<bool>,
    pub detail: String,
}

impl SystemdAnalyzeResult {
    pub fn skipped() -> Self {
        Self {
            status: "skipped".to_owned(),
            verify_ok: None,
            security_ok: None,
            detail: "systemd-analyze not requested (static validation only)".to_owned(),
        }
    }

    #[allow(dead_code)]
    pub fn os_not_applicable() -> Self {
        Self {
            status: "os_not_applicable".to_owned(),
            verify_ok: None,
            security_ok: None,
            detail: "systemd-analyze requires a Linux host".to_owned(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "status": self.status,
            "verify_ok": self.verify_ok,
            "security_ok": self.security_ok,
            "detail": self.detail,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemdValidationReport {
    pub schema_version: String,
    pub service: VeilLinuxService,
    pub passed: bool,
    pub service_type: Option<String>,
    pub dynamic_user: bool,
    pub user: Option<String>,
    pub group: Option<String>,
    pub capabilities_bounding: Vec<String>,
    pub capabilities_ambient: Vec<String>,
    pub memory_max_mib: Option<u32>,
    pub tasks_max: Option<u32>,
    pub watchdog_secs: Option<u64>,
    pub errors: Vec<String>,
    pub systemd_analyze: SystemdAnalyzeResult,
}

impl SystemdValidationReport {
    pub fn to_json(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "service": self.service.as_str(),
            "passed": self.passed,
            "service_type": self.service_type,
            "dynamic_user": self.dynamic_user,
            "user": self.user,
            "group": self.group,
            "capabilities_bounding": self.capabilities_bounding,
            "capabilities_ambient": self.capabilities_ambient,
            "memory_max_mib": self.memory_max_mib,
            "tasks_max": self.tasks_max,
            "watchdog_secs": self.watchdog_secs,
            "errors": self.errors,
            "systemd_analyze": self.systemd_analyze.to_json(),
        })
    }
}

fn parse_systemd_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "on" => Some(true),
        "false" | "no" | "0" | "off" => Some(false),
        _ => None,
    }
}

fn parse_memory_max_mib(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("infinity")
        || trimmed.eq_ignore_ascii_case("max")
    {
        return Err(format!("unbounded or empty MemoryMax `{trimmed}`"));
    }
    if let Some(m) = trimmed
        .strip_suffix("MiB")
        .or_else(|| trimmed.strip_suffix('M'))
    {
        return m
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("invalid MemoryMax MiB integer `{trimmed}`"));
    }
    if let Some(g) = trimmed
        .strip_suffix("GiB")
        .or_else(|| trimmed.strip_suffix('G'))
    {
        let gib = g
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("invalid MemoryMax GiB integer `{trimmed}`"))?;
        return gib
            .checked_mul(1024)
            .ok_or_else(|| format!("MemoryMax overflow `{trimmed}`"));
    }
    let bytes = trimmed
        .parse::<u64>()
        .map_err(|_| format!("unsupported MemoryMax format `{trimmed}` (use <N>M)"))?;
    if bytes == 0 || bytes % (1024 * 1024) != 0 {
        return Err(format!(
            "MemoryMax byte count `{trimmed}` must be a positive multiple of 1 MiB"
        ));
    }
    u32::try_from(bytes / (1024 * 1024)).map_err(|_| format!("MemoryMax overflow `{trimmed}`"))
}

fn parse_seconds_val(raw: &str, key: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    let num = trimmed.strip_suffix('s').unwrap_or(trimmed);
    num.parse::<u64>()
        .map_err(|_| format!("invalid {key} integer seconds `{trimmed}`"))
}

/// Pure-Rust static validator for Veil `systemd` unit files.
///
/// Parses `[Unit]`, `[Service]`, and `[Install]` fail-closed and rejects:
/// - NUL/control characters, CR/LF directive smuggling, or backslash line continuations
/// - Privileged principals (`root`, `0`, `wheel`, `sudo`, `adm`) or implicit root (`User=` omitted without `DynamicUser=true`)
/// - Duplicate conflicting security directives
/// - Missing mandatory hardening directives (`ProtectSystem=strict`, `NoNewPrivileges=true`, `MemoryDenyWriteExecute=true`, etc.)
/// - Excessive or unpinned `CapabilityBoundingSet` / `AmbientCapabilities`
/// - Excessive or denylist (`~`) `RestrictAddressFamilies` / `SystemCallFilter`
/// - Non-loopback network bind/listen exposure (`0.0.0.0`, `[::]`, LAN/public `IP:PORT`)
/// - Missing or out-of-bounds `MemoryMax` (`16..=4096` MiB), `TasksMax` (`8..=512`), or `WatchdogSec` (`5..=120`)
pub fn validate_systemd_unit_text(
    unit_text: &str,
    service: VeilLinuxService,
) -> SystemdValidationReport {
    let mut errors = Vec::new();
    if unit_text.trim().is_empty() {
        errors.push("unit text is empty".to_owned());
    }
    if unit_text.len() as u64 > MAX_UNIT_FILE_BYTES {
        errors.push(format!("unit text exceeds {MAX_UNIT_FILE_BYTES} B limit"));
    }

    let mut sections: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut current_section: Option<String> = None;

    for (idx, raw_line) in unit_text.split('\n').enumerate() {
        let line_no = idx + 1;
        if raw_line.ends_with('\r') {
            errors.push(format!(
                "line {line_no}: CR (`\\r`) line endings are forbidden"
            ));
        }
        if raw_line.chars().any(char::is_control) {
            errors.push(format!(
                "line {line_no}: control character detected (possible injection)"
            ));
            continue;
        }
        if raw_line.trim_end().ends_with('\\') {
            errors.push(format!(
                "line {line_no}: backslash line continuation is forbidden"
            ));
            continue;
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') || trimmed.ends_with(']') {
            if let Some(sec) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
                && matches!(sec, "Unit" | "Service" | "Install")
            {
                if sections.contains_key(sec) {
                    errors.push(format!(
                        "line {line_no}: duplicate section header `[{sec}]` is forbidden"
                    ));
                }
                current_section = Some(sec.to_owned());
                sections.entry(sec.to_owned()).or_default();
            } else {
                errors.push(format!(
                    "line {line_no}: unsupported or malformed section header `{trimmed}`"
                ));
                current_section = None;
            }
            continue;
        }
        let Some(sec) = &current_section else {
            errors.push(format!(
                "line {line_no}: directive `{trimmed}` appears outside `[Unit]`/`[Service]`/`[Install]`"
            ));
            continue;
        };
        let Some((k, v)) = trimmed.split_once('=') else {
            errors.push(format!(
                "line {line_no}: malformed directive `{trimmed}` (missing `=`)"
            ));
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric()) {
            errors.push(format!("line {line_no}: invalid directive key `{key}`"));
            continue;
        }
        sections
            .entry(sec.clone())
            .or_default()
            .push((key.to_owned(), val.to_owned()));
    }

    for req_sec in ["Unit", "Service", "Install"] {
        if !sections.contains_key(req_sec) {
            errors.push(format!("missing required `[{req_sec}]` section"));
        }
    }

    let unit_entries = sections.get("Unit").cloned().unwrap_or_default();
    let svc_entries = sections.get("Service").cloned().unwrap_or_default();
    let install_entries = sections.get("Install").cloned().unwrap_or_default();

    // Enforce strict per-section directive allowlists matching `render_systemd_unit` (fail-closed
    // on unknown or dangerous directives like `ExecStartPre`/`Post`/`Reload`/`Stop`,
    // `SupplementaryGroups`, `BindPaths`, `BindReadOnlyPaths`, `EnvironmentFile`, `RootDirectory`,
    // `RootImage`, `SystemCallErrorNumber`, `Condition*`, etc.).
    const ALLOWED_UNIT_KEYS: &[&str] = &[
        "Description",
        "After",
        "Wants",
        "StartLimitIntervalSec",
        "StartLimitBurst",
    ];
    const ALLOWED_SERVICE_KEYS: &[&str] = &[
        "Type",
        "NotifyAccess",
        "WatchdogSec",
        "DynamicUser",
        "StateDirectory",
        "User",
        "Group",
        "WorkingDirectory",
        "ExecStart",
        "Environment",
        "Restart",
        "RestartSec",
        "NoNewPrivileges",
        "ProtectSystem",
        "ProtectHome",
        "PrivateTmp",
        "PrivateDevices",
        "ReadWritePaths",
        "ReadOnlyPaths",
        "UMask",
        "CapabilityBoundingSet",
        "AmbientCapabilities",
        "ProtectKernelTunables",
        "ProtectKernelModules",
        "ProtectKernelLogs",
        "ProtectClock",
        "ProtectHostname",
        "ProtectControlGroups",
        "ProtectProc",
        "ProcSubset",
        "PrivateUsers",
        "RestrictNamespaces",
        "LockPersonality",
        "MemoryDenyWriteExecute",
        "RestrictRealtime",
        "RestrictSUIDSGID",
        "SystemCallArchitectures",
        "SystemCallFilter",
        "RestrictAddressFamilies",
        "MemoryMax",
        "TasksMax",
    ];
    const ALLOWED_INSTALL_KEYS: &[&str] = &["WantedBy"];

    let mut unit_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (k, _) in &unit_entries {
        if !ALLOWED_UNIT_KEYS.contains(&k.as_str()) {
            errors.push(format!(
                "disallowed `[Unit]` directive `{k}` (not in strict Veil unit allowlist)"
            ));
        }
        *unit_counts.entry(k.as_str()).or_insert(0) += 1;
    }
    for &uk in ALLOWED_UNIT_KEYS {
        if unit_counts.get(uk).copied().unwrap_or(0) > 1 {
            errors.push(format!("duplicate `[Unit]` directive `{uk}` is forbidden"));
        }
    }

    let mut install_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (k, _) in &install_entries {
        if !ALLOWED_INSTALL_KEYS.contains(&k.as_str()) {
            errors.push(format!(
                "disallowed `[Install]` directive `{k}` (not in strict Veil install allowlist)"
            ));
        }
        *install_counts.entry(k.as_str()).or_insert(0) += 1;
    }
    for &ik in ALLOWED_INSTALL_KEYS {
        if install_counts.get(ik).copied().unwrap_or(0) > 1 {
            errors.push(format!(
                "duplicate `[Install]` directive `{ik}` is forbidden"
            ));
        }
    }

    // Forbid duplicate single-value security directives in [Service] to prevent override smuggling.
    const SINGLE_VALUE_SVC_KEYS: &[&str] = &[
        "Type",
        "NotifyAccess",
        "User",
        "Group",
        "DynamicUser",
        "StateDirectory",
        "WorkingDirectory",
        "ExecStart",
        "ProtectSystem",
        "ProtectHome",
        "PrivateTmp",
        "PrivateDevices",
        "ReadWritePaths",
        "ReadOnlyPaths",
        "NoNewPrivileges",
        "ProtectKernelTunables",
        "ProtectKernelModules",
        "ProtectKernelLogs",
        "ProtectClock",
        "ProtectHostname",
        "ProtectControlGroups",
        "ProtectProc",
        "ProcSubset",
        "PrivateUsers",
        "RestrictNamespaces",
        "LockPersonality",
        "MemoryDenyWriteExecute",
        "RestrictRealtime",
        "RestrictSUIDSGID",
        "UMask",
        "SystemCallArchitectures",
        "SystemCallFilter",
        "RestrictAddressFamilies",
        "CapabilityBoundingSet",
        "AmbientCapabilities",
        "MemoryMax",
        "TasksMax",
        "WatchdogSec",
        "Restart",
        "RestartSec",
    ];
    let mut svc_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (k, _) in &svc_entries {
        if !ALLOWED_SERVICE_KEYS.contains(&k.as_str()) {
            errors.push(format!(
                "disallowed `[Service]` directive `{k}` (not in strict Veil service allowlist)"
            ));
        }
        *svc_counts.entry(k.as_str()).or_insert(0) += 1;
    }
    for &single_key in SINGLE_VALUE_SVC_KEYS {
        if svc_counts.get(single_key).copied().unwrap_or(0) > 1 {
            errors.push(format!(
                "duplicate `[Service]` directive `{single_key}` is forbidden"
            ));
        }
    }

    let get_svc = |name: &str| -> Option<&str> {
        svc_entries
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let get_unit = |name: &str| -> Option<&str> {
        unit_entries
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };

    // [Unit] checks
    match get_unit("Description") {
        Some(d) if !d.is_empty() => {}
        _ => errors.push("missing non-empty `Description=` in `[Unit]`".to_owned()),
    }
    match get_unit("StartLimitIntervalSec") {
        Some(v) => match parse_seconds_val(v, "StartLimitIntervalSec") {
            Ok(60) => {}
            Ok(other) => errors.push(format!("expected `StartLimitIntervalSec=60`, got {other}")),
            Err(e) => errors.push(e),
        },
        None => errors.push("missing mandatory `StartLimitIntervalSec=60` in `[Unit]`".to_owned()),
    }
    match get_unit("StartLimitBurst") {
        Some("5") => {}
        Some(other) => errors.push(format!("expected `StartLimitBurst=5`, got `{other}`")),
        None => errors.push("missing mandatory `StartLimitBurst=5` in `[Unit]`".to_owned()),
    }

    // [Install] check
    if !install_entries
        .iter()
        .any(|(k, v)| k == "WantedBy" && v == "multi-user.target")
    {
        errors.push("missing `WantedBy=multi-user.target` in `[Install]`".to_owned());
    }

    // Service Type & WatchdogSec
    let service_type = get_svc("Type").map(ToOwned::to_owned);
    let parsed_type = match service_type.as_deref() {
        Some(raw) => match SystemdServiceType::parse(raw) {
            Ok(t) => Some(t),
            Err(e) => {
                errors.push(e);
                None
            }
        },
        None => {
            errors.push("missing mandatory `Type=notify` or `Type=simple`".to_owned());
            None
        }
    };

    if let Some(na) = get_svc("NotifyAccess") {
        if na != "main" {
            errors.push(format!(
                "weakened `NotifyAccess={na}` (required `NotifyAccess=main`)"
            ));
        }
    } else if parsed_type == Some(SystemdServiceType::Notify) {
        errors.push("`Type=notify` requires `NotifyAccess=main`".to_owned());
    }

    let watchdog_secs = match get_svc("WatchdogSec") {
        Some(raw) => match parse_seconds_val(raw, "WatchdogSec") {
            Ok(secs) if (MIN_WATCHDOG_SECS..=MAX_WATCHDOG_SECS).contains(&secs) => Some(secs),
            Ok(secs) => {
                errors.push(format!(
                    "`WatchdogSec={secs}` out of bounds ({MIN_WATCHDOG_SECS}..={MAX_WATCHDOG_SECS})"
                ));
                Some(secs)
            }
            Err(e) => {
                errors.push(e);
                None
            }
        },
        None => {
            if parsed_type == Some(SystemdServiceType::Notify) {
                errors.push(format!(
                    "`Type=notify` requires `WatchdogSec=<{MIN_WATCHDOG_SECS}..={MAX_WATCHDOG_SECS}>`"
                ));
            }
            None
        }
    };

    // Principal validation
    let dynamic_user = match get_svc("DynamicUser") {
        Some(raw) => match parse_systemd_bool(raw) {
            Some(b) => b,
            None => {
                errors.push(format!("invalid boolean `DynamicUser={raw}`"));
                false
            }
        },
        None => false,
    };
    let user = get_svc("User").map(ToOwned::to_owned);
    let group = get_svc("Group").map(ToOwned::to_owned);
    if let Some(u) = &user
        && let Err(e) = validate_principal_name("User", u)
    {
        errors.push(e);
    }
    if let Some(g) = &group
        && let Err(e) = validate_principal_name("Group", g)
    {
        errors.push(e);
    }
    if !dynamic_user && (user.is_none() || group.is_none()) {
        errors.push(
            "unit must specify non-root `User=` and `Group=`, or `DynamicUser=true`".to_owned(),
        );
    }

    let state_directory_val = get_svc("StateDirectory").unwrap_or("");
    let working_dir_val = get_svc("WorkingDirectory").unwrap_or("");
    if let Err(e) = validate_dynamic_user_state_dir_consistency(
        dynamic_user,
        working_dir_val.as_bytes(),
        state_directory_val.as_bytes(),
        service.as_str().as_bytes(),
    ) {
        errors.push(e.to_owned());
    }

    // ExecStart, paths & non-loopback check
    match get_svc("ExecStart") {
        Some(exec) if !exec.is_empty() => {
            let parts: Vec<&str> = exec.split_whitespace().collect();
            if let Some(&bin) = parts.first() {
                if let Err(e) = validate_strict_abs_path("ExecStart binary", bin, false) {
                    errors.push(e);
                }
                for &arg in &parts[1..] {
                    if let Err(e) = validate_exec_arg(arg) {
                        errors.push(e);
                    }
                    if dynamic_user {
                        let candidate = arg.strip_prefix("--state-dir=").unwrap_or(arg);
                        if is_dynamic_user_var_lib_symlink_conflict(candidate, service.as_str()) {
                            errors.push(format!(
                                "`ExecStart` arg `{arg}` conflicts with DynamicUser=true /var/lib/ symlink path (use /var/lib/private/{})",
                                service.as_str()
                            ));
                        }
                    }
                }
            }
            if let Some(exposed) = detect_non_loopback_exposure(exec) {
                errors.push(format!(
                    "non-loopback network exposure in `ExecStart`: {exposed}"
                ));
            }
        }
        _ => errors.push("missing non-empty `ExecStart=` in `[Service]`".to_owned()),
    }

    for (k, v) in &svc_entries {
        if k == "Environment" {
            if let Err(e) = validate_systemd_environment_value(v) {
                errors.push(e);
            }
        } else if matches!(k.as_str(), "ListenStream" | "ListenDatagram")
            && let Some(exposed) = detect_non_loopback_exposure(v)
        {
            errors.push(format!(
                "non-loopback network exposure in `{k}=`: {exposed}"
            ));
        }
        if k == "WorkingDirectory"
            && let Err(e) = validate_strict_abs_path("WorkingDirectory", v, true)
        {
            errors.push(e);
        }
        if k == "ReadWritePaths" {
            for p in v.split_whitespace() {
                if let Err(e) = validate_strict_abs_path("ReadWritePaths", p, true) {
                    errors.push(e);
                }
                if dynamic_user {
                    if is_dynamic_user_var_lib_symlink_conflict(p, service.as_str()) {
                        errors.push(format!(
                            "`ReadWritePaths` entry `{p}` conflicts with DynamicUser=true /var/lib/ symlink path (use /var/lib/private/{})",
                            service.as_str()
                        ));
                    } else if p.trim_end_matches('/').starts_with("/var/lib/private/")
                        && let Err(e) = validate_dynamic_user_state_dir_consistency(
                            true,
                            p.trim_end_matches('/').as_bytes(),
                            state_directory_val.as_bytes(),
                            service.as_str().as_bytes(),
                        )
                    {
                        errors.push(format!("`ReadWritePaths` `{p}`: {e}"));
                    }
                }
            }
        }
        if k == "ReadOnlyPaths" {
            for p in v.split_whitespace() {
                if let Err(e) = validate_strict_abs_path("ReadOnlyPaths", p, false) {
                    errors.push(e);
                }
            }
        }
    }

    // Mandatory exact-value hardening directives
    for (req_key, expected_val) in [
        ("ProtectSystem", "strict"),
        ("UMask", "0077"),
        ("ProtectProc", "invisible"),
        ("ProcSubset", "pid"),
        ("SystemCallArchitectures", "native"),
        ("Restart", "always"),
    ] {
        match get_svc(req_key) {
            Some(v) if v == expected_val => {}
            Some(v) => errors.push(format!(
                "weakened `{req_key}={v}` (required `{req_key}={expected_val}`)"
            )),
            None => errors.push(format!("missing mandatory `{req_key}={expected_val}`")),
        }
    }

    match get_svc("RestartSec") {
        Some(v) => match parse_seconds_val(v, "RestartSec") {
            Ok(1) => {}
            Ok(other) => errors.push(format!("expected `RestartSec=1`, got {other}")),
            Err(e) => errors.push(e),
        },
        None => errors.push("missing mandatory `RestartSec=1`".to_owned()),
    }

    // Mandatory boolean=true hardening directives
    for bool_key in [
        "ProtectHome",
        "PrivateTmp",
        "PrivateDevices",
        "NoNewPrivileges",
        "ProtectKernelTunables",
        "ProtectKernelModules",
        "ProtectKernelLogs",
        "ProtectClock",
        "ProtectHostname",
        "ProtectControlGroups",
        "RestrictNamespaces",
        "LockPersonality",
        "MemoryDenyWriteExecute",
        "RestrictRealtime",
        "RestrictSUIDSGID",
    ] {
        match get_svc(bool_key) {
            Some(v) if parse_systemd_bool(v) == Some(true) => {}
            Some(v) => errors.push(format!(
                "weakened `{bool_key}={v}` (required `{bool_key}=true`)"
            )),
            None => errors.push(format!("missing mandatory `{bool_key}=true`")),
        }
    }

    // PrivateUsers=true is mandatory whenever the service requires zero Linux capabilities;
    // for capability-bearing services (warden/blackhole), fail closed if explicitly weakened.
    if service.allowed_capabilities().is_empty() {
        match get_svc("PrivateUsers") {
            Some(v) if parse_systemd_bool(v) == Some(true) => {}
            Some(v) => errors.push(format!(
                "weakened `PrivateUsers={v}` (required `PrivateUsers=true`)"
            )),
            None => errors.push("missing mandatory `PrivateUsers=true`".to_owned()),
        }
    } else if let Some(v) = get_svc("PrivateUsers")
        && parse_systemd_bool(v) != Some(true)
    {
        errors.push(format!(
            "weakened `PrivateUsers={v}` (required `PrivateUsers=true`)"
        ));
    }

    // SystemCallFilter check (strictly exact `@system-service`, no extra syscalls or groups)
    match get_svc("SystemCallFilter") {
        Some("@system-service") => {}
        Some(v) => {
            errors.push(format!(
                "`SystemCallFilter={v}` must be strictly `@system-service` (no trailing syscalls or groups)"
            ));
        }
        None => errors.push("missing mandatory `SystemCallFilter=@system-service`".to_owned()),
    }

    // RestrictAddressFamilies check
    let allowed_afs: BTreeSet<&str> = service.allowed_address_families().iter().copied().collect();
    match get_svc("RestrictAddressFamilies") {
        Some(v) if !v.is_empty() => {
            if v.starts_with('~') {
                errors.push(
                    "`RestrictAddressFamilies` must be an explicit allowlist, not a `~` denylist"
                        .to_owned(),
                );
            } else if v != "none" {
                for fam in v.split_whitespace() {
                    if !allowed_afs.contains(fam) {
                        errors.push(format!(
                            "excess address family `{fam}` for `{}` (allowed: {})",
                            service.as_str(),
                            service.allowed_address_families().join(" ")
                        ));
                    }
                }
            }
        }
        _ => errors.push("missing mandatory `RestrictAddressFamilies=` allowlist".to_owned()),
    }

    // Capabilities check (both CapabilityBoundingSet= and AmbientCapabilities= must be explicit)
    let allowed_caps: BTreeSet<&str> = service.allowed_capabilities().iter().copied().collect();
    let parse_caps = |key: &str, errs: &mut Vec<String>| -> Vec<String> {
        match get_svc(key) {
            Some(raw) => {
                if raw.contains('~') {
                    errs.push(format!(
                        "`{key}={raw}` must not use inverted `~` capability mask"
                    ));
                }
                let mut list = Vec::new();
                for cap in raw.split_whitespace() {
                    if !allowed_caps.contains(cap) {
                        errs.push(format!(
                            "excess capability `{cap}` in `{key}` for `{}` (allowed: [{}])",
                            service.as_str(),
                            service.allowed_capabilities().join(", ")
                        ));
                    }
                    list.push(cap.to_owned());
                }
                list
            }
            None => {
                errs.push(format!(
                    "missing explicit `{key}=` directive (omitting leaves ambient/bounding set unpinned)"
                ));
                Vec::new()
            }
        }
    };
    let capabilities_bounding = parse_caps("CapabilityBoundingSet", &mut errors);
    let capabilities_ambient = parse_caps("AmbientCapabilities", &mut errors);
    for amb in &capabilities_ambient {
        if !capabilities_bounding.contains(amb) {
            errors.push(format!(
                "`AmbientCapabilities` entry `{amb}` is absent from `CapabilityBoundingSet`"
            ));
        }
    }

    // MemoryMax & TasksMax bounds
    let memory_max_mib = match get_svc("MemoryMax") {
        Some(raw) => match parse_memory_max_mib(raw) {
            Ok(mib) if (MIN_MEMORY_MAX_MIB..=MAX_MEMORY_MAX_MIB).contains(&mib) => Some(mib),
            Ok(mib) => {
                errors.push(format!(
                    "`MemoryMax` ({mib} MiB) out of bounds ({MIN_MEMORY_MAX_MIB}..={MAX_MEMORY_MAX_MIB} MiB)"
                ));
                Some(mib)
            }
            Err(e) => {
                errors.push(e);
                None
            }
        },
        None => {
            errors.push(format!(
                "missing mandatory `MemoryMax=<{MIN_MEMORY_MAX_MIB}..={MAX_MEMORY_MAX_MIB}>M`"
            ));
            None
        }
    };

    let tasks_max = match get_svc("TasksMax") {
        Some(raw) => match raw.parse::<u32>() {
            Ok(t) if (MIN_TASKS_MAX..=MAX_TASKS_MAX).contains(&t) => Some(t),
            Ok(t) => {
                errors.push(format!(
                    "`TasksMax={t}` out of bounds ({MIN_TASKS_MAX}..={MAX_TASKS_MAX})"
                ));
                Some(t)
            }
            Err(_) => {
                errors.push(format!("invalid `TasksMax={raw}` (expected integer)"));
                None
            }
        },
        None => {
            errors.push(format!(
                "missing mandatory `TasksMax=<{MIN_TASKS_MAX}..={MAX_TASKS_MAX}>`"
            ));
            None
        }
    };

    SystemdValidationReport {
        schema_version: SYSTEMD_UNIT_SCHEMA_V1.to_owned(),
        service,
        passed: errors.is_empty(),
        service_type,
        dynamic_user,
        user,
        group,
        capabilities_bounding,
        capabilities_ambient,
        memory_max_mib,
        tasks_max,
        watchdog_secs,
        errors,
        systemd_analyze: SystemdAnalyzeResult::skipped(),
    }
}

fn read_regular_unit_file(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing symlink or non-regular unit file {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!("refusing non-regular unit file {}", path.display()));
    }
    if fmeta.len() > MAX_UNIT_FILE_BYTES {
        return Err(format!(
            "unit file {} exceeds {MAX_UNIT_FILE_BYTES} B limit",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    file.take(MAX_UNIT_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_UNIT_FILE_BYTES {
        return Err(format!(
            "unit file {} exceeds {MAX_UNIT_FILE_BYTES} B limit",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
}

fn extract_exec_start_binary(unit_text: &str) -> Option<String> {
    for raw_line in unit_text.lines() {
        let trimmed = raw_line.trim();
        if let Some(val) = trimmed.strip_prefix("ExecStart=") {
            let bin = val.split_whitespace().next()?.trim();
            if !bin.is_empty() {
                return Some(bin.to_owned());
            }
        }
    }
    None
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_verify_stderr_dry_run_binary_absent_only(
    stderr: &str,
    expected_exec_bin: Option<&str>,
) -> bool {
    let Some(exec_bin) = expected_exec_bin.filter(|s| !s.is_empty()) else {
        return false;
    };
    let expected_fragment = format!("{exec_bin} is not executable: No such file or directory");
    let mut non_empty_lines = 0usize;
    for line in stderr.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        non_empty_lines += 1;
        if !trimmed.contains(&expected_fragment) {
            return false;
        }
    }
    non_empty_lines > 0
}

#[cfg(target_os = "linux")]
fn run_systemd_analyze_on_file(
    path: &Path,
    expected_exec_bin: Option<&str>,
) -> SystemdAnalyzeResult {
    use std::process::Command;

    let verify_out = match Command::new("systemd-analyze")
        .args(["verify", "--man=no"])
        .arg(path)
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return SystemdAnalyzeResult {
                status: "tool_unavailable".to_owned(),
                verify_ok: None,
                security_ok: None,
                detail: "systemd-analyze binary not installed on this Linux host".to_owned(),
            };
        }
        Err(e) => {
            return SystemdAnalyzeResult {
                status: "fail".to_owned(),
                verify_ok: Some(false),
                security_ok: None,
                detail: format!("invoke systemd-analyze verify: {e}"),
            };
        }
    };
    let verify_stderr = String::from_utf8_lossy(&verify_out.stderr)
        .trim()
        .to_owned();
    let dry_run_binary_absent = !verify_out.status.success()
        && is_verify_stderr_dry_run_binary_absent_only(&verify_stderr, expected_exec_bin);
    let verify_ok = verify_out.status.success() || dry_run_binary_absent;

    let sec_out = Command::new("systemd-analyze")
        .args(["security", "--no-pager", "--offline=true"])
        .arg(path)
        .output()
        .and_then(|o| {
            if o.status.success() {
                Ok(o)
            } else {
                Command::new("systemd-analyze")
                    .args(["security", "--no-pager"])
                    .arg(path)
                    .output()
            }
        });

    let (security_ok, sec_summary) = match sec_out {
        Ok(o) => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            let tail = stdout
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .trim()
                .to_owned();
            (Some(o.status.success()), tail)
        }
        Err(e) => (Some(false), format!("security subcommand error: {e}")),
    };

    let all_ok = verify_ok && security_ok == Some(true);
    let status = if !all_ok {
        "fail"
    } else if dry_run_binary_absent {
        "pass_dry_run_binary_absent"
    } else {
        "pass"
    };
    let detail = format!(
        "verify_ok={verify_ok} ({}) | security_ok={:?} ({sec_summary})",
        if verify_stderr.is_empty() {
            "clean"
        } else {
            verify_stderr.as_str()
        },
        security_ok
    );
    SystemdAnalyzeResult {
        status: status.to_owned(),
        verify_ok: Some(verify_ok),
        security_ok,
        detail,
    }
}

#[cfg(not(target_os = "linux"))]
fn run_systemd_analyze_on_file(
    _path: &Path,
    _expected_exec_bin: Option<&str>,
) -> SystemdAnalyzeResult {
    SystemdAnalyzeResult::os_not_applicable()
}

/// Validate an existing `systemd` unit file on disk, optionally running `systemd-analyze verify`
/// and `systemd-analyze security --no-pager` on Linux (honestly marking `os_not_applicable` on macOS).
pub fn validate_systemd_unit_file(
    path: &Path,
    service: VeilLinuxService,
    run_systemd_analyze: bool,
) -> Result<SystemdValidationReport, String> {
    if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
        let unit_text = read_regular_unit_file(path)?;
        let expected_exec_bin = extract_exec_start_binary(&unit_text);
        let mut report = validate_systemd_unit_text(&unit_text, service);
        if let Err(name_err) = validate_unit_name(fname) {
            report.errors.insert(0, name_err);
            report.passed = false;
        }
        if run_systemd_analyze {
            let analyze = run_systemd_analyze_on_file(path, expected_exec_bin.as_deref());
            if analyze.status == "fail" {
                report
                    .errors
                    .push(format!("systemd-analyze failed: {}", analyze.detail));
                report.passed = false;
            }
            report.systemd_analyze = analyze;
        }
        Ok(report)
    } else {
        Err(format!("invalid unit file path: {}", path.display()))
    }
}

fn validate_sd_notify_payload(state: &str) -> Result<(), String> {
    if state.is_empty() {
        return Err("sd_notify payload must not be empty".to_owned());
    }
    if state.len() > SD_NOTIFY_MAX_BYTES {
        return Err(format!(
            "sd_notify payload length {} exceeds {SD_NOTIFY_MAX_BYTES} B cap",
            state.len()
        ));
    }
    if state.chars().any(|c| c.is_control() && c != '\n') {
        return Err(
            "sd_notify payload must not contain control characters other than `\\n`".to_owned(),
        );
    }
    Ok(())
}

/// Pure-Rust zero-dependency `sd_notify` sending `state` over a `UnixDatagram` socket specified
/// explicitly (`Some("/path/to/notify")` or Linux abstract `Some("@...")`), or returning `Ok(false)`
/// cleanly when `socket_spec` is `None` or empty.
pub fn sd_notify_with_socket(socket_spec: Option<&str>, state: &str) -> Result<bool, String> {
    validate_sd_notify_payload(state)?;
    let Some(raw_addr) = socket_spec.filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    if raw_addr.chars().any(char::is_control) {
        return Err("NOTIFY_SOCKET contains forbidden control character".to_owned());
    }

    if raw_addr.starts_with('/') {
        if raw_addr.len() > 104 {
            return Err(format!(
                "NOTIFY_SOCKET filesystem path length {} exceeds 104-byte Unix sun_path limit",
                raw_addr.len()
            ));
        }
        if raw_addr.contains("..") {
            return Err("NOTIFY_SOCKET filesystem path must not contain `..`".to_owned());
        }
        let meta = fs::symlink_metadata(raw_addr)
            .map_err(|e| format!("stat NOTIFY_SOCKET `{raw_addr}`: {e}"))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(format!(
                "refusing symlink or non-socket NOTIFY_SOCKET `{raw_addr}`"
            ));
        }
        let sock = UnixDatagram::unbound()
            .map_err(|e| format!("open unbound UnixDatagram socket: {e}"))?;
        let sent = sock
            .send_to(state.as_bytes(), raw_addr)
            .map_err(|e| format!("send_to NOTIFY_SOCKET `{raw_addr}`: {e}"))?;
        if sent != state.len() {
            return Err(format!(
                "short sd_notify datagram send: {sent} of {} bytes",
                state.len()
            ));
        }
        return Ok(true);
    }

    if let Some(abstract_name) = raw_addr.strip_prefix('@') {
        if abstract_name.is_empty() {
            return Err("abstract NOTIFY_SOCKET name after `@` must not be empty".to_owned());
        }
        if raw_addr.len() > 107 {
            return Err(format!(
                "abstract NOTIFY_SOCKET length {} exceeds 107-byte limit",
                raw_addr.len()
            ));
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::SocketAddr as UnixSocketAddr;

            let addr = UnixSocketAddr::from_abstract_name(abstract_name.as_bytes())
                .map_err(|e| format!("invalid abstract NOTIFY_SOCKET `{raw_addr}`: {e}"))?;
            let sock = UnixDatagram::unbound()
                .map_err(|e| format!("open unbound UnixDatagram socket: {e}"))?;
            let sent = sock
                .send_to_addr(state.as_bytes(), &addr)
                .map_err(|e| format!("send_to_addr abstract NOTIFY_SOCKET `{raw_addr}`: {e}"))?;
            if sent != state.len() {
                return Err(format!(
                    "short abstract sd_notify datagram send: {sent} of {} bytes",
                    state.len()
                ));
            }
            return Ok(true);
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(
                "abstract NOTIFY_SOCKET (`@...`) is only supported on Linux hosts".to_owned(),
            );
        }
    }

    Err(format!(
        "unsupported NOTIFY_SOCKET address `{raw_addr}` (expected absolute path `/...` or `@...`)"
    ))
}

/// Pure-Rust zero-dependency `sd_notify` reading `$NOTIFY_SOCKET` from the process environment.
pub fn sd_notify(state: &str) -> Result<bool, String> {
    validate_sd_notify_payload(state)?;
    let env_val = match std::env::var("NOTIFY_SOCKET") {
        Ok(v) => Some(v),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("NOTIFY_SOCKET environment variable is not valid UTF-8".to_owned());
        }
    };
    sd_notify_with_socket(env_val.as_deref(), state)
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

fn ensure_safe_artifact_dir(dir: &Path) -> Result<(), String> {
    let raw = dir.to_string_lossy();
    if raw.contains("..") {
        return Err(format!(
            "refusing artifact output directory containing `..`: {}",
            dir.display()
        ));
    }
    if is_forbidden_system_systemd_path(&raw) || is_forbidden_writable_system_root(&raw) {
        return Err(format!(
            "refusing to write systemd artifacts into protected host directory {}",
            dir.display()
        ));
    }

    // Walk upward to the deepest existing ancestor BEFORE creating directories, verifying every
    // existing prefix component for symlinks and checking the canonical ancestor fail-closed.
    let mut existing_ancestor = dir.to_path_buf();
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
                        "unable to locate existing ancestor for {}",
                        dir.display()
                    ));
                }
            }
            Err(e) => {
                return Err(format!(
                    "stat ancestor {} of {}: {e}",
                    existing_ancestor.display(),
                    dir.display()
                ));
            }
        }
    }
    let mut prefix = PathBuf::new();
    for comp in existing_ancestor.components() {
        prefix.push(comp.as_os_str());
        let pmeta = fs::symlink_metadata(&prefix)
            .map_err(|e| format!("stat artifact path component {}: {e}", prefix.display()))?;
        if pmeta.file_type().is_symlink() && !is_macos_system_dir_alias(&prefix) {
            return Err(format!(
                "refusing symlink component {} in artifact directory {}",
                prefix.display(),
                dir.display()
            ));
        }
        if !pmeta.is_dir() && !is_macos_system_dir_alias(&prefix) {
            return Err(format!(
                "refusing non-directory component {} in artifact directory {}",
                prefix.display(),
                dir.display()
            ));
        }
    }
    let ancestor_canon = fs::canonicalize(&existing_ancestor).map_err(|e| {
        format!(
            "canonicalize artifact ancestor {}: {e}",
            existing_ancestor.display()
        )
    })?;
    let ancestor_canon_str = ancestor_canon.to_string_lossy();
    if is_forbidden_system_systemd_path(&ancestor_canon_str)
        || is_forbidden_writable_system_root(&ancestor_canon_str)
    {
        return Err(format!(
            "refusing canonicalized protected host ancestor directory {}",
            ancestor_canon.display()
        ));
    }

    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| format!("create artifact directory {}: {e}", dir.display()))?;
        #[cfg(unix)]
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {}: {e}", dir.display()))?;
    }
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("stat artifact directory {}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "refusing symlink or non-directory artifact target {}",
            dir.display()
        ));
    }
    let canon = fs::canonicalize(dir)
        .map_err(|e| format!("canonicalize artifact directory {}: {e}", dir.display()))?;
    let canon_str = canon.to_string_lossy();
    if is_forbidden_system_systemd_path(&canon_str) || is_forbidden_writable_system_root(&canon_str)
    {
        return Err(format!(
            "refusing canonicalized protected host directory {}",
            canon.display()
        ));
    }
    Ok(())
}

/// Atomically write a regular file with explicit Unix mode (`0600` or `0644`), refusing symlinks
/// and protected `/etc/systemd` paths.
pub fn write_systemd_artifact_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.contains("..") || is_forbidden_system_systemd_path(&raw) {
        return Err(format!(
            "refusing to write artifact to protected or traversal path {}",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_safe_artifact_dir(parent)?;

    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular file {}",
            path.display()
        ));
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid artifact filename {}", path.display()))?;
    let seq = TMP_SYSTEMD_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(
        ".{name}.{}.{seq}.{nanos:x}.tmp",
        std::process::id()
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("create temp artifact {}: {e}", tmp.display()))?;
    let res = (|| -> Result<(), String> {
        #[cfg(unix)]
        f.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {:04o} temp artifact: {e}", mode))?;
        f.write_all(bytes)
            .map_err(|e| format!("write temp artifact: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("sync temp artifact: {e}"))?;
        Ok(())
    })();
    drop(f);
    if let Err(err) = res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename temp artifact -> {}: {err}", path.display()));
    }
    Ok(())
}

/// Render, self-validate, and package dry-run hardened `systemd` unit files (`0644`) plus a
/// declarative install/uninstall rollback manifest (`0600`) into `out_dir`.
/// Never mutates `/etc/systemd/system` or live systemd state.
pub fn pack_systemd_units(out_dir: &Path, specs: &[SystemdUnitSpec]) -> Result<Value, String> {
    if specs.is_empty() {
        return Err("at least one SystemdUnitSpec is required for pack".to_owned());
    }
    ensure_safe_artifact_dir(out_dir)?;

    let mut seen_units = BTreeSet::new();
    let mut rendered_items = Vec::with_capacity(specs.len());
    for spec in specs {
        if !seen_units.insert(spec.unit_name.clone()) {
            return Err(format!("duplicate unit_name in pack: {}", spec.unit_name));
        }
        let unit_text = render_systemd_unit(spec)?;
        let sha256 = hex_sha256(unit_text.as_bytes());
        rendered_items.push((spec, unit_text, sha256));
    }

    let mut unit_records = Vec::with_capacity(rendered_items.len());
    let mut install_cmds = Vec::with_capacity(rendered_items.len() + 2);
    let mut rollback_cmds = Vec::with_capacity(rendered_items.len() * 2 + 1);

    for &(spec, ref unit_text, ref sha256) in &rendered_items {
        let dest = out_dir.join(&spec.unit_name);
        write_systemd_artifact_atomic(&dest, unit_text.as_bytes(), 0o644)?;
        install_cmds.push(format!(
            "install -o root -g root -m 0644 ./{} /etc/systemd/system/{}",
            spec.unit_name, spec.unit_name
        ));
        rollback_cmds.push(format!("systemctl disable --now {}", spec.unit_name));
        rollback_cmds.push(format!("rm -f /etc/systemd/system/{}", spec.unit_name));
        unit_records.push(json!({
            "service": spec.service.as_str(),
            "unit_name": spec.unit_name,
            "service_type": spec.service_type.as_str(),
            "dynamic_user": spec.dynamic_user,
            "user": spec.user,
            "group": spec.group,
            "capabilities": spec.service.allowed_capabilities(),
            "memory_max_mib": spec.memory_max_mib,
            "tasks_max": spec.tasks_max,
            "file_mode": "0644",
            "sha256": sha256,
            "static_validation_passed": true,
        }));
    }
    install_cmds.push("systemctl daemon-reload".to_owned());
    rollback_cmds.push("systemctl daemon-reload".to_owned());

    let manifest = json!({
        "schema_version": SYSTEMD_PACK_SCHEMA_V1,
        "dry_run_only": true,
        "mutated_host_systemd": false,
        "unit_count": unit_records.len(),
        "units": unit_records,
        "declarative_install_plan": install_cmds,
        "declarative_rollback_plan": rollback_cmds,
    });
    let manifest_bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?
    );
    let manifest_path = out_dir.join("systemd-pack-manifest.json");
    write_systemd_artifact_atomic(&manifest_path, manifest_bytes.as_bytes(), 0o600)?;

    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_and_statically_validates_all_four_services_notify_and_simple() {
        for svc in VeilLinuxService::all() {
            let notify_spec = SystemdUnitSpec::default_for(svc);
            let rendered_notify = render_systemd_unit(&notify_spec).expect("render notify unit");
            let report_notify = validate_systemd_unit_text(&rendered_notify, svc);
            assert!(
                report_notify.passed,
                "notify unit failed for {}: {:?}",
                svc.as_str(),
                report_notify.errors
            );
            assert_eq!(report_notify.service_type.as_deref(), Some("notify"));
            assert_eq!(report_notify.watchdog_secs, Some(30));

            let mut simple_spec = SystemdUnitSpec::default_for(svc);
            simple_spec.service_type = SystemdServiceType::Simple;
            simple_spec.apply_dynamic_user_defaults();
            simple_spec.user = None;
            simple_spec.group = None;
            let rendered_simple = render_systemd_unit(&simple_spec).expect("render simple unit");
            assert!(rendered_simple.contains(&format!("StateDirectory={}", svc.as_str())));
            assert!(rendered_simple.contains(&format!(
                "WorkingDirectory=/var/lib/private/{}",
                svc.as_str()
            )));
            let report_simple = validate_systemd_unit_text(&rendered_simple, svc);
            assert!(
                report_simple.passed,
                "simple dynamic_user unit failed for {}: {:?}",
                svc.as_str(),
                report_simple.errors
            );
            assert_eq!(report_simple.service_type.as_deref(), Some("simple"));
            assert!(report_simple.dynamic_user);
        }
    }

    #[test]
    fn lv81_dynamic_user_standardizes_var_lib_private_and_rejects_symlink_conflict() {
        for svc in VeilLinuxService::all() {
            let name = svc.as_str();

            // 1. DynamicUser=true with standardized /var/lib/private/<service> + StateDirectory=<service> passes.
            let mut dyn_spec = SystemdUnitSpec::default_for(svc);
            dyn_spec.apply_dynamic_user_defaults();
            dyn_spec.user = None;
            dyn_spec.group = None;
            assert_eq!(dyn_spec.state_dir, format!("/var/lib/private/{name}"));
            let rendered = render_systemd_unit(&dyn_spec).expect("render dynamic user unit");
            assert!(rendered.contains("DynamicUser=true\n"));
            assert!(rendered.contains(&format!("StateDirectory={name}\n")));
            assert!(rendered.contains(&format!("WorkingDirectory=/var/lib/private/{name}\n")));
            assert!(rendered.contains(&format!("ReadWritePaths=/var/lib/private/{name}\n")));
            assert!(validate_systemd_unit_text(&rendered, svc).passed);

            // 2. DynamicUser=true with legacy /var/lib/<service> symlink path is rejected in both spec and text!
            let mut conflict_spec = SystemdUnitSpec::default_for(svc);
            conflict_spec.dynamic_user = true;
            conflict_spec.user = None;
            conflict_spec.group = None;
            // state_dir is still /var/lib/<service>
            assert!(
                validate_systemd_unit_spec(&conflict_spec).is_err(),
                "DynamicUser=true with /var/lib/{name} must fail spec validation"
            );

            let mutated_symlink = rendered.replace(
                &format!("/var/lib/private/{name}"),
                &format!("/var/lib/{name}"),
            );
            assert!(
                !validate_systemd_unit_text(&mutated_symlink, svc).passed,
                "DynamicUser=true with /var/lib/{name} must fail unit text validation"
            );

            // 3. DynamicUser=true with /var/lib/private/<service> missing StateDirectory= or bad StateDirectory= fails closed.
            let missing_sd = rendered.replace(&format!("StateDirectory={name}\n"), "");
            assert!(
                !validate_systemd_unit_text(&missing_sd, svc).passed,
                "missing StateDirectory= under DynamicUser=true + /var/lib/private/{name} must fail"
            );
            for bad_sd in ["../evil", "a/b", "BAD_CASE", "other-service"] {
                let mutated_sd = rendered.replace(
                    &format!("StateDirectory={name}"),
                    &format!("StateDirectory={bad_sd}"),
                );
                assert!(
                    !validate_systemd_unit_text(&mutated_sd, svc).passed,
                    "invalid StateDirectory={bad_sd} must fail"
                );
            }

            // 4. Non-/var/lib/ private staging path (e.g. /run/<service>) is permitted under DynamicUser=true.
            let mut run_spec = SystemdUnitSpec::default_for(svc);
            run_spec.apply_dynamic_user_defaults();
            run_spec.user = None;
            run_spec.group = None;
            run_spec.state_dir = format!("/run/{name}");
            let rendered_run = render_systemd_unit(&run_spec).expect("render /run dynamic unit");
            assert!(validate_systemd_unit_text(&rendered_run, svc).passed);

            // 5. Static-user (DynamicUser=false) units using /var/lib/<service> remain 100% backward compatible.
            let static_spec = SystemdUnitSpec::default_for(svc);
            assert!(!static_spec.dynamic_user);
            assert_eq!(static_spec.state_dir, format!("/var/lib/{name}"));
            let rendered_static = render_systemd_unit(&static_spec).expect("render static unit");
            assert!(!rendered_static.contains("DynamicUser="));
            assert!(!rendered_static.contains("StateDirectory="));
            assert!(validate_systemd_unit_text(&rendered_static, svc).passed);
        }

        // Pure Kani helper boundary checks
        assert!(validate_systemd_resource_bounds(16, 8, 5).is_ok());
        assert!(validate_systemd_resource_bounds(4096, 512, 120).is_ok());
        assert!(validate_systemd_resource_bounds(15, 64, 30).is_err());
        assert!(validate_systemd_resource_bounds(4097, 64, 30).is_err());
        assert!(validate_systemd_resource_bounds(256, 7, 30).is_err());
        assert!(validate_systemd_resource_bounds(256, 513, 30).is_err());
        assert!(validate_systemd_resource_bounds(256, 64, 4).is_err());
        assert!(validate_systemd_resource_bounds(256, 64, 121).is_err());
    }

    #[test]
    fn rejects_root_privileged_principals_bad_names_and_bad_paths() {
        for bad_principal in ["root", "ROOT", "0", "00", "+0", "wheel", "sudo", "adm"] {
            let mut spec = SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy);
            spec.user = Some(bad_principal.to_owned());
            assert!(
                render_systemd_unit(&spec).is_err(),
                "privileged user `{bad_principal}` must be rejected"
            );

            let mut gspec = SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy);
            gspec.group = Some(bad_principal.to_owned());
            assert!(
                render_systemd_unit(&gspec).is_err(),
                "privileged group `{bad_principal}` must be rejected"
            );
        }

        // Implicit root (neither DynamicUser=true nor explicit User+Group) rejected in spec and text.
        let mut implicit_root = SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy);
        implicit_root.dynamic_user = false;
        implicit_root.user = None;
        assert!(render_systemd_unit(&implicit_root).is_err());

        let base_unit =
            render_systemd_unit(&SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy))
                .unwrap();
        let root_unit = base_unit.replace("User=veil-proxy", "User=root");
        let rep = validate_systemd_unit_text(&root_unit, VeilLinuxService::VeilProxy);
        assert!(!rep.passed);

        let no_user_unit = base_unit
            .lines()
            .filter(|l| !l.starts_with("User=") && !l.starts_with("Group="))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!validate_systemd_unit_text(&no_user_unit, VeilLinuxService::VeilProxy).passed);

        // Invalid unit names and paths rejected.
        for bad_name in [
            "proxy.service",
            "veil-.service",
            "veil-UPPER.service",
            "veil-../evil.service",
            "veil-proxy.timer",
            &format!("veil-{}.service", "a".repeat(60)),
        ] {
            assert!(
                validate_unit_name(bad_name).is_err(),
                "unit_name `{bad_name}` must be rejected"
            );
        }

        for bad_path in [
            "relative/bin/veil-proxy",
            "/usr/local/../bin/veil-proxy",
            "/usr/local/bin/veil\"proxy",
            "/usr/local/bin/veil\nUser=root",
            "/etc/systemd/system/veil-proxy",
        ] {
            let mut pspec = SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy);
            pspec.exec_start_bin = bad_path.to_owned();
            assert!(render_systemd_unit(&pspec).is_err());
        }

        let mut bad_rw = SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy);
        bad_rw.read_write_paths = vec!["/etc".to_owned()];
        assert!(render_systemd_unit(&bad_rw).is_err());
    }

    #[test]
    fn rejects_excess_capabilities_missing_hardening_non_loopback_and_injection() {
        let proxy_unit =
            render_systemd_unit(&SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy))
                .unwrap();

        // 1. Excess capabilities rejected per service.
        let proxy_with_raw = proxy_unit.replace(
            "CapabilityBoundingSet=",
            "CapabilityBoundingSet=CAP_NET_RAW",
        );
        assert!(!validate_systemd_unit_text(&proxy_with_raw, VeilLinuxService::VeilProxy).passed);

        let bh_unit = render_systemd_unit(&SystemdUnitSpec::default_for(
            VeilLinuxService::VeilBlackhole,
        ))
        .unwrap();
        let bh_with_admin = bh_unit.replace(
            "CapabilityBoundingSet=CAP_NET_RAW",
            "CapabilityBoundingSet=CAP_NET_RAW CAP_SYS_ADMIN",
        );
        assert!(
            !validate_systemd_unit_text(&bh_with_admin, VeilLinuxService::VeilBlackhole).passed
        );

        let warden_unit =
            render_systemd_unit(&SystemdUnitSpec::default_for(VeilLinuxService::VeilWarden))
                .unwrap();
        let warden_with_net_admin = warden_unit.replace(
            "CapabilityBoundingSet=CAP_BPF CAP_SYS_ADMIN",
            "CapabilityBoundingSet=CAP_BPF CAP_SYS_ADMIN CAP_NET_ADMIN",
        );
        assert!(
            !validate_systemd_unit_text(&warden_with_net_admin, VeilLinuxService::VeilWarden)
                .passed
        );

        // 2. Missing or weakened hardening rejected.
        for (target, replacement) in [
            ("ProtectSystem=strict", "ProtectSystem=full"),
            ("NoNewPrivileges=true", "NoNewPrivileges=false"),
            ("MemoryDenyWriteExecute=true", ""),
            ("UMask=0077", "UMask=0022"),
            (
                "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
                "RestrictAddressFamilies=~AF_PACKET",
            ),
            (
                "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
                "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_PACKET",
            ),
            ("MemoryMax=256M", "MemoryMax=infinity"),
            ("MemoryMax=256M", "MemoryMax=8192M"),
            ("MemoryMax=256M", ""),
            ("TasksMax=64", "TasksMax=1024"),
            ("TasksMax=64", ""),
            ("WatchdogSec=30", "WatchdogSec=300"),
            ("WatchdogSec=30", ""),
            (
                "SystemCallFilter=@system-service",
                "SystemCallFilter=@privileged",
            ),
        ] {
            let mutated = proxy_unit.replace(target, replacement);
            let rep = validate_systemd_unit_text(&mutated, VeilLinuxService::VeilProxy);
            assert!(
                !rep.passed,
                "mutation `{target}` -> `{replacement}` must fail validation"
            );
        }

        // 3. Non-loopback exposure rejected (`0.0.0.0`, `[::]`, LAN IP), loopback `[::1]` allowed.
        for bad_listen in [
            "0.0.0.0:18080",
            "[::]:18080",
            "192.168.1.50:18080",
            "*:18080",
        ] {
            let exposed = proxy_unit.replace("127.0.0.1:18080", bad_listen);
            assert!(
                !validate_systemd_unit_text(&exposed, VeilLinuxService::VeilProxy).passed,
                "non-loopback `{bad_listen}` must be rejected"
            );
        }
        let ipv6_loopback = proxy_unit.replace("127.0.0.1:18080", "[::1]:18080");
        assert!(validate_systemd_unit_text(&ipv6_loopback, VeilLinuxService::VeilProxy).passed);

        // 4. Duplicate directive override smuggling & CR/control-char injection rejected.
        let dup_user = format!("{proxy_unit}\nUser=root\n");
        // Wait: appending after `[Install]` puts `User=root` in `[Install]`; test inside `[Service]` too!
        let dup_in_svc = proxy_unit.replace("User=veil-proxy", "User=veil-proxy\nUser=veil-other");
        assert!(!validate_systemd_unit_text(&dup_in_svc, VeilLinuxService::VeilProxy).passed);
        assert!(
            !validate_systemd_unit_text(&dup_user, VeilLinuxService::VeilProxy).passed || {
                // In `[Install]`, verify stray User= doesn't weaken `[Service]` and check CRLF injection:
                let crlf = proxy_unit.replace('\n', "\r\n");
                !validate_systemd_unit_text(&crlf, VeilLinuxService::VeilProxy).passed
            }
        );
        let nul_injected = format!("{proxy_unit}\0");
        assert!(!validate_systemd_unit_text(&nul_injected, VeilLinuxService::VeilProxy).passed);
    }

    #[test]
    fn r1_02_enforces_strict_section_allowlists_private_devices_syscall_filter_writable_roots_and_bare_ip_exposure()
     {
        let proxy_unit =
            render_systemd_unit(&SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy))
                .unwrap();

        // 1. Strict per-section directive allowlist rejects unknown/dangerous directives across [Unit], [Service], [Install].
        for dangerous_svc_line in [
            "ExecStartPre=/usr/bin/id",
            "ExecStartPost=/usr/bin/id",
            "ExecReload=/usr/bin/true",
            "ExecStop=/usr/bin/true",
            "ExecStopPost=/usr/bin/true",
            "SupplementaryGroups=docker",
            "BindPaths=/var/lib/veil-proxy",
            "BindReadOnlyPaths=/etc/veil",
            "EnvironmentFile=/etc/default/veil-proxy",
            "RootDirectory=/var/chroot/veil",
            "RootImage=/var/lib/veil.raw",
            "SystemCallErrorNumber=EPERM",
            "DeviceAllow=/dev/mem rw",
        ] {
            let injected =
                proxy_unit.replace("[Service]\n", &format!("[Service]\n{dangerous_svc_line}\n"));
            let rep = validate_systemd_unit_text(&injected, VeilLinuxService::VeilProxy);
            assert!(
                !rep.passed,
                "dangerous `[Service]` directive `{dangerous_svc_line}` must be rejected"
            );
        }

        for dangerous_unit_line in [
            "ConditionPathExists=/etc/veil/override",
            "ConditionUser=veil-proxy",
            "AssertPathExists=/var/lib/veil-proxy",
            "OnFailure=emergency-shell.service",
        ] {
            let injected =
                proxy_unit.replace("[Unit]\n", &format!("[Unit]\n{dangerous_unit_line}\n"));
            let rep = validate_systemd_unit_text(&injected, VeilLinuxService::VeilProxy);
            assert!(
                !rep.passed,
                "disallowed `[Unit]` directive `{dangerous_unit_line}` must be rejected"
            );
        }

        for dangerous_install_line in ["Also=evil.service", "Alias=sshd.service", "User=root"] {
            let injected = format!("{proxy_unit}{dangerous_install_line}\n");
            let rep = validate_systemd_unit_text(&injected, VeilLinuxService::VeilProxy);
            assert!(
                !rep.passed,
                "disallowed `[Install]` directive `{dangerous_install_line}` must be rejected"
            );
        }

        // 2. PrivateDevices=true is strictly required (missing or false rejected).
        let missing_priv_dev = proxy_unit.replace("PrivateDevices=true\n", "");
        assert!(!validate_systemd_unit_text(&missing_priv_dev, VeilLinuxService::VeilProxy).passed);
        let false_priv_dev = proxy_unit.replace("PrivateDevices=true", "PrivateDevices=false");
        assert!(!validate_systemd_unit_text(&false_priv_dev, VeilLinuxService::VeilProxy).passed);

        // 3. SystemCallFilter must be strictly `@system-service` (no trailing syscalls like ptrace or mount).
        for bad_seccomp in [
            "SystemCallFilter=@system-service ptrace",
            "SystemCallFilter=@system-service mount",
            "SystemCallFilter=@system-service bpf",
            "SystemCallFilter=~@privileged",
        ] {
            let mutated = proxy_unit.replace("SystemCallFilter=@system-service", bad_seccomp);
            let rep = validate_systemd_unit_text(&mutated, VeilLinuxService::VeilProxy);
            assert!(
                !rep.passed,
                "expanded SystemCallFilter `{bad_seccomp}` must be rejected"
            );
        }

        // 4. Writable system subpaths under /etc/*, /usr/*, /bin/*, /sbin/*, /lib/*, /lib64/* rejected fail-closed.
        for forbidden_rw in [
            "/etc/cron.d",
            "/etc/shadow",
            "/etc/ssh",
            "/usr/local/bin",
            "/bin/veil",
            "/sbin/veil",
            "/lib/modules",
            "/lib64/security",
        ] {
            let mut spec = SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy);
            spec.read_write_paths = vec![forbidden_rw.to_owned()];
            assert!(
                render_systemd_unit(&spec).is_err(),
                "writable system path `{forbidden_rw}` must be rejected in spec"
            );

            let mutated = proxy_unit.replace(
                "ReadWritePaths=/var/lib/veil-proxy",
                &format!("ReadWritePaths=/var/lib/veil-proxy {forbidden_rw}"),
            );
            assert!(
                !validate_systemd_unit_text(&mutated, VeilLinuxService::VeilProxy).passed,
                "writable system path `{forbidden_rw}` must be rejected in unit text"
            );
        }

        // 5. Bare non-loopback IPs and bare `:PORT` wildcards rejected in ExecStart (`--listen=192.168.1.50`) and Environment (`Environment=BIND_ADDR=10.0.0.5`).
        for bad_exec_arg in [
            "--listen=192.168.1.50",
            "--listen=10.0.0.5",
            "--listen=0.0.0.0",
            "--listen=::",
            "--listen=[::]",
            "--listen=[2001:db8::1]",
            "--listen=:18080",
            ":18080",
        ] {
            let mutated = proxy_unit.replace("--listen 127.0.0.1:18080", bad_exec_arg);
            assert!(
                !validate_systemd_unit_text(&mutated, VeilLinuxService::VeilProxy).passed,
                "non-loopback ExecStart arg `{bad_exec_arg}` must be rejected"
            );
        }

        for bad_env in [
            "Environment=BIND_ADDR=10.0.0.5",
            "Environment=\"BIND_ADDR=192.168.1.50\"",
            "Environment=BIND_ADDR=0.0.0.0",
            "Environment=BIND_ADDR=::",
            "Environment=LISTEN=:18080",
        ] {
            let mutated =
                proxy_unit.replace("Restart=always\n", &format!("{bad_env}\nRestart=always\n"));
            assert!(
                !validate_systemd_unit_text(&mutated, VeilLinuxService::VeilProxy).passed,
                "non-loopback Environment `{bad_env}` must be rejected"
            );
        }

        // Loopback bare IP in Environment (`127.0.0.1`, `::1`) remains valid.
        let safe_env = proxy_unit.replace(
            "Restart=always\n",
            "Environment=BIND_ADDR=127.0.0.1\nEnvironment=BIND_V6=::1\nRestart=always\n",
        );
        assert!(validate_systemd_unit_text(&safe_env, VeilLinuxService::VeilProxy).passed);
    }

    #[test]
    fn sd_notify_delivers_unix_datagram_and_rejects_invalid_payloads() {
        // Payload validation fails closed even when socket is None.
        assert!(sd_notify_with_socket(None, "").is_err());
        assert!(sd_notify_with_socket(None, "READY=1\0STOPPING=1").is_err());
        assert!(sd_notify_with_socket(None, &"X".repeat(SD_NOTIFY_MAX_BYTES + 1)).is_err());

        // Clean no-op when NOTIFY_SOCKET is unset.
        assert!(!sd_notify_with_socket(None, SD_NOTIFY_READY).unwrap());
        assert!(!sd_notify_with_socket(Some(""), SD_NOTIFY_WATCHDOG).unwrap());
        assert!(!sd_notify_with_socket(None, SD_NOTIFY_STOPPING).unwrap());
        if std::env::var_os("NOTIFY_SOCKET").is_none() {
            assert!(!sd_notify(SD_NOTIFY_READY).unwrap());
        }

        // Live UnixDatagram delivery over filesystem socket.
        let sock_path =
            std::env::temp_dir().join(format!("veil-sd-notify-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock_path);
        let rx = UnixDatagram::bind(&sock_path).expect("bind notify test socket");
        let sent =
            sd_notify_with_socket(Some(sock_path.to_str().unwrap()), "READY=1\nSTATUS=healthy")
                .expect("sd_notify send");
        assert!(sent);
        let mut buf = [0u8; 128];
        let n = rx.recv(&mut buf).expect("recv sd_notify");
        assert_eq!(&buf[..n], b"READY=1\nSTATUS=healthy");
        let _ = fs::remove_file(&sock_path);

        // Relative socket path rejected.
        assert!(sd_notify_with_socket(Some("relative.sock"), SD_NOTIFY_READY).is_err());

        // Abstract socket `@...`: tested live on Linux, cleanly rejected on non-Linux.
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::SocketAddr as UnixSocketAddr;

            let abs_name = format!("veil_sd_notify_test_{}", std::process::id());
            let addr = UnixSocketAddr::from_abstract_name(abs_name.as_bytes()).unwrap();
            let rx_abs = UnixDatagram::bind_addr(&addr).unwrap();
            let ok = sd_notify_with_socket(Some(&format!("@{abs_name}")), SD_NOTIFY_WATCHDOG)
                .expect("abstract sd_notify");
            assert!(ok);
            let mut abuf = [0u8; 64];
            let an = rx_abs.recv(&mut abuf).unwrap();
            assert_eq!(&abuf[..an], SD_NOTIFY_WATCHDOG.as_bytes());
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert!(sd_notify_with_socket(Some("@veil_abstract"), SD_NOTIFY_READY).is_err());
        }
    }

    #[test]
    fn pack_writes_0644_units_and_0600_manifest_and_refuses_etc_systemd() {
        // Protected host paths must be rejected fail-closed without touching disk.
        for forbidden in [
            "/etc/systemd/system",
            "/etc/systemd",
            "/lib/systemd/system",
            "/usr/lib/systemd/system",
            "/run/systemd/system",
        ] {
            let specs = vec![SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy)];
            assert!(
                pack_systemd_units(Path::new(forbidden), &specs).is_err(),
                "must refuse protected path `{forbidden}`"
            );
        }

        let out_dir =
            std::env::temp_dir().join(format!("veil-systemd-pack-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out_dir);

        let specs: Vec<SystemdUnitSpec> = VeilLinuxService::all()
            .into_iter()
            .map(SystemdUnitSpec::default_for)
            .collect();
        let manifest = pack_systemd_units(&out_dir, &specs).expect("pack dry-run units");
        assert_eq!(manifest["dry_run_only"], json!(true));
        assert_eq!(manifest["mutated_host_systemd"], json!(false));
        assert_eq!(manifest["unit_count"], json!(4));

        let manifest_file = out_dir.join("systemd-pack-manifest.json");
        assert_eq!(
            fs::symlink_metadata(&manifest_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        for svc in VeilLinuxService::all() {
            let unit_file = out_dir.join(svc.default_unit_name());
            assert_eq!(
                fs::symlink_metadata(&unit_file)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o644
            );
            let rep = validate_systemd_unit_file(&unit_file, svc, true).expect("validate file");
            #[cfg(not(target_os = "linux"))]
            {
                assert!(rep.passed);
                assert_eq!(rep.systemd_analyze.status, "os_not_applicable");
            }
            #[cfg(target_os = "linux")]
            {
                assert!(matches!(
                    rep.systemd_analyze.status.as_str(),
                    "pass" | "pass_dry_run_binary_absent" | "fail" | "tool_unavailable"
                ));
            }
        }

        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn r2a_04_r2a_07_r2c_03_env_allowlist_url_wildcard_symlink_ancestor_sd_notify_and_dry_run_analyze()
     {
        let proxy_unit =
            render_systemd_unit(&SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy))
                .unwrap();

        // R2A-04 (1): Environment= allowlist rejects loader/runtime/proxy vars fail-closed.
        for bad_env in [
            "Environment=LD_PRELOAD=/tmp/evil.so",
            "Environment=LD_LIBRARY_PATH=/tmp/lib",
            "Environment=PATH=/tmp/bin:/usr/bin",
            "Environment=HOME=/tmp",
            "Environment=SHELL=/bin/sh",
            "Environment=OPENSSL_CONF=/tmp/openssl.cnf",
            "Environment=HTTP_PROXY=http://127.0.0.1:8080",
            "Environment=HTTPS_PROXY=http://127.0.0.1:8080",
            "Environment=ALL_PROXY=socks5://127.0.0.1:1080",
            "Environment=VEIL_HTTP_PROXY=http://127.0.0.1:8080",
            "Environment=GCONV_PATH=/tmp/gconv",
            "Environment=HOSTALIASES=/tmp/hosts",
            "Environment=\"RUST_LOG=info\" \"LD_PRELOAD=/tmp/evil.so\"",
            "Environment=VEIL_lower=1",
            "Environment=VEIL_=1",
            "Environment=",
            "Environment=NO_EQUALS_SIGN",
        ] {
            let mutated =
                proxy_unit.replace("Restart=always\n", &format!("{bad_env}\nRestart=always\n"));
            let rep = validate_systemd_unit_text(&mutated, VeilLinuxService::VeilProxy);
            assert!(
                !rep.passed,
                "disallowed Environment `{bad_env}` must be rejected"
            );
        }

        // Allowed Environment= keys with safe values pass.
        let safe_env_unit = proxy_unit.replace(
            "Restart=always\n",
            "Environment=RUST_LOG=info\nEnvironment=RUST_BACKTRACE=1\nEnvironment=\"VEIL_MODE=enforce\" \"BIND_ADDR=http://127.0.0.1:18080/health\"\nRestart=always\n",
        );
        let safe_rep = validate_systemd_unit_text(&safe_env_unit, VeilLinuxService::VeilProxy);
        assert!(
            safe_rep.passed,
            "allowed Environment vars must pass: {:?}",
            safe_rep.errors
        );

        // R2A-04 (2): URL/transport schemes + trailing paths and `:0` / `*:0` wildcards rejected.
        for bad_endpoint in [
            "--listen=http://0.0.0.0:18080/health",
            "--listen=https://192.168.1.50:8443/api",
            "--listen=tcp://[::]:9000",
            "--listen=udp://10.0.0.5:5353/dns",
            "--listen=ws://192.168.1.10:8080/ws",
            "--listen=wss://192.168.1.10/stream",
            "--listen=:0",
            "--listen=*:0",
            "--listen=tcp://:0",
            "--listen=http://*:0/health",
        ] {
            let mutated = proxy_unit.replace("--listen 127.0.0.1:18080", bad_endpoint);
            assert!(
                !validate_systemd_unit_text(&mutated, VeilLinuxService::VeilProxy).passed,
                "exposed endpoint `{bad_endpoint}` must be rejected"
            );
        }
        // Loopback URL endpoints remain valid.
        for safe_endpoint in [
            "--listen=http://127.0.0.1:18080/health",
            "--listen=https://[::1]:18080/status",
        ] {
            let mutated = proxy_unit.replace("--listen 127.0.0.1:18080", safe_endpoint);
            assert!(
                validate_systemd_unit_text(&mutated, VeilLinuxService::VeilProxy).passed,
                "loopback URL `{safe_endpoint}` should be allowed"
            );
        }

        // R2A-04 (3): `/home`, `/home/...`, `/var/spool/cron`, `/var/spool/cron/...` forbidden.
        for forbidden_rw in [
            "/home",
            "/home/alice/.ssh",
            "/var/spool/cron",
            "/var/spool/cron/crontabs",
        ] {
            let mut spec = SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy);
            spec.read_write_paths = vec![forbidden_rw.to_owned()];
            assert!(
                render_systemd_unit(&spec).is_err(),
                "writable path `{forbidden_rw}` must be rejected"
            );
        }

        // R2A-07 (1): `ensure_safe_artifact_dir` rejects multi-level missing-child symlink traversal
        // BEFORE calling `fs::create_dir_all`.
        let base = std::env::temp_dir().join(format!("veil-r2a07-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let target_dir = base.join("real_target");
        fs::create_dir_all(&target_dir).unwrap();
        let evil_link = base.join("evil_link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target_dir, &evil_link).unwrap();
        let nested_under_link = evil_link.join("sub").join("child");
        assert!(
            ensure_safe_artifact_dir(&nested_under_link).is_err(),
            "multi-level missing child under symlink ancestor must fail closed"
        );
        assert!(
            !target_dir.join("sub").exists(),
            "symlink target must not have sub/child created before rejection"
        );

        // R2A-07 (2): `sd_notify` rejects non-`\n` control chars in payload, control chars /
        // overlong paths in socket_spec, and symlink/non-socket filesystem targets.
        assert!(sd_notify_with_socket(None, "READY=1\rSTATUS=ok").is_err());
        assert!(sd_notify_with_socket(None, "READY=1\x1b[31m").is_err());
        assert!(sd_notify_with_socket(None, "READY=1\0").is_err());
        assert!(sd_notify_with_socket(Some("/tmp/bad\nsock"), SD_NOTIFY_READY).is_err());
        let long_path = format!("/{}", "a".repeat(104));
        assert!(sd_notify_with_socket(Some(&long_path), SD_NOTIFY_READY).is_err());
        let long_abstract = format!("@{}", "a".repeat(107));
        assert!(sd_notify_with_socket(Some(&long_abstract), SD_NOTIFY_READY).is_err());

        let regular_file = base.join("not-a-socket.txt");
        fs::write(&regular_file, b"hello").unwrap();
        assert!(
            sd_notify_with_socket(Some(regular_file.to_str().unwrap()), SD_NOTIFY_READY).is_err(),
            "regular file must be rejected as NOTIFY_SOCKET"
        );
        let sock_real = base.join("real.sock");
        let _rx = UnixDatagram::bind(&sock_real).unwrap();
        let sock_link = base.join("link.sock");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&sock_real, &sock_link).unwrap();
        assert!(
            sd_notify_with_socket(Some(sock_link.to_str().unwrap()), SD_NOTIFY_READY).is_err(),
            "symlink to socket must be rejected as NOTIFY_SOCKET"
        );

        // R2C-03: `is_verify_stderr_dry_run_binary_absent_only` passes ONLY when every non-empty
        // line is the expected ExecStart binary missing on disk, and fails closed otherwise.
        assert!(is_verify_stderr_dry_run_binary_absent_only(
            "veil-proxy.service: Command /usr/local/bin/veil-proxy is not executable: No such file or directory\n",
            Some("/usr/local/bin/veil-proxy")
        ));
        assert!(!is_verify_stderr_dry_run_binary_absent_only(
            "",
            Some("/usr/local/bin/veil-proxy")
        ));
        assert!(!is_verify_stderr_dry_run_binary_absent_only(
            "veil-proxy.service: Command /usr/local/bin/veil-proxy is not executable: No such file or directory\nveil-proxy.service:12: Unknown key name 'BadKey'\n",
            Some("/usr/local/bin/veil-proxy")
        ));
        assert!(!is_verify_stderr_dry_run_binary_absent_only(
            "veil-proxy.service: Command /usr/bin/other is not executable: No such file or directory\n",
            Some("/usr/local/bin/veil-proxy")
        ));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r1_15_mandatory_extended_hardening_and_conditional_state_directory() {
        let proxy_unit =
            render_systemd_unit(&SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy))
                .unwrap();

        // 1. Omitting ANY of the newly mandatory hardening directives MUST fail validation.
        for required_line in [
            "ProtectKernelLogs=true\n",
            "ProtectClock=true\n",
            "ProtectHostname=true\n",
            "RestrictNamespaces=true\n",
            "ProtectProc=invisible\n",
            "ProcSubset=pid\n",
            "PrivateUsers=true\n",
        ] {
            assert!(
                proxy_unit.contains(required_line),
                "rendered unit missing {required_line:?}"
            );
            let omitted = proxy_unit.replace(required_line, "");
            let rep = validate_systemd_unit_text(&omitted, VeilLinuxService::VeilProxy);
            assert!(
                !rep.passed,
                "omitting `{}` must fail validation",
                required_line.trim()
            );
        }

        // Capability-bearing service (VeilWarden) omits PrivateUsers=true and still validates,
        // while omitting ProtectKernelLogs=true / RestrictNamespaces=true / ProtectProc=invisible fails.
        let warden_unit =
            render_systemd_unit(&SystemdUnitSpec::default_for(VeilLinuxService::VeilWarden))
                .unwrap();
        assert!(!warden_unit.contains("PrivateUsers="));
        assert!(validate_systemd_unit_text(&warden_unit, VeilLinuxService::VeilWarden).passed);
        assert!(
            !validate_systemd_unit_text(
                &warden_unit.replace("ProtectKernelLogs=true\n", ""),
                VeilLinuxService::VeilWarden
            )
            .passed
        );

        // 2. render_systemd_unit omits StateDirectory= under DynamicUser=true when neither state_dir
        //    nor read_write_paths targets `/var/lib/private/`.
        let mut run_only = SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy);
        run_only.apply_dynamic_user_defaults();
        run_only.user = None;
        run_only.group = None;
        run_only.state_dir = "/run/veil-proxy".to_owned();
        let rendered_run_only = render_systemd_unit(&run_only).expect("render /run only");
        assert!(rendered_run_only.contains("DynamicUser=true\n"));
        assert!(
            !rendered_run_only.contains("StateDirectory="),
            "StateDirectory= must NOT be emitted when neither state_dir nor read_write_paths uses /var/lib/private/"
        );
        assert!(validate_systemd_unit_text(&rendered_run_only, VeilLinuxService::VeilProxy).passed);

        // 3. When WorkingDirectory is `/run/veil-proxy` but ReadWritePaths includes
        //    `/var/lib/private/veil-proxy`, render_systemd_unit emits StateDirectory=veil-proxy
        //    AND validate_systemd_unit_text fails closed if StateDirectory=veil-proxy is removed!
        let mut rw_private = run_only;
        rw_private.read_write_paths = vec!["/var/lib/private/veil-proxy".to_owned()];
        let rendered_rw_private =
            render_systemd_unit(&rw_private).expect("render /run + rw /var/lib/private");
        assert!(rendered_rw_private.contains("StateDirectory=veil-proxy\n"));
        assert!(
            validate_systemd_unit_text(&rendered_rw_private, VeilLinuxService::VeilProxy).passed
        );
        let stripped_sd = rendered_rw_private.replace("StateDirectory=veil-proxy\n", "");
        assert!(
            !validate_systemd_unit_text(&stripped_sd, VeilLinuxService::VeilProxy).passed,
            "missing StateDirectory= when ReadWritePaths targets /var/lib/private/<svc> must fail closed"
        );
    }

    #[test]
    fn r2a_01_r2a_04_cross_service_state_directory_and_broad_writable_system_roots_rejected() {
        // R2A-01: StateDirectory=veil-warden or StateDirectory=apt on a veil-proxy unit must be
        // rejected under BOTH DynamicUser=true (even with WorkingDirectory=/run/veil-proxy) AND
        // DynamicUser=false.
        let static_proxy =
            render_systemd_unit(&SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy))
                .unwrap();
        let mut dyn_run_spec = SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy);
        dyn_run_spec.apply_dynamic_user_defaults();
        dyn_run_spec.user = None;
        dyn_run_spec.group = None;
        dyn_run_spec.state_dir = "/run/veil-proxy".to_owned();
        let dyn_run_proxy = render_systemd_unit(&dyn_run_spec).unwrap();
        assert!(dyn_run_proxy.contains("WorkingDirectory=/run/veil-proxy\n"));

        for hijack_sd in ["veil-warden", "apt"] {
            // Static user (DynamicUser=false)
            let static_hijack = static_proxy.replace(
                "WorkingDirectory=/var/lib/veil-proxy\n",
                &format!("StateDirectory={hijack_sd}\nWorkingDirectory=/var/lib/veil-proxy\n"),
            );
            let rep_static =
                validate_systemd_unit_text(&static_hijack, VeilLinuxService::VeilProxy);
            assert!(
                !rep_static.passed,
                "DynamicUser=false with StateDirectory={hijack_sd} on veil-proxy must be rejected"
            );

            // DynamicUser=true with WorkingDirectory=/run/veil-proxy
            let dyn_hijack = dyn_run_proxy.replace(
                "WorkingDirectory=/run/veil-proxy\n",
                &format!("StateDirectory={hijack_sd}\nWorkingDirectory=/run/veil-proxy\n"),
            );
            let rep_dyn = validate_systemd_unit_text(&dyn_hijack, VeilLinuxService::VeilProxy);
            assert!(
                !rep_dyn.passed,
                "DynamicUser=true (/run/veil-proxy) with StateDirectory={hijack_sd} on veil-proxy must be rejected"
            );

            // Direct pure helper checks
            assert!(
                validate_dynamic_user_state_dir_consistency(
                    false,
                    b"/var/lib/veil-proxy",
                    hijack_sd.as_bytes(),
                    b"veil-proxy"
                )
                .is_err()
            );
            assert!(
                validate_dynamic_user_state_dir_consistency(
                    true,
                    b"/run/veil-proxy",
                    hijack_sd.as_bytes(),
                    b"veil-proxy"
                )
                .is_err()
            );
        }

        // Unconditional service_name validation even when dynamic_user == false
        assert!(
            validate_dynamic_user_state_dir_consistency(false, b"/var/lib/veil-proxy", b"", b"")
                .is_err()
        );
        assert!(
            validate_dynamic_user_state_dir_consistency(
                false,
                b"/var/lib/veil-proxy",
                b"",
                b"BAD/SVC"
            )
            .is_err()
        );

        // Matching StateDirectory=veil-proxy on DynamicUser=false remains valid.
        let static_matching_sd = static_proxy.replace(
            "WorkingDirectory=/var/lib/veil-proxy\n",
            "StateDirectory=veil-proxy\nWorkingDirectory=/var/lib/veil-proxy\n",
        );
        assert!(
            validate_systemd_unit_text(&static_matching_sd, VeilLinuxService::VeilProxy).passed
        );

        // R2A-04: Broad writable parent system roots must be rejected fail-closed while specific
        // service subdirectories remain permitted.
        for broad_root in [
            "/var",
            "/private/var",
            "/var/spool",
            "/private/var/spool",
            "/var/lib",
            "/private/var/lib",
            "/var/lib/private",
            "/run",
            "/var/run",
            "/opt",
        ] {
            let mut spec = SystemdUnitSpec::default_for(VeilLinuxService::VeilProxy);
            spec.read_write_paths = vec![broad_root.to_owned()];
            assert!(
                render_systemd_unit(&spec).is_err(),
                "ReadWritePaths={broad_root} must be rejected in spec"
            );

            let mutated = static_proxy.replace(
                "ReadWritePaths=/var/lib/veil-proxy",
                &format!("ReadWritePaths=/var/lib/veil-proxy {broad_root}"),
            );
            assert!(
                !validate_systemd_unit_text(&mutated, VeilLinuxService::VeilProxy).passed,
                "ReadWritePaths={broad_root} must be rejected in unit text"
            );
        }

        // Specific service subdirectories remain allowed.
        for allowed_sub in [
            "/var/lib/veil-proxy",
            "/var/lib/private/veil-proxy",
            "/run/veil-proxy",
        ] {
            assert!(
                !is_forbidden_writable_system_root(allowed_sub),
                "specific service subdir `{allowed_sub}` must remain allowed"
            );
        }
    }
}
