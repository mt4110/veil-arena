//! Pure-Rust operational harnesses, offline evidence verifiers, bundle
//! validators, and K3s/Warden VM workflow runners (replaces legacy Python scripts).

pub mod diagnose_netns;
pub mod k3s;
pub mod vm_result;
pub mod warden;

#[cfg(test)]
mod tests;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const MAX_REPORT_BYTES: u64 = 1024 * 1024;
pub const MAX_IMAGE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_encode(&h.finalize())
}

pub fn sha256_file_bounded(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("regular file required: {}", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "file {} exceeds limit {} bytes",
            path.display(),
            max_bytes
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(format!(
                "file {} grew past limit {} bytes",
                path.display(),
                max_bytes
            ));
        }
        h.update(&buf[..n]);
    }
    Ok(hex_encode(&h.finalize()))
}

pub fn read_bounded_regular(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("regular file required: {}", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "file {} exceeds {} bytes",
            path.display(),
            max_bytes
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut out = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if out.len() as u64 > max_bytes {
        return Err(format!("file {} grew past limit", path.display()));
    }
    Ok(out)
}

pub fn read_bounded_json(path: &Path) -> Result<Value, String> {
    let bytes = read_bounded_regular(path, MAX_REPORT_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))
}

pub fn write_new_json(path: &Path, value: &Value) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    serde_json::to_writer_pretty(&mut file, value)
        .map_err(|e| format!("serialize {}: {e}", path.display()))?;
    file.write_all(b"\n")
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

pub fn ensure_no_traversal_or_symlink(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err(format!("absolute path rejected: {rel}"));
    }
    let mut cur = root.to_path_buf();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(part) => {
                cur.push(part);
                let meta = fs::symlink_metadata(&cur)
                    .map_err(|e| format!("missing {}: {e}", cur.display()))?;
                if meta.file_type().is_symlink() {
                    return Err(format!("symlink rejected: {}", cur.display()));
                }
            }
            Component::CurDir => {}
            _ => return Err(format!("path traversal rejected: {rel}")),
        }
    }
    Ok(cur)
}

pub fn sanitize_console(text: &str) -> String {
    text.chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c as u32,
                    0x200B..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069 | 0xFEFF
                )
        })
        .collect()
}

pub fn is_valid_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_valid_boot_id(s: &str) -> bool {
    let t = s.trim();
    t.len() == 36 && t.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

pub fn publish_atomic_marker(path: &Path, content: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("marker path requires parent dir")?;
    let pending = parent.join(format!(
        ".{}.pending.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("marker"),
        std::process::id()
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&pending)
        .map_err(|e| format!("create pending {}: {e}", pending.display()))?;
    f.write_all(content)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write pending {}: {e}", pending.display()))?;
    drop(f);
    let link_res = fs::hard_link(&pending, path);
    let _ = fs::remove_file(&pending);
    link_res.map_err(|e| format!("link {} -> {}: {e}", pending.display(), path.display()))?;
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub fn create_private_dir(path: &Path) -> Result<(), String> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(format!("output path already exists: {}", path.display()));
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("create dir {}: {e}", path.display()))
}

pub fn same_device(a: &Path, b: &Path) -> Result<bool, String> {
    let ma = fs::metadata(a).map_err(|e| format!("stat {}: {e}", a.display()))?;
    let mb = fs::metadata(b).map_err(|e| format!("stat {}: {e}", b.display()))?;
    Ok(ma.dev() == mb.dev())
}

pub fn is_mountpoint(path: &Path) -> Result<bool, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.is_dir() {
        return Ok(false);
    }
    let Some(parent) = path.parent() else {
        return Ok(true);
    };
    if parent == path {
        return Ok(true);
    }
    let pmeta = fs::metadata(parent).map_err(|e| format!("stat {}: {e}", parent.display()))?;
    Ok(meta.dev() != pmeta.dev() || meta.ino() == pmeta.ino())
}

pub fn available_memory_mib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(txt) = fs::read_to_string("/proc/meminfo") {
            for line in txt.lines() {
                if let Some(rest) = line.strip_prefix("MemAvailable:")
                    && let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                {
                    return kb / 1024;
                }
            }
        }
        0
    }
    #[cfg(target_os = "macos")]
    {
        let out = match Command::new("vm_stat").output() {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
            _ => return 0,
        };
        let mut page_size = 4096u64;
        let mut pages = 0u64;
        for line in out.lines() {
            if let Some(idx) = line.find("page size of ") {
                let tail = &line[idx + 13..];
                if let Some(n) = tail
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    page_size = n;
                }
            } else if (line.starts_with("Pages free:")
                || line.starts_with("Pages inactive:")
                || line.starts_with("Pages speculative:"))
                && let Some(val) = line.split(':').nth(1)
            {
                let clean = val.trim().trim_end_matches('.');
                if let Ok(n) = clean.parse::<u64>() {
                    pages = pages.saturating_add(n);
                }
            }
        }
        (pages.saturating_mul(page_size)) / (1024 * 1024)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRoute {
    pub os: &'static str,
    pub arch: &'static str,
    pub accelerator: &'static str,
    pub cpu: &'static str,
    pub guest_system: &'static str,
}

pub fn host_route() -> Result<HostRoute, String> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Ok(HostRoute {
            os: "Darwin",
            arch: "aarch64",
            accelerator: "tcg",
            cpu: "max",
            guest_system: "aarch64-linux",
        }),
        ("linux", "x86_64") => Ok(HostRoute {
            os: "Linux",
            arch: "x86_64",
            accelerator: "kvm",
            cpu: "host",
            guest_system: "x86_64-linux",
        }),
        ("linux", "aarch64") => Ok(HostRoute {
            os: "Linux",
            arch: "aarch64",
            accelerator: "kvm",
            cpu: "host",
            guest_system: "aarch64-linux",
        }),
        (os, arch) => Err(format!("unsupported host route: {os}/{arch}")),
    }
}

pub fn run_bounded_cmd(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<(i32, String, String), String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {program}: {e}"))?;
    let started = Instant::now();
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("wait {program}: {e}"))?
        {
            let mut stdout = String::new();
            let mut stderr = String::new();
            if let Some(mut s) = child.stdout.take() {
                let _ = s.read_to_string(&mut stdout);
            }
            if let Some(mut s) = child.stderr.take() {
                let _ = s.read_to_string(&mut stderr);
            }
            return Ok((status.code().unwrap_or(1), stdout, stderr));
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "command '{program}' timed out after {}s",
                timeout.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub fn random_hex_16() -> Result<String, String> {
    let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    let mut buf = [0u8; 16];
    f.read_exact(&mut buf)
        .map_err(|e| format!("read /dev/urandom: {e}"))?;
    Ok(hex_encode(&buf))
}

#[allow(dead_code)]
pub fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}
