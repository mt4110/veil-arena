//! Lv 19 M19-2 Offline Air-Gapped Signed Audit Pack (`pack` / `verify-pack`).
//!
//! Packages evidence files and proof directories into a deterministic `.tar.gz`
//! archive with a canonical Ed25519-signed manifest (`AUDIT-MANIFEST.v1.json` +
//! `AUDIT-MANIFEST.v1.sig.json`) and a pinned-keys trust file. Verification is
//! 100% offline and fail-closed against tar traversal, symlink/hardlink/device
//! injection, zip/tar bomb expansion, 1-byte member tampering, extra
//! unmanifested files, untrusted keys, and malformed/failing embedded reports.

use super::crypto::{canonical_json, generate_keypair, hex_decode, hex_encode, sha256_hex};
use super::provenance::probe_current_runner_provenance;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub const AUDIT_MANIFEST_FILENAME: &str = "AUDIT-MANIFEST.v1.json";
pub const AUDIT_SIG_FILENAME: &str = "AUDIT-MANIFEST.v1.sig.json";
pub const AUDIT_MANIFEST_SCHEMA: &str = "veil-audit-pack-manifest-v1";
pub const AUDIT_SIG_SCHEMA: &str = "veil-audit-pack-sig-v1";
pub const AUDIT_PINNED_KEYS_SCHEMA: &str = "veil-audit-pinned-keys-v1";
const AUDIT_SIGN_DOMAIN_PREFIX: &[u8] = b"VEIL_AUDIT_PACK_V1\n";

pub const MAX_PACK_MEMBER_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_PACK_TOTAL_UNPACKED_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_PACK_ENTRIES: usize = 4096;
const MAX_PACK_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PINNED_KEYS_BYTES: u64 = 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SIG_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackOptions {
    pub out_pack: PathBuf,
    pub pinned_keys_out: PathBuf,
    pub key_id: String,
    pub signing_key_file: Option<PathBuf>,
    pub includes: Vec<(String, PathBuf)>,
    pub proof_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyPackOptions {
    pub pack_path: PathBuf,
    pub pinned_keys_path: PathBuf,
    pub json_output: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyPackReport {
    pub verified: bool,
    pub manifest_sha256: String,
    pub verified_files: usize,
    pub key_id: String,
    pub offline_airgapped: bool,
    pub embedded_reports_checked: Vec<String>,
}

impl VerifyPackReport {
    pub fn to_json(&self) -> Value {
        json!({
            "verified": self.verified,
            "manifest_sha256": self.manifest_sha256,
            "verified_files": self.verified_files,
            "key_id": self.key_id,
            "offline_airgapped": self.offline_airgapped,
            "embedded_reports_checked": self.embedded_reports_checked,
        })
    }
}

struct ScratchGuard {
    path: PathBuf,
}

impl ScratchGuard {
    fn create(prefix: &str) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "veil-arena-{prefix}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
            .map_err(|e| format!("mkdir {}: {e}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {}: {e}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn validate_label(label: &str) -> Result<(), String> {
    if label.is_empty()
        || label == "."
        || label == ".."
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("invalid include label `{label}`"));
    }
    Ok(())
}

fn validate_key_id(key_id: &str) -> Result<(), String> {
    if key_id.is_empty()
        || key_id.len() > 128
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(format!("invalid key_id `{key_id}`"));
    }
    Ok(())
}

fn is_embedded_report_filename(fname: &str) -> bool {
    matches!(
        fname,
        "lv17-report.json"
            | "redteam-report.json"
            | "batch-summary.json"
            | "veil-proof.v1.json"
            | "lv20-capstone-cert.json"
    )
}

pub fn parse_pack_args(args: &[String]) -> Result<PackOptions, String> {
    let mut out_pack: Option<PathBuf> = None;
    let mut pinned_keys_out: Option<PathBuf> = None;
    let mut key_id = "veil-audit-pack-v1".to_string();
    let mut signing_key_file: Option<PathBuf> = None;
    let mut includes: Vec<(String, PathBuf)> = Vec::new();
    let mut proof_dirs: Vec<PathBuf> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let flag = args[i].as_str();
        let Some(val) = args.get(i + 1) else {
            return Err(format!("missing value for {flag}"));
        };
        match flag {
            "--out" => out_pack = Some(PathBuf::from(val)),
            "--pinned-keys-out" => pinned_keys_out = Some(PathBuf::from(val)),
            "--key-id" => key_id = val.clone(),
            "--signing-key" => signing_key_file = Some(PathBuf::from(val)),
            "--include" => {
                let Some((label, path)) = val.split_once('=') else {
                    return Err(format!("--include requires LABEL=PATH format, got `{val}`"));
                };
                validate_label(label)?;
                if path.is_empty() {
                    return Err("--include path must not be empty".into());
                }
                includes.push((label.to_string(), PathBuf::from(path)));
            }
            "--proof-dir" => proof_dirs.push(PathBuf::from(val)),
            other => return Err(format!("unknown pack option: {other}")),
        }
        i += 2;
    }

    let out_pack = out_pack.ok_or_else(|| "--out PACK.tar.gz is required for pack".to_string())?;
    let pinned_keys_out = pinned_keys_out
        .ok_or_else(|| "--pinned-keys-out PINNED_KEYS.json is required for pack".to_string())?;
    validate_key_id(&key_id)?;

    if includes.is_empty() && proof_dirs.is_empty() {
        return Err("pack requires at least one --include LABEL=PATH or --proof-dir DIR".into());
    }

    Ok(PackOptions {
        out_pack,
        pinned_keys_out,
        key_id,
        signing_key_file,
        includes,
        proof_dirs,
    })
}

pub fn parse_verify_pack_args(args: &[String]) -> Result<VerifyPackOptions, String> {
    let mut pack_path: Option<PathBuf> = None;
    let mut pinned_keys_path: Option<PathBuf> = None;
    let mut json_output = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                json_output = true;
                i += 1;
            }
            flag @ ("--pack" | "--pinned-keys") => {
                let Some(val) = args.get(i + 1) else {
                    return Err(format!("missing value for {flag}"));
                };
                if flag == "--pack" {
                    pack_path = Some(PathBuf::from(val));
                } else {
                    pinned_keys_path = Some(PathBuf::from(val));
                }
                i += 2;
            }
            other => return Err(format!("unknown verify-pack option: {other}")),
        }
    }

    let pack_path =
        pack_path.ok_or_else(|| "--pack PACK.tar.gz is required for verify-pack".to_string())?;
    let pinned_keys_path = pinned_keys_path
        .ok_or_else(|| "--pinned-keys PINNED_KEYS.json is required for verify-pack".to_string())?;

    Ok(VerifyPackOptions {
        pack_path,
        pinned_keys_path,
        json_output,
    })
}

fn read_bounded_regular(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink rejected: {}", path.display()));
    }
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
        return Err(format!(
            "file {} grew past limit {} bytes",
            path.display(),
            max_bytes
        ));
    }
    Ok(out)
}

fn validate_safe_rel_path(path: &str) -> Result<String, String> {
    if path.is_empty() {
        return Err("empty archive path".into());
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(format!("absolute path rejected: `{path}`"));
    }
    if path.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
        return Err(format!(
            "non-ASCII or control character in path rejected: `{path}`"
        ));
    }
    if path.contains('\\') {
        return Err(format!("backslash in path rejected: `{path}`"));
    }
    let mut normalized_parts = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(format!("path traversal component `..` rejected: `{path}`"));
        }
        normalized_parts.push(part);
    }
    if normalized_parts.is_empty() {
        return Err(format!("degenerate archive path rejected: `{path}`"));
    }
    Ok(normalized_parts.join("/"))
}

fn stage_input_path(
    src: &Path,
    label: &str,
    stage_root: &Path,
    entries: &mut BTreeMap<String, ManifestEntry>,
    total_bytes: &mut u64,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(src).map_err(|e| format!("stat {}: {e}", src.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink input rejected: {}", src.display()));
    }
    if meta.is_file() {
        let name = src
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid UTF-8 file name: {}", src.display()))?;
        let rel = validate_safe_rel_path(&format!("artifacts/{label}/{name}"))?;
        stage_single_file(src, &rel, stage_root, entries, total_bytes)?;
    } else if meta.is_dir() {
        stage_dir_recursive(src, src, label, stage_root, entries, total_bytes)?;
    } else {
        return Err(format!(
            "unsupported non-regular/non-dir input rejected: {}",
            src.display()
        ));
    }
    Ok(())
}

fn stage_dir_recursive(
    base_dir: &Path,
    cur_dir: &Path,
    label: &str,
    stage_root: &Path,
    entries: &mut BTreeMap<String, ManifestEntry>,
    total_bytes: &mut u64,
) -> Result<(), String> {
    let mut children: Vec<PathBuf> = fs::read_dir(cur_dir)
        .map_err(|e| format!("read_dir {}: {e}", cur_dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("read_dir entry {}: {e}", cur_dir.display()))?
        .into_iter()
        .map(|e| e.path())
        .collect();
    children.sort();

    for child in children {
        let meta =
            fs::symlink_metadata(&child).map_err(|e| format!("stat {}: {e}", child.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink inside directory rejected: {}",
                child.display()
            ));
        }
        if meta.is_dir() {
            stage_dir_recursive(base_dir, &child, label, stage_root, entries, total_bytes)?;
        } else if meta.is_file() {
            let rel_tail = child
                .strip_prefix(base_dir)
                .map_err(|e| format!("strip_prefix {}: {e}", child.display()))?
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 path: {}", child.display()))?;
            let rel = validate_safe_rel_path(&format!("artifacts/{label}/{rel_tail}"))?;
            stage_single_file(&child, &rel, stage_root, entries, total_bytes)?;
        } else {
            return Err(format!("special file rejected: {}", child.display()));
        }
    }
    Ok(())
}

fn stage_single_file(
    src: &Path,
    rel: &str,
    stage_root: &Path,
    entries: &mut BTreeMap<String, ManifestEntry>,
    total_bytes: &mut u64,
) -> Result<(), String> {
    if entries.contains_key(rel) {
        return Err(format!("duplicate staged artifact path: `{rel}`"));
    }
    if entries.len() + 2 >= MAX_PACK_ENTRIES {
        return Err(format!(
            "pack exceeds maximum entry count ({MAX_PACK_ENTRIES})"
        ));
    }
    let bytes = read_bounded_regular(src, MAX_PACK_MEMBER_BYTES)?;
    *total_bytes = total_bytes
        .checked_add(bytes.len() as u64)
        .ok_or_else(|| "total packed byte count overflow".to_string())?;
    if *total_bytes > MAX_PACK_TOTAL_UNPACKED_BYTES {
        return Err(format!(
            "total unpacked size exceeds limit {} bytes",
            MAX_PACK_TOTAL_UNPACKED_BYTES
        ));
    }

    let fname = Path::new(rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if is_embedded_report_filename(fname) {
        inspect_embedded_report(rel, &bytes)?;
    }

    let dst = stage_root.join(rel);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    fs::write(&dst, &bytes).map_err(|e| format!("write {}: {e}", dst.display()))?;
    entries.insert(
        rel.to_string(),
        ManifestEntry {
            path: rel.to_string(),
            sha256: sha256_hex(&bytes),
            bytes: bytes.len() as u64,
        },
    );
    Ok(())
}

fn load_or_generate_signing_key(path: Option<&Path>) -> Result<(SigningKey, VerifyingKey), String> {
    let Some(p) = path else {
        return generate_keypair();
    };
    let raw = read_bounded_regular(p, 4096)?;
    let hex_str = std::str::from_utf8(&raw)
        .map_err(|_| format!("signing key {} is not valid UTF-8", p.display()))?
        .trim();
    let seed: [u8; 32] = hex_decode(hex_str)?
        .try_into()
        .map_err(|_| "signing key seed must be 32 bytes (64 lowercase hex chars)".to_string())?;
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    Ok((sk, vk))
}

fn resolve_abs_path(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        let cwd = std::env::current_dir().map_err(|e| format!("current_dir: {e}"))?;
        Ok(cwd.join(path))
    }
}

pub fn execute_pack(opts: &PackOptions) -> Result<Value, String> {
    let (runner_ver, runner_sha) = probe_current_runner_provenance("veil-arena-resilience", None)?;
    let (sk, vk) = load_or_generate_signing_key(opts.signing_key_file.as_deref())?;
    let pub_hex = hex_encode(vk.as_bytes());

    let stage = ScratchGuard::create("pack-stage")?;
    let mut entries: BTreeMap<String, ManifestEntry> = BTreeMap::new();
    let mut total_bytes = 0u64;

    for (label, path) in &opts.includes {
        stage_input_path(path, label, stage.path(), &mut entries, &mut total_bytes)?;
    }
    for (idx, dir) in opts.proof_dirs.iter().enumerate() {
        let label = if opts.proof_dirs.len() == 1 {
            "proof".to_string()
        } else {
            format!("proof-{}", idx + 1)
        };
        stage_input_path(dir, &label, stage.path(), &mut entries, &mut total_bytes)?;
    }

    if entries.is_empty() {
        return Err("pack produced zero artifact files".into());
    }

    let manifest_entries: Vec<Value> = entries
        .values()
        .map(|e| {
            json!({
                "path": e.path,
                "sha256": e.sha256,
                "bytes": e.bytes,
            })
        })
        .collect();

    let manifest_val = json!({
        "schema": AUDIT_MANIFEST_SCHEMA,
        "schema_version": 1,
        "created_at_unix": now_unix_secs(),
        "runner_version": runner_ver,
        "runner_binary_sha256": runner_sha,
        "key_id": opts.key_id,
        "entries": manifest_entries,
    });
    let canonical_manifest = canonical_json(&manifest_val);
    let manifest_bytes = canonical_manifest.as_bytes();
    let manifest_sha256 = sha256_hex(manifest_bytes);

    let mut sign_msg = Vec::with_capacity(AUDIT_SIGN_DOMAIN_PREFIX.len() + manifest_bytes.len());
    sign_msg.extend_from_slice(AUDIT_SIGN_DOMAIN_PREFIX);
    sign_msg.extend_from_slice(manifest_bytes);
    let sig = sk.sign(&sign_msg);

    let sig_val = json!({
        "schema": AUDIT_SIG_SCHEMA,
        "key_id": opts.key_id,
        "algorithm": "ed25519",
        "public_key_hex": pub_hex,
        "manifest_sha256": manifest_sha256,
        "signature_hex": hex_encode(&sig.to_bytes()),
    });

    let sig_json = format!("{}\n", serde_json::to_string_pretty(&sig_val).unwrap());
    let total_with_meta = total_bytes
        .saturating_add(manifest_bytes.len() as u64)
        .saturating_add(sig_json.len() as u64);
    if total_with_meta > MAX_PACK_TOTAL_UNPACKED_BYTES {
        return Err(format!(
            "total unpacked pack size ({total_with_meta} bytes including manifest/sig) exceeds limit {MAX_PACK_TOTAL_UNPACKED_BYTES}"
        ));
    }
    if entries.len() + 2 > MAX_PACK_ENTRIES {
        return Err(format!(
            "total pack entry count ({}) exceeds limit {MAX_PACK_ENTRIES}",
            entries.len() + 2
        ));
    }

    fs::write(stage.path().join(AUDIT_MANIFEST_FILENAME), manifest_bytes)
        .map_err(|e| format!("write {AUDIT_MANIFEST_FILENAME}: {e}"))?;
    fs::write(stage.path().join(AUDIT_SIG_FILENAME), &sig_json)
        .map_err(|e| format!("write {AUDIT_SIG_FILENAME}: {e}"))?;

    let out_pack_abs = resolve_abs_path(&opts.out_pack)?;
    if let Some(parent) = out_pack_abs.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let pinned_abs = resolve_abs_path(&opts.pinned_keys_out)?;
    if let Some(parent) = pinned_abs.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }

    let pinned_val = json!({
        "schema": AUDIT_PINNED_KEYS_SCHEMA,
        "keys": [
            {
                "key_id": opts.key_id,
                "public_key_hex": pub_hex,
            }
        ]
    });
    fs::write(
        &pinned_abs,
        format!("{}\n", serde_json::to_string_pretty(&pinned_val).unwrap()),
    )
    .map_err(|e| format!("write {}: {e}", pinned_abs.display()))?;

    let mut tar_members: Vec<String> = Vec::with_capacity(entries.len() + 2);
    tar_members.push(AUDIT_MANIFEST_FILENAME.to_string());
    tar_members.push(AUDIT_SIG_FILENAME.to_string());
    tar_members.extend(entries.keys().cloned());

    let tar_out = Command::new("tar")
        .env("COPYFILE_DISABLE", "1")
        .arg("-czf")
        .arg(&out_pack_abs)
        .arg("-C")
        .arg(stage.path())
        .args(&tar_members)
        .output()
        .map_err(|e| format!("spawn tar -czf: {e}"))?;
    if !tar_out.status.success() {
        return Err(format!(
            "tar -czf failed: {}",
            String::from_utf8_lossy(&tar_out.stderr).trim()
        ));
    }

    Ok(json!({
        "packed": true,
        "pack_path": opts.out_pack.display().to_string(),
        "pinned_keys_path": opts.pinned_keys_out.display().to_string(),
        "key_id": opts.key_id,
        "public_key_hex": pub_hex,
        "manifest_sha256": manifest_sha256,
        "files_packed": entries.len(),
    }))
}

/// Parses and validates `tar -tvzf` listing output BEFORE any extraction.
/// Rejects symlinks, hardlinks, devices, FIFOs, absolute paths, `..` traversal,
/// control characters, backslashes, duplicate file entries, oversized individual
/// members (> 32 MiB), oversized aggregate unpacked bytes (> 256 MiB), and
/// excessive entry counts (> 4096).
///
/// Returns `BTreeMap<normalized_rel_path, (raw_tar_member_name, listed_size)>`.
pub fn validate_tar_listing(listing: &str) -> Result<BTreeMap<String, (String, u64)>, String> {
    let mut files: BTreeMap<String, (String, u64)> = BTreeMap::new();
    let mut total_unpacked: u64 = 0;

    for raw_line in listing.lines() {
        if raw_line.trim().is_empty() {
            continue;
        }
        if raw_line
            .bytes()
            .any(|b| b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err("control character in tar listing line rejected".into());
        }
        let Some(first_ch) = raw_line.chars().next() else {
            return Err("empty tar listing line".into());
        };
        match first_ch {
            '-' | 'd' => {}
            'l' => return Err(format!("symlink entry in archive rejected: `{raw_line}`")),
            'h' => return Err(format!("hardlink entry in archive rejected: `{raw_line}`")),
            'b' | 'c' => return Err(format!("device entry in archive rejected: `{raw_line}`")),
            'p' => return Err(format!("FIFO entry in archive rejected: `{raw_line}`")),
            other => {
                return Err(format!(
                    "unsupported tar entry type `{other}` rejected: `{raw_line}`"
                ));
            }
        }

        let (raw_path, listed_size) = extract_tar_verbose_entry(raw_line)?;
        if raw_path.contains(" -> ") || raw_path.contains(" link to ") {
            return Err(format!(
                "link indicator in tar entry rejected: `{raw_path}`"
            ));
        }

        let is_dir = first_ch == 'd' || raw_path.ends_with('/');
        let trimmed = raw_path.trim_end_matches('/');
        if trimmed == "." || trimmed == "./" {
            if is_dir {
                continue;
            }
            return Err("invalid `.` file entry in archive".into());
        }

        let normalized = validate_safe_rel_path(trimmed)?;
        if !is_dir {
            if listed_size > MAX_PACK_MEMBER_BYTES {
                return Err(format!(
                    "archive member `{normalized}` size {listed_size} exceeds limit {MAX_PACK_MEMBER_BYTES}"
                ));
            }
            total_unpacked = total_unpacked
                .checked_add(listed_size)
                .ok_or_else(|| "archive unpacked byte total overflow".to_string())?;
            if total_unpacked > MAX_PACK_TOTAL_UNPACKED_BYTES {
                return Err(format!(
                    "archive total unpacked size {total_unpacked} exceeds limit {MAX_PACK_TOTAL_UNPACKED_BYTES}"
                ));
            }
            if files.len() >= MAX_PACK_ENTRIES {
                return Err(format!(
                    "archive entry count exceeds limit {MAX_PACK_ENTRIES}"
                ));
            }
            if files
                .insert(normalized.clone(), (raw_path.to_string(), listed_size))
                .is_some()
            {
                return Err(format!("duplicate archive entry rejected: `{normalized}`"));
            }
        }
    }

    if files.is_empty() {
        return Err("archive contains no regular files".into());
    }
    Ok(files)
}

/// Extracts `(raw_path, listed_size)` from a GNU or BSD `tar -tvzf` line.
/// - GNU format: `-rw-r--r-- user/group   1234 2026-12-28 02:10 path/to/file`
///   (`tokens[2]` = size, `tokens[3]` = ISO date, `tokens[4]` = time, `tokens[5..]` = path)
/// - BSD format: `-rw-r--r--  0 user   group   1234 Dec 28 02:10 path/to/file`
///   (`tokens[1]` = links digits, `tokens[4]` = size, `tokens[8..]` = path)
fn extract_tar_verbose_entry(line: &str) -> Result<(&str, u64), String> {
    let bytes = line.as_bytes();
    let mut tokens: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && tokens.len() < 9 {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        tokens.push((start, i));
    }

    if tokens.len() < 6 {
        return Err(format!("malformed tar listing line: `{line}`"));
    }

    // GNU tar: tokens[2] size, tokens[3] YYYY-MM-DD, tokens[4] HH:MM[:SS], tokens[5..] path
    let t3 = &line[tokens[3].0..tokens[3].1];
    let t4 = &line[tokens[4].0..tokens[4].1];
    if looks_like_iso_date(t3) && t4.contains(':') {
        let size_str = &line[tokens[2].0..tokens[2].1];
        let size = size_str
            .parse::<u64>()
            .map_err(|_| format!("invalid GNU tar member size `{size_str}`"))?;
        return Ok((&line[tokens[5].0..], size));
    }

    // BSD tar: tokens[1] links digits, tokens[4] size, tokens[8..] path
    if tokens.len() >= 9 {
        let t1 = &line[tokens[1].0..tokens[1].1];
        if t1.bytes().all(|b| b.is_ascii_digit()) {
            let size_str = &line[tokens[4].0..tokens[4].1];
            let size = size_str
                .parse::<u64>()
                .map_err(|_| format!("invalid BSD tar member size `{size_str}`"))?;
            return Ok((&line[tokens[8].0..], size));
        }
    }

    Err(format!("unrecognized tar verbose format: `{line}`"))
}

fn looks_like_iso_date(token: &str) -> bool {
    let b = token.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

/// Extracts a single archive member to memory with a strict upper bound on bytes read.
/// If the member exceeds `max_bytes`, kills and reaps the `tar` child immediately.
fn extract_tar_member_bounded(
    pack_path: &Path,
    raw_member: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let mut child = Command::new("tar")
        .arg("-xOzf")
        .arg(pack_path)
        .arg("--")
        .arg(raw_member)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn tar -xOzf for `{raw_member}`: {e}"))?;

    let mut out = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let read_res = stdout.take(max_bytes + 1).read_to_end(&mut out);
        if let Err(e) = read_res {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("read tar member `{raw_member}`: {e}"));
        }
    }

    if out.len() as u64 > max_bytes {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "tar member `{raw_member}` exceeded bounded limit {max_bytes} bytes"
        ));
    }

    let status = child
        .wait()
        .map_err(|e| format!("wait tar -xOzf for `{raw_member}`: {e}"))?;
    if !status.success() {
        return Err(format!(
            "tar -xOzf failed for `{raw_member}` (exit={:?})",
            status.code()
        ));
    }
    Ok(out)
}

fn load_pinned_keys(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let bytes = read_bounded_regular(path, MAX_PINNED_KEYS_BYTES)?;
    let val: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse pinned keys: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "pinned keys file must be a JSON object".to_string())?;
    if obj.get("schema").and_then(Value::as_str) != Some(AUDIT_PINNED_KEYS_SCHEMA) {
        return Err(format!(
            "pinned keys schema must be `{AUDIT_PINNED_KEYS_SCHEMA}`"
        ));
    }
    let arr = obj
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| "pinned keys missing `keys` array".to_string())?;
    if arr.is_empty() {
        return Err("pinned keys `keys` array must not be empty".into());
    }
    let mut map = BTreeMap::new();
    for item in arr {
        let kobj = item
            .as_object()
            .ok_or_else(|| "pinned key entry must be an object".to_string())?;
        let key_id = kobj
            .get("key_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "pinned key missing `key_id`".to_string())?;
        validate_key_id(key_id)?;
        let pk_hex = kobj
            .get("public_key_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| "pinned key missing `public_key_hex`".to_string())?;
        let pk_bytes = hex_decode(pk_hex)?;
        if pk_bytes.len() != 32 {
            return Err(format!(
                "pinned key `{key_id}` public_key_hex must be 32 bytes"
            ));
        }
        if map.insert(key_id.to_string(), pk_hex.to_string()).is_some() {
            return Err(format!("duplicate pinned key_id `{key_id}`"));
        }
    }
    Ok(map)
}

/// Strictly validates embedded reports using exact schema-specific verdict fields.
/// Fails closed if required fields are missing, have wrong types, or indicate failure.
pub fn inspect_embedded_report(rel_path: &str, bytes: &[u8]) -> Result<(), String> {
    let fname = Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let val: Value = serde_json::from_slice(bytes)
        .map_err(|e| format!("embedded report `{rel_path}` is not valid JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| format!("embedded report `{rel_path}` must be a JSON object"))?;

    match fname {
        "lv17-report.json" => {
            if obj.get("all_passed").and_then(Value::as_bool) != Some(true) {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: missing or non-true `all_passed`"
                ));
            }
            let checks_total =
                obj.get("checks_total")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| {
                        format!(
                            "embedded report `{rel_path}` failed closed: missing `checks_total`"
                        )
                    })?;
            let checks_passed = obj
                .get("checks_passed")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    format!("embedded report `{rel_path}` failed closed: missing `checks_passed`")
                })?;
            if checks_total == 0 || checks_passed != checks_total {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: checks_passed={checks_passed}/{checks_total}"
                ));
            }
            if let Some(fps) = obj.get("false_positives")
                && fps.as_u64() != Some(0)
            {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: non-zero `false_positives`"
                ));
            }
        }
        "redteam-report.json" => {
            if obj.get("all_passed").and_then(Value::as_bool) != Some(true) {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: missing or non-true `all_passed`"
                ));
            }
            if obj.get("false_positives").and_then(Value::as_u64) != Some(0) {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: missing or non-zero `false_positives`"
                ));
            }
        }
        "batch-summary.json" => {
            if obj.get("all_passed").and_then(Value::as_bool) != Some(true) {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: missing or non-true `all_passed`"
                ));
            }
            if obj.get("total_false_positives").and_then(Value::as_u64) != Some(0) {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: missing or non-zero `total_false_positives`"
                ));
            }
        }
        "veil-proof.v1.json" => {
            let summary = obj
                .get("summary")
                .and_then(Value::as_object)
                .ok_or_else(|| {
                    format!("embedded report `{rel_path}` failed closed: missing `summary` object")
                })?;
            if summary.get("all_passed").and_then(Value::as_bool) != Some(true) {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: missing or non-true `summary.all_passed`"
                ));
            }
            if summary.get("total_false_positives").and_then(Value::as_u64) != Some(0) {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: missing or non-zero `summary.total_false_positives`"
                ));
            }
        }
        "lv20-capstone-cert.json" => {
            super::lv20_suite::verify_lv20_capstone_cert(&val).map_err(|e| {
                format!(
                    "embedded report `{rel_path}` failed closed: lv20 capstone signature/schema invalid: {e}"
                )
            })?;
            if obj.get("schema_version").and_then(Value::as_str)
                != Some(super::lv20_suite::LV20_SCHEMA_VERSION)
            {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: unexpected `schema_version`"
                ));
            }
            if obj.get("all_passed").and_then(Value::as_bool) != Some(true) {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: missing or non-true `all_passed`"
                ));
            }
            let pillars_total = obj
                .get("pillars_total")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    format!("embedded report `{rel_path}` failed closed: missing `pillars_total`")
                })?;
            let pillars_passed = obj
                .get("pillars_passed")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    format!("embedded report `{rel_path}` failed closed: missing `pillars_passed`")
                })?;
            if pillars_total < 5 || pillars_passed != pillars_total {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: pillars_passed={pillars_passed}/{pillars_total} (requires >= 5 and all passed)"
                ));
            }
            let pillars = obj
                .get("pillars")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    format!("embedded report `{rel_path}` failed closed: missing `pillars` array")
                })?;
            if pillars.len() as u64 != pillars_total
                || !pillars
                    .iter()
                    .all(|p| p.get("passed").and_then(Value::as_bool) == Some(true))
            {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: `pillars` array length mismatch or failed pillar"
                ));
            }
            let nc_total = obj
                .get("negative_controls_total")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    format!(
                        "embedded report `{rel_path}` failed closed: missing `negative_controls_total`"
                    )
                })?;
            let nc_passed = obj
                .get("negative_controls_passed")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    format!(
                        "embedded report `{rel_path}` failed closed: missing `negative_controls_passed`"
                    )
                })?;
            if nc_total < 4 || nc_passed != nc_total {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: negative_controls_passed={nc_passed}/{nc_total} (requires >= 4 and all passed)"
                ));
            }
            let ncs = obj
                .get("negative_controls")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    format!(
                        "embedded report `{rel_path}` failed closed: missing `negative_controls` array"
                    )
                })?;
            if ncs.len() as u64 != nc_total
                || !ncs
                    .iter()
                    .all(|n| n.get("passed").and_then(Value::as_bool) == Some(true))
            {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: `negative_controls` array length mismatch or failed control"
                ));
            }
            if obj.get("false_positives").and_then(Value::as_u64) != Some(0) {
                return Err(format!(
                    "embedded report `{rel_path}` failed closed: missing or non-zero `false_positives`"
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn execute_verify_pack(opts: &VerifyPackOptions) -> Result<VerifyPackReport, String> {
    // Step 1: Reject symlinked or oversized pack / pinned-keys
    let pack_meta = fs::symlink_metadata(&opts.pack_path)
        .map_err(|e| format!("stat {}: {e}", opts.pack_path.display()))?;
    if pack_meta.file_type().is_symlink() {
        return Err(format!(
            "symlinked pack rejected: {}",
            opts.pack_path.display()
        ));
    }
    if !pack_meta.is_file() {
        return Err(format!(
            "pack must be a regular file: {}",
            opts.pack_path.display()
        ));
    }
    if pack_meta.len() > MAX_PACK_ARCHIVE_BYTES {
        return Err(format!(
            "pack exceeds {} byte limit",
            MAX_PACK_ARCHIVE_BYTES
        ));
    }

    let pinned_keys = load_pinned_keys(&opts.pinned_keys_path)?;

    // Step 2: Inspect archive listing & unpacked size limits BEFORE any extraction (bounded stdout)
    const MAX_TAR_LISTING_BYTES: u64 = 4 * 1024 * 1024;
    let mut list_child = Command::new("tar")
        .arg("-tvzf")
        .arg(&opts.pack_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn tar -tvzf: {e}"))?;
    let mut list_bytes = Vec::new();
    if let Some(stdout) = list_child.stdout.take()
        && let Err(e) = stdout
            .take(MAX_TAR_LISTING_BYTES + 1)
            .read_to_end(&mut list_bytes)
    {
        let _ = list_child.kill();
        let _ = list_child.wait();
        return Err(format!("read tar -tvzf listing: {e}"));
    }
    if list_bytes.len() as u64 > MAX_TAR_LISTING_BYTES {
        let _ = list_child.kill();
        let _ = list_child.wait();
        return Err(format!(
            "tar listing exceeded bounded limit {MAX_TAR_LISTING_BYTES} bytes"
        ));
    }
    let list_status = list_child
        .wait()
        .map_err(|e| format!("wait tar -tvzf: {e}"))?;
    if !list_status.success() {
        return Err(format!("tar -tvzf failed (exit={:?})", list_status.code()));
    }
    let listing_str = std::str::from_utf8(&list_bytes)
        .map_err(|_| "tar listing contains non-UTF-8 bytes".to_string())?;
    let listed_files = validate_tar_listing(listing_str)?;

    // Step 3: Extract ONLY manifest & signature via bounded pipe and verify Ed25519 signature BEFORE any payload
    let (manifest_raw_name, manifest_listed_size) = listed_files
        .get(AUDIT_MANIFEST_FILENAME)
        .ok_or_else(|| format!("archive missing required `{AUDIT_MANIFEST_FILENAME}`"))?;
    if *manifest_listed_size > MAX_MANIFEST_BYTES {
        return Err(format!(
            "`{AUDIT_MANIFEST_FILENAME}` listed size exceeds limit {MAX_MANIFEST_BYTES}"
        ));
    }
    let (sig_raw_name, sig_listed_size) = listed_files
        .get(AUDIT_SIG_FILENAME)
        .ok_or_else(|| format!("archive missing required `{AUDIT_SIG_FILENAME}`"))?;
    if *sig_listed_size > MAX_SIG_BYTES {
        return Err(format!(
            "`{AUDIT_SIG_FILENAME}` listed size exceeds limit {MAX_SIG_BYTES}"
        ));
    }

    let manifest_bytes =
        extract_tar_member_bounded(&opts.pack_path, manifest_raw_name, MAX_MANIFEST_BYTES)?;
    let sig_bytes = extract_tar_member_bounded(&opts.pack_path, sig_raw_name, MAX_SIG_BYTES)?;

    let sig_val: Value = serde_json::from_slice(&sig_bytes)
        .map_err(|e| format!("parse {AUDIT_SIG_FILENAME}: {e}"))?;
    let sig_obj = sig_val
        .as_object()
        .ok_or_else(|| format!("{AUDIT_SIG_FILENAME} must be a JSON object"))?;
    if sig_obj.get("schema").and_then(Value::as_str) != Some(AUDIT_SIG_SCHEMA) {
        return Err(format!("invalid signature schema in {AUDIT_SIG_FILENAME}"));
    }
    if sig_obj.get("algorithm").and_then(Value::as_str) != Some("ed25519") {
        return Err("unsupported signature algorithm (expected ed25519)".into());
    }
    let key_id = sig_obj
        .get("key_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing key_id in signature".to_string())?;
    let sig_pub_hex = sig_obj
        .get("public_key_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing public_key_hex in signature".to_string())?;
    let sig_manifest_sha = sig_obj
        .get("manifest_sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing manifest_sha256 in signature".to_string())?;
    let sig_hex = sig_obj
        .get("signature_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing signature_hex in signature".to_string())?;

    let trusted_pub_hex = pinned_keys
        .get(key_id)
        .ok_or_else(|| format!("untrusted key_id `{key_id}` not found in pinned keys"))?;
    if trusted_pub_hex != sig_pub_hex {
        return Err(format!(
            "public_key_hex mismatch for pinned key_id `{key_id}`"
        ));
    }

    let computed_manifest_sha = sha256_hex(&manifest_bytes);
    if computed_manifest_sha != sig_manifest_sha {
        return Err(format!(
            "manifest_sha256 mismatch: expected {sig_manifest_sha}, computed {computed_manifest_sha}"
        ));
    }

    let pk_arr: [u8; 32] = hex_decode(trusted_pub_hex)?
        .try_into()
        .map_err(|_| "trusted public key must be 32 bytes".to_string())?;
    let sig_arr: [u8; 64] = hex_decode(sig_hex)?
        .try_into()
        .map_err(|_| "signature_hex must be 64 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| "invalid ed25519 public key")?;
    let sig = Signature::from_bytes(&sig_arr);

    let mut sign_msg = Vec::with_capacity(AUDIT_SIGN_DOMAIN_PREFIX.len() + manifest_bytes.len());
    sign_msg.extend_from_slice(AUDIT_SIGN_DOMAIN_PREFIX);
    sign_msg.extend_from_slice(&manifest_bytes);
    vk.verify_strict(&sign_msg, &sig)
        .map_err(|_| "audit pack ed25519 strict signature verification failed".to_string())?;

    // Step 4: Parse signed manifest and compare expected file set against archive listing BEFORE extracting payloads
    let manifest_val: Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("parse {AUDIT_MANIFEST_FILENAME}: {e}"))?;
    let manifest_obj = manifest_val
        .as_object()
        .ok_or_else(|| format!("{AUDIT_MANIFEST_FILENAME} must be a JSON object"))?;
    if manifest_obj.get("schema").and_then(Value::as_str) != Some(AUDIT_MANIFEST_SCHEMA) {
        return Err(format!(
            "invalid manifest schema in {AUDIT_MANIFEST_FILENAME}"
        ));
    }
    if manifest_obj.get("schema_version").and_then(Value::as_u64) != Some(1) {
        return Err("unsupported manifest schema_version".into());
    }
    if manifest_obj.get("key_id").and_then(Value::as_str) != Some(key_id) {
        return Err("manifest key_id does not match signature key_id".into());
    }
    let entries_arr = manifest_obj
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| "manifest missing `entries` array".to_string())?;

    let mut expected_files = BTreeSet::new();
    expected_files.insert(AUDIT_MANIFEST_FILENAME.to_string());
    expected_files.insert(AUDIT_SIG_FILENAME.to_string());

    let mut parsed_entries: Vec<(String, String, u64)> = Vec::with_capacity(entries_arr.len());
    for item in entries_arr {
        let eobj = item
            .as_object()
            .ok_or_else(|| "manifest entry must be an object".to_string())?;
        let raw_path = eobj
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "manifest entry missing `path`".to_string())?;
        let norm_path = validate_safe_rel_path(raw_path)?;
        if norm_path == AUDIT_MANIFEST_FILENAME || norm_path == AUDIT_SIG_FILENAME {
            return Err(format!(
                "manifest must not list reserved file `{norm_path}`"
            ));
        }
        if !expected_files.insert(norm_path.clone()) {
            return Err(format!("duplicate path in manifest: `{norm_path}`"));
        }
        let expected_sha = eobj
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("manifest entry `{norm_path}` missing `sha256`"))?;
        let expected_bytes = eobj
            .get("bytes")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("manifest entry `{norm_path}` missing `bytes`"))?;
        if expected_bytes > MAX_PACK_MEMBER_BYTES {
            return Err(format!(
                "manifest entry `{norm_path}` size {expected_bytes} exceeds limit {MAX_PACK_MEMBER_BYTES}"
            ));
        }
        parsed_entries.push((norm_path, expected_sha.to_string(), expected_bytes));
    }

    let listed_keys: BTreeSet<String> = listed_files.keys().cloned().collect();
    if listed_keys != expected_files {
        if let Some(extra) = listed_keys.difference(&expected_files).next() {
            return Err(format!(
                "unexpected unmanifested file in archive rejected: `{extra}`"
            ));
        }
        if let Some(missing) = expected_files.difference(&listed_keys).next() {
            return Err(format!("manifested file missing from archive: `{missing}`"));
        }
    }

    // Step 5 & 6: Extract each manifested member bounded, verify exact length + SHA-256 + embedded reports
    let mut cumulative_extracted: u64 = (manifest_bytes.len() + sig_bytes.len()) as u64;
    let mut embedded_reports_checked = Vec::new();
    let mut verified_files = 0usize;

    for (norm_path, expected_sha, expected_bytes) in parsed_entries {
        let (raw_member, listed_size) = listed_files
            .get(&norm_path)
            .ok_or_else(|| format!("manifested file missing from archive: `{norm_path}`"))?;
        if *listed_size != expected_bytes {
            return Err(format!(
                "listed size mismatch for `{norm_path}`: manifest={expected_bytes}, archive={listed_size}"
            ));
        }

        let bound = expected_bytes.min(MAX_PACK_MEMBER_BYTES);
        let data = extract_tar_member_bounded(&opts.pack_path, raw_member, bound)?;
        if data.len() as u64 != expected_bytes {
            return Err(format!(
                "size mismatch for `{norm_path}`: expected {expected_bytes}, actual {}",
                data.len()
            ));
        }
        cumulative_extracted = cumulative_extracted
            .checked_add(data.len() as u64)
            .ok_or_else(|| "cumulative extracted byte overflow".to_string())?;
        if cumulative_extracted > MAX_PACK_TOTAL_UNPACKED_BYTES {
            return Err(format!(
                "cumulative extracted bytes {cumulative_extracted} exceeds limit {MAX_PACK_TOTAL_UNPACKED_BYTES}"
            ));
        }
        let actual_sha = sha256_hex(&data);
        if actual_sha != expected_sha {
            return Err(format!(
                "sha256 mismatch for `{norm_path}`: expected {expected_sha}, actual {actual_sha}"
            ));
        }
        verified_files += 1;

        let fname = Path::new(&norm_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if is_embedded_report_filename(fname) {
            inspect_embedded_report(&norm_path, &data)?;
            embedded_reports_checked.push(norm_path);
        }
    }

    Ok(VerifyPackReport {
        verified: true,
        manifest_sha256: computed_manifest_sha,
        verified_files,
        key_id: key_id.to_string(),
        offline_airgapped: true,
        embedded_reports_checked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    fn build_signed_pack_raw(
        work_dir: &Path,
        pack_name: &str,
        pinned_name: &str,
        files: &[(&str, &[u8])],
    ) -> (PathBuf, PathBuf) {
        let stage = ScratchGuard::create("raw-signed-pack").unwrap();
        let (sk, vk) = generate_keypair().unwrap();
        let pub_hex = hex_encode(vk.as_bytes());
        let key_id = "raw-test-key";

        let mut manifest_entries = Vec::new();
        let mut tar_members = vec![
            AUDIT_MANIFEST_FILENAME.to_string(),
            AUDIT_SIG_FILENAME.to_string(),
        ];
        for (rel, data) in files {
            let dst = stage.path().join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&dst, data).unwrap();
            manifest_entries.push(json!({
                "path": rel,
                "sha256": sha256_hex(data),
                "bytes": data.len() as u64,
            }));
            tar_members.push((*rel).to_string());
        }

        let manifest_val = json!({
            "schema": AUDIT_MANIFEST_SCHEMA,
            "schema_version": 1,
            "created_at_unix": 1_700_000_000u64,
            "runner_version": "test",
            "runner_binary_sha256": "a".repeat(64),
            "key_id": key_id,
            "entries": manifest_entries,
        });
        let manifest_bytes = canonical_json(&manifest_val).into_bytes();
        let manifest_sha256 = sha256_hex(&manifest_bytes);
        let mut msg = Vec::new();
        msg.extend_from_slice(AUDIT_SIGN_DOMAIN_PREFIX);
        msg.extend_from_slice(&manifest_bytes);
        let sig = sk.sign(&msg);

        let sig_val = json!({
            "schema": AUDIT_SIG_SCHEMA,
            "key_id": key_id,
            "algorithm": "ed25519",
            "public_key_hex": pub_hex,
            "manifest_sha256": manifest_sha256,
            "signature_hex": hex_encode(&sig.to_bytes()),
        });
        fs::write(stage.path().join(AUDIT_MANIFEST_FILENAME), &manifest_bytes).unwrap();
        fs::write(
            stage.path().join(AUDIT_SIG_FILENAME),
            serde_json::to_string_pretty(&sig_val).unwrap(),
        )
        .unwrap();

        let pack_path = work_dir.join(pack_name);
        let pinned_path = work_dir.join(pinned_name);
        fs::write(
            &pinned_path,
            serde_json::to_string_pretty(&json!({
                "schema": AUDIT_PINNED_KEYS_SCHEMA,
                "keys": [{ "key_id": key_id, "public_key_hex": pub_hex }]
            }))
            .unwrap(),
        )
        .unwrap();

        assert!(
            Command::new("tar")
                .env("COPYFILE_DISABLE", "1")
                .arg("-czf")
                .arg(&pack_path)
                .arg("-C")
                .arg(stage.path())
                .args(&tar_members)
                .status()
                .unwrap()
                .success()
        );
        (pack_path, pinned_path)
    }

    #[test]
    fn pack_and_verify_pack_roundtrip_and_tamper_cases() {
        let work = ScratchGuard::create("audit-pack-test").unwrap();
        let src_dir = work.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();

        let passing_report = src_dir.join("redteam-report.json");
        fs::write(
            &passing_report,
            serde_json::to_string_pretty(&json!({
                "schema_version": "veil-arena-redteam.v1",
                "all_passed": true,
                "false_positives": 0
            }))
            .unwrap(),
        )
        .unwrap();
        let notes = src_dir.join("notes.txt");
        fs::write(&notes, b"audit trail evidence\n").unwrap();

        let pack_path = work.path().join("bundle.tar.gz");
        let pinned_path = work.path().join("pinned-keys.v1.json");

        let pack_opts = parse_pack_args(&s(&[
            "--out",
            &pack_path.to_string_lossy(),
            "--pinned-keys-out",
            &pinned_path.to_string_lossy(),
            "--key-id",
            "audit-test-key",
            "--include",
            &format!("redteam={}", src_dir.display()),
        ]))
        .unwrap();
        let pack_res = execute_pack(&pack_opts).unwrap();
        assert_eq!(pack_res["packed"], true);
        assert_eq!(pack_res["files_packed"], 2);

        // 1. Valid pack MUST verify offline
        let verify_opts = VerifyPackOptions {
            pack_path: pack_path.clone(),
            pinned_keys_path: pinned_path.clone(),
            json_output: true,
        };
        let verified = execute_verify_pack(&verify_opts).unwrap();
        assert!(verified.verified);
        assert!(verified.offline_airgapped);
        assert_eq!(verified.verified_files, 2);
        assert_eq!(verified.key_id, "audit-test-key");
        assert_eq!(verified.embedded_reports_checked.len(), 1);

        // 2. Wrong pinned key MUST fail closed
        let (_, other_vk) = generate_keypair().unwrap();
        let wrong_pinned = work.path().join("wrong-pinned.json");
        fs::write(
            &wrong_pinned,
            serde_json::to_string_pretty(&json!({
                "schema": AUDIT_PINNED_KEYS_SCHEMA,
                "keys": [{ "key_id": "audit-test-key", "public_key_hex": hex_encode(other_vk.as_bytes()) }]
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(
            execute_verify_pack(&VerifyPackOptions {
                pack_path: pack_path.clone(),
                pinned_keys_path: wrong_pinned,
                json_output: true,
            })
            .is_err()
        );

        // Extract pack to craft tampered variants
        let repack = ScratchGuard::create("repack").unwrap();
        assert!(
            Command::new("tar")
                .args([
                    "-xzf",
                    &pack_path.to_string_lossy(),
                    "-C",
                    &repack.path().to_string_lossy(),
                ])
                .status()
                .unwrap()
                .success()
        );

        // 3. 1-byte member tamper MUST fail closed
        let tampered_pack = work.path().join("tampered-member.tar.gz");
        let member_path = repack.path().join("artifacts/redteam/notes.txt");
        let orig_bytes = fs::read(&member_path).unwrap();
        let mut flipped = orig_bytes.clone();
        flipped[0] ^= 0x01;
        fs::write(&member_path, &flipped).unwrap();
        assert!(
            Command::new("tar")
                .env("COPYFILE_DISABLE", "1")
                .args([
                    "-czf",
                    &tampered_pack.to_string_lossy(),
                    "-C",
                    &repack.path().to_string_lossy(),
                    AUDIT_MANIFEST_FILENAME,
                    AUDIT_SIG_FILENAME,
                    "artifacts/redteam/notes.txt",
                    "artifacts/redteam/redteam-report.json",
                ])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            execute_verify_pack(&VerifyPackOptions {
                pack_path: tampered_pack,
                pinned_keys_path: pinned_path.clone(),
                json_output: true,
            })
            .is_err()
        );
        fs::write(&member_path, &orig_bytes).unwrap();

        // 4. Extra injected unmanifested file MUST fail closed
        let extra_pack = work.path().join("extra-file.tar.gz");
        fs::write(repack.path().join("injected.txt"), b"sneaky").unwrap();
        assert!(
            Command::new("tar")
                .env("COPYFILE_DISABLE", "1")
                .args([
                    "-czf",
                    &extra_pack.to_string_lossy(),
                    "-C",
                    &repack.path().to_string_lossy(),
                    AUDIT_MANIFEST_FILENAME,
                    AUDIT_SIG_FILENAME,
                    "artifacts/redteam/notes.txt",
                    "artifacts/redteam/redteam-report.json",
                    "injected.txt",
                ])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            execute_verify_pack(&VerifyPackOptions {
                pack_path: extra_pack,
                pinned_keys_path: pinned_path,
                json_output: true,
            })
            .is_err()
        );
    }

    #[test]
    fn pack_and_verify_pack_enforce_strict_embedded_report_schemas() {
        let work = ScratchGuard::create("audit-pack-embedded-schemas").unwrap();

        // 1. Empty `{}` reports MUST be rejected by BOTH pack and verify-pack
        for fname in [
            "redteam-report.json",
            "batch-summary.json",
            "veil-proof.v1.json",
        ] {
            let src = work.path().join(format!("empty-{fname}"));
            fs::create_dir_all(&src).unwrap();
            fs::write(src.join(fname), b"{}").unwrap();
            let pack_opts = PackOptions {
                out_pack: work.path().join(format!("empty-{fname}.tar.gz")),
                pinned_keys_out: work.path().join(format!("empty-{fname}.keys.json")),
                key_id: "empty-test".into(),
                signing_key_file: None,
                includes: vec![("chk".into(), src)],
                proof_dirs: vec![],
            };
            assert!(
                execute_pack(&pack_opts).is_err(),
                "pack must reject empty {{}} {fname}"
            );

            let rel = format!("artifacts/chk/{fname}");
            let (raw_pack, raw_keys) = build_signed_pack_raw(
                work.path(),
                &format!("raw-empty-{fname}.tar.gz"),
                &format!("raw-empty-{fname}.keys.json"),
                &[(&rel, b"{}")],
            );
            assert!(
                execute_verify_pack(&VerifyPackOptions {
                    pack_path: raw_pack,
                    pinned_keys_path: raw_keys,
                    json_output: true,
                })
                .is_err(),
                "verify-pack must reject empty {{}} {fname}"
            );
        }

        // 2. veil-proof.v1.json with summary.all_passed = false or summary.total_false_positives = 1 MUST fail
        let bad_proof_fail = serde_json::to_vec(&json!({
            "schema_version": "veil-proof.v1.1",
            "summary": { "all_passed": false, "total_false_positives": 0 }
        }))
        .unwrap();
        let (p1, k1) = build_signed_pack_raw(
            work.path(),
            "bad-proof-fail.tar.gz",
            "bad-proof-fail.keys.json",
            &[("artifacts/proof/veil-proof.v1.json", &bad_proof_fail)],
        );
        assert!(
            execute_verify_pack(&VerifyPackOptions {
                pack_path: p1,
                pinned_keys_path: k1,
                json_output: true,
            })
            .is_err()
        );

        let bad_proof_fp = serde_json::to_vec(&json!({
            "schema_version": "veil-proof.v1.1",
            "summary": { "all_passed": true, "total_false_positives": 1 }
        }))
        .unwrap();
        let (p2, k2) = build_signed_pack_raw(
            work.path(),
            "bad-proof-fp.tar.gz",
            "bad-proof-fp.keys.json",
            &[("artifacts/proof/veil-proof.v1.json", &bad_proof_fp)],
        );
        assert!(
            execute_verify_pack(&VerifyPackOptions {
                pack_path: p2,
                pinned_keys_path: k2,
                json_output: true,
            })
            .is_err()
        );

        // 3. Valid veil-proof.v1.json with summary.all_passed = true and total_false_positives = 0 MUST PASS
        let valid_proof_dir = work.path().join("valid-proof");
        fs::create_dir_all(&valid_proof_dir).unwrap();
        fs::write(
            valid_proof_dir.join("veil-proof.v1.json"),
            serde_json::to_vec(&json!({
                "schema_version": "veil-proof.v1.1",
                "summary": { "all_passed": true, "total_false_positives": 0 }
            }))
            .unwrap(),
        )
        .unwrap();
        let valid_pack = work.path().join("valid-proof.tar.gz");
        let valid_keys = work.path().join("valid-proof.keys.json");
        execute_pack(&PackOptions {
            out_pack: valid_pack.clone(),
            pinned_keys_out: valid_keys.clone(),
            key_id: "proof-test".into(),
            signing_key_file: None,
            includes: vec![],
            proof_dirs: vec![valid_proof_dir],
        })
        .unwrap();
        let res = execute_verify_pack(&VerifyPackOptions {
            pack_path: valid_pack,
            pinned_keys_path: valid_keys,
            json_output: true,
        })
        .unwrap();
        assert!(res.verified);
        assert_eq!(
            res.embedded_reports_checked,
            vec!["artifacts/proof/veil-proof.v1.json".to_string()]
        );
    }

    #[test]
    fn tar_listing_validator_rejects_traversal_symlinks_hardlinks_duplicates_and_oversized() {
        let valid_gnu = "-rw-r--r-- root/root 100 2026-12-28 02:10 AUDIT-MANIFEST.v1.json\n\
                         -rw-r--r-- root/root 200 2026-12-28 02:10 artifacts/a/file.txt\n";
        assert_eq!(validate_tar_listing(valid_gnu).unwrap().len(), 2);

        let valid_bsd = "-rw-r--r--  0 user group 100 Dec 28 02:10 AUDIT-MANIFEST.v1.json\n\
                         -rw-r--r--  0 user group 200 Dec 28 02:10 artifacts/a/file.txt\n";
        assert_eq!(validate_tar_listing(valid_bsd).unwrap().len(), 2);

        // Oversized single member (> 32 MiB) in both GNU and BSD formats
        let over_member = MAX_PACK_MEMBER_BYTES + 1;
        let gnu_over_member =
            format!("-rw-r--r-- root/root {over_member} 2026-12-28 02:10 artifacts/a/huge.bin\n");
        let bsd_over_member =
            format!("-rw-r--r--  0 user group {over_member} Dec 28 02:10 artifacts/a/huge.bin\n");
        assert!(validate_tar_listing(&gnu_over_member).is_err());
        assert!(validate_tar_listing(&bsd_over_member).is_err());

        // Oversized aggregate (> 256 MiB across 9 x 32 MiB files) in both GNU and BSD formats
        let mut gnu_over_total = String::new();
        let mut bsd_over_total = String::new();
        for idx in 0..9 {
            gnu_over_total.push_str(&format!(
                "-rw-r--r-- root/root {MAX_PACK_MEMBER_BYTES} 2026-12-28 02:10 artifacts/a/part{idx}.bin\n"
            ));
            bsd_over_total.push_str(&format!(
                "-rw-r--r--  0 user group {MAX_PACK_MEMBER_BYTES} Dec 28 02:10 artifacts/a/part{idx}.bin\n"
            ));
        }
        assert!(validate_tar_listing(&gnu_over_total).is_err());
        assert!(validate_tar_listing(&bsd_over_total).is_err());

        let bad_cases = [
            "-rw-r--r-- root/root 10 2026-12-28 02:10 ../evil.txt\n",
            "-rw-r--r-- root/root 10 2026-12-28 02:10 a/../../evil.txt\n",
            "-rw-r--r-- root/root 10 2026-12-28 02:10 /etc/passwd\n",
            "lrwxrwxrwx root/root 0 2026-12-28 02:10 link -> /etc/passwd\n",
            "hrw-r--r-- root/root 0 2026-12-28 02:10 hard link to /etc/passwd\n",
            "crw-r--r-- root/root 1,3 2026-12-28 02:10 dev/null\n",
            "brw-r--r-- root/root 8,0 2026-12-28 02:10 dev/sda\n",
            "prw-r--r-- root/root 0 2026-12-28 02:10 pipe\n",
            "-rw-r--r-- root/root 10 2026-12-28 02:10 dup.txt\n-rw-r--r-- root/root 10 2026-12-28 02:10 dup.txt\n",
        ];
        for bad in bad_cases {
            assert!(
                validate_tar_listing(bad).is_err(),
                "expected rejection for listing: {bad}"
            );
        }
    }

    #[test]
    fn embedded_lv20_capstone_cert_requires_valid_signature_and_passing_arrays() {
        use crate::resilience::lv20_suite::{Lv20CheckResult, build_signed_lv20_capstone_cert};

        // 1. Unsigned 6-field dummy cert must be rejected
        let dummy = json!({
            "all_passed": true,
            "pillars_total": 5,
            "pillars_passed": 5,
            "negative_controls_total": 4,
            "negative_controls_passed": 4,
            "false_positives": 0
        });
        assert!(
            inspect_embedded_report(
                "lv20/lv20-capstone-cert.json",
                &serde_json::to_vec(&dummy).unwrap(),
            )
            .is_err()
        );

        let (sk, _vk) = generate_keypair().unwrap();
        let pillars: Vec<Lv20CheckResult> = (1..=5)
            .map(|i| Lv20CheckResult {
                id: format!("P{i}"),
                passed: true,
                enforcement_mode: "policy_verified".into(),
                detail: "ok".into(),
            })
            .collect();
        let ncs: Vec<Lv20CheckResult> = (1..=4)
            .map(|i| Lv20CheckResult {
                id: format!("NC-20-{i}"),
                passed: true,
                enforcement_mode: "policy_verified".into(),
                detail: "rejected".into(),
            })
            .collect();

        // 2. Genuinely signed passing cert passes
        let valid_cert = build_signed_lv20_capstone_cert(
            1700000000000,
            "test-runner",
            &"0".repeat(64),
            Some(46),
            Some(7),
            Some(2.7),
            &pillars,
            &ncs,
            &sk,
        );
        inspect_embedded_report(
            "lv20/lv20-capstone-cert.json",
            &serde_json::to_vec(&valid_cert).unwrap(),
        )
        .unwrap();

        // 3. Signed cert with tampered signature_hex is rejected
        let mut tampered_sig = valid_cert.clone();
        let orig_sig = tampered_sig["signature_hex"].as_str().unwrap().to_string();
        let flipped = if let Some(rest) = orig_sig.strip_prefix('0') {
            format!("1{rest}")
        } else {
            format!("0{}", &orig_sig[1..])
        };
        tampered_sig["signature_hex"] = Value::String(flipped);
        assert!(
            inspect_embedded_report(
                "lv20/lv20-capstone-cert.json",
                &serde_json::to_vec(&tampered_sig).unwrap(),
            )
            .is_err()
        );

        // 4. Signed cert with pillars[0].passed = false is rejected
        let mut bad_pillars = pillars.clone();
        bad_pillars[0].passed = false;
        let failing_cert = build_signed_lv20_capstone_cert(
            1700000000000,
            "test-runner",
            &"0".repeat(64),
            Some(46),
            Some(7),
            Some(2.7),
            &bad_pillars,
            &ncs,
            &sk,
        );
        assert!(
            inspect_embedded_report(
                "lv20/lv20-capstone-cert.json",
                &serde_json::to_vec(&failing_cert).unwrap(),
            )
            .is_err()
        );
    }
}
