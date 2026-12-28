//! Lv 19 M19-2 Offline Air-Gapped Signed Audit Pack (`pack` / `verify-pack`).
//!
//! Packages evidence files and proof directories into a deterministic `.tar.gz`
//! archive with a canonical Ed25519-signed manifest (`AUDIT-MANIFEST.v1.json` +
//! `AUDIT-MANIFEST.v1.sig.json`) and a pinned-keys trust file. Verification is
//! 100% offline and fail-closed against tar traversal, symlink/hardlink/device
//! injection, 1-byte member tampering, extra unmanifested files, untrusted keys,
//! and embedded failing reports.

use super::crypto::{canonical_json, generate_keypair, hex_decode, hex_encode, sha256_hex};
use super::provenance::probe_current_runner_provenance;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const AUDIT_MANIFEST_FILENAME: &str = "AUDIT-MANIFEST.v1.json";
pub const AUDIT_SIG_FILENAME: &str = "AUDIT-MANIFEST.v1.sig.json";
pub const AUDIT_MANIFEST_SCHEMA: &str = "veil-audit-pack-manifest-v1";
pub const AUDIT_SIG_SCHEMA: &str = "veil-audit-pack-sig-v1";
pub const AUDIT_PINNED_KEYS_SCHEMA: &str = "veil-audit-pinned-keys-v1";
const AUDIT_SIGN_DOMAIN_PREFIX: &[u8] = b"VEIL_AUDIT_PACK_V1\n";

const MAX_PACK_MEMBER_BYTES: u64 = 32 * 1024 * 1024;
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
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("control character in path rejected: `{path}`"));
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
        stage_single_file(src, &rel, stage_root, entries)?;
    } else if meta.is_dir() {
        stage_dir_recursive(src, src, label, stage_root, entries)?;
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
            stage_dir_recursive(base_dir, &child, label, stage_root, entries)?;
        } else if meta.is_file() {
            let rel_tail = child
                .strip_prefix(base_dir)
                .map_err(|e| format!("strip_prefix {}: {e}", child.display()))?
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 path: {}", child.display()))?;
            let rel = validate_safe_rel_path(&format!("artifacts/{label}/{rel_tail}"))?;
            stage_single_file(&child, &rel, stage_root, entries)?;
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
) -> Result<(), String> {
    if entries.contains_key(rel) {
        return Err(format!("duplicate staged artifact path: `{rel}`"));
    }
    let bytes = read_bounded_regular(src, MAX_PACK_MEMBER_BYTES)?;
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

    for (label, path) in &opts.includes {
        stage_input_path(path, label, stage.path(), &mut entries)?;
    }
    for (idx, dir) in opts.proof_dirs.iter().enumerate() {
        let label = if opts.proof_dirs.len() == 1 {
            "proof".to_string()
        } else {
            format!("proof-{}", idx + 1)
        };
        stage_input_path(dir, &label, stage.path(), &mut entries)?;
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

    fs::write(stage.path().join(AUDIT_MANIFEST_FILENAME), manifest_bytes)
        .map_err(|e| format!("write {AUDIT_MANIFEST_FILENAME}: {e}"))?;
    fs::write(
        stage.path().join(AUDIT_SIG_FILENAME),
        format!("{}\n", serde_json::to_string_pretty(&sig_val).unwrap()),
    )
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

/// Parses and validates `tar -tvzf` listing output BEFORE extraction.
/// Rejects symlinks, hardlinks, devices, FIFOs, absolute paths, `..` traversal,
/// control characters, backslashes, and duplicate file entries.
pub fn validate_tar_listing(listing: &str) -> Result<Vec<String>, String> {
    let mut seen_files = BTreeSet::new();
    let mut files = Vec::new();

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

        let path = extract_tar_verbose_path(raw_line)?;
        if path.contains(" -> ") || path.contains(" link to ") {
            return Err(format!("link indicator in tar entry rejected: `{path}`"));
        }

        let is_dir = first_ch == 'd' || path.ends_with('/');
        let trimmed = path.trim_end_matches('/');
        if trimmed == "." || trimmed == "./" {
            if is_dir {
                continue;
            }
            return Err("invalid `.` file entry in archive".into());
        }

        let normalized = validate_safe_rel_path(trimmed)?;
        if !is_dir {
            if !seen_files.insert(normalized.clone()) {
                return Err(format!("duplicate archive entry rejected: `{normalized}`"));
            }
            files.push(normalized);
        }
    }

    if files.is_empty() {
        return Err("archive contains no regular files".into());
    }
    Ok(files)
}

/// Extracts the path column from a GNU or BSD `tar -tvzf` line.
/// - GNU format: `-rw-r--r-- user/group   1234 2026-12-28 02:10 path/to/file` (5 whitespace fields before path)
/// - BSD format: `-rw-r--r--  0 user   group   1234 Dec 28 02:10 path/to/file` (8 whitespace fields before path)
fn extract_tar_verbose_path(line: &str) -> Result<&str, String> {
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

    // GNU tar has date `YYYY-MM-DD` at token index 3 and time `HH:MM` at token index 4 -> path starts at token 5
    let t3 = &line[tokens[3].0..tokens[3].1];
    let t4 = &line[tokens[4].0..tokens[4].1];
    if looks_like_iso_date(t3) && t4.contains(':') {
        return Ok(&line[tokens[5].0..]);
    }

    // BSD tar has link count (digits) at token 1, month at token 5, day at token 6, time/year at token 7 -> path starts at token 8
    if tokens.len() >= 9 {
        let t1 = &line[tokens[1].0..tokens[1].1];
        if t1.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(&line[tokens[8].0..]);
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

fn walk_extracted_files(root: &Path, cur: &Path, out: &mut BTreeSet<String>) -> Result<(), String> {
    for entry in fs::read_dir(cur).map_err(|e| format!("read_dir {}: {e}", cur.display()))? {
        let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("extracted symlink rejected: {}", path.display()));
        }
        if meta.is_dir() {
            walk_extracted_files(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("strip_prefix: {e}"))?
                .to_str()
                .ok_or_else(|| "non-UTF-8 extracted file path".to_string())?;
            let normalized = validate_safe_rel_path(rel)?;
            out.insert(normalized);
        } else {
            return Err(format!(
                "extracted special file rejected: {}",
                path.display()
            ));
        }
    }
    Ok(())
}

fn inspect_embedded_report(rel_path: &str, bytes: &[u8]) -> Result<(), String> {
    let val: Value = serde_json::from_slice(bytes)
        .map_err(|e| format!("embedded report `{rel_path}` is not valid JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| format!("embedded report `{rel_path}` must be a JSON object"))?;
    if let Some(all_passed) = obj.get("all_passed")
        && all_passed.as_bool() != Some(true)
    {
        return Err(format!(
            "embedded report `{rel_path}` failed closed: all_passed={all_passed}"
        ));
    }
    if let Some(fps) = obj.get("false_positives")
        && fps.as_u64() != Some(0)
    {
        return Err(format!(
            "embedded report `{rel_path}` failed closed: false_positives={fps}"
        ));
    }
    if let Some(fps) = obj.get("total_false_positives")
        && fps.as_u64() != Some(0)
    {
        return Err(format!(
            "embedded report `{rel_path}` failed closed: total_false_positives={fps}"
        ));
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

    // Step 2: Inspect archive listing BEFORE extraction
    let list_out = Command::new("tar")
        .arg("-tvzf")
        .arg(&opts.pack_path)
        .output()
        .map_err(|e| format!("spawn tar -tvzf: {e}"))?;
    if !list_out.status.success() {
        return Err(format!(
            "tar -tvzf failed: {}",
            String::from_utf8_lossy(&list_out.stderr).trim()
        ));
    }
    let listing_str = std::str::from_utf8(&list_out.stdout)
        .map_err(|_| "tar listing contains non-UTF-8 bytes".to_string())?;
    let _listed_files = validate_tar_listing(listing_str)?;

    // Step 3: Extract into private 0700 RAII temp directory
    let extract = ScratchGuard::create("verify-pack")?;
    let extract_out = Command::new("tar")
        .arg("-xzf")
        .arg(&opts.pack_path)
        .arg("-C")
        .arg(extract.path())
        .output()
        .map_err(|e| format!("spawn tar -xzf: {e}"))?;
    if !extract_out.status.success() {
        return Err(format!(
            "tar -xzf failed: {}",
            String::from_utf8_lossy(&extract_out.stderr).trim()
        ));
    }

    // Step 4: Verify Ed25519 signature strictly against pinned keys + manifest_sha256
    let manifest_bytes = read_bounded_regular(
        &extract.path().join(AUDIT_MANIFEST_FILENAME),
        MAX_MANIFEST_BYTES,
    )?;
    let sig_bytes = read_bounded_regular(&extract.path().join(AUDIT_SIG_FILENAME), MAX_SIG_BYTES)?;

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

    // Step 5 & 6: Verify every manifest entry, reject any unexpected extra file, and inspect embedded reports
    let mut expected_files = BTreeSet::new();
    expected_files.insert(AUDIT_MANIFEST_FILENAME.to_string());
    expected_files.insert(AUDIT_SIG_FILENAME.to_string());

    let mut embedded_reports_checked = Vec::new();
    let mut verified_files = 0usize;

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

        let disk_path = extract.path().join(&norm_path);
        let data = read_bounded_regular(&disk_path, MAX_PACK_MEMBER_BYTES)?;
        if data.len() as u64 != expected_bytes {
            return Err(format!(
                "size mismatch for `{norm_path}`: expected {expected_bytes}, actual {}",
                data.len()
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
        if matches!(
            fname,
            "lv17-report.json" | "redteam-report.json" | "batch-summary.json"
        ) {
            inspect_embedded_report(&norm_path, &data)?;
            embedded_reports_checked.push(norm_path);
        }
    }

    let mut actual_files = BTreeSet::new();
    walk_extracted_files(extract.path(), extract.path(), &mut actual_files)?;

    for disk_rel in &actual_files {
        if !expected_files.contains(disk_rel) {
            return Err(format!(
                "unexpected unmanifested file in archive rejected: `{disk_rel}`"
            ));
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
    fn verify_pack_rejects_embedded_failing_report() {
        let work = ScratchGuard::create("audit-pack-fail-report").unwrap();
        let src_dir = work.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(
            src_dir.join("lv17-report.json"),
            serde_json::to_string_pretty(&json!({
                "schema_version": "veil-arena-lv17.v1",
                "all_passed": false
            }))
            .unwrap(),
        )
        .unwrap();

        let pack_path = work.path().join("failing.tar.gz");
        let pinned_path = work.path().join("pinned.json");
        let pack_opts = PackOptions {
            out_pack: pack_path.clone(),
            pinned_keys_out: pinned_path.clone(),
            key_id: "fail-test".into(),
            signing_key_file: None,
            includes: vec![("lv17".into(), src_dir)],
            proof_dirs: vec![],
        };
        execute_pack(&pack_opts).unwrap();

        let err = execute_verify_pack(&VerifyPackOptions {
            pack_path,
            pinned_keys_path: pinned_path,
            json_output: true,
        })
        .unwrap_err();
        assert!(err.contains("all_passed=false"));
    }

    #[test]
    fn tar_listing_validator_rejects_traversal_symlinks_hardlinks_and_duplicates() {
        let valid_gnu = "-rw-r--r-- root/root 100 2026-12-28 02:10 AUDIT-MANIFEST.v1.json\n\
                         -rw-r--r-- root/root 200 2026-12-28 02:10 artifacts/a/file.txt\n";
        assert_eq!(validate_tar_listing(valid_gnu).unwrap().len(), 2);

        let valid_bsd = "-rw-r--r--  0 user group 100 Dec 28 02:10 AUDIT-MANIFEST.v1.json\n\
                         -rw-r--r--  0 user group 200 Dec 28 02:10 artifacts/a/file.txt\n";
        assert_eq!(validate_tar_listing(valid_bsd).unwrap().len(), 2);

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
}
