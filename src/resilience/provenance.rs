//! Binary provenance, release checksum manifest verification, tag/Cargo.toml
//! parity checks, and zero-Python repository auditing for Lv 15.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BinaryProvenance {
    /// Executable basename only (never full host path to avoid host path leakage).
    pub tool_binary_path: String,
    /// First non-empty line of `<binary> --version` (or `"os_not_applicable"` / `"unknown"`).
    pub tool_version: String,
    /// Lowercase 64-hex SHA-256 of the executed binary bytes (empty only when not applicable).
    pub tool_binary_sha256: String,
}

impl BinaryProvenance {
    pub fn not_applicable() -> Self {
        Self {
            tool_binary_path: String::new(),
            tool_version: "os_not_applicable".to_string(),
            tool_binary_sha256: String::new(),
        }
    }
}

pub fn version_string(bin_name: &str) -> String {
    format!(
        "{bin_name} {} (commit {})",
        env!("CARGO_PKG_VERSION"),
        env!("VEIL_BUILD_GIT_SHA")
    )
}

pub fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let file = File::open(path).map_err(|e| format!("open {} for sha256: {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("read {} for sha256: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

pub fn probe_binary_version(path: &Path) -> String {
    for flag in ["--version", "-V"] {
        if let Ok(out) = Command::new(path).arg(flag).output()
            && out.status.success()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Some(line) = stdout.lines().map(str::trim).find(|l| !l.is_empty()) {
                return line.chars().take(160).collect();
            }
            let stderr = String::from_utf8_lossy(&out.stderr);
            if let Some(line) = stderr.lines().map(str::trim).find(|l| !l.is_empty()) {
                return line.chars().take(160).collect();
            }
        }
    }
    "unknown".to_string()
}

/// Parsed SHA256SUMS / BINARIES.SHA256SUMS manifest supporting exact relative path,
/// `<parent_dir>/<basename>`, and host-platform-scoped basename lookup.
/// Fail-closed: rejects empty manifests, malformed lines, unlisted binaries,
/// ambiguous same-platform basename conflicts, and hash mismatches.
#[derive(Debug, Clone)]
pub struct ReleaseSumsManifest {
    by_entry: BTreeMap<String, String>,
    by_basename: BTreeMap<String, Vec<(String, String)>>,
}

const OTHER_PLATFORM_TOKENS: &[&str] = &[
    "macos-arm64",
    "macos-aarch64",
    "macos-x86_64",
    "apple-darwin",
    "linux-x86_64",
    "linux-aarch64",
    "linux-arm64",
    "unknown-linux",
    "windows",
];

fn current_host_platform_tokens() -> &'static [&'static str] {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => &["macos-arm64", "macos-aarch64", "aarch64-apple-darwin"],
        ("macos", "x86_64") => &["macos-x86_64", "x86_64-apple-darwin"],
        ("linux", "aarch64") => &["linux-aarch64", "linux-arm64", "aarch64-unknown-linux"],
        ("linux", "x86_64") => &["linux-x86_64", "x86_64-unknown-linux"],
        _ => &[],
    }
}

fn is_foreign_platform_entry(entry_name: &str) -> bool {
    let host_tokens = current_host_platform_tokens();
    if host_tokens.iter().any(|tok| entry_name.contains(tok)) {
        return false;
    }
    OTHER_PLATFORM_TOKENS
        .iter()
        .any(|tok| entry_name.contains(tok))
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl ReleaseSumsManifest {
    pub fn parse_str(raw: &str, source: &str) -> Result<Self, String> {
        let mut by_entry = BTreeMap::new();
        let mut by_basename: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        Self::ingest_lines(raw, source, &mut by_entry, &mut by_basename)?;
        if by_entry.is_empty() {
            return Err(format!("empty release checksum manifest: {source}"));
        }
        Ok(Self {
            by_entry,
            by_basename,
        })
    }

    fn ingest_lines(
        raw: &str,
        source: &str,
        by_entry: &mut BTreeMap<String, String>,
        by_basename: &mut BTreeMap<String, Vec<(String, String)>>,
    ) -> Result<(), String> {
        for (idx, raw_line) in raw.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.splitn(2, char::is_whitespace);
            let hash_part = parts.next().unwrap_or("").trim();
            let rest = parts.next().unwrap_or("").trim();
            let name_part = rest.strip_prefix('*').unwrap_or(rest).trim();
            let name_norm = name_part.strip_prefix("./").unwrap_or(name_part);

            if !is_valid_sha256_hex(hash_part) || name_norm.is_empty() {
                return Err(format!("{source}:{}: malformed SHA256SUMS line", idx + 1));
            }
            let hash_lower = hash_part.to_ascii_lowercase();
            if let Some(prev) = by_entry.get(name_norm)
                && prev != &hash_lower
            {
                return Err(format!(
                    "{source}:{}: conflicting SHA-256 for `{name_norm}`",
                    idx + 1
                ));
            }
            by_entry.insert(name_norm.to_string(), hash_lower.clone());

            if let Some(base) = Path::new(name_norm).file_name().and_then(|s| s.to_str()) {
                let entries = by_basename.entry(base.to_string()).or_default();
                let item = (name_norm.to_string(), hash_lower);
                if !entries.contains(&item) {
                    entries.push(item);
                }
            }
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        if path.is_file() {
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("read manifest {}: {e}", path.display()))?;
            return Self::parse_str(&raw, &path.display().to_string());
        }
        if path.is_dir() {
            for preferred in ["BINARIES.SHA256SUMS", "SHA256SUMS"] {
                let candidate = path.join(preferred);
                if candidate.is_file() {
                    let raw = fs::read_to_string(&candidate)
                        .map_err(|e| format!("read {}: {e}", candidate.display()))?;
                    return Self::parse_str(&raw, &candidate.display().to_string());
                }
            }
            let mut sum_files: Vec<PathBuf> = fs::read_dir(path)
                .map_err(|e| format!("read_dir {}: {e}", path.display()))?
                .filter_map(|e| e.ok().map(|ent| ent.path()))
                .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("sha256"))
                .collect();
            sum_files.sort();
            if sum_files.is_empty() {
                return Err(format!(
                    "no BINARIES.SHA256SUMS, SHA256SUMS, or *.sha256 files found in {}",
                    path.display()
                ));
            }
            let mut by_entry = BTreeMap::new();
            let mut by_basename = BTreeMap::new();
            for sf in sum_files {
                let raw =
                    fs::read_to_string(&sf).map_err(|e| format!("read {}: {e}", sf.display()))?;
                Self::ingest_lines(
                    &raw,
                    &sf.display().to_string(),
                    &mut by_entry,
                    &mut by_basename,
                )?;
            }
            if by_entry.is_empty() {
                return Err(format!("all *.sha256 files empty in {}", path.display()));
            }
            return Ok(Self {
                by_entry,
                by_basename,
            });
        }
        Err(format!("release sums path not found: {}", path.display()))
    }

    pub fn resolve_expected_hash(&self, lookup_name: &str) -> Result<String, String> {
        let norm = lookup_name.strip_prefix("./").unwrap_or(lookup_name);
        if let Some(expected) = self.by_entry.get(norm) {
            return Ok(expected.clone());
        }
        let base = Path::new(norm)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(norm);
        let Some(entries) = self.by_basename.get(base) else {
            return Err(format!(
                "binary `{base}` is not listed in release SHA256SUMS manifest"
            ));
        };
        let applicable: Vec<&(String, String)> = entries
            .iter()
            .filter(|(entry_name, _)| !is_foreign_platform_entry(entry_name))
            .collect();
        if applicable.is_empty() {
            return Err(format!(
                "binary `{base}` has only foreign-platform entries in release SHA256SUMS manifest"
            ));
        }
        let unique_hashes: std::collections::BTreeSet<&str> =
            applicable.iter().map(|(_, h)| h.as_str()).collect();
        if unique_hashes.len() == 1 {
            return Ok((*unique_hashes.iter().next().unwrap()).to_owned());
        }
        let tokens = current_host_platform_tokens();
        let host_matches: Vec<&str> = applicable
            .iter()
            .filter(|(entry_name, _)| tokens.iter().any(|tok| entry_name.contains(tok)))
            .map(|(_, h)| h.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        if host_matches.len() == 1 {
            return Ok(host_matches[0].to_owned());
        }
        Err(format!(
            "ambiguous SHA256SUMS entries for basename `{base}`; cannot verify fail-closed"
        ))
    }

    /// Return sorted `(basename, expected_sha256)` pairs applicable to the current host OS/arch.
    /// Entries tagged exclusively for other platforms are skipped; untagged or host-matching
    /// entries are returned fail-closed, returning `Err` on any ambiguous/conflicting hashes.
    pub fn host_expected_binaries(&self) -> Result<Vec<(String, String)>, String> {
        let host_tokens = current_host_platform_tokens();
        let mut out = Vec::new();
        for (base, entries) in &self.by_basename {
            let host_hashes: std::collections::BTreeSet<&str> = entries
                .iter()
                .filter(|(entry_name, _)| host_tokens.iter().any(|tok| entry_name.contains(tok)))
                .map(|(_, h)| h.as_str())
                .collect();
            if host_hashes.len() == 1 {
                out.push((
                    base.clone(),
                    (*host_hashes.iter().next().unwrap()).to_owned(),
                ));
                continue;
            }
            if host_hashes.len() > 1 {
                return Err(format!(
                    "conflicting host-platform SHA256SUMS entries for basename `{base}` ({} distinct hashes)",
                    host_hashes.len()
                ));
            }
            let any_platform_tagged = entries.iter().any(|(entry_name, _)| {
                OTHER_PLATFORM_TOKENS
                    .iter()
                    .any(|tok| entry_name.contains(tok))
            });
            if !any_platform_tagged {
                let unique: std::collections::BTreeSet<&str> =
                    entries.iter().map(|(_, h)| h.as_str()).collect();
                if unique.len() == 1 {
                    out.push((base.clone(), (*unique.iter().next().unwrap()).to_owned()));
                } else if unique.len() > 1 {
                    return Err(format!(
                        "conflicting untagged SHA256SUMS entries for basename `{base}` ({} distinct hashes)",
                        unique.len()
                    ));
                }
            }
        }
        Ok(out)
    }

    pub fn verify_hash(&self, lookup_name: &str, actual_sha256: &str) -> Result<(), String> {
        if !is_valid_sha256_hex(actual_sha256) {
            return Err(format!(
                "invalid actual sha256 for `{lookup_name}`: `{actual_sha256}`"
            ));
        }
        let actual_lower = actual_sha256.to_ascii_lowercase();
        let expected = self.resolve_expected_hash(lookup_name)?;
        if expected == actual_lower {
            return Ok(());
        }
        Err(format!(
            "SHA-256 mismatch for `{lookup_name}`: expected {expected}, got {actual_lower}"
        ))
    }

    pub fn verify_file(&self, path: &Path, actual_sha256: &str) -> Result<(), String> {
        let base = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("binary path has no filename: {}", path.display()))?;
        if let Some(parent_name) = path
            .parent()
            .and_then(Path::file_name)
            .and_then(|s| s.to_str())
        {
            let parent_rel = format!("{parent_name}/{base}");
            if self.by_entry.contains_key(&parent_rel) {
                return self.verify_hash(&parent_rel, actual_sha256);
            }
        }
        self.verify_hash(base, actual_sha256)
    }
}

pub fn probe_binary_provenance(
    path: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<BinaryProvenance, String> {
    let basename = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            format!(
                "binary path has no valid UTF-8 basename: {}",
                path.display()
            )
        })?
        .to_string();
    let sha = sha256_file_hex(path)?;
    if let Some(manifest) = sums {
        manifest.verify_file(path, &sha)?;
    }
    let version = probe_binary_version(path);
    Ok(BinaryProvenance {
        tool_binary_path: basename,
        tool_version: version,
        tool_binary_sha256: sha,
    })
}

pub fn probe_current_runner_provenance(
    bin_name: &str,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<(String, String), String> {
    let exe = std::env::current_exe().map_err(|e| format!("resolve current_exe: {e}"))?;
    let sha = sha256_file_hex(&exe)?;
    if let Some(manifest) = sums
        && manifest.verify_file(&exe, &sha).is_err()
    {
        manifest.verify_hash(bin_name, &sha)?;
    }
    Ok((version_string(bin_name), sha))
}

/// Fail-closed parity check between a git release tag (`vX.Y.Z`) and `Cargo.toml` package version (`X.Y.Z`).
pub fn verify_tag_cargo_parity(tag: &str, cargo_version: &str) -> Result<(), String> {
    let tag_t = tag.trim();
    let ver_t = cargo_version.trim();
    if tag_t.is_empty() || ver_t.is_empty() {
        return Err("tag and cargo_version must be non-empty".to_string());
    }
    let expected = format!("v{ver_t}");
    if tag_t != expected {
        return Err(format!(
            "release tag parity mismatch: tag ({tag_t}) != Cargo.toml ({expected})"
        ));
    }
    Ok(())
}

/// Audits a repository or directory for any `.py` files (fail-closed).
/// Uses `git ls-files --cached --others --exclude-standard -- '*.py'` when `.git` is present
/// so both tracked and untracked non-ignored `.py` files are caught; otherwise walks directory.
pub fn audit_zero_python_files(repo_root: &Path) -> Result<(), String> {
    if !repo_root.is_dir() {
        return Err(format!(
            "repo root is not a directory: {}",
            repo_root.display()
        ));
    }
    let found = if repo_root.join(".git").exists() {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args([
                "ls-files",
                "--cached",
                "--others",
                "--exclude-standard",
                "--",
                "*.py",
            ])
            .output()
            .map_err(|e| format!("git ls-files in {}: {e}", repo_root.display()))?;
        if !out.status.success() {
            return Err(format!(
                "git ls-files failed in {}: {}",
                repo_root.display(),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect::<Vec<_>>()
    } else {
        let mut files = Vec::new();
        scan_dir_py(repo_root, repo_root, &mut files)?;
        files.sort();
        files
    };

    if !found.is_empty() {
        return Err(format!(
            "python files detected in {} ({} files): {}",
            repo_root.display(),
            found.len(),
            found.join(", ")
        ));
    }
    Ok(())
}

fn scan_dir_py(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry {}: {e}", dir.display()))?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".git" || name_str == "target" || name_str == "node_modules" {
            continue;
        }
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("metadata {}: {e}", path.display()))?;
        if meta.is_dir() {
            scan_dir_py(root, &path, out)?;
        } else if meta.is_file() && path.extension().and_then(|e| e.to_str()) == Some("py") {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            out.push(rel);
        }
    }
    Ok(())
}

/// Extracts `[package] version = "..."` or `[workspace.package] version = "..."` from a Cargo.toml string.
pub fn extract_cargo_toml_version(raw: &str) -> Result<String, String> {
    let mut section = String::new();
    for raw_line in raw.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        if (section == "package" || section == "workspace.package")
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == "version"
        {
            let val = v.trim();
            if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 {
                return Ok(val[1..val.len() - 1].to_string());
            }
        }
    }
    Err("could not find literal package/workspace.package version in Cargo.toml".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_platform_binaries_manifest_verifies_host_and_rejects_mismatch() {
        let mac_hash = "1111111111111111111111111111111111111111111111111111111111111111";
        let x86_hash = "2222222222222222222222222222222222222222222222222222222222222222";
        let arm_hash = "3333333333333333333333333333333333333333333333333333333333333333";
        let raw = format!(
            "{mac_hash}  veil-arena-0.17.0-macos-arm64/veil-arena-resilience\n\
             {x86_hash}  veil-arena-0.17.0-linux-x86_64-gnu/veil-arena-resilience\n\
             {arm_hash}  veil-arena-0.17.0-linux-aarch64-gnu/veil-arena-resilience\n"
        );
        let manifest = ReleaseSumsManifest::parse_str(&raw, "BINARIES.SHA256SUMS").unwrap();

        // Exact <parent_dir>/<basename> match works for any platform archive layout
        manifest
            .verify_file(
                Path::new("/tmp/veil-arena-0.17.0-linux-aarch64-gnu/veil-arena-resilience"),
                arm_hash,
            )
            .unwrap();
        assert!(
            manifest
                .verify_file(
                    Path::new("/tmp/veil-arena-0.17.0-linux-aarch64-gnu/veil-arena-resilience"),
                    x86_hash,
                )
                .is_err()
        );

        // Basename-only lookup disambiguates strictly to the current host platform
        let expected_host_hash = match (std::env::consts::OS, std::env::consts::ARCH) {
            ("macos", "aarch64") => Some(mac_hash),
            ("linux", "x86_64") => Some(x86_hash),
            ("linux", "aarch64") => Some(arm_hash),
            _ => None,
        };
        if let Some(expected) = expected_host_hash {
            manifest
                .verify_hash("veil-arena-resilience", expected)
                .unwrap();
            assert!(
                manifest
                    .verify_hash(
                        "veil-arena-resilience",
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn zero_python_audit_rejects_untracked_python_in_git_repo() {
        let tmp =
            std::env::temp_dir().join(format!("veil-arena-git-py-audit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("scripts")).unwrap();
        let status = Command::new("git")
            .arg("-C")
            .arg(&tmp)
            .arg("init")
            .arg("--quiet")
            .status()
            .unwrap();
        assert!(status.success());

        // Clean repo passes
        audit_zero_python_files(&tmp).unwrap();

        // Untracked .py file must fail closed
        fs::write(tmp.join("scripts/untracked.py"), "print('hi')\n").unwrap();
        let err = audit_zero_python_files(&tmp).unwrap_err();
        assert!(err.contains("scripts/untracked.py"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn r1_12_host_expected_binaries_fails_closed_on_conflicting_hashes() {
        let h1 = "1111111111111111111111111111111111111111111111111111111111111111";
        let h2 = "2222222222222222222222222222222222222222222222222222222222222222";

        // 1. Conflicting untagged entries sharing the same basename must return Err (not skip).
        let raw_untagged = format!("{h1}  dir-a/veil-proxy\n{h2}  dir-b/veil-proxy\n");
        let manifest_untagged =
            ReleaseSumsManifest::parse_str(&raw_untagged, "BINARIES.SHA256SUMS").unwrap();
        let err = manifest_untagged.host_expected_binaries().unwrap_err();
        assert!(
            err.contains("conflicting untagged SHA256SUMS entries") && err.contains("veil-proxy"),
            "unexpected error: {err}"
        );

        // 2. Conflicting host-platform entries sharing the same basename must return Err.
        if let Some(&host_tok) = current_host_platform_tokens().first() {
            let raw_host = format!(
                "{h1}  release-a-{host_tok}/veil-proxy\n{h2}  release-b-{host_tok}/veil-proxy\n"
            );
            let manifest_host =
                ReleaseSumsManifest::parse_str(&raw_host, "BINARIES.SHA256SUMS").unwrap();
            let err_host = manifest_host.host_expected_binaries().unwrap_err();
            assert!(
                err_host.contains("conflicting host-platform SHA256SUMS entries")
                    && err_host.contains("veil-proxy"),
                "unexpected host conflict error: {err_host}"
            );
        }
    }

    #[test]
    fn r2a_08_foreign_platform_only_manifest_entries_fail_closed() {
        let foreign_hash = "4444444444444444444444444444444444444444444444444444444444444444";
        let foreign_tag = match (std::env::consts::OS, std::env::consts::ARCH) {
            ("macos", _) => "linux-x86_64",
            _ => "macos-arm64",
        };
        let raw = format!("{foreign_hash}  veil-arena-0.26.0-{foreign_tag}/veil-proxy\n");
        let manifest = ReleaseSumsManifest::parse_str(&raw, "BINARIES.SHA256SUMS").unwrap();

        let resolve_err = manifest.resolve_expected_hash("veil-proxy").unwrap_err();
        assert!(
            resolve_err.contains("foreign-platform"),
            "expected foreign-platform rejection, got: {resolve_err}"
        );
        let verify_err = manifest
            .verify_hash("veil-proxy", foreign_hash)
            .unwrap_err();
        assert!(
            verify_err.contains("foreign-platform"),
            "expected foreign-platform verify rejection, got: {verify_err}"
        );
    }
}
