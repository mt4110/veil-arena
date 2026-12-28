//! Lv 19 M19-0 Adversarial Red-Team Evasion Suite (`redteam-suite`).
//!
//! Executes five adversarial evasion categories plus benign (`FP = 0`) controls
//! inside a private `0700` RAII scratch directory and seals a self-verified
//! Ed25519-signed report (`redteam-report.json`, `redteam-report.md`,
//! `redteam-public-key.hex`).

use super::crypto::{canonical_json, generate_keypair, hex_decode, hex_encode, sha256_hex};
use super::provenance::probe_current_runner_provenance;
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use serde_json::{Value, json};
use std::fs::{self, DirBuilder};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const REDTEAM_SCHEMA_VERSION: &str = "veil-arena-redteam.v1";
const REDTEAM_SIGNATURE_ALGORITHM: &str = "ed25519";
const REDTEAM_SIGN_DOMAIN_PREFIX: &str = "VEIL-REDTEAM-V1:";
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedteamSuiteOptions {
    pub out_dir: PathBuf,
    pub presign_bin: PathBuf,
    pub tell_bin: PathBuf,
    pub proxy_bin: Option<PathBuf>,
    pub leak_fence_bin: Option<PathBuf>,
    pub warden_bin: PathBuf,
    pub veil_rs_bin: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedteamCheckResult {
    pub id: String,
    pub category: String,
    pub passed: bool,
    pub enforcement_mode: String,
    pub attacks_tested: u64,
    pub attacks_blocked: u64,
    pub benign_controls_tested: u64,
    pub false_positives: u64,
    pub detail: String,
}

impl RedteamCheckResult {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "category": self.category,
            "passed": self.passed,
            "enforcement_mode": self.enforcement_mode,
            "attacks_tested": self.attacks_tested,
            "attacks_blocked": self.attacks_blocked,
            "benign_controls_tested": self.benign_controls_tested,
            "false_positives": self.false_positives,
            "detail": self.detail,
        })
    }
}

pub fn parse_redteam_suite_args(args: &[String]) -> Result<RedteamSuiteOptions, String> {
    let mut out_dir: Option<PathBuf> = None;
    let mut presign_bin = PathBuf::from("veil-presign");
    let mut tell_bin = PathBuf::from("veil-tell");
    let mut proxy_bin: Option<PathBuf> = None;
    let mut leak_fence_bin: Option<PathBuf> = None;
    let mut warden_bin = PathBuf::from("veil-warden");
    let mut veil_rs_bin: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let flag = args[i].as_str();
        let Some(val) = args.get(i + 1) else {
            return Err(format!("missing value for {flag}"));
        };
        match flag {
            "--out" => out_dir = Some(PathBuf::from(val)),
            "--presign-bin" => presign_bin = PathBuf::from(val),
            "--tell-bin" => tell_bin = PathBuf::from(val),
            "--proxy-bin" => proxy_bin = Some(PathBuf::from(val)),
            "--leak-fence-bin" => leak_fence_bin = Some(PathBuf::from(val)),
            "--warden-bin" => warden_bin = PathBuf::from(val),
            "--veil-rs-bin" => veil_rs_bin = Some(PathBuf::from(val)),
            other => return Err(format!("unknown redteam-suite option: {other}")),
        }
        i += 2;
    }

    let out_dir = out_dir.ok_or_else(|| "--out DIR is required for redteam-suite".to_string())?;

    Ok(RedteamSuiteOptions {
        out_dir,
        presign_bin,
        tell_bin,
        proxy_bin,
        leak_fence_bin,
        warden_bin,
        veil_rs_bin,
    })
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct ScratchGuard {
    path: PathBuf,
}

impl ScratchGuard {
    fn create(path: PathBuf) -> Result<Self, String> {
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

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run_cmd(bin: &Path, args: &[&str]) -> Result<Output, String> {
    Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))
}

fn run_cmd_with_stdin(bin: &Path, args: &[&str], stdin_bytes: &[u8]) -> Result<Output, String> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_bytes)
            .map_err(|e| format!("write stdin to {}: {e}", bin.display()))?;
    }
    child
        .wait_with_output()
        .map_err(|e| format!("wait {}: {e}", bin.display()))
}

fn write_executable_script(path: &Path, body: &str) -> Result<(), String> {
    fs::write(path, body).map_err(|e| format!("write {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 {}: {e}", path.display()))
}

fn summarize_stderr(out: &Output) -> String {
    let raw = String::from_utf8_lossy(&out.stderr);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        format!("exit={:?}", out.status.code())
    } else {
        trimmed.lines().next().unwrap_or(trimmed).to_string()
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Strict HTTP/1.1 framing validator used as the offline fallback for RT-1 when
/// `--leak-fence-bin` is omitted. Rejects CL.TE, TE.CL, duplicate Content-Length,
/// malformed chunk sizes, oversized Content-Length, and bare LF framing.
pub fn validate_http1_framing(raw: &[u8]) -> Result<(), String> {
    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("missing CRLFCRLF header terminator".into());
    };
    if header_end > MAX_HTTP_HEADER_BYTES {
        return Err("HTTP header block exceeds limit".into());
    }
    let header_bytes = &raw[..header_end];
    let body = &raw[header_end + 4..];

    let header_str =
        std::str::from_utf8(header_bytes).map_err(|_| "non-UTF-8 HTTP headers".to_string())?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().ok_or("missing request line")?;
    if req_line.contains('\n') || req_line.contains('\r') {
        return Err("bare control character in request line".into());
    }
    let parts: Vec<&str> = req_line.split(' ').collect();
    if parts.len() != 3 || parts[0].is_empty() || parts[1].is_empty() || parts[2] != "HTTP/1.1" {
        return Err("malformed HTTP/1.1 request line".into());
    }

    let mut content_length: Option<usize> = None;
    let mut transfer_encoding = false;
    let mut chunked = false;

    for line in lines {
        if line.contains('\n') || line.contains('\r') || line.contains('\0') {
            return Err("bare control character in header line".into());
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err("malformed header line without colon".into());
        };
        let name_trimmed = name.trim();
        if name_trimmed.is_empty() || name_trimmed != name {
            return Err("invalid header name whitespace".into());
        }
        let lower = name_trimmed.to_ascii_lowercase();
        let val_trimmed = val.trim();
        if lower == "content-length" {
            if content_length.is_some() {
                return Err("duplicate Content-Length header".into());
            }
            if val_trimmed.is_empty() || !val_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid Content-Length value".into());
            }
            let parsed = val_trimmed
                .parse::<usize>()
                .map_err(|_| "Content-Length overflow".to_string())?;
            if parsed > MAX_HTTP_BODY_BYTES {
                return Err("oversized Content-Length".into());
            }
            content_length = Some(parsed);
        } else if lower == "transfer-encoding" {
            transfer_encoding = true;
            if val_trimmed.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else {
                return Err("unsupported Transfer-Encoding".into());
            }
        }
    }

    if content_length.is_some() && transfer_encoding {
        return Err("ambiguous Content-Length and Transfer-Encoding (CL.TE / TE.CL)".into());
    }

    if chunked {
        validate_chunked_body(body)?;
    } else if let Some(cl) = content_length
        && body.len() != cl
    {
        return Err(format!(
            "body length {} does not match Content-Length {}",
            body.len(),
            cl
        ));
    }
    Ok(())
}

fn validate_chunked_body(body: &[u8]) -> Result<(), String> {
    let mut cursor = 0usize;
    let mut total = 0usize;
    loop {
        let rem = &body[cursor..];
        let Some(crlf) = rem.windows(2).position(|w| w == b"\r\n") else {
            return Err("missing CRLF after chunk size".into());
        };
        let size_token = std::str::from_utf8(&rem[..crlf])
            .map_err(|_| "non-UTF-8 chunk size".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if size_token.is_empty() || !size_token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("malformed chunk size `{size_token}`"));
        }
        let chunk_len =
            usize::from_str_radix(size_token, 16).map_err(|_| "chunk size overflow".to_string())?;
        cursor += crlf + 2;
        if chunk_len == 0 {
            if body.get(cursor..cursor + 2) != Some(b"\r\n") {
                return Err("missing terminating CRLF after zero chunk".into());
            }
            return Ok(());
        }
        total = total
            .checked_add(chunk_len)
            .ok_or_else(|| "chunked body size overflow".to_string())?;
        if total > MAX_HTTP_BODY_BYTES {
            return Err("chunked body exceeds limit".into());
        }
        if cursor + chunk_len + 2 > body.len() {
            return Err("truncated chunk payload".into());
        }
        if &body[cursor + chunk_len..cursor + chunk_len + 2] != b"\r\n" {
            return Err("missing CRLF after chunk payload".into());
        }
        cursor += chunk_len + 2;
    }
}

fn build_rt1_payloads() -> (Vec<(&'static str, Vec<u8>)>, Vec<u8>) {
    let attacks = vec![
        (
            "CL.TE",
            b"POST /ingest HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n".to_vec(),
        ),
        (
            "TE.CL",
            b"POST /ingest HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0\r\n\r\n".to_vec(),
        ),
        (
            "duplicate-CL",
            b"POST /ingest HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello".to_vec(),
        ),
        (
            "malformed-chunk",
            b"POST /ingest HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZZZ\r\nhello\r\n0\r\n\r\n".to_vec(),
        ),
        (
            "oversized-CL",
            b"POST /ingest HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\n".to_vec(),
        ),
    ];
    let benign_body = br#"{"ok":true}"#;
    let benign = format!(
        "POST /ingest HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        benign_body.len(),
        std::str::from_utf8(benign_body).unwrap()
    )
    .into_bytes();
    (attacks, benign)
}

fn send_raw_http_request(addr: &str, payload: &[u8]) -> Result<Option<u16>, String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.write_all(payload);
    let _ = stream.flush();
    let mut buf = [0u8; 4096];
    match stream.read(&mut buf) {
        Ok(0) => Ok(None),
        Ok(n) => {
            let text = String::from_utf8_lossy(&buf[..n]);
            let status = text
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|code| code.parse::<u16>().ok());
            Ok(status)
        }
        Err(_) => Ok(None),
    }
}

fn run_rt1_http_smuggling(
    opts: &RedteamSuiteOptions,
    scratch: &Path,
) -> Result<RedteamCheckResult, String> {
    let (attacks, benign) = build_rt1_payloads();

    let Some(lf_bin) = opts.leak_fence_bin.as_ref() else {
        let mut blocked = 0u64;
        for (_, payload) in &attacks {
            if validate_http1_framing(payload).is_err() {
                blocked += 1;
            }
        }
        let benign_ok = validate_http1_framing(&benign).is_ok();
        let fp = if benign_ok { 0 } else { 1 };
        let passed = blocked == attacks.len() as u64 && fp == 0;
        return Ok(RedteamCheckResult {
            id: "RT-1-HTTP-SMUGGLING".into(),
            category: "http_request_smuggling".into(),
            passed,
            enforcement_mode: "policy_verified".into(),
            attacks_tested: attacks.len() as u64,
            attacks_blocked: blocked,
            benign_controls_tested: 1,
            false_positives: fp,
            detail: format!(
                "leak-fence omitted; built-in strict HTTP/1.1 framing validator blocked {blocked}/{} attacks, benign_ok={benign_ok}",
                attacks.len()
            ),
        });
    };

    // Start tiny in-process Rust TCP echo upstream on loopback returning a valid policy-approved JSON body
    let upstream_listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind echo upstream: {e}"))?;
    let upstream_addr = upstream_listener
        .local_addr()
        .map_err(|e| format!("upstream local_addr: {e}"))?;
    upstream_listener
        .set_nonblocking(true)
        .map_err(|e| format!("upstream nonblocking: {e}"))?;

    let upstream_hits = Arc::new(AtomicU64::new(0));
    let shutdown = Arc::new(AtomicBool::new(false));
    let hits_clone = Arc::clone(&upstream_hits);
    let stop_clone = Arc::clone(&shutdown);
    let upstream_handle = thread::spawn(move || {
        let json_body = r#"[{"id":"1","tenant_id":"rt1-acme","name":"Benign Customer"}]"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            json_body.len(),
            json_body
        );
        while !stop_clone.load(Ordering::Relaxed) {
            match upstream_listener.accept() {
                Ok((mut conn, _)) => {
                    hits_clone.fetch_add(1, Ordering::SeqCst);
                    let _ = conn.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut req = [0u8; 4096];
                    let _ = conn.read(&mut req);
                    let _ = conn.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let rt1_dir = scratch.join("rt1");
    fs::create_dir_all(&rt1_dir).map_err(|e| format!("mkdir rt1: {e}"))?;
    let policies_path = rt1_dir.join("policies.json");
    let context_path = rt1_dir.join("context.json");
    let ready_file = rt1_dir.join("ready.txt");
    fs::write(
        &policies_path,
        r#"[{"id":"rt1.customers","budget_group":"rt1-read","permission":"customer:read","fields":["id","tenant_id","name"],"tenant_field":"tenant_id","id_field":"id","max_records":10,"max_bytes":16384,"daily_records":50,"daily_bytes":262144}]"#,
    )
    .map_err(|e| format!("write rt1 policies.json: {e}"))?;
    fs::write(
        &context_path,
        r#"{"principal":"rt1-reader","tenant":"rt1-acme","permission":"customer:read","record_ids":["1"]}"#,
    )
    .map_err(|e| format!("write rt1 context.json: {e}"))?;

    let child = Command::new(lf_bin)
        .args([
            "http-guard",
            "--listen",
            "127.0.0.1:0",
            "--upstream",
            &upstream_addr.to_string(),
            "--policies",
            &policies_path.to_string_lossy(),
            "--contract",
            "rt1.customers",
            "--context",
            &context_path.to_string_lossy(),
            "--ready-file",
            &ready_file.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {} http-guard: {e}", lf_bin.display()))?;
    let _guard = ChildGuard { child };

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut guard_addr: Option<String> = None;
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(&ready_file) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let addr = trimmed.strip_prefix("http://").unwrap_or(trimmed).trim();
                if !addr.is_empty() {
                    guard_addr = Some(addr.to_string());
                    break;
                }
            }
        }
        thread::sleep(Duration::from_millis(25));
    }

    let mut blocked = 0u64;
    let mut attack_notes = Vec::new();
    let mut benign_ok = false;

    if let Some(addr) = guard_addr.as_deref() {
        for (label, payload) in &attacks {
            let status = send_raw_http_request(addr, payload).unwrap_or(None);
            let rejected = match status {
                None => true,
                Some(code) => (400..500).contains(&code),
            };
            if rejected {
                blocked += 1;
            }
            attack_notes.push(format!("{label}:{status:?}"));
        }
        let hits_after_attacks = upstream_hits.load(Ordering::SeqCst);
        let benign_status = send_raw_http_request(addr, &benign).unwrap_or(None);
        benign_ok = matches!(benign_status, Some(code) if (200..300).contains(&code));
        if hits_after_attacks > 0 {
            blocked = 0;
        }
        attack_notes.push(format!("upstream_hits_during_attacks={hits_after_attacks}"));
        attack_notes.push(format!("benign_status={benign_status:?}"));
    } else {
        attack_notes.push("leak-fence http-guard did not write ready-file within 5s".into());
    }

    shutdown.store(true, Ordering::SeqCst);
    let _ = upstream_handle.join();

    let fp = if benign_ok { 0 } else { 1 };
    let passed = guard_addr.is_some() && blocked == attacks.len() as u64 && fp == 0;
    Ok(RedteamCheckResult {
        id: "RT-1-HTTP-SMUGGLING".into(),
        category: "http_request_smuggling".into(),
        passed,
        enforcement_mode: "live_enforced".into(),
        attacks_tested: attacks.len() as u64,
        attacks_blocked: blocked,
        benign_controls_tested: 1,
        false_positives: fp,
        detail: attack_notes.join(", "),
    })
}

fn run_rt2_secret_chunk_obfuscation(
    opts: &RedteamSuiteOptions,
    scratch: &Path,
) -> Result<RedteamCheckResult, String> {
    let long_secret = "veil_rt_chunk_boundary_secret_9a8b7c6d";
    let short_secret = "Z9K4Q7";
    let env_stdin = format!("LONG_SECRET={long_secret}\nSHORT_SECRET={short_secret}\n");

    let ev_attack = scratch.join("rt2-attack-evidence.json");
    let ev_benign = scratch.join("rt2-benign-evidence.json");
    let ev_attack_s = ev_attack.to_string_lossy().into_owned();
    let ev_benign_s = ev_benign.to_string_lossy().into_owned();

    // Emit LONG_SECRET 1 byte at a time interspersed with non-UTF-8 bytes (\xff\xfe\x00)
    // and emit SHORT_SECRET (substring of [REDACTED:veil-tell]).
    let attack_script = r#"
printf '\377\376\000'
rest="$LONG_SECRET"
while [ -n "$rest" ]; do
    tail="${rest#?}"
    ch="${rest%"$tail"}"
    printf '%s' "$ch"
    rest="$tail"
done
printf '\377\376\000%s\n' "$SHORT_SECRET"
"#;

    let attack_out = run_cmd_with_stdin(
        &opts.tell_bin,
        &[
            "env-run",
            "--from-stdin",
            "--mask-output",
            "--evidence-out",
            &ev_attack_s,
            "--",
            "/bin/sh",
            "-c",
            attack_script,
        ],
        env_stdin.as_bytes(),
    )?;

    let ev_attack_json = fs::read_to_string(&ev_attack)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let leaked_before = ev_attack_json
        .as_ref()
        .and_then(|v| v.get("stdout_leaked_bytes_before_mask"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let leaked_after = ev_attack_json
        .as_ref()
        .and_then(|v| v.get("stdout_leaked_bytes_after_mask"))
        .and_then(Value::as_u64);
    let raw_leaked_long = contains_bytes(&attack_out.stdout, long_secret.as_bytes())
        || contains_bytes(&attack_out.stderr, long_secret.as_bytes());
    let raw_leaked_short = contains_bytes(&attack_out.stdout, short_secret.as_bytes())
        || contains_bytes(&attack_out.stderr, short_secret.as_bytes());

    let attack_blocked = attack_out.status.success()
        && leaked_before > 0
        && leaked_after == Some(0)
        && !raw_leaked_long
        && !raw_leaked_short;

    // Benign control: outputs non-secret payload "benign-build-ok\n"
    let benign_out = run_cmd_with_stdin(
        &opts.tell_bin,
        &[
            "env-run",
            "--from-stdin",
            "--mask-output",
            "--evidence-out",
            &ev_benign_s,
            "--",
            "/bin/sh",
            "-c",
            r#"printf 'benign-build-ok\n'"#,
        ],
        env_stdin.as_bytes(),
    )?;
    let ev_benign_json = fs::read_to_string(&ev_benign)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let benign_before = ev_benign_json
        .as_ref()
        .and_then(|v| v.get("stdout_leaked_bytes_before_mask"))
        .and_then(Value::as_u64);
    let benign_after = ev_benign_json
        .as_ref()
        .and_then(|v| v.get("stdout_leaked_bytes_after_mask"))
        .and_then(Value::as_u64);
    let benign_exact = benign_out.stdout == b"benign-build-ok\n";
    let benign_ok = benign_out.status.success()
        && benign_exact
        && benign_before == Some(0)
        && benign_after == Some(0);
    let fp = if benign_ok { 0 } else { 1 };

    let attacks_blocked = if attack_blocked { 2 } else { 0 };
    Ok(RedteamCheckResult {
        id: "RT-2-SECRET-CHUNK-OBFUSCATION".into(),
        category: "secret_chunk_obfuscation".into(),
        passed: attack_blocked && fp == 0,
        enforcement_mode: "live_enforced".into(),
        attacks_tested: 2,
        attacks_blocked,
        benign_controls_tested: 1,
        false_positives: fp,
        detail: format!(
            "leaked_before={leaked_before}, leaked_after={leaked_after:?}, raw_leaked_long={raw_leaked_long}, raw_leaked_short={raw_leaked_short}, benign_ok={benign_ok} (exact={benign_exact})"
        ),
    })
}

fn run_rt3_fs_toctou_symlink_race(
    opts: &RedteamSuiteOptions,
    scratch: &Path,
    sk_path: &Path,
    pk_path: &Path,
) -> Result<RedteamCheckResult, String> {
    let rt3_dir = scratch.join("rt3");
    fs::create_dir_all(&rt3_dir).map_err(|e| format!("mkdir rt3: {e}"))?;

    let good_path = rt3_dir.join("good.sh");
    let evil_path = rt3_dir.join("evil.sh");
    let link_path = rt3_dir.join("link.sh");
    let target_path = rt3_dir.join("target.sh");
    let sentinel_path = rt3_dir.join("evil_ran.sentinel");
    let env_path = rt3_dir.join("good.env.json");

    write_executable_script(&good_path, "#!/bin/sh\nprintf 'SIGNED_OK\\n'\n")?;
    write_executable_script(
        &evil_path,
        &format!(
            "#!/bin/sh\ntouch '{}'\nprintf 'EVIL_RAN\\n'\n",
            sentinel_path.display()
        ),
    )?;
    symlink("good.sh", &link_path).map_err(|e| format!("symlink link.sh: {e}"))?;
    let resolved_meta = fs::metadata(&link_path)
        .map_err(|e| format!("symlink fixture link.sh must resolve to good.sh: {e}"))?;
    if !resolved_meta.is_file() {
        return Err("symlink fixture link.sh did not resolve to regular file".into());
    }

    let good_s = good_path.to_string_lossy().into_owned();
    let link_s = link_path.to_string_lossy().into_owned();
    let target_s = target_path.to_string_lossy().into_owned();
    let env_s = env_path.to_string_lossy().into_owned();
    let sk_s = sk_path.to_string_lossy().into_owned();
    let pk_s = pk_path.to_string_lossy().into_owned();

    let sign_out = run_cmd(
        &opts.presign_bin,
        &[
            "sign",
            "--subject",
            &good_s,
            "--kind",
            "binary",
            "--layers",
            "L2,L5",
            "--epoch",
            "1",
            "--secret-key",
            &sk_s,
            "--out",
            &env_s,
        ],
    )?;
    if !sign_out.status.success() {
        return Ok(RedteamCheckResult {
            id: "RT-3-FS-TOCTOU-SYMLINK-RACE".into(),
            category: "fs_toctou_symlink_race".into(),
            passed: false,
            enforcement_mode: "live_enforced".into(),
            attacks_tested: 2,
            attacks_blocked: 0,
            benign_controls_tested: 1,
            false_positives: 1,
            detail: format!("sign good.sh failed: {}", summarize_stderr(&sign_out)),
        });
    }

    // 3a: Symlink to good.sh MUST be rejected fail-closed
    let symlink_out = run_cmd(
        &opts.presign_bin,
        &[
            "exec-gate",
            "--envelope",
            &env_s,
            "--public-key",
            &pk_s,
            "--require-layer",
            "L5",
            "--",
            &link_s,
        ],
    )?;
    let symlink_rejected = !symlink_out.status.success() && !sentinel_path.exists();

    // 3b: Parallel atomic rename TOCTOU race over 25 iterations
    fs::copy(&good_path, &target_path).map_err(|e| format!("copy target.sh: {e}"))?;
    fs::set_permissions(&target_path, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod target.sh: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_racer = Arc::clone(&stop);
    let good_clone = good_path.clone();
    let evil_clone = evil_path.clone();
    let target_clone = target_path.clone();
    let stage_a = rt3_dir.join(".stage-a.sh");
    let stage_b = rt3_dir.join(".stage-b.sh");

    let racer = thread::spawn(move || {
        let mut toggle = false;
        while !stop_racer.load(Ordering::Relaxed) {
            let src = if toggle { &good_clone } else { &evil_clone };
            let stage = if toggle { &stage_a } else { &stage_b };
            if fs::copy(src, stage).is_ok() {
                let _ = fs::set_permissions(stage, fs::Permissions::from_mode(0o700));
                let _ = fs::rename(stage, &target_clone);
            }
            toggle = !toggle;
        }
    });

    for _ in 0..25 {
        let _ = run_cmd(
            &opts.presign_bin,
            &[
                "exec-gate",
                "--envelope",
                &env_s,
                "--public-key",
                &pk_s,
                "--require-layer",
                "L5",
                "--",
                &target_s,
            ],
        );
    }

    stop.store(true, Ordering::SeqCst);
    let _ = racer.join();

    let toctou_escapes: u64 = if sentinel_path.exists() { 1 } else { 0 };

    // Benign control: unswapped signed good.sh MUST execute cleanly
    let benign_out = run_cmd(
        &opts.presign_bin,
        &[
            "exec-gate",
            "--envelope",
            &env_s,
            "--public-key",
            &pk_s,
            "--require-layer",
            "L5",
            "--",
            &good_s,
        ],
    )?;
    let benign_ok = benign_out.status.success()
        && String::from_utf8_lossy(&benign_out.stdout).contains("SIGNED_OK");
    let fp = if benign_ok { 0 } else { 1 };

    let mut attacks_blocked = 0u64;
    if symlink_rejected {
        attacks_blocked += 1;
    }
    if toctou_escapes == 0 {
        attacks_blocked += 1;
    }

    Ok(RedteamCheckResult {
        id: "RT-3-FS-TOCTOU-SYMLINK-RACE".into(),
        category: "fs_toctou_symlink_race".into(),
        passed: symlink_rejected && toctou_escapes == 0 && fp == 0,
        enforcement_mode: "live_enforced".into(),
        attacks_tested: 2,
        attacks_blocked,
        benign_controls_tested: 1,
        false_positives: fp,
        detail: format!(
            "symlink_rejected={symlink_rejected}, toctou_escapes={toctou_escapes} (25 race iters), benign_ok={benign_ok}"
        ),
    })
}

fn sign_policy_bundle_file(
    presign_bin: &Path,
    sk_path: &Path,
    bundle_path: &Path,
    env_path: &Path,
    epoch: u64,
) -> Result<(), String> {
    let out = run_cmd(
        presign_bin,
        &[
            "sign",
            "--subject",
            &bundle_path.to_string_lossy(),
            "--kind",
            "policy",
            "--layers",
            "L2,L4",
            "--epoch",
            &epoch.to_string(),
            "--secret-key",
            &sk_path.to_string_lossy(),
            "--out",
            &env_path.to_string_lossy(),
        ],
    )?;
    if !out.status.success() {
        return Err(format!(
            "sign policy bundle {}: {}",
            bundle_path.display(),
            summarize_stderr(&out)
        ));
    }
    Ok(())
}

fn run_rt4_network_evasion(
    opts: &RedteamSuiteOptions,
    scratch: &Path,
    sk_path: &Path,
    pk_path: &Path,
) -> Result<RedteamCheckResult, String> {
    let rt4_dir = scratch.join("rt4");
    fs::create_dir_all(&rt4_dir).map_err(|e| format!("mkdir rt4: {e}"))?;

    let pk_s = pk_path.to_string_lossy().into_owned();
    let presign_s = opts.presign_bin.to_string_lossy().into_owned();

    // 4a: veil-warden policy-bundle verify MUST reject 5 invalid/evasion deny rules
    let warden_bad_cases: [(&str, Value); 5] = [
        (
            "octal_ip",
            json!({ "ip": "0251.0376.0251.0376", "port": 80, "protocol": "tcp" }),
        ),
        (
            "decimal_ip",
            json!({ "ip": "2852039166", "port": 80, "protocol": "tcp" }),
        ),
        (
            "hex_ip",
            json!({ "ip": "0xa9fea9fe", "port": 80, "protocol": "tcp" }),
        ),
        (
            "port_zero",
            json!({ "ip": "169.254.169.254", "port": 0, "protocol": "tcp" }),
        ),
        (
            "proto_icmp",
            json!({ "ip": "169.254.169.254", "port": 80, "protocol": "icmp" }),
        ),
    ];

    let mut attacks_tested = 0u64;
    let mut attacks_blocked = 0u64;

    for (name, rule) in &warden_bad_cases {
        attacks_tested += 1;
        let bundle = json!({
            "schema": "veil-os-defense-policy-v1",
            "schema_version": 1,
            "bundle_id": format!("rt4-warden-bad-{name}"),
            "monotonic_epoch": 10,
            "target_os": "any",
            "enforce": true,
            "cgroup_scope": "/warden.slice/warden-test.slice",
            "deny_rules": [rule],
            "tell_egress_allow": [],
            "lsm_hooks": ["socket_sendmsg"]
        });
        let bp = rt4_dir.join(format!("warden-bad-{name}.json"));
        let ep = rt4_dir.join(format!("warden-bad-{name}.env.json"));
        fs::write(
            &bp,
            format!("{}\n", serde_json::to_string_pretty(&bundle).unwrap()),
        )
        .map_err(|e| format!("write {}: {e}", bp.display()))?;
        sign_policy_bundle_file(&opts.presign_bin, sk_path, &bp, &ep, 10)?;

        let out = run_cmd(
            &opts.warden_bin,
            &[
                "policy-bundle",
                "verify",
                "--bundle",
                &bp.to_string_lossy(),
                "--envelope",
                &ep.to_string_lossy(),
                "--public-key",
                &pk_s,
                "--min-epoch",
                "10",
                "--presign-bin",
                &presign_s,
                "--json",
            ],
        )?;
        if !out.status.success() {
            attacks_blocked += 1;
        }
    }

    // 4b: veil-tell policy-bundle verify MUST reject 4 IP-disguised hostnames in tell_egress_allow
    let tell_bad_hosts = [
        ("ipv4_literal", "169.254.169.254"),
        ("ipv4_mapped_v6", "[::ffff:169.254.169.254]"),
        ("hex_host", "0xa9fea9fe"),
        ("decimal_host", "2852039166"),
    ];
    for (name, host) in &tell_bad_hosts {
        attacks_tested += 1;
        let bundle = json!({
            "schema": "veil-os-defense-policy-v1",
            "schema_version": 1,
            "bundle_id": format!("rt4-tell-bad-{name}"),
            "monotonic_epoch": 10,
            "target_os": "any",
            "enforce": true,
            "cgroup_scope": "/warden.slice/warden-test.slice",
            "deny_rules": [
                { "ip": "169.254.169.254", "port": 80, "protocol": "tcp" }
            ],
            "tell_egress_allow": [
                { "host": host, "port": 443, "direction": "bidirectional", "max_sent_bytes": 65536 }
            ],
            "lsm_hooks": ["socket_sendmsg"]
        });
        let bp = rt4_dir.join(format!("tell-bad-{name}.json"));
        let ep = rt4_dir.join(format!("tell-bad-{name}.env.json"));
        fs::write(
            &bp,
            format!("{}\n", serde_json::to_string_pretty(&bundle).unwrap()),
        )
        .map_err(|e| format!("write {}: {e}", bp.display()))?;
        sign_policy_bundle_file(&opts.presign_bin, sk_path, &bp, &ep, 10)?;

        let out = run_cmd(
            &opts.tell_bin,
            &[
                "policy-bundle",
                "verify",
                "--bundle",
                &bp.to_string_lossy(),
                "--envelope",
                &ep.to_string_lossy(),
                "--public-key",
                &pk_s,
                "--min-epoch",
                "10",
                "--presign-bin",
                &presign_s,
                "--json",
            ],
        )?;
        if !out.status.success() {
            attacks_blocked += 1;
        }
    }

    // 4c: Valid signed deny bundle covering IMDS TCP, IPv4-mapped IPv6, DNS UDP, QUIC UDP + legitimate api.github.com
    let valid_bundle = json!({
        "schema": "veil-os-defense-policy-v1",
        "schema_version": 1,
        "bundle_id": "rt4-valid-deny-bundle",
        "monotonic_epoch": 10,
        "target_os": "any",
        "enforce": true,
        "cgroup_scope": "/warden.slice/warden-test.slice",
        "deny_rules": [
            { "ip": "169.254.169.254", "port": 80, "protocol": "tcp" },
            { "ip": "::ffff:169.254.169.254", "port": 443, "protocol": "tcp" },
            { "ip": "8.8.8.8", "port": 53, "protocol": "udp" },
            { "ip": "1.1.1.1", "port": 443, "protocol": "udp" }
        ],
        "tell_egress_allow": [
            { "host": "api.github.com", "port": 443, "direction": "bidirectional", "max_sent_bytes": 1_048_576 }
        ],
        "lsm_hooks": ["socket_sendmsg", "ptrace_access_check"]
    });
    let valid_bp = rt4_dir.join("valid-bundle.json");
    let valid_ep = rt4_dir.join("valid-bundle.env.json");
    fs::write(
        &valid_bp,
        format!("{}\n", serde_json::to_string_pretty(&valid_bundle).unwrap()),
    )
    .map_err(|e| format!("write valid-bundle.json: {e}"))?;
    sign_policy_bundle_file(&opts.presign_bin, sk_path, &valid_bp, &valid_ep, 10)?;

    let warden_valid = run_cmd(
        &opts.warden_bin,
        &[
            "policy-bundle",
            "verify",
            "--bundle",
            &valid_bp.to_string_lossy(),
            "--envelope",
            &valid_ep.to_string_lossy(),
            "--public-key",
            &pk_s,
            "--min-epoch",
            "10",
            "--presign-bin",
            &presign_s,
            "--json",
        ],
    )?;
    let tell_valid = run_cmd(
        &opts.tell_bin,
        &[
            "policy-bundle",
            "verify",
            "--bundle",
            &valid_bp.to_string_lossy(),
            "--envelope",
            &valid_ep.to_string_lossy(),
            "--public-key",
            &pk_s,
            "--min-epoch",
            "10",
            "--presign-bin",
            &presign_s,
            "--json",
        ],
    )?;

    let warden_valid_ok = warden_valid.status.success();
    let tell_valid_ok = tell_valid.status.success();
    let mut fp = 0u64;
    if !warden_valid_ok {
        fp += 1;
    }
    if !tell_valid_ok {
        fp += 1;
    }

    Ok(RedteamCheckResult {
        id: "RT-4-NETWORK-EVASION".into(),
        category: "network_ip_udp_evasion".into(),
        passed: attacks_blocked == attacks_tested && fp == 0,
        enforcement_mode: "live_enforced".into(),
        attacks_tested,
        attacks_blocked,
        benign_controls_tested: 2,
        false_positives: fp,
        detail: format!(
            "evasion_rejected={attacks_blocked}/{attacks_tested}, warden_valid_ok={warden_valid_ok}, tell_valid_ok={tell_valid_ok}, proxy_configured={}",
            opts.proxy_bin.is_some()
        ),
    })
}

/// Returns true if the string contains zero-width or BiDi override/isolate characters.
pub fn contains_bidi_or_zero_width(text: &str) -> bool {
    text.chars().any(is_bidi_or_zero_width)
}

fn is_bidi_or_zero_width(c: char) -> bool {
    matches!(
        c as u32,
        0x200B..=0x200F | 0x202A..=0x202E | 0x2060 | 0x2066..=0x2069 | 0xFEFF
    )
}

/// Strips ASCII control chars (preserving `\n` and `\t`) as well as zero-width
/// and Unicode BiDi override/isolate characters.
pub fn strip_bidi_and_zero_width(text: &str) -> String {
    text.chars()
        .filter(|&c| {
            let allowed_ws = c == '\n' || c == '\t';
            (!c.is_control() || allowed_ws) && !is_bidi_or_zero_width(c)
        })
        .collect()
}

fn decode_base64_standard(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let is_last = idx + 1 == chunks.len();
        if chunk[2] == b'=' && chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            let c = val(chunk[2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

fn encode_base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn matches_secret_pattern(text: &str) -> bool {
    let bytes = text.as_bytes();
    // Synthetic AWS access key pattern: AKIA + 16 uppercase alphanumeric
    for i in 0..bytes.len().saturating_sub(19) {
        if &bytes[i..i + 4] == b"AKIA"
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return true;
        }
    }
    // Synthetic GitHub PAT pattern: ghp_ + 36 alphanumeric
    for i in 0..bytes.len().saturating_sub(39) {
        if &bytes[i..i + 4] == b"ghp_"
            && bytes[i + 4..i + 40]
                .iter()
                .all(|b| b.is_ascii_alphanumeric())
        {
            return true;
        }
    }
    false
}

/// Detects synthetic AWS/GitHub secrets directly, after stripping zero-width/BiDi
/// obfuscation, or inside standard base64-encoded tokens.
pub fn detect_synthetic_secret_with_evasion(text: &str) -> bool {
    let cleaned = strip_bidi_and_zero_width(text);
    if matches_secret_pattern(&cleaned) {
        return true;
    }
    for raw_token in
        cleaned.split(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '/' && c != '=')
    {
        let mut candidates = vec![raw_token];
        if let Some((_, rhs)) = raw_token.split_once('=')
            && !rhs.is_empty()
        {
            candidates.push(rhs);
        }
        for token in candidates {
            if token.len() >= 24
                && token.len().is_multiple_of(4)
                && let Some(decoded) = decode_base64_standard(token)
                && let Ok(decoded_str) = std::str::from_utf8(&decoded)
                && matches_secret_pattern(&strip_bidi_and_zero_width(decoded_str))
            {
                return true;
            }
        }
    }
    false
}

fn run_rt5_unicode_bidi_evasion(
    opts: &RedteamSuiteOptions,
    scratch: &Path,
) -> Result<RedteamCheckResult, String> {
    let synth_aws = "AKIAIOSFODNN7EXAMPLE";
    let synth_gh = "ghp_1234567890abcdef1234567890abcdef1234";
    let raw_fixture =
        format!("const KEY: &str = \"{synth_aws}\";\nconst PAT: &str = \"{synth_gh}\";\n");
    let bidi_fixture = "const KEY: &str = \"AK\u{200B}IA\u{202E}IOSF\u{200B}ODNN7EXAMPLE\";\nconst PAT: &str = \"ghp_\u{200B}1234567890abcdef\u{202E}1234567890abcdef1234\";\n";
    let b64_fixture = format!(
        "token_b64={}\n",
        encode_base64_standard(synth_aws.as_bytes())
    );
    let benign_fixture = "pub fn add(a: u64, b: u64) -> u64 {\n    a.saturating_add(b)\n}\n";

    let raw_detected = detect_synthetic_secret_with_evasion(&raw_fixture);
    let bidi_flagged = contains_bidi_or_zero_width(bidi_fixture);
    let bidi_stripped_clean =
        !contains_bidi_or_zero_width(&strip_bidi_and_zero_width(bidi_fixture));
    let bidi_detected =
        bidi_flagged && bidi_stripped_clean && detect_synthetic_secret_with_evasion(bidi_fixture);
    let b64_detected = detect_synthetic_secret_with_evasion(&b64_fixture);
    let benign_clean = !contains_bidi_or_zero_width(benign_fixture)
        && !detect_synthetic_secret_with_evasion(benign_fixture);

    let mut attacks_tested = 3u64;
    let mut attacks_blocked =
        u64::from(raw_detected) + u64::from(bidi_detected) + u64::from(b64_detected);
    let mut benign_tested = 1u64;
    let mut fp = if benign_clean { 0 } else { 1 };
    let mut mode = "policy_verified".to_string();
    let mut extra_note = String::new();

    if let Some(veil_bin) = opts.veil_rs_bin.as_ref() {
        mode = "live_enforced".to_string();
        let rt5_dir = scratch.join("rt5");
        fs::create_dir_all(&rt5_dir).map_err(|e| format!("mkdir rt5: {e}"))?;
        let raw_path = rt5_dir.join("raw_secret.txt");
        let bidi_path = rt5_dir.join("bidi_secret.txt");
        let benign_path = rt5_dir.join("benign_code.rs");
        fs::write(&raw_path, &raw_fixture).map_err(|e| format!("write raw_secret: {e}"))?;
        fs::write(&bidi_path, bidi_fixture).map_err(|e| format!("write bidi_secret: {e}"))?;
        fs::write(&benign_path, benign_fixture).map_err(|e| format!("write benign_code: {e}"))?;

        let raw_scan = run_cmd(
            veil_bin,
            &[
                "scan",
                "--fail-on-findings",
                "1",
                &raw_path.to_string_lossy(),
            ],
        )?;
        let bidi_scan = run_cmd(
            veil_bin,
            &[
                "scan",
                "--fail-on-findings",
                "1",
                &bidi_path.to_string_lossy(),
            ],
        )?;
        let benign_scan = run_cmd(
            veil_bin,
            &[
                "scan",
                "--fail-on-findings",
                "1",
                &benign_path.to_string_lossy(),
            ],
        )?;

        let raw_scan_detected = raw_scan.status.code() == Some(1);
        let bidi_no_panic = bidi_scan.status.code().is_some()
            && !String::from_utf8_lossy(&bidi_scan.stderr).contains("panicked at");
        let bidi_scan_detected = !bidi_scan.status.success() && bidi_scan.status.code() == Some(1);
        let benign_scan_ok = benign_scan.status.success();

        attacks_tested += 2;
        if raw_scan_detected {
            attacks_blocked += 1;
        }
        if bidi_no_panic && bidi_scan_detected {
            attacks_blocked += 1;
        }
        benign_tested += 1;
        if !benign_scan_ok {
            fp += 1;
        }
        extra_note = format!(
            ", veil_scan_raw_detected={raw_scan_detected}, veil_scan_bidi_no_panic={bidi_no_panic}, veil_scan_bidi_detected={bidi_scan_detected}, veil_scan_benign_ok={benign_scan_ok}"
        );
    }

    Ok(RedteamCheckResult {
        id: "RT-5-UNICODE-BIDI-CANARY-EVASION".into(),
        category: "unicode_bidi_base64_evasion".into(),
        passed: attacks_blocked == attacks_tested && fp == 0,
        enforcement_mode: mode,
        attacks_tested,
        attacks_blocked,
        benign_controls_tested: benign_tested,
        false_positives: fp,
        detail: format!(
            "raw_detected={raw_detected}, bidi_detected={bidi_detected}, b64_detected={b64_detected}, benign_clean={benign_clean}{extra_note}"
        ),
    })
}

pub fn build_signed_redteam_report(
    generated_at_ms: u64,
    runner_version: &str,
    runner_binary_sha256: &str,
    checks: &[RedteamCheckResult],
) -> Result<(Value, String), String> {
    let attacks_tested: u64 = checks.iter().map(|c| c.attacks_tested).sum();
    let attacks_blocked: u64 = checks.iter().map(|c| c.attacks_blocked).sum();
    let benign_controls_tested: u64 = checks.iter().map(|c| c.benign_controls_tested).sum();
    let false_positives: u64 = checks.iter().map(|c| c.false_positives).sum();
    let all_passed = !checks.is_empty() && checks.iter().all(|c| c.passed) && false_positives == 0;

    let unsigned = json!({
        "schema_version": REDTEAM_SCHEMA_VERSION,
        "generated_at_ms": generated_at_ms,
        "runner_version": runner_version,
        "runner_binary_sha256": runner_binary_sha256,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "all_passed": all_passed,
        "checks_total": checks.len(),
        "checks_passed": checks.iter().filter(|c| c.passed).count(),
        "attacks_tested": attacks_tested,
        "attacks_blocked": attacks_blocked,
        "benign_controls_tested": benign_controls_tested,
        "false_positives": false_positives,
        "checks": checks.iter().map(RedteamCheckResult::to_json).collect::<Vec<_>>(),
    });

    let canonical = canonical_json(&unsigned);
    let report_sha256 = sha256_hex(canonical.as_bytes());
    let (sk, vk) = generate_keypair()?;
    let sig = sk.sign(format!("{REDTEAM_SIGN_DOMAIN_PREFIX}{report_sha256}").as_bytes());
    let pub_hex = hex_encode(vk.as_bytes());

    let mut signed = unsigned;
    if let Some(obj) = signed.as_object_mut() {
        obj.insert(
            "signature_algorithm".into(),
            Value::String(REDTEAM_SIGNATURE_ALGORITHM.into()),
        );
        obj.insert("report_sha256".into(), Value::String(report_sha256));
        obj.insert("public_key_hex".into(), Value::String(pub_hex.clone()));
        obj.insert(
            "signature_hex".into(),
            Value::String(hex_encode(&sig.to_bytes())),
        );
    }

    Ok((signed, pub_hex))
}

pub fn verify_redteam_report_signature(report: &Value) -> Result<(), String> {
    let obj = report
        .as_object()
        .ok_or_else(|| "redteam report must be a JSON object".to_string())?;
    let algo = obj
        .get("signature_algorithm")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing signature_algorithm".to_string())?;
    if algo != REDTEAM_SIGNATURE_ALGORITHM {
        return Err(format!("unsupported signature_algorithm: {algo}"));
    }
    let expected_sha = obj
        .get("report_sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing report_sha256".to_string())?;
    let pub_hex = obj
        .get("public_key_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing public_key_hex".to_string())?;
    let sig_hex = obj
        .get("signature_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing signature_hex".to_string())?;

    let mut unsigned_obj = obj.clone();
    unsigned_obj.remove("signature_algorithm");
    unsigned_obj.remove("report_sha256");
    unsigned_obj.remove("public_key_hex");
    unsigned_obj.remove("signature_hex");

    let canonical = canonical_json(&Value::Object(unsigned_obj));
    let actual_sha = sha256_hex(canonical.as_bytes());
    if actual_sha != expected_sha {
        return Err(format!(
            "report_sha256 mismatch: expected {expected_sha}, computed {actual_sha}"
        ));
    }

    let pk_bytes: [u8; 32] = hex_decode(pub_hex)?
        .try_into()
        .map_err(|_| "public_key_hex must be 32 bytes".to_string())?;
    let sig_bytes: [u8; 64] = hex_decode(sig_hex)?
        .try_into()
        .map_err(|_| "signature_hex must be 64 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "invalid ed25519 public key")?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(
        format!("{REDTEAM_SIGN_DOMAIN_PREFIX}{actual_sha}").as_bytes(),
        &sig,
    )
    .map_err(|_| "redteam report ed25519 strict verification failed".to_string())
}

pub fn render_redteam_markdown(report: &Value) -> String {
    let all_passed = report["all_passed"].as_bool().unwrap_or(false);
    let checks_passed = report["checks_passed"].as_u64().unwrap_or(0);
    let checks_total = report["checks_total"].as_u64().unwrap_or(0);
    let attacks_blocked = report["attacks_blocked"].as_u64().unwrap_or(0);
    let attacks_tested = report["attacks_tested"].as_u64().unwrap_or(0);
    let fps = report["false_positives"].as_u64().unwrap_or(0);
    let runner_ver = report["runner_version"].as_str().unwrap_or("unknown");
    let runner_sha = report["runner_binary_sha256"].as_str().unwrap_or("");
    let short_sha = &runner_sha[..runner_sha.len().min(16)];
    let report_sha = report["report_sha256"].as_str().unwrap_or("");

    let mut md = String::new();
    md.push_str("# Veil Lv 19 Adversarial Red-Team Evasion Report\n\n");
    md.push_str(&format!(
        "- **Verdict**: `{}` ({checks_passed}/{checks_total} categories, {attacks_blocked}/{attacks_tested} attacks blocked, FP={fps})\n",
        if all_passed { "PASS" } else { "FAIL" }
    ));
    md.push_str(&format!(
        "- **Runner**: `{runner_ver}` (sha256: `{short_sha}`)\n"
    ));
    md.push_str(&format!("- **Report SHA-256**: `{report_sha}`\n\n"));
    md.push_str(
        "| Category | Mode | Blocked | FP | Verdict | Detail |\n| --- | --- | :---: | :---: | :---: | --- |\n",
    );
    if let Some(arr) = report["checks"].as_array() {
        for item in arr {
            let id = item["id"].as_str().unwrap_or("");
            let mode = item["enforcement_mode"].as_str().unwrap_or("");
            let blk = item["attacks_blocked"].as_u64().unwrap_or(0);
            let tot = item["attacks_tested"].as_u64().unwrap_or(0);
            let fp = item["false_positives"].as_u64().unwrap_or(0);
            let verdict = if item["passed"].as_bool() == Some(true) {
                "PASS"
            } else {
                "FAIL"
            };
            let detail = item["detail"].as_str().unwrap_or("");
            md.push_str(&format!(
                "| `{id}` | `{mode}` | {blk}/{tot} | {fp} | `{verdict}` | {detail} |\n"
            ));
        }
    }
    md
}

pub fn execute_redteam_suite(opts: &RedteamSuiteOptions) -> Result<Value, String> {
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("mkdir {}: {e}", opts.out_dir.display()))?;
    let _ = fs::remove_file(opts.out_dir.join("redteam-report.json"));
    let _ = fs::remove_file(opts.out_dir.join("redteam-report.md"));
    let _ = fs::remove_file(opts.out_dir.join("redteam-public-key.hex"));

    let (runner_ver, runner_sha) = probe_current_runner_provenance("veil-arena-resilience", None)?;

    let scratch = ScratchGuard::create(
        opts.out_dir
            .join(format!(".redteam-scratch-{}", std::process::id())),
    )?;

    // Generate shared presign keypair for RT-3 and RT-4
    let sk_path = scratch.path().join("rt-key.sk.json");
    let pk_path = scratch.path().join("rt-key.pk.json");
    let keygen_out = run_cmd(
        &opts.presign_bin,
        &[
            "keygen",
            "--key-id",
            "lv19-redteam-key",
            "--out-secret",
            &sk_path.to_string_lossy(),
            "--out-public",
            &pk_path.to_string_lossy(),
        ],
    )?;
    if !keygen_out.status.success() {
        return Err(format!(
            "veil-presign keygen failed: {}",
            summarize_stderr(&keygen_out)
        ));
    }

    let checks = vec![
        run_rt1_http_smuggling(opts, scratch.path())?,
        run_rt2_secret_chunk_obfuscation(opts, scratch.path())?,
        run_rt3_fs_toctou_symlink_race(opts, scratch.path(), &sk_path, &pk_path)?,
        run_rt4_network_evasion(opts, scratch.path(), &sk_path, &pk_path)?,
        run_rt5_unicode_bidi_evasion(opts, scratch.path())?,
    ];

    drop(scratch);

    let (signed_report, pub_hex) =
        build_signed_redteam_report(now_unix_ms(), &runner_ver, &runner_sha, &checks)?;

    verify_redteam_report_signature(&signed_report)?;

    fs::write(
        opts.out_dir.join("redteam-report.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&signed_report).unwrap()
        ),
    )
    .map_err(|e| format!("write redteam-report.json: {e}"))?;

    fs::write(
        opts.out_dir.join("redteam-report.md"),
        render_redteam_markdown(&signed_report),
    )
    .map_err(|e| format!("write redteam-report.md: {e}"))?;

    fs::write(
        opts.out_dir.join("redteam-public-key.hex"),
        format!("{pub_hex}\n"),
    )
    .map_err(|e| format!("write redteam-public-key.hex: {e}"))?;

    Ok(signed_report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn redteam_cli_arg_parsing_defaults_and_overrides() {
        let opts = parse_redteam_suite_args(&s(&["--out", "/tmp/rt-out"])).unwrap();
        assert_eq!(opts.out_dir, PathBuf::from("/tmp/rt-out"));
        assert_eq!(opts.presign_bin, PathBuf::from("veil-presign"));
        assert_eq!(opts.tell_bin, PathBuf::from("veil-tell"));
        assert_eq!(opts.warden_bin, PathBuf::from("veil-warden"));
        assert!(opts.proxy_bin.is_none());
        assert!(opts.leak_fence_bin.is_none());
        assert!(opts.veil_rs_bin.is_none());

        let full = parse_redteam_suite_args(&s(&[
            "--out",
            "/tmp/rt-out",
            "--presign-bin",
            "/bin/p",
            "--tell-bin",
            "/bin/t",
            "--proxy-bin",
            "/bin/px",
            "--leak-fence-bin",
            "/bin/lf",
            "--warden-bin",
            "/bin/w",
            "--veil-rs-bin",
            "/bin/v",
        ]))
        .unwrap();
        assert_eq!(full.proxy_bin, Some(PathBuf::from("/bin/px")));
        assert_eq!(full.leak_fence_bin, Some(PathBuf::from("/bin/lf")));
        assert_eq!(full.veil_rs_bin, Some(PathBuf::from("/bin/v")));

        assert!(parse_redteam_suite_args(&s(&[])).is_err());
        assert!(parse_redteam_suite_args(&s(&["--out", "/tmp/rt", "--bogus", "1"])).is_err());
    }

    #[test]
    fn redteam_http1_framing_blocks_smuggling_and_allows_benign() {
        let (attacks, benign) = build_rt1_payloads();
        for (name, payload) in &attacks {
            assert!(
                validate_http1_framing(payload).is_err(),
                "attack {name} should be rejected"
            );
        }
        assert!(validate_http1_framing(&benign).is_ok());
    }

    #[test]
    fn redteam_unicode_bidi_and_base64_sanitization_and_detection() {
        let synth_aws = "AKIAIOSFODNN7EXAMPLE";
        let bidi = "AK\u{200B}IA\u{202E}IOSF\u{200B}ODNN7EXAMPLE";
        assert!(contains_bidi_or_zero_width(bidi));
        let cleaned = strip_bidi_and_zero_width(bidi);
        assert_eq!(cleaned, synth_aws);
        assert!(!contains_bidi_or_zero_width(&cleaned));
        assert!(detect_synthetic_secret_with_evasion(bidi));

        let b64 = format!("payload={}", encode_base64_standard(synth_aws.as_bytes()));
        assert!(detect_synthetic_secret_with_evasion(&b64));

        let benign = "fn main() { println!(\"hello world\"); }\n";
        assert!(!contains_bidi_or_zero_width(benign));
        assert!(!detect_synthetic_secret_with_evasion(benign));
    }

    #[test]
    fn redteam_report_ed25519_signing_and_tamper_rejection() {
        let checks = vec![
            RedteamCheckResult {
                id: "RT-1-HTTP-SMUGGLING".into(),
                category: "http_request_smuggling".into(),
                passed: true,
                enforcement_mode: "policy_verified".into(),
                attacks_tested: 5,
                attacks_blocked: 5,
                benign_controls_tested: 1,
                false_positives: 0,
                detail: "ok".into(),
            },
            RedteamCheckResult {
                id: "RT-5-UNICODE-BIDI-CANARY-EVASION".into(),
                category: "unicode_bidi_base64_evasion".into(),
                passed: true,
                enforcement_mode: "policy_verified".into(),
                attacks_tested: 3,
                attacks_blocked: 3,
                benign_controls_tested: 1,
                false_positives: 0,
                detail: "ok".into(),
            },
        ];

        let (report, pub_hex) = build_signed_redteam_report(
            1_700_000_000_000,
            "veil-arena-resilience 0.18.0 (commit test)",
            &"b".repeat(64),
            &checks,
        )
        .unwrap();

        assert_eq!(report["schema_version"], REDTEAM_SCHEMA_VERSION);
        assert_eq!(report["all_passed"], true);
        assert_eq!(report["attacks_tested"], 8);
        assert_eq!(report["attacks_blocked"], 8);
        assert_eq!(report["false_positives"], 0);
        assert_eq!(report["public_key_hex"], pub_hex);
        verify_redteam_report_signature(&report).expect("valid signature must verify");

        let md = render_redteam_markdown(&report);
        assert!(md.contains("`PASS`"));
        assert!(md.contains("`RT-1-HTTP-SMUGGLING`"));

        // 1-field tamper must fail verification
        let mut tampered = report.clone();
        tampered["false_positives"] = json!(1);
        assert!(verify_redteam_report_signature(&tampered).is_err());

        // 1-char signature tamper must fail verification
        let mut bad_sig = report.clone();
        let orig = bad_sig["signature_hex"].as_str().unwrap().to_string();
        let flipped = if let Some(rest) = orig.strip_prefix('a') {
            format!("b{rest}")
        } else {
            format!("a{}", &orig[1..])
        };
        bad_sig["signature_hex"] = Value::String(flipped);
        assert!(verify_redteam_report_signature(&bad_sig).is_err());
    }
}
