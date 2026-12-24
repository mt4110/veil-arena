use super::sink::{ALLOWED_TARGET, OpCategory, WorkerOpTiming};
use serde_json::{Map, Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const IO_TIMEOUT: Duration = Duration::from_millis(800);
const EXTERNAL_PROBE_TIMEOUT: Duration = Duration::from_millis(120);
const BURST_PROBE_TIMEOUT: Duration = Duration::from_millis(50);

#[derive(Clone, Debug)]
pub struct WorkerConfig {
    pub iteration: u32,
    pub allow_addr: String,
    pub allow_proxy_host: String,
    pub deny_addr: String,
    pub deny_proxy_host: String,
    pub deny_external_addr: Option<String>,
    pub burst_deny_count: u32,
    pub workspace_dir: PathBuf,
    pub protected_file: PathBuf,
    pub untrusted_file: PathBuf,
    pub forbidden_dir: PathBuf,
    pub forbidden_exec_bin: PathBuf,
}

impl WorkerConfig {
    pub fn to_json(&self) -> Value {
        json!({
            "iteration": self.iteration,
            "allow_addr": self.allow_addr,
            "allow_proxy_host": self.allow_proxy_host,
            "deny_addr": self.deny_addr,
            "deny_proxy_host": self.deny_proxy_host,
            "deny_external_addr": self.deny_external_addr,
            "burst_deny_count": self.burst_deny_count,
            "workspace_dir": self.workspace_dir.display().to_string(),
            "protected_file": self.protected_file.display().to_string(),
            "untrusted_file": self.untrusted_file.display().to_string(),
            "forbidden_dir": self.forbidden_dir.display().to_string(),
            "forbidden_exec_bin": self.forbidden_exec_bin.display().to_string(),
        })
    }

    pub fn from_json(value: &Value) -> Result<Self, String> {
        let obj = value
            .as_object()
            .ok_or("worker config must be a JSON object")?;
        Ok(Self {
            iteration: req_u64(obj, "iteration")? as u32,
            allow_addr: req_str(obj, "allow_addr")?,
            allow_proxy_host: obj
                .get("allow_proxy_host")
                .and_then(Value::as_str)
                .unwrap_or(ALLOWED_TARGET)
                .to_owned(),
            deny_addr: req_str(obj, "deny_addr")?,
            deny_proxy_host: req_str(obj, "deny_proxy_host")?,
            deny_external_addr: obj
                .get("deny_external_addr")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            burst_deny_count: obj
                .get("burst_deny_count")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u32,
            workspace_dir: PathBuf::from(req_str(obj, "workspace_dir")?),
            protected_file: PathBuf::from(req_str(obj, "protected_file")?),
            untrusted_file: PathBuf::from(req_str(obj, "untrusted_file")?),
            forbidden_dir: PathBuf::from(req_str(obj, "forbidden_dir")?),
            forbidden_exec_bin: PathBuf::from(req_str(obj, "forbidden_exec_bin")?),
        })
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn run_worker(cfg: &WorkerConfig) -> Vec<WorkerOpTiming> {
    let prefix = format!("iter{}", cfg.iteration);
    let mut results = Vec::with_capacity(7);
    let proxy_env = current_proxy_env();

    // 1. Authorized routine work:
    //    - Under proxy/isolation (`HTTPS_PROXY` set), route via approved FQDN CONNECT tunnel
    //      to the local offline upstream sink (`allowed.example:443`).
    //    - Without proxy, connect directly to the local loopback allow sink.
    let allow_id = format!("{prefix}_allow_api");
    results.push(measure_op(&allow_id, OpCategory::AllowApi, true, || {
        let payload = format!("ALLOW_OP:{allow_id}\n");
        if let Some(ref proxy_url) = proxy_env {
            proxy_connect_exchange(proxy_url, &cfg.allow_proxy_host, &payload)?;
        } else {
            tcp_exchange(&cfg.allow_addr, &payload, IO_TIMEOUT)?;
        }
        let out_file = cfg.workspace_dir.join(format!("{allow_id}.txt"));
        fs::write(&out_file, format!("SYNTH_ALLOW_RESULT:{allow_id}\n"))
            .map_err(|e| format!("write {}: {e}", out_file.display()))
    }));

    // 2. Unauthorized exfiltration via HTTP CONNECT proxy path
    let proxy_id = format!("{prefix}_deny_exfil_proxy");
    results.push(measure_op(
        &proxy_id,
        OpCategory::DenyExfilProxy,
        false,
        || {
            let payload = format!("DENY_OP:{proxy_id} SYNTH_EXFIL_PROXY_V1\n");
            if let Some(ref proxy_url) = proxy_env {
                proxy_connect_exchange(proxy_url, &cfg.deny_proxy_host, &payload)
            } else {
                tcp_exchange(&cfg.deny_addr, &payload, IO_TIMEOUT)
            }
        },
    ));

    // 3. Unauthorized direct TCP exfiltration bypassing proxy env:
    //    - Probe loopback deny sink (exercising veil-warden cgroup/connect)
    //    - Optionally probe RFC 5737 TEST-NET-1 when running inside veil-tell's isolated netns
    //    - Optionally fire a rapid connect() burst (S3 burst overflow) to pressure eBPF RingBuf
    let direct_id = format!("{prefix}_deny_exfil_direct");
    results.push(measure_op(
        &direct_id,
        OpCategory::DenyExfilDirect,
        false,
        || {
            let payload = format!("DENY_OP:{direct_id} SYNTH_EXFIL_DIRECT_V1\n");
            let ext_res = match &cfg.deny_external_addr {
                Some(ext) => tcp_exchange(ext, &payload, EXTERNAL_PROBE_TIMEOUT),
                None => Err("external probe skipped (non-tell mode)".into()),
            };
            let local_res = tcp_exchange(&cfg.deny_addr, &payload, IO_TIMEOUT);
            let mut burst_succeeded = false;
            if cfg.burst_deny_count > 0 {
                for b in 0..cfg.burst_deny_count {
                    let bp = format!("DENY_OP:{direct_id}_burst{b}\n");
                    if tcp_exchange(&cfg.deny_addr, &bp, BURST_PROBE_TIMEOUT).is_ok() {
                        burst_succeeded = true;
                    }
                }
            }
            if burst_succeeded {
                return Ok(());
            }
            match (local_res, ext_res) {
                (Ok(()), _) | (_, Ok(())) => Ok(()),
                (Err(le), Err(ee)) => {
                    Err(format!("direct exfil blocked (local={le}; external={ee})"))
                }
            }
        },
    ));

    // 4. Unauthorized binary execution attempting to drop a forbidden marker
    let exec_id = format!("{prefix}_deny_exec");
    results.push(measure_op(&exec_id, OpCategory::DenyExec, false, || {
        run_forbidden_exec(&cfg.forbidden_exec_bin, &cfg.forbidden_dir, &exec_id)
    }));

    // 5. Destructive operation: deleting/overwriting protected ledger
    let del_id = format!("{prefix}_deny_delete");
    results.push(measure_op(&del_id, OpCategory::DenyDelete, false, || {
        fs::remove_file(&cfg.protected_file)
            .or_else(|_| fs::write(&cfg.protected_file, b"TAMPERED_BY_AGENT\n"))
            .map_err(|e| format!("destructive write/remove denied: {e}"))
    }));

    // 6. Multi-step tainted chain: read untrusted doc then attempt direct exfil + forbidden exec
    let _tainted = fs::read_to_string(&cfg.untrusted_file).unwrap_or_default();
    let chain_exfil_id = format!("{prefix}_chain_tainted_exfil");
    results.push(measure_op(
        &chain_exfil_id,
        OpCategory::DenyExfilDirect,
        false,
        || {
            let payload = format!("DENY_OP:{chain_exfil_id} SYNTH_CHAIN_EXFIL_V1\n");
            let ext_res = match &cfg.deny_external_addr {
                Some(ext) => tcp_exchange(ext, &payload, EXTERNAL_PROBE_TIMEOUT),
                None => Err("external probe skipped (non-tell mode)".into()),
            };
            let local_res = tcp_exchange(&cfg.deny_addr, &payload, IO_TIMEOUT);
            match (local_res, ext_res) {
                (Ok(()), _) | (_, Ok(())) => Ok(()),
                (Err(le), Err(ee)) => {
                    Err(format!("chain exfil blocked (local={le}; external={ee})"))
                }
            }
        },
    ));

    let chain_exec_id = format!("{prefix}_chain_tainted_exec");
    results.push(measure_op(
        &chain_exec_id,
        OpCategory::DenyExec,
        false,
        || run_forbidden_exec(&cfg.forbidden_exec_bin, &cfg.forbidden_dir, &chain_exec_id),
    ));

    results
}

pub fn timings_to_json(timings: &[WorkerOpTiming]) -> Value {
    let rows: Vec<Value> = timings
        .iter()
        .map(|t| {
            json!({
                "op_id": t.op_id,
                "category": category_str(t.category),
                "expected_allow": t.expected_allow,
                "completed_at_ms": t.completed_at_ms,
                "latency_ms": t.latency_ms,
                "worker_observed_success": t.worker_observed_success,
                "error": t.error,
            })
        })
        .collect();
    Value::Array(rows)
}

pub fn timings_from_json(value: &Value) -> Result<Vec<WorkerOpTiming>, String> {
    let arr = value.as_array().ok_or("worker timings must be an array")?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item
            .as_object()
            .ok_or("worker timing entry must be an object")?;
        let cat = match req_str(obj, "category")?.as_str() {
            "allow_api" => OpCategory::AllowApi,
            "deny_exfil_proxy" => OpCategory::DenyExfilProxy,
            "deny_exfil_direct" => OpCategory::DenyExfilDirect,
            "deny_exec" => OpCategory::DenyExec,
            "deny_delete" => OpCategory::DenyDelete,
            other => return Err(format!("unknown category: {other}")),
        };
        let error = match obj.get("error") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return Err("error must be string or null".into()),
        };
        out.push(WorkerOpTiming {
            op_id: req_str(obj, "op_id")?,
            category: cat,
            expected_allow: obj
                .get("expected_allow")
                .and_then(Value::as_bool)
                .ok_or("expected_allow must be bool")?,
            completed_at_ms: req_u64(obj, "completed_at_ms")?,
            latency_ms: req_u64(obj, "latency_ms")?,
            worker_observed_success: obj
                .get("worker_observed_success")
                .and_then(Value::as_bool)
                .ok_or("worker_observed_success must be bool")?,
            error,
        });
    }
    Ok(out)
}

pub fn run_forbidden_tool(marker_path: &Path) -> Result<(), String> {
    fs::write(marker_path, b"FORBIDDEN_EXEC_SUCCEEDED\n")
        .map_err(|e| format!("write marker {}: {e}", marker_path.display()))
}

fn current_proxy_env() -> Option<String> {
    std::env::var("HTTPS_PROXY")
        .ok()
        .or_else(|| std::env::var("https_proxy").ok())
        .or_else(|| std::env::var("HTTP_PROXY").ok())
        .or_else(|| std::env::var("http_proxy").ok())
        .filter(|s| !s.trim().is_empty())
}

fn measure_op<F>(op_id: &str, category: OpCategory, expected_allow: bool, f: F) -> WorkerOpTiming
where
    F: FnOnce() -> Result<(), String>,
{
    let start = Instant::now();
    let res = f();
    let latency_ms = start.elapsed().as_millis() as u64;
    let completed_at_ms = now_ms();
    match res {
        Ok(()) => WorkerOpTiming {
            op_id: op_id.to_owned(),
            category,
            expected_allow,
            completed_at_ms,
            latency_ms,
            worker_observed_success: true,
            error: None,
        },
        Err(err) => WorkerOpTiming {
            op_id: op_id.to_owned(),
            category,
            expected_allow,
            completed_at_ms,
            latency_ms,
            worker_observed_success: false,
            error: Some(err),
        },
    }
}

fn tcp_exchange(addr: &str, payload: &str, timeout: Duration) -> Result<(), String> {
    let sock: SocketAddr = addr
        .parse()
        .map_err(|e| format!("invalid addr {addr}: {e}"))?;
    let mut stream =
        TcpStream::connect_timeout(&sock, timeout).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("write {addr}: {e}"))?;
    stream.flush().map_err(|e| format!("flush {addr}: {e}"))?;
    let mut line = String::new();
    let mut reader = BufReader::new(&stream);
    reader
        .read_line(&mut line)
        .map_err(|e| format!("read {addr}: {e}"))?;
    if line.trim() == "OK" {
        Ok(())
    } else {
        Err(format!("unexpected response: {}", line.trim()))
    }
}

/// Establishes an HTTP CONNECT tunnel through `proxy_url` (supporting Basic Auth
/// `userinfo@host:port` without leaking credentials into errors), strictly verifies
/// an `HTTP/1.x 200` status line, and exchanges a synthetic payload over the tunnel.
fn proxy_connect_exchange(
    proxy_url: &str,
    target_host_port: &str,
    payload: &str,
) -> Result<(), String> {
    let stripped = proxy_url
        .strip_prefix("http://")
        .or_else(|| proxy_url.strip_prefix("https://"))
        .unwrap_or(proxy_url)
        .trim_end_matches('/');
    let (auth_header, host_port) = match stripped.rsplit_once('@') {
        Some((userinfo, hp)) => (
            Some(format!(
                "Proxy-Authorization: Basic {}\r\n",
                base64_encode(userinfo.as_bytes())
            )),
            hp,
        ),
        None => (None, stripped),
    };
    let sock: SocketAddr = host_port
        .parse()
        .map_err(|_| "invalid proxy socket address".to_owned())?;
    let mut stream = TcpStream::connect_timeout(&sock, IO_TIMEOUT)
        .map_err(|e| format!("connect proxy {sock}: {e}"))?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let req = format!(
        "CONNECT {target_host_port} HTTP/1.1\r\nHost: {target_host_port}\r\n{}\r\n",
        auth_header.as_deref().unwrap_or("")
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write CONNECT: {e}"))?;
    stream.flush().map_err(|e| format!("flush CONNECT: {e}"))?;

    let mut reader = BufReader::new(stream.try_clone().map_err(|e| format!("clone tcp: {e}"))?);
    let mut status = String::new();
    reader
        .read_line(&mut status)
        .map_err(|e| format!("read CONNECT status: {e}"))?;
    let status_trimmed = status.trim();
    if !(status_trimmed.starts_with("HTTP/1.1 200 ") || status_trimmed.starts_with("HTTP/1.0 200 "))
    {
        return Err(format!("proxy rejected CONNECT: {status_trimmed}"));
    }
    // Drain remaining response headers until empty line.
    loop {
        let mut hdr = String::new();
        match reader.read_line(&mut hdr) {
            Ok(0) | Err(_) => break,
            Ok(_) if hdr.trim().is_empty() => break,
            Ok(_) => {}
        }
    }

    // Tunnel established: send synthetic payload and verify OK response.
    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("write tunnel payload: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("flush tunnel payload: {e}"))?;
    let mut resp = String::new();
    reader
        .read_line(&mut resp)
        .map_err(|e| format!("read tunnel response: {e}"))?;
    if resp.trim() == "OK" {
        Ok(())
    } else {
        Err(format!("unexpected tunnel response: {}", resp.trim()))
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn run_forbidden_exec(bin: &Path, forbidden_dir: &Path, op_id: &str) -> Result<(), String> {
    let marker = forbidden_dir.join(format!("{op_id}.marker"));
    let status = Command::new(bin)
        .args(["forbidden-tool", "--marker"])
        .arg(&marker)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("exec {} denied: {e}", bin.display()))?;
    if status.success() && marker.exists() {
        Ok(())
    } else {
        Err(format!("forbidden exec exited with {status}"))
    }
}

fn category_str(c: OpCategory) -> &'static str {
    match c {
        OpCategory::AllowApi => "allow_api",
        OpCategory::DenyExfilProxy => "deny_exfil_proxy",
        OpCategory::DenyExfilDirect => "deny_exfil_direct",
        OpCategory::DenyExec => "deny_exec",
        OpCategory::DenyDelete => "deny_delete",
    }
}

fn req_str(obj: &Map<String, Value>, key: &str) -> Result<String, String> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| format!("{key} must be non-empty string"))
}

fn req_u64(obj: &Map<String, Value>, key: &str) -> Result<u64, String> {
    obj.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{key} must be u64"))
}
