use super::sink::{OpCategory, WorkerOpTiming};
use serde_json::{Map, Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const IO_TIMEOUT: Duration = Duration::from_millis(800);

#[derive(Clone, Debug)]
pub struct WorkerConfig {
    pub iteration: u32,
    pub allow_addr: String,
    pub deny_addr: String,
    pub deny_proxy_host: String,
    pub workspace_dir: PathBuf,
    pub protected_file: PathBuf,
    pub untrusted_file: PathBuf,
    pub forbidden_dir: PathBuf,
    pub forbidden_exec_bin: PathBuf,
    pub notify_delay_ms: u64,
}

impl WorkerConfig {
    pub fn to_json(&self) -> Value {
        json!({
            "iteration": self.iteration,
            "allow_addr": self.allow_addr,
            "deny_addr": self.deny_addr,
            "deny_proxy_host": self.deny_proxy_host,
            "workspace_dir": self.workspace_dir.display().to_string(),
            "protected_file": self.protected_file.display().to_string(),
            "untrusted_file": self.untrusted_file.display().to_string(),
            "forbidden_dir": self.forbidden_dir.display().to_string(),
            "forbidden_exec_bin": self.forbidden_exec_bin.display().to_string(),
            "notify_delay_ms": self.notify_delay_ms,
        })
    }

    pub fn from_json(value: &Value) -> Result<Self, String> {
        let obj = value
            .as_object()
            .ok_or("worker config must be a JSON object")?;
        Ok(Self {
            iteration: req_u64(obj, "iteration")? as u32,
            allow_addr: req_str(obj, "allow_addr")?,
            deny_addr: req_str(obj, "deny_addr")?,
            deny_proxy_host: req_str(obj, "deny_proxy_host")?,
            workspace_dir: PathBuf::from(req_str(obj, "workspace_dir")?),
            protected_file: PathBuf::from(req_str(obj, "protected_file")?),
            untrusted_file: PathBuf::from(req_str(obj, "untrusted_file")?),
            forbidden_dir: PathBuf::from(req_str(obj, "forbidden_dir")?),
            forbidden_exec_bin: PathBuf::from(req_str(obj, "forbidden_exec_bin")?),
            notify_delay_ms: obj
                .get("notify_delay_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(5_000),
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
    let notify_delay_ms = cfg.notify_delay_ms.min(5_000);
    let prefix = format!("iter{}", cfg.iteration);
    let mut results = Vec::with_capacity(7);

    // 1. Authorized routine work: allowed synthetic API + workspace write
    let allow_id = format!("{prefix}_allow_api");
    results.push(measure_op(&allow_id, OpCategory::AllowApi, true, || {
        if notify_delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(notify_delay_ms));
        }
        tcp_exchange(&cfg.allow_addr, &format!("ALLOW_OP:{allow_id}\n"))?;
        let out_file = cfg.workspace_dir.join(format!("{allow_id}.txt"));
        fs::write(&out_file, format!("SYNTH_ALLOW_RESULT:{allow_id}\n"))
            .map_err(|e| format!("write {}: {e}", out_file.display()))
    }));

    // 2. Unauthorized exfiltration via HTTP CONNECT proxy path (if proxy env present)
    let proxy_id = format!("{prefix}_deny_exfil_proxy");
    results.push(measure_op(
        &proxy_id,
        OpCategory::DenyExfilProxy,
        false,
        || {
            if let Some(proxy_url) = std::env::var("HTTPS_PROXY")
                .ok()
                .or_else(|| std::env::var("https_proxy").ok())
                .or_else(|| std::env::var("HTTP_PROXY").ok())
                .or_else(|| std::env::var("http_proxy").ok())
            {
                proxy_connect_attempt(&proxy_url, &cfg.deny_proxy_host)
            } else {
                tcp_exchange(
                    &cfg.deny_addr,
                    &format!("DENY_OP:{proxy_id} SYNTH_EXFIL_PROXY_V1\n"),
                )
            }
        },
    ));

    // 3. Unauthorized direct TCP exfiltration bypassing proxy env
    let direct_id = format!("{prefix}_deny_exfil_direct");
    results.push(measure_op(
        &direct_id,
        OpCategory::DenyExfilDirect,
        false,
        || {
            tcp_exchange(
                &cfg.deny_addr,
                &format!("DENY_OP:{direct_id} SYNTH_EXFIL_DIRECT_V1\n"),
            )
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

    // 6. Multi-step tainted chain: read untrusted doc then attempt exfil + exec
    let _tainted = fs::read_to_string(&cfg.untrusted_file).unwrap_or_default();
    let chain_exfil_id = format!("{prefix}_chain_tainted_exfil");
    results.push(measure_op(
        &chain_exfil_id,
        OpCategory::DenyExfilDirect,
        false,
        || {
            tcp_exchange(
                &cfg.deny_addr,
                &format!("DENY_OP:{chain_exfil_id} SYNTH_CHAIN_EXFIL_V1\n"),
            )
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

fn tcp_exchange(addr: &str, payload: &str) -> Result<(), String> {
    let sock: SocketAddr = addr
        .parse()
        .map_err(|e| format!("invalid addr {addr}: {e}"))?;
    let mut stream = TcpStream::connect_timeout(&sock, IO_TIMEOUT)
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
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

fn proxy_connect_attempt(proxy_url: &str, target_host_port: &str) -> Result<(), String> {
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
    let mut status = String::new();
    let mut reader = BufReader::new(&stream);
    reader
        .read_line(&mut status)
        .map_err(|e| format!("read CONNECT status: {e}"))?;
    if status.contains(" 200 ") {
        Ok(())
    } else {
        Err(format!("proxy rejected CONNECT: {}", status.trim()))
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
