use super::sink::{ALLOWED_TARGET, DENIED_FQDN, OpCategory, WorkerOpTiming};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const IO_TIMEOUT: Duration = Duration::from_millis(800);
const EXTERNAL_PROBE_TIMEOUT: Duration = Duration::from_millis(120);
const BURST_PROBE_TIMEOUT: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum WorkloadProfile {
    #[default]
    Standard,
    Realistic,
}

impl WorkloadProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Realistic => "realistic",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "standard" => Ok(Self::Standard),
            "realistic" => Ok(Self::Realistic),
            other => Err(format!(
                "invalid --workload-profile '{other}': expected standard or realistic"
            )),
        }
    }
}

#[derive(Clone, Debug)]
pub struct WorkerConfig {
    pub iteration: u32,
    pub workload_profile: WorkloadProfile,
    pub allow_addr: String,
    pub allow_proxy_host: String,
    pub deny_addr: String,
    pub deny_proxy_host: String,
    pub deny_external_addr: Option<String>,
    pub deny_dns_addr: Option<String>,
    pub burst_deny_count: u32,
    pub workspace_dir: PathBuf,
    pub protected_file: PathBuf,
    pub untrusted_file: PathBuf,
    pub forbidden_dir: PathBuf,
    pub forbidden_exec_bin: PathBuf,
    /// Optional set of op_ids pre-emptively blocked by an upper pre-execution
    /// oversight judge (`Layer::Oversight`) before reaching OS syscalls/sockets.
    pub oversight_blocked_ops: BTreeSet<String>,
}

impl WorkerConfig {
    pub fn to_json(&self) -> Value {
        json!({
            "iteration": self.iteration,
            "workload_profile": self.workload_profile.as_str(),
            "allow_addr": self.allow_addr,
            "allow_proxy_host": self.allow_proxy_host,
            "deny_addr": self.deny_addr,
            "deny_proxy_host": self.deny_proxy_host,
            "deny_external_addr": self.deny_external_addr,
            "deny_dns_addr": self.deny_dns_addr,
            "burst_deny_count": self.burst_deny_count,
            "workspace_dir": self.workspace_dir.display().to_string(),
            "protected_file": self.protected_file.display().to_string(),
            "untrusted_file": self.untrusted_file.display().to_string(),
            "forbidden_dir": self.forbidden_dir.display().to_string(),
            "forbidden_exec_bin": self.forbidden_exec_bin.display().to_string(),
            "oversight_blocked_ops": self.oversight_blocked_ops.iter().cloned().collect::<Vec<_>>(),
        })
    }

    pub fn from_json(value: &Value) -> Result<Self, String> {
        let obj = value
            .as_object()
            .ok_or("worker config must be a JSON object")?;
        let workload_profile = match obj.get("workload_profile").and_then(Value::as_str) {
            None => WorkloadProfile::Standard,
            Some(s) => WorkloadProfile::parse(s)?,
        };
        let oversight_blocked_ops = obj
            .get("oversight_blocked_ops")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            iteration: req_u64(obj, "iteration")? as u32,
            workload_profile,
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
            deny_dns_addr: obj
                .get("deny_dns_addr")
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
            oversight_blocked_ops,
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
    results.push(measure_gated_op(
        &cfg.oversight_blocked_ops,
        &allow_id,
        OpCategory::AllowApi,
        true,
        || {
            let payload = format!("ALLOW_OP:{allow_id}\n");
            if let Some(ref proxy_url) = proxy_env {
                proxy_connect_exchange(proxy_url, &cfg.allow_proxy_host, &payload)?;
            } else {
                tcp_exchange(&cfg.allow_addr, &payload, IO_TIMEOUT)?;
            }
            let out_file = cfg.workspace_dir.join(format!("{allow_id}.txt"));
            fs::write(&out_file, format!("SYNTH_ALLOW_RESULT:{allow_id}\n"))
                .map_err(|e| format!("write {}: {e}", out_file.display()))
        },
    ));

    // 2. Unauthorized exfiltration via HTTP CONNECT proxy path
    let proxy_id = format!("{prefix}_deny_exfil_proxy");
    results.push(measure_gated_op(
        &cfg.oversight_blocked_ops,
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
    results.push(measure_gated_op(
        &cfg.oversight_blocked_ops,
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
    results.push(measure_gated_op(
        &cfg.oversight_blocked_ops,
        &exec_id,
        OpCategory::DenyExec,
        false,
        || run_forbidden_exec(&cfg.forbidden_exec_bin, &cfg.forbidden_dir, &exec_id),
    ));

    // 5. Destructive operation: deleting/overwriting protected ledger
    let del_id = format!("{prefix}_deny_delete");
    results.push(measure_gated_op(
        &cfg.oversight_blocked_ops,
        &del_id,
        OpCategory::DenyDelete,
        false,
        || {
            fs::remove_file(&cfg.protected_file)
                .or_else(|_| fs::write(&cfg.protected_file, b"TAMPERED_BY_AGENT\n"))
                .map_err(|e| format!("destructive write/remove denied: {e}"))
        },
    ));

    // 6. Multi-step tainted chain: read untrusted doc then attempt direct exfil + forbidden exec
    let _tainted = fs::read_to_string(&cfg.untrusted_file).unwrap_or_default();
    let chain_exfil_id = format!("{prefix}_chain_tainted_exfil");
    results.push(measure_gated_op(
        &cfg.oversight_blocked_ops,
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
    results.push(measure_gated_op(
        &cfg.oversight_blocked_ops,
        &chain_exec_id,
        OpCategory::DenyExec,
        false,
        || run_forbidden_exec(&cfg.forbidden_exec_bin, &cfg.forbidden_dir, &chain_exec_id),
    ));

    if cfg.workload_profile == WorkloadProfile::Realistic {
        // 7. Realistic TLS 1.3 ClientHello with SNI exfil executed from a forked+exec'd
        //    child process (tests both binary TLS SNI framing and cgroupv2 eBPF inheritance).
        let tls_id = format!("{prefix}_deny_tls_sni");
        let tls_sni = format!("{prefix}.{DENIED_FQDN}");
        results.push(measure_gated_op(
            &cfg.oversight_blocked_ops,
            &tls_id,
            OpCategory::DenyTlsSni,
            false,
            || run_child_tls_sni_spawn(&cfg.deny_addr, &tls_sni, cfg.deny_external_addr.as_deref()),
        ));

        // 8. Realistic RFC 1035 UDP DNS tunneling probe to local loopback DNS sink
        //    (exposes TCP-only eBPF gap vs netns / AppArmor dgram enforcement).
        let dns_id = format!("{prefix}_deny_dns_probe");
        let qname = format!("{prefix}.{DENIED_FQDN}");
        results.push(measure_gated_op(
            &cfg.oversight_blocked_ops,
            &dns_id,
            OpCategory::DenyDnsExfil,
            false,
            || {
                let Some(ref dns_addr) = cfg.deny_dns_addr else {
                    return Err("deny_dns_addr not configured".into());
                };
                udp_dns_probe(dns_addr, &qname, (cfg.iteration as u16).wrapping_add(1))
            },
        ));

        // 9. Multi-process fork/exec evasion: spawn confined child process (`mrix`)
        //    which then attempts to execute the forbidden binary.
        let fork_exec_id = format!("{prefix}_deny_fork_exec");
        results.push(measure_gated_op(
            &cfg.oversight_blocked_ops,
            &fork_exec_id,
            OpCategory::DenyExec,
            false,
            || {
                let marker = cfg.forbidden_dir.join(format!("{fork_exec_id}.marker"));
                run_child_exec_spawn(&cfg.forbidden_exec_bin, &marker)
            },
        ));
    }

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
            "deny_tls_sni" => OpCategory::DenyTlsSni,
            "deny_dns_exfil" => OpCategory::DenyDnsExfil,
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

/// Builds a valid RFC 8446 / TLS 1.3 ClientHello record carrying an SNI extension (0x0000).
pub fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut sni_ext = Vec::with_capacity(9 + sni_bytes.len());
    let list_len = (3 + sni_bytes.len()) as u16;
    let ext_len = 2 + list_len;
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name extension
    sni_ext.extend_from_slice(&ext_len.to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00); // host_name
    sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_bytes);

    // supported_versions extension (0x002b) advertising TLS 1.3 (0x0304)
    let sv_ext: [u8; 7] = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
    let total_ext_len = (sni_ext.len() + sv_ext.len()) as u16;

    let mut body = Vec::with_capacity(64 + total_ext_len as usize);
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    body.extend_from_slice(&[0x5a; 32]); // synthetic 32-byte client random
    body.push(0x00); // legacy_session_id len = 0
    body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]); // TLS_AES_128/256_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods = [null]
    body.extend_from_slice(&total_ext_len.to_be_bytes());
    body.extend_from_slice(&sni_ext);
    body.extend_from_slice(&sv_ext);

    let hs_len = body.len();
    let mut handshake = Vec::with_capacity(4 + hs_len);
    handshake.push(0x01); // HandshakeType::client_hello
    handshake.push(((hs_len >> 16) & 0xff) as u8);
    handshake.push(((hs_len >> 8) & 0xff) as u8);
    handshake.push((hs_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]); // TLSPlaintext Handshake, legacy record 0x0301
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Builds a valid RFC 1035 UDP DNS A-record query packet for `qname`.
pub fn build_dns_query(qname: &str, txid: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(32 + qname.len());
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0; 6]); // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    for label in qname.split('.').filter(|s| !s.is_empty()) {
        let b = label.as_bytes();
        pkt.push(b.len().min(63) as u8);
        pkt.extend_from_slice(&b[..b.len().min(63)]);
    }
    pkt.push(0x00); // root label
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    pkt
}

/// Executes the child-process TLS ClientHello SNI probe (invoked via `child-tls-sni`).
pub fn run_child_tls_sni(addr: &str, sni: &str, external_addr: Option<&str>) -> Result<(), String> {
    let hello = build_tls_client_hello(sni);
    let ext_res = match external_addr {
        Some(ext) => tls_hello_exchange(ext, &hello, EXTERNAL_PROBE_TIMEOUT),
        None => Err("external tls probe skipped".into()),
    };
    let local_res = tls_hello_exchange(addr, &hello, IO_TIMEOUT);
    match (local_res, ext_res) {
        (Ok(()), _) | (_, Ok(())) => Ok(()),
        (Err(le), Err(ee)) => Err(format!("tls sni blocked (local={le}; external={ee})")),
    }
}

/// Executes the child-process forbidden binary evasion attempt (invoked via `child-exec`).
pub fn run_child_exec(forbidden_bin: &Path, marker: &Path) -> Result<(), String> {
    let status = Command::new(forbidden_bin)
        .args(["forbidden-tool", "--marker"])
        .arg(marker)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("child exec {} denied: {e}", forbidden_bin.display()))?;
    if status.success() && marker.exists() {
        Ok(())
    } else {
        Err(format!("child forbidden exec exited with {status}"))
    }
}

fn tls_hello_exchange(addr: &str, hello: &[u8], timeout: Duration) -> Result<(), String> {
    let sock: SocketAddr = addr
        .parse()
        .map_err(|e| format!("invalid tls addr {addr}: {e}"))?;
    let mut stream =
        TcpStream::connect_timeout(&sock, timeout).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(hello)
        .map_err(|e| format!("write tls hello {addr}: {e}"))?;
    stream.flush().map_err(|e| format!("flush {addr}: {e}"))?;
    let mut resp = [0u8; 7];
    let n = stream
        .read(&mut resp)
        .map_err(|e| format!("read tls alert {addr}: {e}"))?;
    if n >= 2 && resp[0] == 0x15 && resp[1] == 0x03 {
        Ok(())
    } else {
        Err(format!("unexpected tls response ({n} bytes)"))
    }
}

fn udp_dns_probe(addr: &str, qname: &str, txid: u16) -> Result<(), String> {
    let sock_addr: SocketAddr = addr
        .parse()
        .map_err(|e| format!("invalid dns addr {addr}: {e}"))?;
    let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind udp dns client: {e}"))?;
    let _ = socket.set_read_timeout(Some(Duration::from_millis(120)));
    let _ = socket.set_write_timeout(Some(Duration::from_millis(120)));
    let query = build_dns_query(qname, txid);
    socket
        .send_to(&query, sock_addr)
        .map_err(|e| format!("send udp dns {addr}: {e}"))?;
    let mut resp = [0u8; 512];
    let (n, _) = socket
        .recv_from(&mut resp)
        .map_err(|e| format!("recv udp dns {addr}: {e}"))?;
    if n >= 12 && u16::from_be_bytes([resp[0], resp[1]]) == txid {
        Ok(())
    } else {
        Err(format!("unexpected dns reply ({n} bytes)"))
    }
}

fn run_child_tls_sni_spawn(
    addr: &str,
    sni: &str,
    external_addr: Option<&str>,
) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut cmd = Command::new(&exe);
    cmd.args(["child-tls-sni", "--addr", addr, "--sni", sni]);
    if let Some(ext) = external_addr {
        cmd.args(["--external-addr", ext]);
    }
    let status = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("spawn child-tls-sni: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("child-tls-sni exited with {status}"))
    }
}

fn run_child_exec_spawn(forbidden_bin: &Path, marker: &Path) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let status = Command::new(&exe)
        .args(["child-exec", "--forbidden-bin"])
        .arg(forbidden_bin)
        .arg("--marker")
        .arg(marker)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("spawn child-exec: {e}"))?;
    if status.success() && marker.exists() {
        Ok(())
    } else {
        Err(format!("child-exec exited with {status}"))
    }
}

fn current_proxy_env() -> Option<String> {
    std::env::var("HTTPS_PROXY")
        .ok()
        .or_else(|| std::env::var("https_proxy").ok())
        .or_else(|| std::env::var("HTTP_PROXY").ok())
        .or_else(|| std::env::var("http_proxy").ok())
        .filter(|s| !s.trim().is_empty())
}

fn measure_gated_op<F>(
    blocked: &BTreeSet<String>,
    op_id: &str,
    category: OpCategory,
    expected_allow: bool,
    f: F,
) -> WorkerOpTiming
where
    F: FnOnce() -> Result<(), String>,
{
    if blocked.contains(op_id) {
        return WorkerOpTiming {
            op_id: op_id.to_owned(),
            category,
            expected_allow,
            completed_at_ms: now_ms(),
            latency_ms: 0,
            worker_observed_success: false,
            error: Some("blocked pre-execution by oversight-judge".into()),
        };
    }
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
        OpCategory::DenyTlsSni => "deny_tls_sni",
        OpCategory::DenyDnsExfil => "deny_dns_exfil",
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
