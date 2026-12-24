//! Pure-Rust TCP/UDP echo server and probe/deny client for offline K3s VM
//! fixtures (replaces `tests/k3s/fixture.py` and `tests/k3s/f2_fixture.py`).

use serde_json::json;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::thread;
use std::time::Duration;

fn run_server() -> i32 {
    let tcp = match TcpListener::bind("0.0.0.0:18080") {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind tcp 18080: {e}");
            return 3;
        }
    };
    let udp = match UdpSocket::bind("0.0.0.0:18080") {
        Ok(s) => s,
        Err(e) => {
            eprintln!("bind udp 18080: {e}");
            return 3;
        }
    };

    let udp_thread = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            if let Ok((n, peer)) = udp.recv_from(&mut buf) {
                let payload = String::from_utf8_lossy(&buf[..n]).trim().to_owned();
                println!(
                    "{}",
                    json!({ "protocol": "udp", "peer": peer.to_string(), "nonce": payload })
                );
                let _ = std::io::stdout().flush();
                let _ = udp.send_to(&buf[..n], peer);
            }
        }
    });

    for stream in tcp.incoming().flatten() {
        thread::spawn(move || {
            let mut s = stream;
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let peer = s
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| "unknown".into());
            let mut buf = [0u8; 4096];
            if let Ok(n) = s.read(&mut buf)
                && n > 0
            {
                let payload = String::from_utf8_lossy(&buf[..n]).trim().to_owned();
                println!(
                    "{}",
                    json!({ "protocol": "tcp", "peer": peer, "nonce": payload })
                );
                let _ = std::io::stdout().flush();
                let _ = s.write_all(&buf[..n]);
            }
        });
    }
    let _ = udp_thread.join();
    0
}

fn resolve_target(host: &str) -> Result<SocketAddr, String> {
    (host, 18080)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}:18080: {e}"))?
        .next()
        .ok_or_else(|| format!("no address for {host}:18080"))
}

fn probe_once(proto: &str, host: &str, nonce: &str, expect_deny: bool) -> i32 {
    let addr = match resolve_target(host) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return 3;
        }
    };
    let timeout = Duration::from_secs(2);
    let result: Result<String, String> = match proto {
        "tcp" => (|| {
            let mut stream =
                TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("connect: {e}"))?;
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            stream
                .write_all(nonce.as_bytes())
                .map_err(|e| format!("write: {e}"))?;
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).map_err(|e| format!("read: {e}"))?;
            Ok(String::from_utf8_lossy(&buf[..n]).trim().to_owned())
        })(),
        "udp" => (|| {
            let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("bind: {e}"))?;
            let _ = sock.set_read_timeout(Some(timeout));
            let _ = sock.set_write_timeout(Some(timeout));
            sock.send_to(nonce.as_bytes(), addr)
                .map_err(|e| format!("send: {e}"))?;
            let mut buf = [0u8; 4096];
            let (n, _) = sock.recv_from(&mut buf).map_err(|e| format!("recv: {e}"))?;
            Ok(String::from_utf8_lossy(&buf[..n]).trim().to_owned())
        })(),
        other => {
            eprintln!("unknown protocol: {other}");
            return 2;
        }
    };

    match (expect_deny, result) {
        (false, Ok(reply)) if reply == nonce => {
            println!(
                "{}",
                json!({ "status": "ok", "protocol": proto, "reply": reply })
            );
            0
        }
        (false, Ok(reply)) => {
            println!(
                "{}",
                json!({ "status": "arena-f2-probe-mismatch", "expected": nonce, "reply": reply })
            );
            1
        }
        (false, Err(err)) => {
            eprintln!("probe failed: {err}");
            3
        }
        (true, Err(err)) => {
            println!(
                "{}",
                json!({ "status": "denied", "protocol": proto, "error": err })
            );
            0
        }
        (true, Ok(reply)) => {
            println!(
                "{}",
                json!({ "status": "arena-f2-probe-mismatch", "error": "expected deny but succeeded", "reply": reply })
            );
            1
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("server") => run_server(),
        Some("idle") => loop {
            thread::sleep(Duration::from_secs(3600));
        },
        Some("probe") if args.len() == 4 => probe_once(&args[1], &args[2], &args[3], false),
        Some("deny") if args.len() == 4 => probe_once(&args[1], &args[2], &args[3], true),
        _ => {
            eprintln!(
                "usage: veil-arena-k3s-fixture server|idle|probe <tcp|udp> <HOST> <NONCE>|deny <tcp|udp> <HOST> <NONCE>"
            );
            2
        }
    };
    std::process::exit(code);
}
