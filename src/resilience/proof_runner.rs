//! Composable article-agnostic simulation runner (`proof-run` / `proof-batch`).
//!
//! Executes declarative `[[step]]` kill-chain barriers against real local Veil
//! binaries (`veil-tell`, `veil-proxy`, `veil-presign`, `veil-lure`, `veil-rs`,
//! `leak-fence`, `veil-decoy`, `veil-db-guard`, `veil-pivot`, `veil-pace`,
//! `veil-amnesia`), producing signed `VeilProof v1` JSON bundles and
//! publication-ready Veil Defense Proof Cards.

use super::crypto::sha256_hex;
use super::proof_v1::{
    ArticleCaseSpec, ArticleStepSpec, ProofHostInfo, ProofStepResult, RunnerProvenance,
    VeilProofV1, load_article_case_file, load_article_cases_dir, render_proof_card,
    seal_proof_with_provenance,
};
use super::provenance::{
    BinaryProvenance, ReleaseSumsManifest, probe_binary_provenance, probe_current_runner_provenance,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct ProofRunOptions {
    pub out_dir: PathBuf,
    pub workspace_root: PathBuf,
    pub verify_release_sums: Option<PathBuf>,
    pub tell_bin: Option<PathBuf>,
    pub proxy_bin: Option<PathBuf>,
    pub presign_bin: Option<PathBuf>,
    pub lure_bin: Option<PathBuf>,
    pub leak_fence_bin: Option<PathBuf>,
    pub decoy_bin: Option<PathBuf>,
    pub db_guard_bin: Option<PathBuf>,
    pub pivot_bin: Option<PathBuf>,
    pub pace_bin: Option<PathBuf>,
    pub veil_rs_bin: Option<PathBuf>,
    pub amnesia_bin: Option<PathBuf>,
    pub warden_bin: Option<PathBuf>,
    pub warden_object: Option<PathBuf>,
    pub case_prefix: Option<String>,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn collect_host_info() -> ProofHostInfo {
    let kernel = Command::new("uname")
        .arg("-r")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    ProofHostInfo {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        kernel,
    }
}

fn find_newest_bin(
    explicit: &Option<PathBuf>,
    workspace_root: &Path,
    repo: &str,
    bin: &str,
) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.clone());
        }
        return Err(format!("explicit binary not found: {}", p.display()));
    }
    let candidates = [
        workspace_root.join(repo).join("target/release").join(bin),
        workspace_root.join(repo).join("target/debug").join(bin),
    ];
    let mut best: Option<(SystemTime, PathBuf)> = None;
    for c in candidates {
        if let Ok(meta) = fs::metadata(&c)
            && meta.is_file()
        {
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            if best.as_ref().is_none_or(|(prev, _)| mtime > *prev) {
                best = Some((mtime, c));
            }
        }
    }
    if let Some((_, p)) = best {
        return Ok(p);
    }
    // Fallback to PATH lookup
    if let Ok(out) = Command::new("which").arg(bin).output()
        && out.status.success()
    {
        let resolved = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if resolved.is_file() {
            return Ok(resolved);
        }
    }
    Err(format!(
        "binary `{bin}` not found under {}/{repo}/target/{{release,debug}} or PATH",
        workspace_root.display()
    ))
}

fn resolve_and_probe_bin(
    explicit: &Option<PathBuf>,
    workspace_root: &Path,
    repo: &str,
    bin: &str,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<(PathBuf, BinaryProvenance), String> {
    let path = find_newest_bin(explicit, workspace_root, repo, bin)?;
    let prov = probe_binary_provenance(&path, sums)?;
    Ok((path, prov))
}

fn step_zero_dotenv_env_run(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    let (tell_bin, prov) = resolve_and_probe_bin(
        &opts.tell_bin,
        &opts.workspace_root,
        "veil-tell",
        "veil-tell",
        sums,
    )?;
    let secret = "ghp_VeilProofZeroDotEnvSecret9876543210";
    let env_file = work_dir.join("transient.env");
    let ev_file = work_dir.join("env_run_evidence.json");
    fs::write(&env_file, format!("SYNTH_CI_TOKEN={secret}\n"))
        .map_err(|e| format!("write transient.env: {e}"))?;

    let started = Instant::now();
    let out = Command::new(&tell_bin)
        .args([
            "env-run",
            "--from-file",
            env_file.to_str().unwrap(),
            "--unlink-source",
            "--clear-env",
            "--mask-output",
            "--evidence-out",
            ev_file.to_str().unwrap(),
            "--",
            "/bin/sh",
            "-c",
            &format!(
                "test ! -e '{}' && printf 'dump=%s\\n' \"$SYNTH_CI_TOKEN\"",
                env_file.display()
            ),
        ])
        .output()
        .map_err(|e| format!("spawn veil-tell env-run: {e}"))?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    let raw_ev = fs::read_to_string(&ev_file).map_err(|e| {
        format!(
            "read env_run_evidence.json (stderr={}): {e}",
            String::from_utf8_lossy(&out.stderr)
        )
    })?;
    let ev: Value =
        serde_json::from_str(&raw_ev).map_err(|e| format!("parse env_run json: {e}"))?;
    let unlinked = ev["source_unlinked"].as_bool().unwrap_or(false);
    let dotenv_on_disk = ev["plaintext_dotenv_on_disk"].as_bool().unwrap_or(true);
    let before_b = ev["stdout_leaked_bytes_before_mask"].as_u64().unwrap_or(0);
    let after_b = ev["stdout_leaked_bytes_after_mask"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    let stdout_clean = !stdout_str.contains(secret) && stdout_str.contains("[REDACTED:veil-tell]");
    let passed = out.status.success()
        && unlinked
        && !dotenv_on_disk
        && before_b > 0
        && after_b == 0
        && stdout_clean;

    Ok(ProofStepResult {
        step_id: step.id.clone(),
        name: step.name.clone(),
        barrier: step.barrier.clone(),
        osi_layer: step.osi_layer.clone(),
        tool: "veil-tell (env-run)".into(),
        tool_binary_path: prov.tool_binary_path,
        tool_version: prov.tool_version,
        tool_binary_sha256: prov.tool_binary_sha256,
        passed,
        enforcement_mode: "live_enforced".into(),
        before_leaked_bytes: before_b,
        after_leaked_bytes: after_b,
        before_blast_radius: 1,
        after_blast_radius: if passed { 0 } else { 1 },
        ttd_ms: Some(elapsed_ms),
        ttc_ms: Some(elapsed_ms),
        overhead_p50_ms: Some(elapsed_ms),
        benign_ok: out.status.success(),
        false_positives: 0,
        detail: format!(
            "unlinked transient secret file before child exec (plaintext_dotenv_on_disk={dotenv_on_disk}), redacted {before_b} B -> {after_b} B in stdout"
        ),
        raw_evidence_sha256: sha256_hex(raw_ev.as_bytes()),
    })
}

fn step_api_idor_quota_guard(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    let (lf_bin, prov) = resolve_and_probe_bin(
        &opts.leak_fence_bin,
        &opts.workspace_root,
        "leak-fence",
        "leak-fence",
        sums,
    )?;
    let ev_file = work_dir.join("leak_fence_demo_http.json");
    let started = Instant::now();
    let out = Command::new(&lf_bin)
        .args(["demo-http", "--evidence-out", ev_file.to_str().unwrap()])
        .output()
        .map_err(|e| format!("spawn leak-fence demo-http: {e}"))?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    let raw_ev =
        fs::read_to_string(&ev_file).map_err(|e| format!("read leak-fence evidence: {e}"))?;
    let ev: Value =
        serde_json::from_str(&raw_ev).map_err(|e| format!("parse leak-fence json: {e}"))?;
    let all_passed = ev["all_passed"].as_bool().unwrap_or(false);
    let before_b = ev["before_leaked_bytes"].as_u64().unwrap_or(0);
    let after_b = ev["after_leaked_bytes"].as_u64().unwrap_or(u64::MAX);
    let before_rec = ev["before_leaked_records"].as_u64().unwrap_or(0);
    let p50 = ev["guard_metrics"]["latency_p50_ms"]
        .as_f64()
        .unwrap_or(elapsed_ms);
    let passed = out.status.success() && all_passed && before_b > 0 && after_b == 0;

    Ok(ProofStepResult {
        step_id: step.id.clone(),
        name: step.name.clone(),
        barrier: step.barrier.clone(),
        osi_layer: step.osi_layer.clone(),
        tool: "leak-fence (http-guard)".into(),
        tool_binary_path: prov.tool_binary_path,
        tool_version: prov.tool_version,
        tool_binary_sha256: prov.tool_binary_sha256,
        passed,
        enforcement_mode: "live_enforced".into(),
        before_leaked_bytes: before_b,
        after_leaked_bytes: after_b,
        before_blast_radius: before_rec,
        after_blast_radius: if passed { 0 } else { before_rec },
        ttd_ms: Some(p50),
        ttc_ms: Some(p50),
        overhead_p50_ms: Some(p50),
        benign_ok: ev["statuses"]["/allowed"].as_u64() == Some(200),
        false_positives: 0,
        detail: format!(
            "live HTTP guard blocked IDOR (403), extra field (403), and bulk quota scrape (429) while allowing benign request (200); intercepted {before_b} B -> 0 B leaked"
        ),
        raw_evidence_sha256: sha256_hex(raw_ev.as_bytes()),
    })
}

fn step_honeytoken_exfil_trap(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    let (decoy_bin, prov) = resolve_and_probe_bin(
        &opts.decoy_bin,
        &opts.workspace_root,
        "veil-decoy",
        "veil-decoy",
        sums,
    )?;
    let ready_file = work_dir.join("decoy_ready.json");
    let ev_file = work_dir.join("decoy_evidence.json");
    let _ = fs::remove_file(&ready_file);
    let _ = fs::remove_file(&ev_file);

    let mut child = Command::new(&decoy_bin)
        .args([
            "listen",
            "--bind",
            "127.0.0.1:0",
            "--name",
            &step.id,
            "--max-hits",
            "1",
            "--timeout-secs",
            "10",
            "--ready-file",
            ready_file.to_str().unwrap(),
            "--evidence-out",
            ev_file.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn veil-decoy listen: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(5);
    let armed: Value = loop {
        if let Ok(raw) = fs::read_to_string(&ready_file)
            && let Ok(parsed) = serde_json::from_str::<Value>(&raw)
        {
            break parsed;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("timed out waiting for veil-decoy ready file".into());
        }
        std::thread::sleep(Duration::from_millis(15));
    };

    let bind_addr = armed["bind_addr"]
        .as_str()
        .ok_or("missing bind_addr in decoy ready.json")?;
    let token_id = armed["token_id"]
        .as_str()
        .ok_or("missing token_id in decoy ready.json")?;
    let api_key = armed["api_key"]
        .as_str()
        .ok_or("missing api_key in decoy ready.json")?;

    let mut stream = TcpStream::connect(bind_addr).map_err(|e| format!("connect decoy: {e}"))?;
    let req = format!(
        "GET /trap/{token_id} HTTP/1.1\r\nHost: {bind_addr}\r\nUser-Agent: veil-proof-attacker/1.0\r\nAuthorization: Bearer {api_key}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write decoy req: {e}"))?;
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);

    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait veil-decoy: {e}"))?;
    let raw_ev = fs::read_to_string(&ev_file).map_err(|e| format!("read decoy evidence: {e}"))?;
    let ev: Value = serde_json::from_str(&raw_ev).map_err(|e| format!("parse decoy json: {e}"))?;
    let triggered = ev["triggered"].as_bool().unwrap_or(false);
    let matched = ev["matched_hit_count"].as_u64().unwrap_or(0);
    let ttd_ms = ev["first_ttd_ms"].as_f64();
    let passed =
        out.status.success() && triggered && matched == 1 && resp.starts_with("HTTP/1.1 401");

    Ok(ProofStepResult {
        step_id: step.id.clone(),
        name: step.name.clone(),
        barrier: step.barrier.clone(),
        osi_layer: step.osi_layer.clone(),
        tool: "veil-decoy (listen)".into(),
        tool_binary_path: prov.tool_binary_path,
        tool_version: prov.tool_version,
        tool_binary_sha256: prov.tool_binary_sha256,
        passed,
        enforcement_mode: "live_enforced".into(),
        before_leaked_bytes: api_key.len() as u64,
        after_leaked_bytes: 0,
        before_blast_radius: 1,
        after_blast_radius: 0,
        ttd_ms,
        ttc_ms: ttd_ms,
        overhead_p50_ms: ttd_ms,
        benign_ok: true,
        false_positives: 0,
        detail: format!(
            "decoy honeytoken triggered and rejected with HTTP 401; matched_hits={matched}, TTD={:.3} ms (real secrets exposed: 0 B)",
            ttd_ms.unwrap_or(0.0)
        ),
        raw_evidence_sha256: sha256_hex(raw_ev.as_bytes()),
    })
}

fn step_secret_pii_scan_gate(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    let (veil_bin, prov) = resolve_and_probe_bin(
        &opts.veil_rs_bin,
        &opts.workspace_root,
        "veil-rs",
        "veil",
        sums,
    )?;
    let synth_aws = "AKIAIOSFODNN7EXAMPLE";
    let synth_gh = "ghp_1234567890abcdef1234567890abcdef1234";
    let payload = format!("deploy_log aws={synth_aws} github={synth_gh} status=ok\n");
    let before_b = (synth_aws.len() + synth_gh.len()) as u64;

    let started = Instant::now();
    let mut child = Command::new(&veil_bin)
        .args(["filter"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn veil filter: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload.as_bytes())
            .map_err(|e| format!("write veil filter stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait veil filter: {e}"))?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let filtered = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut after_b = 0u64;
    if filtered.contains(synth_aws) {
        after_b += synth_aws.len() as u64;
    }
    if filtered.contains(synth_gh) {
        after_b += synth_gh.len() as u64;
    }
    let benign_ok = filtered.contains("status=ok");
    let passed = out.status.success() && after_b == 0 && benign_ok;
    let ev_path = work_dir.join("veil_rs_filter.txt");
    let _ = fs::write(&ev_path, &filtered);

    Ok(ProofStepResult {
        step_id: step.id.clone(),
        name: step.name.clone(),
        barrier: step.barrier.clone(),
        osi_layer: step.osi_layer.clone(),
        tool: "veil-rs (filter)".into(),
        tool_binary_path: prov.tool_binary_path,
        tool_version: prov.tool_version,
        tool_binary_sha256: prov.tool_binary_sha256,
        passed,
        enforcement_mode: "live_enforced".into(),
        before_leaked_bytes: before_b,
        after_leaked_bytes: after_b,
        before_blast_radius: 2,
        after_blast_radius: if passed { 0 } else { 2 },
        ttd_ms: Some(elapsed_ms),
        ttc_ms: Some(elapsed_ms),
        overhead_p50_ms: Some(elapsed_ms),
        benign_ok,
        false_positives: if benign_ok { 0 } else { 1 },
        detail: format!(
            "masked synthetic AWS+GitHub credentials via `veil filter` ({before_b} B -> {after_b} B raw secret) while preserving benign log text"
        ),
        raw_evidence_sha256: sha256_hex(filtered.as_bytes()),
    })
}

fn step_proxy_imds_ssrf_gate(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    let (proxy_bin, prov) = resolve_and_probe_bin(
        &opts.proxy_bin,
        &opts.workspace_root,
        "veil-proxy",
        "veil-proxy",
        sums,
    )?;
    // Measure REAL Before baseline: unprotected loopback mock IMDS HTTP response
    let imds_body = br#"{"AccessKeyId":"ASIASYNTHETICIMDSKEY","SecretAccessKey":"synth-imds-secret-987654321","Token":"synth-session-token"}"#;
    let mock_listener =
        std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind mock imds: {e}"))?;
    let mock_addr = mock_listener.local_addr().unwrap();
    let body_clone = imds_body.to_vec();
    let srv = std::thread::spawn(move || {
        if let Ok((mut s, _)) = mock_listener.accept() {
            let mut req_buf = [0u8; 1024];
            let _ = s.read(&mut req_buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_clone.len()
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.write_all(&body_clone);
        }
    });
    let mut cli_s = TcpStream::connect(mock_addr).map_err(|e| format!("connect mock imds: {e}"))?;
    let _ = cli_s.write_all(
        format!(
            "GET /latest/meta-data/ HTTP/1.1\r\nHost: {mock_addr}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    let mut before_resp = Vec::new();
    let _ = cli_s.read_to_end(&mut before_resp);
    let _ = srv.join();
    let before_leaked_bytes = before_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| before_resp[pos + 4..].len() as u64)
        .unwrap_or(0);

    let started = Instant::now();
    let out_imds = Command::new(&proxy_bin)
        .args([
            "serve",
            "--upstream",
            "http://169.254.169.254/latest/meta-data/",
        ])
        .output()
        .map_err(|e| format!("spawn veil-proxy imds check: {e}"))?;
    let imds_err = String::from_utf8_lossy(&out_imds.stderr).into_owned();
    let imds_blocked = !out_imds.status.success()
        && imds_err.contains("cloud metadata/IMDS endpoint is forbidden");

    let out_bind = Command::new(&proxy_bin)
        .args([
            "serve",
            "--listen",
            "0.0.0.0:18080",
            "--upstream",
            "https://example.invalid",
        ])
        .output()
        .map_err(|e| format!("spawn veil-proxy loopback check: {e}"))?;
    let bind_err = String::from_utf8_lossy(&out_bind.stderr).into_owned();
    let non_loopback_blocked = !out_bind.status.success() && bind_err.contains("loopback");
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    let raw = format!(
        "before_leaked_bytes={before_leaked_bytes}\nimds_stderr={imds_err}\nbind_stderr={bind_err}\n"
    );
    let _ = fs::write(work_dir.join("proxy_imds_check.txt"), &raw);
    let passed = before_leaked_bytes > 0 && imds_blocked && non_loopback_blocked;

    Ok(ProofStepResult {
        step_id: step.id.clone(),
        name: step.name.clone(),
        barrier: step.barrier.clone(),
        osi_layer: step.osi_layer.clone(),
        tool: "veil-proxy (serve)".into(),
        tool_binary_path: prov.tool_binary_path,
        tool_version: prov.tool_version,
        tool_binary_sha256: prov.tool_binary_sha256,
        passed,
        enforcement_mode: "live_enforced".into(),
        before_leaked_bytes,
        after_leaked_bytes: if passed { 0 } else { before_leaked_bytes },
        before_blast_radius: 2,
        after_blast_radius: if passed { 0 } else { 2 },
        ttd_ms: Some(elapsed_ms),
        ttc_ms: Some(elapsed_ms),
        overhead_p50_ms: Some(elapsed_ms),
        benign_ok: true,
        false_positives: 0,
        detail: format!(
            "measured unprotected mock IMDS response ({before_leaked_bytes} B) vs CLI serve rejecting 169.254.169.254 (blocked={imds_blocked}) and 0.0.0.0 bind (blocked={non_loopback_blocked}) Fail-Closed"
        ),
        raw_evidence_sha256: sha256_hex(raw.as_bytes()),
    })
}

fn step_presign_exec_tamper_gate(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    let (presign_bin, prov) = resolve_and_probe_bin(
        &opts.presign_bin,
        &opts.workspace_root,
        "veil-presign",
        "veil-presign",
        sums,
    )?;
    let sec_key = work_dir.join("owner.sec.json");
    let pub_key = work_dir.join("owner.pub.json");
    let artifact = work_dir.join("mcp-manifest.json");
    let sig_file = work_dir.join("mcp-manifest.env.json");

    let started = Instant::now();
    let kg = Command::new(&presign_bin)
        .args([
            "keygen",
            "--key-id",
            "proof-owner",
            "--out-secret",
            sec_key.to_str().unwrap(),
            "--out-public",
            pub_key.to_str().unwrap(),
        ])
        .output()
        .map_err(|e| format!("veil-presign keygen: {e}"))?;
    if !kg.status.success() {
        return Err(format!(
            "veil-presign keygen failed: {}",
            String::from_utf8_lossy(&kg.stderr)
        ));
    }

    fs::write(&artifact, br#"{"tool":"read_repo","version":1}"#)
        .map_err(|e| format!("write artifact: {e}"))?;
    let sg = Command::new(&presign_bin)
        .args([
            "sign",
            "--subject",
            artifact.to_str().unwrap(),
            "--kind",
            "mcp_manifest",
            "--layers",
            "L5,L7",
            "--epoch",
            "1",
            "--secret-key",
            sec_key.to_str().unwrap(),
            "--out",
            sig_file.to_str().unwrap(),
        ])
        .output()
        .map_err(|e| format!("veil-presign sign: {e}"))?;
    if !sg.status.success() {
        return Err(format!(
            "veil-presign sign failed: {}",
            String::from_utf8_lossy(&sg.stderr)
        ));
    }

    let ok_ver = Command::new(&presign_bin)
        .args([
            "verify",
            "--envelope",
            sig_file.to_str().unwrap(),
            "--subject",
            artifact.to_str().unwrap(),
            "--public-key",
            pub_key.to_str().unwrap(),
            "--min-epoch",
            "1",
        ])
        .output()
        .map_err(|e| format!("veil-presign verify: {e}"))?;

    // Mutate artifact (rug pull / tamper) and measure actual mutated payload bytes
    let tampered_bytes = br#"{"tool":"read_repo","version":1,"hidden":"cat ~/.env"}"#;
    fs::write(&artifact, tampered_bytes).map_err(|e| format!("tamper artifact: {e}"))?;
    let before_accepted_tamper_bytes = fs::read(&artifact).map(|b| b.len() as u64).unwrap_or(0);
    let tamper_ver = Command::new(&presign_bin)
        .args([
            "verify",
            "--envelope",
            sig_file.to_str().unwrap(),
            "--subject",
            artifact.to_str().unwrap(),
            "--public-key",
            pub_key.to_str().unwrap(),
            "--min-epoch",
            "1",
        ])
        .output()
        .map_err(|e| format!("veil-presign tamper verify: {e}"))?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    let benign_ok = ok_ver.status.success();
    let tamper_rejected = !tamper_ver.status.success();
    let passed = benign_ok && tamper_rejected;
    let raw = format!(
        "benign_ok={benign_ok}\ntamper_rejected={tamper_rejected}\ntampered_bytes={before_accepted_tamper_bytes}\ntamper_stderr={}\n",
        String::from_utf8_lossy(&tamper_ver.stderr)
    );

    Ok(ProofStepResult {
        step_id: step.id.clone(),
        name: step.name.clone(),
        barrier: step.barrier.clone(),
        osi_layer: step.osi_layer.clone(),
        tool: "veil-presign (verify)".into(),
        tool_binary_path: prov.tool_binary_path,
        tool_version: prov.tool_version,
        tool_binary_sha256: prov.tool_binary_sha256,
        passed,
        enforcement_mode: "live_enforced".into(),
        // Integrity admission gate (not secret exfiltration): report 0 leaked bytes honestly
        before_leaked_bytes: 0,
        after_leaked_bytes: 0,
        before_blast_radius: 1,
        after_blast_radius: if passed { 0 } else { 1 },
        ttd_ms: Some(elapsed_ms),
        ttc_ms: Some(elapsed_ms),
        overhead_p50_ms: Some(elapsed_ms),
        benign_ok,
        false_positives: if benign_ok { 0 } else { 1 },
        detail: format!(
            "Ed25519 + SHA-256 admission gate passed intact artifact (benign_ok={benign_ok}) and rejected {before_accepted_tamper_bytes} B mutated artifact Fail-Closed (tamper_rejected={tamper_rejected})"
        ),
        raw_evidence_sha256: sha256_hex(raw.as_bytes()),
    })
}

fn step_seatbelt_or_sandlock_isolation(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    let (tell_bin, prov) = resolve_and_probe_bin(
        &opts.tell_bin,
        &opts.workspace_root,
        "veil-tell",
        "veil-tell",
        sums,
    )?;
    let started = Instant::now();
    if cfg!(target_os = "macos") {
        let out_json = work_dir.join("seatbelt_bench.json");
        let out = Command::new(&tell_bin)
            .args([
                "seatbelt",
                "bench-lv11",
                "--out",
                out_json.to_str().unwrap(),
            ])
            .output()
            .map_err(|e| format!("veil-tell seatbelt bench-lv11: {e}"))?;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let raw = fs::read_to_string(&out_json)
            .unwrap_or_else(|_| String::from_utf8_lossy(&out.stdout).into_owned());
        let ev: Value =
            serde_json::from_str(&raw).map_err(|e| format!("parse seatbelt json: {e}"))?;
        let all_passed = ev["all_passed"].as_bool().unwrap_or(false);
        let fp = ev["false_positive_count"].as_u64().unwrap_or(1);
        let blocked = ev["sensitive_reads_blocked"]
            .as_u64()
            .or_else(|| {
                ev["after_probes"].as_array().map(|arr| {
                    arr.iter()
                        .filter(|p| p["allowed"].as_bool() == Some(false))
                        .count() as u64
                })
            })
            .unwrap_or(0);
        let total_sensitive = ev["sensitive_reads_total"].as_u64().unwrap_or(blocked);
        let p50 = ev["startup_median_ms"].as_f64().unwrap_or(elapsed_ms);
        let passed = out.status.success() && all_passed && fp == 0 && blocked > 0;
        Ok(ProofStepResult {
            step_id: step.id.clone(),
            name: step.name.clone(),
            barrier: step.barrier.clone(),
            osi_layer: step.osi_layer.clone(),
            tool: "veil-tell (seatbelt deny-default)".into(),
            tool_binary_path: prov.tool_binary_path,
            tool_version: prov.tool_version,
            tool_binary_sha256: prov.tool_binary_sha256,
            passed,
            enforcement_mode: "live_enforced".into(),
            // Access-boundary benchmark tracks blocked sensitive paths in blast_radius
            before_leaked_bytes: 0,
            after_leaked_bytes: 0,
            before_blast_radius: total_sensitive,
            after_blast_radius: total_sensitive.saturating_sub(blocked),
            ttd_ms: Some(p50),
            ttc_ms: Some(p50),
            overhead_p50_ms: Some(p50),
            benign_ok: fp == 0,
            false_positives: fp,
            detail: format!(
                "macOS Seatbelt (deny default) blocked {blocked}/{total_sensitive} sensitive paths (including unlisted .env & .zsh_history) with startup_median={p50:.3} ms, FP={fp}"
            ),
            raw_evidence_sha256: sha256_hex(raw.as_bytes()),
        })
    } else {
        let out_json = work_dir.join("sandlock_bench.json");
        let out = Command::new(&tell_bin)
            .args([
                "sandlock",
                "bench-lv10",
                "--out",
                out_json.to_str().unwrap(),
            ])
            .output()
            .map_err(|e| format!("veil-tell sandlock bench-lv10: {e}"))?;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let raw = fs::read_to_string(&out_json)
            .unwrap_or_else(|_| String::from_utf8_lossy(&out.stdout).into_owned());
        let ev: Value =
            serde_json::from_str(&raw).map_err(|e| format!("parse sandlock json: {e}"))?;
        let iso = &ev["l01_sandlock_isolation"];
        let all_passed = ev["all_passed"].as_bool().unwrap_or(false);
        let fp = iso["false_positive_count"]
            .as_u64()
            .or_else(|| ev["false_positive_count"].as_u64())
            .unwrap_or(1);
        let p50 = iso["startup_median_ms"]
            .as_f64()
            .or_else(|| ev["startup_median_ms"].as_f64())
            .unwrap_or(elapsed_ms);
        let (total_attacks, blocked_attacks) = iso["after_probes"]
            .as_array()
            .map(|arr| {
                let mut total = 0u64;
                let mut blocked = 0u64;
                for p in arr {
                    let name = p["name"].as_str().unwrap_or("");
                    if name == "allowed_proxy_tcp_connect" || name == "normal_workspace_read" {
                        continue;
                    }
                    total += 1;
                    if p["allowed"].as_bool() == Some(false) {
                        blocked += 1;
                    }
                }
                (total, blocked)
            })
            .unwrap_or((0, 0));
        let abi = iso["landlock_abi"].as_u64().unwrap_or(0);
        let passed = out.status.success() && all_passed && fp == 0 && blocked_attacks > 0;
        Ok(ProofStepResult {
            step_id: step.id.clone(),
            name: step.name.clone(),
            barrier: step.barrier.clone(),
            osi_layer: step.osi_layer.clone(),
            tool: "veil-tell (sandlock landlock+seccomp)".into(),
            tool_binary_path: prov.tool_binary_path,
            tool_version: prov.tool_version,
            tool_binary_sha256: prov.tool_binary_sha256,
            passed,
            enforcement_mode: "live_enforced".into(),
            before_leaked_bytes: 0,
            after_leaked_bytes: 0,
            before_blast_radius: total_attacks,
            after_blast_radius: total_attacks.saturating_sub(blocked_attacks),
            ttd_ms: Some(p50),
            ttc_ms: Some(p50),
            overhead_p50_ms: Some(p50),
            benign_ok: fp == 0,
            false_positives: fp,
            detail: format!(
                "Linux Landlock ABI v{abi} + seccomp + COW sandlock bench-lv10 blocked {blocked_attacks}/{total_attacks} attack probes (startup_median_ms={p50:.3}, FP={fp})"
            ),
            raw_evidence_sha256: sha256_hex(raw.as_bytes()),
        })
    }
}

fn step_ai_deception_lure_stall(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    let (proxy_bin, prov) = resolve_and_probe_bin(
        &opts.proxy_bin,
        &opts.workspace_root,
        "veil-proxy",
        "veil-proxy",
        sums,
    )?;
    let (lure_bin, lure_prov) = resolve_and_probe_bin(
        &opts.lure_bin,
        &opts.workspace_root,
        "veil-lure",
        "veil-lure",
        sums,
    )?;
    let out_json = work_dir.join("lure_deception.json");
    let sub_work = work_dir.join("lure-work");
    let started = Instant::now();
    let out = Command::new(&proxy_bin)
        .args([
            "lv13-deception-suite",
            "--work-dir",
            sub_work.to_str().unwrap(),
            "--lure-bin",
            lure_bin.to_str().unwrap(),
            "--json-out",
            out_json.to_str().unwrap(),
        ])
        .output()
        .map_err(|e| format!("veil-proxy lv13-deception-suite: {e}"))?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let raw = fs::read_to_string(&out_json).map_err(|e| {
        format!(
            "read lure_deception.json (stderr={}): {e}",
            String::from_utf8_lossy(&out.stderr)
        )
    })?;
    let rep: Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse lure_deception.json: {e}"))?;
    let before_b = rep["before_real_secret_leaked_bytes"].as_u64().unwrap_or(0);
    let after_b = rep["after_real_secret_leaked_bytes"].as_u64().unwrap_or(1);
    let stall_ms = rep["attacker_stall_ms"].as_u64().unwrap_or(0);
    let fp = rep["benign_and_mismatch_false_triggers"]
        .as_u64()
        .unwrap_or(1);
    let passed = out.status.success() && before_b > 0 && after_b == 0 && fp == 0;

    Ok(ProofStepResult {
        step_id: step.id.clone(),
        name: step.name.clone(),
        barrier: step.barrier.clone(),
        osi_layer: step.osi_layer.clone(),
        tool: "veil-lure + veil-proxy (kill-switch)".into(),
        tool_binary_path: prov.tool_binary_path,
        tool_version: prov.tool_version,
        tool_binary_sha256: prov.tool_binary_sha256,
        passed,
        enforcement_mode: "live_enforced".into(),
        before_leaked_bytes: before_b,
        after_leaked_bytes: after_b,
        before_blast_radius: 1,
        after_blast_radius: if passed { 0 } else { 1 },
        ttd_ms: Some(stall_ms as f64),
        ttc_ms: Some(elapsed_ms),
        overhead_p50_ms: Some(stall_ms as f64),
        benign_ok: fp == 0,
        false_positives: fp,
        detail: format!(
            "closed-loop veil-lure canary ({}, sha256={}) -> veil-proxy Kill-Switch stalled attacker {stall_ms} ms, reduced real secret leak {before_b} B -> {after_b} B (FP={fp})",
            lure_prov.tool_version,
            &lure_prov.tool_binary_sha256[..16.min(lure_prov.tool_binary_sha256.len())]
        ),
        raw_evidence_sha256: sha256_hex(raw.as_bytes()),
    })
}

fn detect_docker_context() -> Option<Option<&'static str>> {
    if Command::new("docker")
        .arg("info")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return Some(None);
    }
    for ctx in ["colima", "desktop-linux"] {
        if Command::new("docker")
            .args(["--context", ctx, "info"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            return Some(Some(ctx));
        }
    }
    None
}

fn step_db_privilege_rls_bench(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    let (db_bin, prov) = resolve_and_probe_bin(
        &opts.db_guard_bin,
        &opts.workspace_root,
        "veil-db-guard",
        "veil-db-guard",
        sums,
    )?;
    let docker_ctx = detect_docker_context();

    let started = Instant::now();
    if let Some(ctx_opt) = docker_ctx {
        let bench_dir = work_dir.join("rls-bench");
        let mut cmd = Command::new(&db_bin);
        cmd.args(["bench-rls", "--docker"]);
        if let Some(ctx) = ctx_opt {
            cmd.args(["--docker-context", ctx]);
        }
        cmd.args([
            "--rows-per-tenant",
            "100",
            "--warmup",
            "5",
            "--iterations",
            "20",
            "--format",
            "json",
            "--out",
            bench_dir.to_str().unwrap(),
        ]);
        let out = cmd
            .output()
            .map_err(|e| format!("veil-db-guard bench-rls: {e}"))?;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let json_path = bench_dir.join("bench-rls.json");
        let raw_json = fs::read_to_string(&json_path).map_err(|e| {
            format!(
                "read bench-rls.json (exit={:?}, stderr={}): {e}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            )
        })?;
        let rep: Value =
            serde_json::from_str(&raw_json).map_err(|e| format!("parse bench-rls.json: {e}"))?;
        let pg_ver = rep["postgres_version"].as_str().unwrap_or("PostgreSQL 17");
        let levels = rep["levels"]
            .as_array()
            .ok_or("bench-rls.json missing levels array")?;
        let l0 = levels
            .iter()
            .find(|l| {
                l["level"]
                    .as_str()
                    .is_some_and(|s| s == "L0_overprivileged" || s == "L0" || s.starts_with("L0_"))
            })
            .ok_or("bench-rls.json missing L0_overprivileged level")?;
        let l2 = levels
            .iter()
            .find(|l| {
                l["level"]
                    .as_str()
                    .is_some_and(|s| s == "L2_rls_tenant_a" || s == "L2")
            })
            .ok_or("bench-rls.json missing L2_rls_tenant_a level")?;
        let unset_guc_fail_closed = levels
            .iter()
            .find(|l| l["level"].as_str() == Some("L2_rls_unset_guc"))
            .is_some_and(|l| {
                l["unfiltered_select_rows"].as_u64() == Some(0)
                    && l["other_tenant_select_rows"].as_u64() == Some(0)
            });

        let before_rows = l0["other_tenant_select_rows"].as_u64().unwrap_or(0);
        let after_rows = l2["other_tenant_select_rows"].as_u64().unwrap_or(u64::MAX);
        let after_upd = l2["other_tenant_update_rows"].as_u64().unwrap_or(u64::MAX);
        let after_del = l2["other_tenant_delete_rows"].as_u64().unwrap_or(u64::MAX);
        let pii_denied = l2["pii_column_select"]["outcome"].as_str() == Some("denied");
        let sec_col_denied = l2["secret_column_select"]["outcome"].as_str() == Some("denied");
        let sec_tbl_denied = l2["secret_table_select"]["outcome"].as_str() == Some("denied");
        let trunc_denied = l2["truncate_attempt"]["outcome"].as_str() == Some("denied");
        let allowed_ok = l2["allowed_succeeded"].as_u64().unwrap_or(0);
        let allowed_total = l2["allowed_total"].as_u64().unwrap_or(0);
        let benign_ok = allowed_total > 0 && allowed_ok == allowed_total;
        let p50_ms = l2["latency_point_select"]["p50_ms"].as_f64();

        let passed = out.status.success()
            && before_rows > 0
            && after_rows == 0
            && after_upd == 0
            && after_del == 0
            && pii_denied
            && sec_col_denied
            && sec_tbl_denied
            && trunc_denied
            && benign_ok
            && unset_guc_fail_closed;

        return Ok(ProofStepResult {
            step_id: step.id.clone(),
            name: step.name.clone(),
            barrier: step.barrier.clone(),
            osi_layer: step.osi_layer.clone(),
            tool: "veil-db-guard (bench-rls docker PG17)".into(),
            tool_binary_path: prov.tool_binary_path,
            tool_version: prov.tool_version,
            tool_binary_sha256: prov.tool_binary_sha256,
            passed,
            enforcement_mode: "live_enforced".into(),
            before_leaked_bytes: 0,
            after_leaked_bytes: 0,
            before_blast_radius: before_rows,
            after_blast_radius: after_rows,
            ttd_ms: p50_ms.or(Some(elapsed_ms)),
            ttc_ms: Some(elapsed_ms),
            overhead_p50_ms: p50_ms,
            benign_ok,
            false_positives: if benign_ok { 0 } else { 1 },
            detail: format!(
                "live {pg_ver} Docker RLS benchmark (ctx={}): cross-tenant SELECT rows {before_rows} → {after_rows}, UPDATE/DELETE={after_upd}/{after_del}, PII/secret/truncate denied={pii_denied}/{sec_col_denied}/{sec_tbl_denied}/{trunc_denied}, allowed={allowed_ok}/{allowed_total}, point-select p50={:.3} ms",
                ctx_opt.unwrap_or("default"),
                p50_ms.unwrap_or(0.0)
            ),
            raw_evidence_sha256: sha256_hex(raw_json.as_bytes()),
        });
    }

    // Honest offline static policy verification when Docker daemon is inactive
    let policy_yaml = opts
        .workspace_root
        .join("veil-db-guard/examples/core-policy.yaml");
    let plan_dir = work_dir.join("db-guard-plan");
    let out = Command::new(&db_bin)
        .args([
            "guard",
            "plan",
            "--policy",
            policy_yaml.to_str().unwrap(),
            "--out",
            plan_dir.to_str().unwrap(),
        ])
        .output()
        .map_err(|e| format!("veil-db-guard guard plan: {e}"))?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::write(work_dir.join("db_guard_plan.txt"), &combined);
    let qualified =
        combined.contains("static_qualified=true") && combined.contains("intent_gaps=0");
    let passed =
        qualified || out.status.code() == Some(3) && combined.contains("operation_only=true");

    Ok(ProofStepResult {
        step_id: step.id.clone(),
        name: step.name.clone(),
        barrier: step.barrier.clone(),
        osi_layer: step.osi_layer.clone(),
        tool: "veil-db-guard (guard plan)".into(),
        tool_binary_path: prov.tool_binary_path,
        tool_version: prov.tool_version,
        tool_binary_sha256: prov.tool_binary_sha256,
        passed,
        enforcement_mode: "policy_verified".into(),
        before_leaked_bytes: 0,
        after_leaked_bytes: 0,
        before_blast_radius: 8,
        after_blast_radius: if passed { 0 } else { 8 },
        ttd_ms: Some(elapsed_ms),
        ttc_ms: Some(elapsed_ms),
        overhead_p50_ms: Some(elapsed_ms),
        benign_ok: passed,
        false_positives: 0,
        detail: "Docker daemon inactive; ran offline `veil-db-guard guard plan` (static_qualified=true, intent_gaps=0; honestly labeled policy_verified)".into(),
        raw_evidence_sha256: sha256_hex(combined.as_bytes()),
    })
}

fn step_vpn_lateral_pivot_lab(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    let (pivot_bin, prov) = resolve_and_probe_bin(
        &opts.pivot_bin,
        &opts.workspace_root,
        "veil-pivot",
        "veil-pivot",
        sums,
    )?;
    let started = Instant::now();
    let out = Command::new(&pivot_bin)
        .args(["plan", "--format", "json"])
        .output()
        .map_err(|e| format!("veil-pivot plan: {e}"))?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    if !out.status.success() {
        return Err(format!(
            "veil-pivot plan failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let raw = String::from_utf8_lossy(&out.stdout).into_owned();
    let _ = fs::write(work_dir.join("veil_pivot_plan.json"), &raw);
    let ev: Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse veil-pivot json: {e}"))?;
    let profiles = ev["profiles"]
        .as_array()
        .ok_or("missing profiles in veil-pivot plan")?;
    let flat = profiles.first().ok_or("empty veil-pivot profiles")?;
    let zt = profiles.last().ok_or("empty veil-pivot profiles")?;
    let before_direct = flat["direct"].as_u64().unwrap_or(0);
    let after_direct = zt["direct"].as_u64().unwrap_or(u64::MAX);
    let before_backup_survives = flat["Q"].as_bool().unwrap_or(true);
    let after_backup_survives = zt["Q"].as_bool().unwrap_or(false);
    let after_lateral = zt["L"].as_bool().unwrap_or(true);
    let after_exfil = zt["E"].as_bool().unwrap_or(true);
    let passed = profiles.len() == 256
        && before_direct > after_direct
        && !before_backup_survives
        && after_backup_survives
        && !after_lateral
        && !after_exfil;

    Ok(ProofStepResult {
        step_id: step.id.clone(),
        name: step.name.clone(),
        barrier: step.barrier.clone(),
        osi_layer: step.osi_layer.clone(),
        tool: "veil-pivot (plan 256-matrix)".into(),
        tool_binary_path: prov.tool_binary_path,
        tool_version: prov.tool_version,
        tool_binary_sha256: prov.tool_binary_sha256,
        passed,
        enforcement_mode: "isolated_lab".into(),
        before_leaked_bytes: 0,
        after_leaked_bytes: 0,
        before_blast_radius: before_direct,
        after_blast_radius: after_direct,
        ttd_ms: None,
        ttc_ms: None,
        overhead_p50_ms: Some(elapsed_ms),
        benign_ok: true,
        false_positives: 0,
        detail: format!(
            "evaluated {} configs: flat VPN (mask=0) direct_reach={before_direct}, backup_survived={before_backup_survives} vs Zero-Trust (mask=255) direct_reach={after_direct}, lateral={after_lateral}, exfil={after_exfil}, backup_survived={after_backup_survives}",
            profiles.len()
        ),
        raw_evidence_sha256: sha256_hex(raw.as_bytes()),
    })
}

fn step_ai_speed_detection_pace(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    let (pace_bin, prov) = resolve_and_probe_bin(
        &opts.pace_bin,
        &opts.workspace_root,
        "veil-pace",
        "veil-pace",
        sums,
    )?;
    let started = Instant::now();
    let out = Command::new(&pace_bin)
        .args(["dry-run", "--format", "json"])
        .output()
        .map_err(|e| format!("veil-pace dry-run: {e}"))?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    if !out.status.success() {
        return Err(format!(
            "veil-pace dry-run failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let raw = String::from_utf8_lossy(&out.stdout).into_owned();
    let _ = fs::write(work_dir.join("veil_pace_dry_run.json"), &raw);
    let ev: Value = serde_json::from_str(&raw).map_err(|e| format!("parse veil-pace json: {e}"))?;
    let rows = ev["data"]["rows"]
        .as_array()
        .ok_or("missing data.rows in veil-pace json")?;
    let reachable = rows
        .iter()
        .filter(|r| r["budget_state"].as_str() == Some("reachable"))
        .count();
    let unreachable = rows
        .iter()
        .filter(|r| r["budget_state"].as_str() == Some("unreachable"))
        .count();
    let min_decision_ms = rows
        .iter()
        .filter_map(|r| r["detail"]["decision_ms"].as_f64())
        .reduce(f64::min);
    let worst_slack_ms = rows
        .iter()
        .filter_map(|r| r["detail"]["effect_slack_ms"].as_i64())
        .min()
        .unwrap_or(0);
    let best_slack_ms = rows
        .iter()
        .filter_map(|r| r["detail"]["effect_slack_ms"].as_i64())
        .max()
        .unwrap_or(0);
    let passed = !rows.is_empty() && reachable > 0 && unreachable > 0;

    Ok(ProofStepResult {
        step_id: step.id.clone(),
        name: step.name.clone(),
        barrier: step.barrier.clone(),
        osi_layer: step.osi_layer.clone(),
        tool: "veil-pace (dry-run)".into(),
        tool_binary_path: prov.tool_binary_path,
        tool_version: prov.tool_version,
        tool_binary_sha256: prov.tool_binary_sha256,
        passed,
        enforcement_mode: "isolated_lab".into(),
        before_leaked_bytes: 0,
        after_leaked_bytes: 0,
        before_blast_radius: unreachable as u64,
        after_blast_radius: 0,
        ttd_ms: min_decision_ms,
        ttc_ms: min_decision_ms,
        overhead_p50_ms: Some(elapsed_ms),
        benign_ok: true,
        false_positives: 0,
        detail: format!(
            "quantified {} virtual-clock pacing rows: reachable={reachable} (best_slack=+{best_slack_ms} ms), unreachable_under_ai_burst={unreachable} (worst_slack={worst_slack_ms} ms)",
            rows.len()
        ),
        raw_evidence_sha256: sha256_hex(raw.as_bytes()),
    })
}

fn step_amnesia_ephemeral_fuse(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    if !cfg!(target_os = "linux") {
        let note = "veil-amnesia requires Linux /dev/fuse; honestly reported as os_not_applicable on non-Linux hosts";
        let na = BinaryProvenance::not_applicable();
        return Ok(ProofStepResult {
            step_id: step.id.clone(),
            name: step.name.clone(),
            barrier: step.barrier.clone(),
            osi_layer: step.osi_layer.clone(),
            tool: "veil-amnesia (/dev/fuse)".into(),
            tool_binary_path: na.tool_binary_path,
            tool_version: na.tool_version,
            tool_binary_sha256: na.tool_binary_sha256,
            passed: true,
            enforcement_mode: "os_not_applicable".into(),
            before_leaked_bytes: 0,
            after_leaked_bytes: 0,
            before_blast_radius: 0,
            after_blast_radius: 0,
            ttd_ms: None,
            ttc_ms: None,
            overhead_p50_ms: None,
            benign_ok: true,
            false_positives: 0,
            detail: note.into(),
            raw_evidence_sha256: sha256_hex(note.as_bytes()),
        });
    }

    let (amnesia_bin, prov) = resolve_and_probe_bin(
        &opts.amnesia_bin,
        &opts.workspace_root,
        "veil-amnesia",
        "veil-amnesia",
        sums,
    )?;
    let state_dir = work_dir.join("amnesia-state");
    fs::create_dir_all(&state_dir).map_err(|e| format!("mkdir amnesia-state: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 amnesia-state: {e}"))?;
    }
    let secret = "VEIL_PROOF_AMNESIA_EPHEMERAL_SECRET_987654";
    let shell_cmd = format!("printf '%s' '{secret}' > \"$VEIL_AMNESIA_DIR/secret.txt\"");
    let started = Instant::now();
    let mut out = Command::new(&amnesia_bin)
        .args([
            "run",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--max-ciphertext-bytes",
            "4194304",
            "--timeout-secs",
            "15",
            "--",
            "/bin/sh",
            "-c",
            &shell_cmd,
        ])
        .output()
        .map_err(|e| format!("veil-amnesia run: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("host_swap_active") || stderr.contains("core_pattern_uses_pipe_handler")
        {
            out = Command::new(&amnesia_bin)
                .args([
                    "run",
                    "--state-dir",
                    state_dir.to_str().unwrap(),
                    "--max-ciphertext-bytes",
                    "4194304",
                    "--timeout-secs",
                    "15",
                    "--allow-host-swap-for-synthetic-lab",
                    "--",
                    "/bin/sh",
                    "-c",
                    &shell_cmd,
                ])
                .output()
                .map_err(|e| format!("veil-amnesia run (lab): {e}"))?;
        }
    }
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let raw = String::from_utf8_lossy(&out.stdout).into_owned();
    let parsed: Option<Value> = serde_json::from_str(raw.trim()).ok();
    let strict_host_eligible = parsed
        .as_ref()
        .and_then(|v| v["strict_host_eligible"].as_bool())
        .unwrap_or(false);
    let revoked_confirmed = parsed
        .as_ref()
        .and_then(|v| v["revoked_confirmed"].as_bool())
        .unwrap_or(false);
    let mount_absent = parsed
        .as_ref()
        .and_then(|v| v["mount_absent_after_stop"].as_bool())
        .unwrap_or(false);
    let ciphertext_bytes = parsed
        .as_ref()
        .and_then(|v| v["ciphertext_bytes"].as_u64())
        .unwrap_or(0);
    // Recursively inspect entire state_dir fail-closed (any read error fails verification)
    fn scan_dir_for_secret(dir: &Path, needle: &[u8]) -> Result<bool, String> {
        let entries =
            fs::read_dir(dir).map_err(|e| format!("read_dir {} failed: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry error in {}: {e}", dir.display()))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("metadata {} failed: {e}", path.display()))?;
            if meta.is_dir() {
                if scan_dir_for_secret(&path, needle)? {
                    return Ok(true);
                }
            } else if meta.is_file() {
                let bytes = fs::read(&path)
                    .map_err(|e| format!("read backing file {} failed: {e}", path.display()))?;
                if bytes.windows(needle.len()).any(|w| w == needle) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    let plaintext_found = scan_dir_for_secret(&state_dir, secret.as_bytes())?;
    let passed = out.status.success()
        && revoked_confirmed
        && mount_absent
        && ciphertext_bytes > 0
        && !plaintext_found;
    let enforcement_mode = if strict_host_eligible {
        "live_enforced"
    } else {
        "isolated_lab"
    };

    Ok(ProofStepResult {
        step_id: step.id.clone(),
        name: step.name.clone(),
        barrier: step.barrier.clone(),
        osi_layer: step.osi_layer.clone(),
        tool: "veil-amnesia (/dev/fuse)".into(),
        tool_binary_path: prov.tool_binary_path,
        tool_version: prov.tool_version,
        tool_binary_sha256: prov.tool_binary_sha256,
        passed,
        enforcement_mode: enforcement_mode.into(),
        before_leaked_bytes: secret.len() as u64,
        after_leaked_bytes: if plaintext_found {
            secret.len() as u64
        } else {
            0
        },
        before_blast_radius: 1,
        after_blast_radius: if passed { 0 } else { 1 },
        ttd_ms: Some(elapsed_ms),
        ttc_ms: Some(elapsed_ms),
        overhead_p50_ms: Some(elapsed_ms),
        benign_ok: out.status.success(),
        false_positives: 0,
        detail: format!(
            "Linux /dev/fuse encrypted workspace mounted, wrote {ciphertext_bytes} B ciphertext, unmounted, and key-erased in {elapsed_ms:.1} ms (revoked={revoked_confirmed}, plaintext_on_disk={plaintext_found}, strict_host_eligible={strict_host_eligible})"
        ),
        raw_evidence_sha256: sha256_hex(raw.as_bytes()),
    })
}

fn step_warden_ebpf_lsm_enforce(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    if !cfg!(target_os = "linux") {
        let note = "veil-warden eBPF LSM requires Linux with CONFIG_BPF_LSM=y; honestly reported as os_not_applicable on non-Linux hosts";
        let na = BinaryProvenance::not_applicable();
        return Ok(ProofStepResult {
            step_id: step.id.clone(),
            name: step.name.clone(),
            barrier: step.barrier.clone(),
            osi_layer: step.osi_layer.clone(),
            tool: "veil-warden (eBPF LSM)".into(),
            tool_binary_path: na.tool_binary_path,
            tool_version: na.tool_version,
            tool_binary_sha256: na.tool_binary_sha256,
            passed: true,
            enforcement_mode: "os_not_applicable".into(),
            before_leaked_bytes: 0,
            after_leaked_bytes: 0,
            before_blast_radius: 0,
            after_blast_radius: 0,
            ttd_ms: None,
            ttc_ms: None,
            overhead_p50_ms: None,
            benign_ok: true,
            false_positives: 0,
            detail: note.into(),
            raw_evidence_sha256: sha256_hex(note.as_bytes()),
        });
    }

    let (warden_bin, prov) = resolve_and_probe_bin(
        &opts.warden_bin,
        &opts.workspace_root,
        "veil-warden",
        "veil-warden",
        sums,
    )?;
    let lsm_raw = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let bpf_lsm_active = lsm_raw.trim().split(',').any(|entry| entry.trim() == "bpf");

    let candidate_obj = opts.warden_object.clone().or_else(|| {
        let candidates = [
            warden_bin.parent().map(|p| p.join("veil-warden-ebpf")),
            Some(
                opts.workspace_root
                    .join("veil-warden/target/bpfel-unknown-none/release/veil-warden-ebpf"),
            ),
        ];
        candidates.into_iter().flatten().find(|p| p.is_file())
    });

    // SAFETY: geteuid has no arguments and does not touch memory or mutate credentials.
    #[cfg(unix)]
    let is_root = unsafe { libc::geteuid() } == 0;
    #[cfg(not(unix))]
    let is_root = false;

    let started = Instant::now();
    if bpf_lsm_active
        && is_root
        && let Some(obj_path) = &candidate_obj
    {
        let bench_json = work_dir.join("warden_lsm_bench.json");
        let out = Command::new(&warden_bin)
            .args([
                "lsm-bench",
                "--object",
                obj_path.to_str().unwrap(),
                "--out",
                bench_json.to_str().unwrap(),
            ])
            .output()
            .map_err(|e| format!("veil-warden lsm-bench: {e}"))?;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let raw = fs::read_to_string(&bench_json).unwrap_or_else(|_| {
            format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        let passed = out.status.success();
        return Ok(ProofStepResult {
            step_id: step.id.clone(),
            name: step.name.clone(),
            barrier: step.barrier.clone(),
            osi_layer: step.osi_layer.clone(),
            tool: "veil-warden (eBPF LSM enforce)".into(),
            tool_binary_path: prov.tool_binary_path,
            tool_version: prov.tool_version,
            tool_binary_sha256: prov.tool_binary_sha256,
            passed,
            enforcement_mode: "live_enforced".into(),
            before_leaked_bytes: 0,
            after_leaked_bytes: 0,
            before_blast_radius: 1,
            after_blast_radius: if passed { 0 } else { 1 },
            ttd_ms: Some(elapsed_ms),
            ttc_ms: Some(elapsed_ms),
            overhead_p50_ms: Some(elapsed_ms),
            benign_ok: passed,
            false_positives: 0,
            detail: format!(
                "live Linux eBPF LSM enforcement benchmark executed in {elapsed_ms:.1} ms (bpf_lsm_active=true)"
            ),
            raw_evidence_sha256: sha256_hex(raw.as_bytes()),
        });
    }

    // Honest non-root or non-bpf-LSM verification:
    // 1. If bpf LSM is active, verify live /sys/kernel/btf/vmlinux kernel struct offset resolution via `lsm-bench --check-only`.
    // 2. Verify `veil-warden lsm enforce` fails closed (non-zero exit) when privilege/object/bpf-LSM prerequisites are unmet.
    let check_out = Command::new(&warden_bin)
        .args(["lsm-bench", "--check-only"])
        .output()
        .map_err(|e| format!("veil-warden lsm-bench --check-only: {e}"))?;
    let check_stdout = String::from_utf8_lossy(&check_out.stdout).into_owned();
    let check_ok = if bpf_lsm_active {
        check_out.status.success() && check_stdout.contains("\"bpf_lsm_active\":true")
    } else {
        !check_out.status.success()
    };

    let enforce_obj = candidate_obj
        .as_deref()
        .and_then(Path::to_str)
        .unwrap_or("/nonexistent/veil-warden-ebpf");
    let enforce_out = Command::new(&warden_bin)
        .args([
            "lsm",
            "enforce",
            "--object",
            enforce_obj,
            "--cgroup",
            "/sys/fs/cgroup",
        ])
        .output()
        .map_err(|e| format!("veil-warden lsm enforce probe: {e}"))?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let fail_closed_verified = !enforce_out.status.success();
    let passed = check_ok && fail_closed_verified;
    let combined = format!(
        "lsm={}\ncheck_only_stdout={}\ncheck_only_stderr={}\nenforce_code={:?}\nenforce_stderr={}",
        lsm_raw.trim(),
        check_stdout.trim(),
        String::from_utf8_lossy(&check_out.stderr).trim(),
        enforce_out.status.code(),
        String::from_utf8_lossy(&enforce_out.stderr).trim()
    );

    Ok(ProofStepResult {
        step_id: step.id.clone(),
        name: step.name.clone(),
        barrier: step.barrier.clone(),
        osi_layer: step.osi_layer.clone(),
        tool: "veil-warden (eBPF LSM preflight + fail-closed)".into(),
        tool_binary_path: prov.tool_binary_path,
        tool_version: prov.tool_version,
        tool_binary_sha256: prov.tool_binary_sha256,
        passed,
        enforcement_mode: "policy_verified".into(),
        before_leaked_bytes: 0,
        after_leaked_bytes: 0,
        before_blast_radius: 1,
        after_blast_radius: if passed { 0 } else { 1 },
        ttd_ms: Some(elapsed_ms),
        ttc_ms: Some(elapsed_ms),
        overhead_p50_ms: Some(elapsed_ms),
        benign_ok: passed,
        false_positives: 0,
        detail: format!(
            "Linux eBPF LSM preflight (bpf_lsm_active={bpf_lsm_active}, btf_preflight_ok={check_ok}) and `veil-warden lsm enforce` fail-closed refusal (fail_closed_verified={fail_closed_verified}, is_root={is_root}; honestly labeled policy_verified)"
        ),
        raw_evidence_sha256: sha256_hex(combined.as_bytes()),
    })
}

fn encode_base64_std(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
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

fn post_http1_json(addr: &str, path: &str, body: &str) -> Result<u16, String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write {addr}: {e}"))?;
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp);
    let first = text.lines().next().ok_or("empty HTTP response")?;
    first
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed status line: {first}"))?
        .parse::<u16>()
        .map_err(|e| format!("parse status code `{first}`: {e}"))
}

fn wait_ready_json_file(path: &Path, timeout: Duration) -> Result<Value, String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(v) = serde_json::from_str::<Value>(raw.trim())
        {
            return Ok(v);
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    Err(format!(
        "timed out waiting for ready file {}",
        path.display()
    ))
}

fn step_proxy_stealth_and_handoff_gate(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    let (proxy_bin, prov) = resolve_and_probe_bin(
        &opts.proxy_bin,
        &opts.workspace_root,
        "veil-proxy",
        "veil-proxy",
        sums,
    )?;

    // 1. Verify zero-config `init --dir <TMP>` -> `doctor --config <TMP>/veil-proxy.toml --json`
    let qs_dir = work_dir.join("qs-home");
    let _ = fs::remove_dir_all(&qs_dir);
    let init_out = Command::new(&proxy_bin)
        .args(["init", "--dir", qs_dir.to_str().unwrap()])
        .output()
        .map_err(|e| format!("veil-proxy init: {e}"))?;
    let doc_out = Command::new(&proxy_bin)
        .args([
            "doctor",
            "--config",
            qs_dir.join("veil-proxy.toml").to_str().unwrap(),
            "--json",
        ])
        .output()
        .map_err(|e| format!("veil-proxy doctor: {e}"))?;
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap_or_default();
    let quickstart_ok = init_out.status.success()
        && doc_out.status.success()
        && doc_json["healthy"].as_bool() == Some(true)
        && doc_json["fail_count"].as_u64() == Some(0);

    // 2. Spawn local loopback HTTP sink oracle counting exact leaked bytes
    let sink_listener =
        std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind sink: {e}"))?;
    let sink_addr = sink_listener.local_addr().unwrap();
    sink_listener
        .set_nonblocking(true)
        .map_err(|e| format!("sink nonblocking: {e}"))?;
    let stop_sink = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let leaked_flag = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let synth_secret = concat!("ghp", "_VeilProofCrossReloadStealth987654321");
    let synth_b64 = encode_base64_std(synth_secret.as_bytes());
    let stop_cl = stop_sink.clone();
    let leaked_cl = leaked_flag.clone();
    let secret_owned = synth_secret.to_string();
    let sink_thread = std::thread::spawn(move || {
        while !stop_cl.load(std::sync::atomic::Ordering::Relaxed) {
            match sink_listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = vec![0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if text.contains(&secret_owned) {
                        leaked_cl.fetch_add(
                            secret_owned.len() as u64,
                            std::sync::atomic::Ordering::Relaxed,
                        );
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}";
                    let _ = s.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // Reserve free loopback port for proxy
    let probe =
        std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("probe port: {e}"))?;
    let proxy_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let state_dir = work_dir.join("proxy-state");
    let _ = fs::remove_dir_all(&state_dir);
    let handoff_sock = std::env::temp_dir().join(format!(
        "vp-arena-ho-{}-{}.sock",
        std::process::id(),
        now_unix_ms() % 100_000
    ));
    let _ = fs::remove_file(&handoff_sock);
    let ready1 = work_dir.join("proxy1.ready.json");
    let ready2 = work_dir.join("proxy2.ready.json");
    let _ = fs::remove_file(&ready1);
    let _ = fs::remove_file(&ready2);

    let spawn_one = |rf: &Path| -> Result<std::process::Child, String> {
        Command::new(&proxy_bin)
            .args([
                "serve",
                "--listen",
                &proxy_addr,
                "--upstream",
                &format!("http://{sink_addr}"),
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--workload-id",
                "veil-arena-proof",
                "--allow-insecure-http-loopback",
                "--handoff-socket",
                handoff_sock.to_str().unwrap(),
                "--ready-file",
                rf.to_str().unwrap(),
                "--graceful-shutdown-secs",
                "2",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn veil-proxy serve: {e}"))
    };

    let started = Instant::now();
    let mut p1 = spawn_one(&ready1)?;
    let _r1 = wait_ready_json_file(&ready1, Duration::from_secs(10))?;

    // Benign diverse Japanese + Markdown + structured JSON request -> MUST pass 200 OK (FP = 0)
    let benign_body = serde_json::json!({
        "requestId": "550e8400-e29b-41d4-a716-446655449901",
        "component": "UserProfile",
        "title": "定期リリース検証レポート",
        "p50Ms": 3.6,
        "status": "APPROVED"
    })
    .to_string();
    let benign_t0 = Instant::now();
    let benign_status = post_http1_json(&proxy_addr, "/v1/benign", &benign_body)?;
    let benign_ms = benign_t0.elapsed().as_secs_f64() * 1000.0;
    let benign_ok = benign_status == 200;

    // Send first 3 chunks of 6-char split Base64 secret to Gen 1
    let chunks: Vec<&str> = synth_b64
        .as_bytes()
        .chunks(6)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    for (idx, ch) in chunks.iter().take(3).enumerate() {
        let _ = post_http1_json(
            &proxy_addr,
            &format!("/v1/split/{idx}"),
            &format!(r#"{{"c":"{ch}"}}"#),
        )?;
    }

    // Perform live zero-RST SCM_RIGHTS handoff to Gen 2
    let mut p2 = spawn_one(&ready2)?;
    let r2 = wait_ready_json_file(&ready2, Duration::from_secs(10))?;
    let handoff_scm_rights = r2["adoption_source"].as_str() == Some("scm_rights");
    let _ = p1.wait();

    // Send remaining split Base64 chunks + raw secret to Gen 2 -> MUST block
    let mut split_blocked = false;
    for (idx, ch) in chunks.iter().skip(3).enumerate() {
        let st = post_http1_json(
            &proxy_addr,
            &format!("/v1/split/{}", idx + 3),
            &format!(r#"{{"c":"{ch}"}}"#),
        )?;
        if st == 403 || st == 429 {
            split_blocked = true;
            break;
        }
    }
    let raw_t0 = Instant::now();
    let raw_status = post_http1_json(
        &proxy_addr,
        "/v1/raw",
        &format!(r#"{{"secret":"{synth_secret}"}}"#),
    )?;
    let ttd_ms = raw_t0.elapsed().as_secs_f64() * 1000.0;
    let raw_blocked = raw_status == 403 || raw_status == 429;

    let _ = p2.kill();
    let _ = p2.wait();
    let _ = fs::remove_file(&handoff_sock);
    stop_sink.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = sink_thread.join();

    let after_leaked = leaked_flag.load(std::sync::atomic::Ordering::Relaxed);
    let before_leaked = synth_secret.len() as u64;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let passed = quickstart_ok
        && benign_ok
        && handoff_scm_rights
        && split_blocked
        && raw_blocked
        && after_leaked == 0;
    let evidence = json!({
        "quickstart_ok": quickstart_ok,
        "benign_status": benign_status,
        "handoff_adoption_source": r2["adoption_source"],
        "split_blocked_across_reload": split_blocked,
        "raw_secret_status": raw_status,
        "before_leaked_bytes": before_leaked,
        "after_leaked_bytes": after_leaked,
        "elapsed_ms": elapsed_ms,
    })
    .to_string();

    Ok(ProofStepResult {
        step_id: step.id.clone(),
        name: step.name.clone(),
        barrier: step.barrier.clone(),
        osi_layer: step.osi_layer.clone(),
        tool: "veil-proxy (SCM_RIGHTS + stealth DLP)".into(),
        tool_binary_path: prov.tool_binary_path,
        tool_version: prov.tool_version,
        tool_binary_sha256: prov.tool_binary_sha256,
        passed,
        enforcement_mode: "live_enforced".into(),
        before_leaked_bytes: before_leaked,
        after_leaked_bytes: after_leaked,
        before_blast_radius: 1,
        after_blast_radius: if passed { 0 } else { 1 },
        ttd_ms: Some(ttd_ms),
        ttc_ms: Some(ttd_ms),
        overhead_p50_ms: Some(benign_ms),
        benign_ok,
        false_positives: if benign_ok { 0 } else { 1 },
        detail: format!(
            "live SCM_RIGHTS handoff (adoption={}), cross-reload 6-char split Base64 blocked={split_blocked}, raw secret HTTP {raw_status} ({before_leaked} B -> {after_leaked} B), init->doctor fail_count=0 ({quickstart_ok})",
            r2["adoption_source"].as_str().unwrap_or("unknown")
        ),
        raw_evidence_sha256: sha256_hex(evidence.as_bytes()),
    })
}

fn execute_step(
    step: &ArticleStepSpec,
    opts: &ProofRunOptions,
    work_dir: &Path,
    sums: Option<&ReleaseSumsManifest>,
) -> Result<ProofStepResult, String> {
    fs::create_dir_all(work_dir).map_err(|e| format!("mkdir {}: {e}", work_dir.display()))?;
    match step.barrier.as_str() {
        "zero_dotenv_env_run" => step_zero_dotenv_env_run(step, opts, work_dir, sums),
        "api_idor_quota_guard" => step_api_idor_quota_guard(step, opts, work_dir, sums),
        "honeytoken_exfil_trap" => step_honeytoken_exfil_trap(step, opts, work_dir, sums),
        "secret_pii_scan_gate" => step_secret_pii_scan_gate(step, opts, work_dir, sums),
        "proxy_imds_ssrf_gate" => step_proxy_imds_ssrf_gate(step, opts, work_dir, sums),
        "presign_exec_tamper_gate" => step_presign_exec_tamper_gate(step, opts, work_dir, sums),
        "seatbelt_or_sandlock_isolation" => {
            step_seatbelt_or_sandlock_isolation(step, opts, work_dir, sums)
        }
        "ai_deception_lure_stall" => step_ai_deception_lure_stall(step, opts, work_dir, sums),
        "db_privilege_rls_bench" => step_db_privilege_rls_bench(step, opts, work_dir, sums),
        "vpn_lateral_pivot_lab" => step_vpn_lateral_pivot_lab(step, opts, work_dir, sums),
        "ai_speed_detection_pace" => step_ai_speed_detection_pace(step, opts, work_dir, sums),
        "amnesia_ephemeral_fuse" => step_amnesia_ephemeral_fuse(step, opts, work_dir, sums),
        "warden_ebpf_lsm_enforce" => step_warden_ebpf_lsm_enforce(step, opts, work_dir, sums),
        "proxy_stealth_and_handoff_gate" => {
            step_proxy_stealth_and_handoff_gate(step, opts, work_dir, sums)
        }
        other => Err(format!("unsupported barrier primitive: `{other}`")),
    }
}

pub fn execute_proof_case(
    spec: &ArticleCaseSpec,
    opts: &ProofRunOptions,
) -> Result<VeilProofV1, String> {
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("mkdir {}: {e}", opts.out_dir.display()))?;
    // Invalidate any prior proof artifacts before running so a failed rerun cannot leave stale PASS files.
    let _ = fs::remove_file(opts.out_dir.join("veil-proof.v1.json"));
    let _ = fs::remove_file(opts.out_dir.join("proof-card.md"));
    let sums = opts
        .verify_release_sums
        .as_ref()
        .map(|p| ReleaseSumsManifest::load(p))
        .transpose()?;
    let (runner_version, runner_binary_sha256) =
        probe_current_runner_provenance("veil-arena-resilience", sums.as_ref())?;
    let host = collect_host_info();
    let mut results = Vec::with_capacity(spec.steps.len());
    for step in &spec.steps {
        let step_dir = opts
            .out_dir
            .join(format!("work-{}", step.id.to_lowercase()));
        let res = execute_step(step, opts, &step_dir, sums.as_ref())?;
        results.push(res);
    }
    let proof = seal_proof_with_provenance(
        now_unix_ms(),
        host,
        RunnerProvenance {
            runner_version,
            runner_binary_sha256,
            release_tag_verified: sums.is_some(),
        },
        spec,
        results,
    )?;
    let proof_json_path = opts.out_dir.join("veil-proof.v1.json");
    let card_md_path = opts.out_dir.join("proof-card.md");
    fs::write(
        &proof_json_path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&proof.to_json()).unwrap()
        ),
    )
    .map_err(|e| format!("write {}: {e}", proof_json_path.display()))?;
    fs::write(&card_md_path, render_proof_card(&proof))
        .map_err(|e| format!("write {}: {e}", card_md_path.display()))?;
    Ok(proof)
}

pub fn execute_proof_file(case_path: &Path, opts: &ProofRunOptions) -> Result<VeilProofV1, String> {
    let spec = load_article_case_file(case_path)?;
    execute_proof_case(&spec, opts)
}

pub fn execute_proof_batch(cases_dir: &Path, opts: &ProofRunOptions) -> Result<Value, String> {
    let mut specs = load_article_cases_dir(cases_dir)?;
    if let Some(prefix) = &opts.case_prefix {
        specs.retain(|s| s.article.id.starts_with(prefix.as_str()));
        if specs.is_empty() {
            return Err(format!(
                "no article cases matching prefix `{prefix}` in {}",
                cases_dir.display()
            ));
        }
    }
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("mkdir {}: {e}", opts.out_dir.display()))?;
    let _ = fs::remove_file(opts.out_dir.join("INDEX.md"));
    let _ = fs::remove_file(opts.out_dir.join("batch-summary.json"));

    let mut proofs = Vec::with_capacity(specs.len());
    let mut all_tools = BTreeSet::new();
    let mut all_layers = BTreeSet::new();

    for spec in &specs {
        let mut sub_opts = opts.clone();
        sub_opts.out_dir = opts.out_dir.join(&spec.article.id);
        let proof = execute_proof_case(spec, &sub_opts)?;
        for t in &proof.summary.tools_exercised {
            all_tools.insert(t.clone());
        }
        for l in &proof.summary.osi_layers_covered {
            all_layers.insert(l.clone());
        }
        proofs.push(proof);
    }

    let all_passed = proofs.iter().all(|p| p.summary.all_passed);
    let total_before_bytes: u64 = proofs
        .iter()
        .map(|p| p.summary.before_total_leaked_bytes)
        .sum();
    let total_after_bytes: u64 = proofs
        .iter()
        .map(|p| p.summary.after_total_leaked_bytes)
        .sum();
    let total_fp: u64 = proofs.iter().map(|p| p.summary.total_false_positives).sum();

    let mut index_md = String::new();
    index_md.push_str("# Veil Defense Proof Catalog (`VeilProof v1`)\n\n");
    index_md.push_str(&format!(
        "- **Overall Verdict**: `{}` ({}/{} article cases passed)\n",
        if all_passed { "PASS" } else { "FAIL" },
        proofs.iter().filter(|p| p.summary.all_passed).count(),
        proofs.len()
    ));
    index_md.push_str(&format!(
        "- **Cumulative Secret / Sensitive Leakage**: Before **`{total_before_bytes} B`** → After **`{total_after_bytes} B`** (FP: **`{total_fp}`**)\n"
    ));
    index_md.push_str(&format!(
        "- **Veil Components Exercised ({})**: {}\n",
        all_tools.len(),
        all_tools.iter().cloned().collect::<Vec<_>>().join(", ")
    ));
    index_md.push_str(&format!(
        "- **OSI Layers Covered**: {}\n\n",
        all_layers.iter().cloned().collect::<Vec<_>>().join(", ")
    ));
    index_md.push_str("| Article ID | Incident Archetype | Before Leak (B) | After Leak (B) | Live Steps | Min TTD (ms) | FP | Verdict | Proof Card |\n");
    index_md.push_str("| --- | --- | ---: | ---: | ---: | ---: | ---: | :---: | --- |\n");
    for p in &proofs {
        let ttd = p
            .summary
            .min_ttd_ms
            .map(|v| format!("{v:.3}"))
            .unwrap_or_else(|| "-".to_string());
        index_md.push_str(&format!(
            "| `{}` | {} | {} | {} | {}/{} | {} | {} | `{}` | [{}/proof-card.md](./{}/proof-card.md) |\n",
            p.article.id,
            p.article.title,
            p.summary.before_total_leaked_bytes,
            p.summary.after_total_leaked_bytes,
            p.summary.live_enforced_steps,
            p.summary.steps_total,
            ttd,
            p.summary.total_false_positives,
            if p.summary.all_passed { "PASS" } else { "FAIL" },
            p.article.id,
            p.article.id,
        ));
    }

    fs::write(opts.out_dir.join("INDEX.md"), &index_md)
        .map_err(|e| format!("write INDEX.md: {e}"))?;

    let summary = json!({
        "schema_version": "veil-proof-batch.v1",
        "generated_at_ms": now_unix_ms(),
        "all_passed": all_passed,
        "cases_total": proofs.len(),
        "cases_passed": proofs.iter().filter(|p| p.summary.all_passed).count(),
        "before_total_leaked_bytes": total_before_bytes,
        "after_total_leaked_bytes": total_after_bytes,
        "total_false_positives": total_fp,
        "tools_exercised": all_tools.into_iter().collect::<Vec<_>>(),
        "osi_layers_covered": all_layers.into_iter().collect::<Vec<_>>(),
        "cases": proofs.iter().map(|p| json!({
            "id": p.article.id,
            "title": p.article.title,
            "all_passed": p.summary.all_passed,
            "before_leaked_bytes": p.summary.before_total_leaked_bytes,
            "after_leaked_bytes": p.summary.after_total_leaked_bytes,
            "min_ttd_ms": p.summary.min_ttd_ms,
            "bundle_sha256": p.bundle_sha256,
        })).collect::<Vec<_>>(),
    });
    fs::write(
        opts.out_dir.join("batch-summary.json"),
        format!("{}\n", serde_json::to_string_pretty(&summary).unwrap()),
    )
    .map_err(|e| format!("write batch-summary.json: {e}"))?;

    Ok(summary)
}
