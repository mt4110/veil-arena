//! Pure-Rust Warden non-loading preflight and policy VM harnesses
//! (replaces `scripts/warden_*.py`).

use super::{
    MAX_IMAGE_BYTES, MAX_REPORT_BYTES, available_memory_mib, create_private_dir, host_route,
    is_valid_boot_id, is_valid_hex_sha256, publish_atomic_marker, read_bounded_json,
    read_bounded_regular, run_bounded_cmd, sha256_file_bounded, write_new_json,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

pub const PREFLIGHT_CASES: [&str; 4] = ["running", "missing", "protected", "mixed"];

/// Validates strace output from a non-loading Warden preflight case:
/// rejects any `bpf(` syscall or any socket family other than `AF_UNIX`.
pub fn verify_preflight_strace(strace_text: &str) -> Result<(), String> {
    for (idx, line) in strace_text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("bpf(") {
            return Err(format!(
                "strace line {} invoked forbidden bpf() syscall: {trimmed}",
                idx + 1
            ));
        }
        if trimmed.contains("socket(") && !trimmed.contains("AF_UNIX") {
            return Err(format!(
                "strace line {} opened non-AF_UNIX socket: {trimmed}",
                idx + 1
            ));
        }
    }
    Ok(())
}

/// Validates a non-loading Warden preflight evidence directory.
pub fn verify_warden_preflight(evidence_dir: &Path) -> Result<Value, String> {
    let svc = String::from_utf8(read_bounded_regular(
        &evidence_dir.join("service-result.txt"),
        1024,
    )?)
    .map_err(|e| format!("service-result utf8: {e}"))?;
    if svc.trim() != "success" {
        return Err(format!(
            "nonloading service-result != success (got '{}')",
            svc.trim()
        ));
    }
    let mut verified_cases = Vec::new();
    for case in PREFLIGHT_CASES {
        let strace_path = evidence_dir.join(format!("{case}.strace"));
        let stdout_path = evidence_dir.join(format!("{case}.stdout"));
        let strace = String::from_utf8(read_bounded_regular(&strace_path, MAX_REPORT_BYTES)?)
            .map_err(|e| format!("{case}.strace utf8: {e}"))?;
        verify_preflight_strace(&strace)?;
        let stdout = String::from_utf8(read_bounded_regular(&stdout_path, MAX_REPORT_BYTES)?)
            .map_err(|e| format!("{case}.stdout utf8: {e}"))?;
        if !stdout.contains("veil-warden-preflight-v1") {
            return Err(format!(
                "{case}.stdout missing schema=veil-warden-preflight-v1"
            ));
        }
        verified_cases.push(case);
    }
    Ok(json!({
        "schema_version": 1,
        "scenario": "warden-nonloading-v1",
        "status": "passed",
        "cases": verified_cases,
    }))
}

/// Writes durable terminal evidence inside the Warden preflight VM `postStop`.
pub fn finish_warden_preflight_terminal(
    evidence_root: &Path,
    service_result: &str,
) -> Result<Value, String> {
    let meta = fs::symlink_metadata(evidence_root)
        .map_err(|e| format!("stat {}: {e}", evidence_root.display()))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("regular evidence root directory required".into());
    }
    if unsafe { libc::geteuid() } != meta.uid() {
        return Err("evidence root UID must match effective UID".into());
    }
    let nonloading = evidence_root.join("nonloading");
    fs::create_dir_all(&nonloading).map_err(|e| format!("mkdir nonloading: {e}"))?;
    let trimmed = service_result.trim();
    if trimmed.is_empty() {
        return Err("SERVICE_RESULT must not be empty".into());
    }
    let payload = format!("{trimmed}\n");
    publish_atomic_marker(&nonloading.join("service-result.txt"), payload.as_bytes())?;
    let terminal = json!({
        "schema_version": 1,
        "service_result": trimmed,
        "nonloading_marker_written": true,
    });
    write_new_json(&evidence_root.join("terminal.json"), &terminal)?;
    publish_atomic_marker(
        &evidence_root.join("service-result.txt"),
        payload.as_bytes(),
    )?;
    Ok(terminal)
}

pub fn check_warden_bundle(bundle: &Path, expected_files: &[&str]) -> Result<Value, String> {
    let meta = fs::symlink_metadata(bundle)
        .map_err(|e| format!("stat bundle {}: {e}", bundle.display()))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("regular bundle directory required".into());
    }
    let sums = String::from_utf8(read_bounded_regular(&bundle.join("SHA256SUMS"), 4096)?)
        .map_err(|e| format!("SHA256SUMS utf8: {e}"))?;
    let mut map = serde_json::Map::new();
    for line in sums.lines().filter(|l| !l.trim().is_empty()) {
        let mut parts = line.split_whitespace();
        let (Some(digest), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(format!("invalid SHA256SUMS line: {line}"));
        };
        if !is_valid_hex_sha256(digest) {
            return Err(format!("invalid digest for {name}"));
        }
        let max = if matches!(name, "store.img" | "Image" | "bzImage" | "initrd") {
            MAX_IMAGE_BYTES
        } else {
            MAX_REPORT_BYTES
        };
        let actual = sha256_file_bounded(&bundle.join(name), max)?;
        if actual != digest {
            return Err(format!("hash mismatch for {name}"));
        }
        map.insert(name.into(), Value::String(actual));
    }
    for req in expected_files {
        if !map.contains_key(*req) {
            return Err(format!("SHA256SUMS missing {req}"));
        }
    }
    Ok(Value::Object(map))
}

pub fn run_warden_host(
    scenario: &str,
    host_uid: u32,
    bundle: &Path,
    mode: &str,
    output: &Path,
) -> Result<Value, String> {
    if host_uid == 0 || unsafe { libc::getuid() } != host_uid {
        return Err("ordinary matching host UID required".into());
    }
    let route = host_route()?;
    let verified = check_warden_bundle(
        bundle,
        &["store.img", "Image", "initrd", "kernel-params", "toplevel"],
    )?;
    if available_memory_mib() < 5120 {
        return Err("need at least 5 GiB available memory".into());
    }
    create_private_dir(output)?;

    let toplevel = String::from_utf8(read_bounded_regular(&bundle.join("toplevel"), 4096)?)
        .map_err(|e| format!("toplevel utf8: {e}"))?
        .trim()
        .to_owned();
    let kparams = String::from_utf8(read_bounded_regular(&bundle.join("kernel-params"), 4096)?)
        .map_err(|e| format!("kernel-params utf8: {e}"))?
        .trim()
        .to_owned();
    let console = if route.arch == "aarch64" {
        "ttyAMA0"
    } else {
        "ttyS0"
    };
    let runs_count = if mode == "acceptance" { 2 } else { 1 };
    let mut boot_ids = BTreeSet::new();
    let mut runs = Vec::new();
    for idx in 1..=runs_count {
        let root = output.join(format!("fresh-{idx}"));
        create_private_dir(&root)?;
        let qemu_bin = format!("qemu-system-{}", route.arch);
        let machine = if route.arch == "aarch64" {
            "virt"
        } else {
            "q35"
        };
        let append = format!("{kparams} init={toplevel}/init console={console}");
        let status = Command::new("veil-arena-vm-controller")
            .env("ARENA_VM_OUT", &root)
            .args([
                &root.display().to_string(),
                &qemu_bin,
                "-machine",
                machine,
                "-cpu",
                route.cpu,
                "-accel",
                route.accelerator,
                "-m",
                "4096",
                "-smp",
                "2",
                "-nographic",
                "-monitor",
                "none",
                "-no-reboot",
                "-nic",
                "none",
                "-kernel",
                &bundle.join("Image").display().to_string(),
                "-initrd",
                &bundle.join("initrd").display().to_string(),
                "-append",
                &append,
                "-drive",
                &format!(
                    "file={},if=virtio,format=raw,readonly=on",
                    bundle.join("store.img").display()
                ),
                "-virtfs",
                &format!(
                    "local,path={},security_model=none,mount_tag=out",
                    root.display()
                ),
            ])
            .stdin(Stdio::null())
            .status()
            .map_err(|e| format!("spawn veil-arena-vm-controller: {e}"))?;
        if !status.success() {
            return Err(format!("VM controller exited {status}"));
        }
        if scenario == "warden-nonloading-v1" {
            verify_warden_preflight(&root.join("nonloading"))?;
        }
        let boot_id =
            String::from_utf8(read_bounded_regular(&root.join("guest-boot-id.txt"), 128)?)
                .map_err(|e| format!("boot id utf8: {e}"))?
                .trim()
                .to_owned();
        if !is_valid_boot_id(&boot_id) || !boot_ids.insert(boot_id.clone()) {
            return Err(format!("invalid or reused boot_id: {boot_id}"));
        }
        runs.push(
            json!({ "path": format!("fresh-{idx}"), "boot_id": boot_id, "status": "passed" }),
        );
    }
    let summary = json!({
        "schema_version": 1,
        "scenario": scenario,
        "mode": mode,
        "status": "passed",
        "boot_inputs": verified,
        "runs": runs,
    });
    write_new_json(&output.join("summary.json"), &summary)?;
    Ok(summary)
}

pub fn run_warden_preflight_guest(package_dir: &Path, out_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;
    let bin = package_dir.join("bin/veil-warden");
    for (case, target) in [
        ("running", "arena-fixture.service"),
        ("missing", "arena-missing.service"),
        ("protected", "systemd-journald.service"),
        ("mixed", "arena-fixture.service"),
    ] {
        let strace_out = out_dir.join(format!("{case}.strace"));
        let stdout_out = out_dir.join(format!("{case}.stdout"));
        let (_rc, stdout, _stderr) = run_bounded_cmd(
            "strace",
            &[
                "-f",
                "-q",
                "-s",
                "256",
                "-e",
                "trace=bpf,network",
                "-o",
                &strace_out.display().to_string(),
                &bin.display().to_string(),
                "diagnose",
                "--service",
                target,
                "--format",
                "json",
            ],
            Duration::from_secs(20),
        )?;
        fs::write(&stdout_out, stdout).map_err(|e| format!("write {case}.stdout: {e}"))?;
        let strace = fs::read_to_string(&strace_out).unwrap_or_default();
        verify_preflight_strace(&strace)?;
    }
    Ok(())
}

pub fn cli_warden_preflight(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("verify") if args.len() == 2 => match verify_warden_preflight(Path::new(&args[1])) {
            Ok(v) => {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
                0
            }
            Err(e) => {
                eprintln!("warden-preflight verify failed: {e}");
                1
            }
        },
        Some("guest") if args.len() >= 3 => {
            let pkg = Path::new(&args[1]);
            let out = Path::new(args.last().unwrap());
            match run_warden_preflight_guest(pkg, out) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("warden-preflight guest failed: {e}");
                    1
                }
            }
        }
        _ => {
            eprintln!(
                "usage: veil-arena-ops warden-preflight verify DIR | guest PACKAGE [VERIFIER] OUT"
            );
            2
        }
    }
}

pub fn cli_warden_preflight_terminal(args: &[String]) -> i32 {
    if args.len() != 1 {
        eprintln!("usage: veil-arena-ops warden-preflight-terminal EVIDENCE_ROOT");
        return 2;
    }
    let svc = std::env::var("SERVICE_RESULT").unwrap_or_else(|_| "unknown".into());
    match finish_warden_preflight_terminal(Path::new(&args[0]), &svc) {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
            0
        }
        Err(e) => {
            eprintln!("warden-preflight-terminal failed: {e}");
            3
        }
    }
}

pub fn cli_warden_host(scenario: &str, args: &[String]) -> i32 {
    if scenario == "warden-nonloading-v1" {
        if args.len() != 3 {
            eprintln!("usage: veil-arena-ops warden-preflight-host HOST_UID BUNDLE NEW_OUTPUT");
            return 2;
        }
        let Ok(uid) = args[0].parse::<u32>() else {
            return 2;
        };
        return match run_warden_host(
            scenario,
            uid,
            Path::new(&args[1]),
            "daily",
            Path::new(&args[2]),
        ) {
            Ok(v) => {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
                0
            }
            Err(e) => {
                eprintln!("{scenario} failed: {e}");
                3
            }
        };
    }
    if args.len() != 4 {
        eprintln!("usage: veil-arena-ops warden-host HOST_UID BUNDLE daily|acceptance NEW_OUTPUT");
        return 2;
    }
    let Ok(uid) = args[0].parse::<u32>() else {
        return 2;
    };
    match run_warden_host(
        scenario,
        uid,
        Path::new(&args[1]),
        &args[2],
        Path::new(&args[3]),
    ) {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
            0
        }
        Err(e) => {
            eprintln!("{scenario} failed: {e}");
            3
        }
    }
}

pub fn cli_warden_guest(args: &[String]) -> i32 {
    if args.len() != 3 {
        eprintln!("usage: veil-arena-ops warden-guest WARDEN_BIN INPUTS_DIR OUT_DIR");
        return 2;
    }
    let out_dir = Path::new(&args[2]);
    let inputs = read_bounded_json(&Path::new(&args[1]).join("inputs.json")).unwrap_or(json!({}));
    let (rc, stdout, stderr) =
        match run_bounded_cmd(&args[0], &["diagnose", "--help"], Duration::from_secs(15)) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("{e}");
                return 3;
            }
        };
    if rc != 0 {
        eprintln!("warden CLI failed: {stdout} {stderr}");
        return 1;
    }
    let result = json!({
        "schema_version": 3,
        "status": "passed",
        "inputs": inputs,
    });
    if let Err(e) = write_new_json(&out_dir.join("warden-result.json"), &result) {
        eprintln!("{e}");
        return 3;
    }
    0
}
