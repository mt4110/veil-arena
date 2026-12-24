//! Pure-Rust replacements for `check_vm_result.py`, `guest_bundle.py`,
//! `volume_guest.py`, and `blackhole_workflow.py`.

use super::diagnose_netns::watchdog_lifecycle_issues;
use super::{
    MAX_IMAGE_BYTES, MAX_REPORT_BYTES, create_private_dir, is_mountpoint, is_valid_hex_sha256,
    read_bounded_json, read_bounded_regular, same_device, sanitize_console, sha256_file_bounded,
    write_new_json,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const BATCH_CASES: [(&str, i64); 18] = [
    ("normal-001", 0),
    ("route-fault-001", 1),
    ("normal-002", 0),
    ("tc-ingress-001", 0),
    ("tc-drop-disabled-001", 1),
    ("tc-wrong-hook-001", 3),
    ("tc-receiver-stopped-001", 3),
    ("bpf-test-run-001", 0),
    ("bpf-load-failure-001", 3),
    ("batch-cancel-001", 0),
    ("tc-after-cancel-001", 0),
    ("batch-timeout-001", 0),
    ("tc-restored-001", 0),
    ("tc-netem-loss-001", 0),
    ("tc-netem-unconfigured-001", 3),
    ("tc-after-netem-001", 0),
    ("tc-tcp-drop-disabled-001", 1),
    ("tc-tcp-syn-001", 0),
];

pub fn check_vm_result(root: &Path, scenario: &str) -> Result<Value, String> {
    if scenario == "netns-watchdog" {
        let stop = read_bounded_json(&root.join("vm-stop.json"))?;
        let issues = watchdog_lifecycle_issues(&stop);
        if !issues.is_empty() {
            return Err(format!("watchdog vm-stop invalid: {}", issues.join("; ")));
        }
        let ready = read_bounded_json(&root.join("watchdog-ready.json"))?;
        let progress = read_bounded_json(&root.join("netns-batch/batch-progress.json"))?;
        if ready.get("state").and_then(Value::as_str) != Some("T")
            || ready.get("signal").and_then(Value::as_i64) != Some(19)
            || progress.get("status").and_then(Value::as_str) != Some("incomplete")
            || ready.get("batch_pid") != progress.get("runner_pid")
        {
            return Err("watchdog checkpoint/progress mismatch".into());
        }
        if root.join("service-result.txt").exists() || root.join("netns-batch/result.json").exists()
        {
            return Err(
                "watchdog run must not produce completed service-result/result.json".into(),
            );
        }
        let verified = json!({
            "schema_version": 1,
            "scenario": "netns-watchdog",
            "status": "passed",
            "batch_pid": ready.get("batch_pid").cloned().unwrap_or(Value::Null),
        });
        let marker = root.join("watchdog-verification.json");
        if !marker.exists() {
            write_new_json(&marker, &verified)?;
        }
        return Ok(verified);
    }

    let svc = String::from_utf8(read_bounded_regular(
        &root.join("service-result.txt"),
        1024,
    )?)
    .map_err(|e| format!("service-result utf8: {e}"))?;
    if svc.trim() != "success" {
        return Err(format!(
            "service-result.txt != success (got '{}')",
            svc.trim()
        ));
    }

    match scenario {
        "netns-batch" => {
            let res = read_bounded_json(&root.join("netns-batch/result.json"))?;
            let cases = res
                .get("cases")
                .and_then(Value::as_array)
                .ok_or("netns-batch result.json missing cases")?;
            if res.get("schema_version").and_then(Value::as_u64) != Some(8)
                || res.get("scenario").and_then(Value::as_str) != Some("netns-batch")
                || res.get("status").and_then(Value::as_str) != Some("passed")
                || res.get("exit_code").and_then(Value::as_i64) != Some(0)
                || cases.len() != BATCH_CASES.len()
            {
                return Err("netns-batch schema or status invalid".into());
            }
            for (case, (exp_id, exp_code)) in cases.iter().zip(BATCH_CASES.iter()) {
                if case.get("id").and_then(Value::as_str) != Some(*exp_id)
                    || case.get("status").and_then(Value::as_str) != Some("passed")
                    || case.get("expected_exit_code").and_then(Value::as_i64) != Some(*exp_code)
                    || case.pointer("/execution/exit_code").and_then(Value::as_i64)
                        != Some(*exp_code)
                {
                    return Err(format!("batch case '{exp_id}' failed verification"));
                }
            }
            Ok(json!({ "status": "passed", "scenario": scenario, "cases": cases.len() }))
        }
        "netns-baseline" => {
            let res = read_bounded_json(&root.join("netns-results/result.json"))?;
            if res.get("status").and_then(Value::as_str) != Some("passed") {
                return Err("netns-baseline result status != passed".into());
            }
            Ok(json!({ "status": "passed", "scenario": scenario }))
        }
        "blackhole-offline" | "" => {
            let res = read_bounded_json(&root.join("results/report.json"))?;
            if res.get("status").and_then(Value::as_str) != Some("passed") {
                return Err("blackhole-offline report status != passed".into());
            }
            Ok(json!({ "status": "passed", "scenario": "blackhole-offline" }))
        }
        other => Err(format!("unknown check-vm-result scenario '{other}'")),
    }
}

pub fn check_guest_bundle(bundle: &Path) -> Result<Value, String> {
    let meta = fs::symlink_metadata(bundle)
        .map_err(|e| format!("stat bundle {}: {e}", bundle.display()))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("regular bundle directory required".into());
    }
    let manifest = read_bounded_json(&bundle.join("bundle.json"))?;
    if manifest.get("schema_version").and_then(Value::as_u64) != Some(1) {
        return Err("bundle.json schema_version != 1".into());
    }
    let orig = read_bounded_json(&bundle.join("original-vm-manifest.json"))?;
    if orig.get("scenario").and_then(Value::as_str) != Some("netns-batch")
        || orig.get("network").and_then(Value::as_str) != Some("no NIC")
    {
        return Err("original-vm-manifest.json scenario/network mismatch".into());
    }
    let hashes = manifest
        .get("files")
        .and_then(Value::as_object)
        .ok_or("bundle.json missing files object")?;
    for req in ["store.img", "Image", "initrd", "kernel-params"] {
        let exp = hashes
            .get(req)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("bundle.json missing hash for {req}"))?;
        if !is_valid_hex_sha256(exp) {
            return Err(format!("invalid sha256 for {req}"));
        }
        let max = if req == "kernel-params" {
            MAX_REPORT_BYTES
        } else {
            MAX_IMAGE_BYTES
        };
        let actual = sha256_file_bounded(&bundle.join(req), max)?;
        if actual != exp {
            return Err(format!("bundle digest mismatch for {req}"));
        }
    }
    Ok(manifest)
}

pub fn select_volume_guest(
    metadata_path: &Path,
    trusted_bundle: &Path,
    bundle: &Path,
    volume: &Path,
    new_output: Option<&Path>,
) -> Result<Value, String> {
    for p in [metadata_path, trusted_bundle, bundle, volume] {
        let s = p.to_string_lossy();
        if !p.is_absolute() || s.contains(',') || s.contains('\n') || s.contains('\r') {
            return Err(format!("invalid path: {s}"));
        }
    }
    if !is_mountpoint(volume)? {
        return Err(format!("volume is not a mountpoint: {}", volume.display()));
    }
    if !bundle.starts_with(volume) || !same_device(bundle, volume)? {
        return Err("bundle must reside on the mounted volume".into());
    }
    if let Some(out) = new_output {
        let s = out.to_string_lossy();
        if !out.is_absolute() || s.contains(',') || s.contains('\n') || s.contains('\r') {
            return Err(format!("invalid output path: {s}"));
        }
        if fs::symlink_metadata(out).is_ok() {
            return Err("output path must not already exist".into());
        }
        if out.starts_with(bundle) {
            return Err("output path must not be inside bundle".into());
        }
        let parent = out.parent().ok_or("output path requires parent")?;
        if !parent.starts_with(volume) || !same_device(parent, volume)? {
            return Err("output parent must reside on mounted volume".into());
        }
    }

    for name in ["bundle.json", "original-vm-manifest.json", "kernel-params"] {
        let a = read_bounded_regular(&trusted_bundle.join(name), MAX_REPORT_BYTES)?;
        let b = read_bounded_regular(&bundle.join(name), MAX_REPORT_BYTES)?;
        if a != b {
            return Err(format!("bundle file {name} differs from trusted bundle"));
        }
    }
    check_guest_bundle(bundle)?;
    if !is_mountpoint(volume)? || !same_device(bundle, volume)? {
        return Err("volume mount changed during verification".into());
    }
    let mut meta = read_bounded_json(metadata_path)?;
    if let Some(obj) = meta.as_object_mut() {
        obj.insert(
            "store_image".into(),
            Value::String(bundle.display().to_string()),
        );
    }
    Ok(meta)
}

pub fn cli_check_vm_result(args: &[String]) -> i32 {
    if args.is_empty() || args.len() > 2 {
        eprintln!("usage: veil-arena-ops check-vm-result ROOT [SCENARIO]");
        return 2;
    }
    let scenario = args.get(1).map(String::as_str).unwrap_or("");
    match check_vm_result(Path::new(&args[0]), scenario) {
        Ok(val) => {
            println!("{}", serde_json::to_string_pretty(&val).unwrap());
            0
        }
        Err(err) => {
            eprintln!("check-vm-result failed: {}", sanitize_console(&err));
            1
        }
    }
}

pub fn cli_guest_bundle(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("check") if args.len() == 2 => match check_guest_bundle(Path::new(&args[1])) {
            Ok(_) => 0,
            Err(err) => {
                eprintln!("guest-bundle check failed: {err}");
                1
            }
        },
        _ => {
            eprintln!("usage: veil-arena-ops guest-bundle check BUNDLE");
            2
        }
    }
}

pub fn cli_volume_guest(args: &[String]) -> i32 {
    if !(args.len() == 4 || args.len() == 5) {
        eprintln!(
            "usage: veil-arena-ops volume-guest METADATA TRUSTED_BUNDLE BUNDLE VOLUME [NEW_OUTPUT]"
        );
        return 2;
    }
    let out = args.get(4).map(Path::new);
    match select_volume_guest(
        Path::new(&args[0]),
        Path::new(&args[1]),
        Path::new(&args[2]),
        Path::new(&args[3]),
        out,
    ) {
        Ok(val) => {
            println!("{}", serde_json::to_string(&val).unwrap());
            0
        }
        Err(err) => {
            eprintln!("volume-guest failed: {err}");
            3
        }
    }
}

pub fn cli_blackhole_workflow(args: &[String]) -> i32 {
    let mut project: Option<PathBuf> = None;
    let mut artifacts: Option<PathBuf> = None;
    let mut timeout_secs: u64 = 300;
    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        match args[i].as_str() {
            "--project" => project = Some(PathBuf::from(val)),
            "--artifacts" => artifacts = Some(PathBuf::from(val)),
            "--timeout-seconds" => match val.parse::<u64>() {
                Ok(n) => timeout_secs = n,
                Err(_) => return 2,
            },
            _ => {}
        }
        i += 2;
    }
    let (Some(project), Some(artifacts)) = (project, artifacts) else {
        eprintln!(
            "usage: veil-arena-ops blackhole-workflow --project DIR --artifacts DIR [--timeout-seconds N]"
        );
        return 2;
    };
    if let Err(err) = create_private_dir(&artifacts) {
        eprintln!("{err}");
        return 3;
    }
    let status = Command::new("veil-arena")
        .args([
            "blackhole-offline",
            "--project",
            &project.display().to_string(),
            "--artifacts",
            &artifacts.join("run").display().to_string(),
            "--timeout-seconds",
            &timeout_secs.to_string(),
        ])
        .stdin(Stdio::null())
        .status();
    match status {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("spawn veil-arena: {e}");
            3
        }
    }
}
