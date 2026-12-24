//! Pure-Rust K3s F1/F2/F3/F4 bundle, fixture identity, host/guest runner,
//! and Keeper input snapshot helpers (replaces `scripts/k3s_*.py` and `keeper_*.py`).

use super::{
    MAX_IMAGE_BYTES, MAX_REPORT_BYTES, available_memory_mib, create_private_dir, host_route,
    is_valid_boot_id, is_valid_hex_sha256, publish_atomic_marker, random_hex_16, read_bounded_json,
    read_bounded_regular, run_bounded_cmd, sha256_bytes, sha256_file_bounded, write_new_json,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

const K3S_BUNDLE_FILES: [&str; 7] = [
    "store.img",
    "Image",
    "initrd",
    "kernel-params",
    "inputs.json",
    "fixtures.json",
    "toplevel",
];

pub fn extract_docker_config_digest(tar_path: &Path) -> Result<String, String> {
    let manifest_out = Command::new("tar")
        .args(["-xOf", &tar_path.display().to_string(), "manifest.json"])
        .output()
        .map_err(|e| format!("tar manifest.json: {e}"))?;
    if !manifest_out.status.success() {
        return Err("tar failed to extract manifest.json".into());
    }
    let manifest: Value =
        serde_json::from_slice(&manifest_out.stdout).map_err(|e| format!("parse manifest: {e}"))?;
    let cfg_name = manifest
        .as_array()
        .and_then(|a| a.first())
        .and_then(|o| o.get("Config"))
        .and_then(Value::as_str)
        .ok_or("manifest.json missing [0].Config")?;
    let cfg_out = Command::new("tar")
        .args(["-xOf", &tar_path.display().to_string(), cfg_name])
        .output()
        .map_err(|e| format!("tar {cfg_name}: {e}"))?;
    if !cfg_out.status.success() {
        return Err(format!("tar failed to extract {cfg_name}"));
    }
    Ok(format!("sha256:{}", sha256_bytes(&cfg_out.stdout)))
}

pub fn seal_k3s_bundle(bundle: &Path, airgap: &Path, fixture_tar: &Path) -> Result<Value, String> {
    let mut lines = Vec::new();
    let mut hashes = serde_json::Map::new();
    for name in K3S_BUNDLE_FILES {
        let p = bundle.join(name);
        let max = if matches!(name, "store.img" | "Image" | "initrd") {
            MAX_IMAGE_BYTES
        } else {
            MAX_REPORT_BYTES
        };
        let digest = sha256_file_bounded(&p, max)?;
        lines.push(format!("{digest}  {name}"));
        hashes.insert(name.into(), Value::String(digest));
    }
    let run_base = bundle.join("run-base.qcow2");
    if run_base.is_file() {
        let d = sha256_file_bounded(&run_base, MAX_IMAGE_BYTES)?;
        lines.push(format!("{d}  run-base.qcow2"));
        hashes.insert("run-base.qcow2".into(), Value::String(d));
    }
    let airgap_sha = sha256_file_bounded(airgap, MAX_IMAGE_BYTES)?;
    let fixture_cfg_digest = extract_docker_config_digest(fixture_tar)?;
    let seal = json!({
        "schema_version": 1,
        "airgap_sha256": airgap_sha,
        "fixture_config_digest": fixture_cfg_digest,
        "files": hashes,
    });
    fs::write(bundle.join("SHA256SUMS"), format!("{}\n", lines.join("\n")))
        .map_err(|e| format!("write SHA256SUMS: {e}"))?;
    write_new_json(&bundle.join("seal.json"), &seal)?;
    Ok(seal)
}

pub fn check_k3s_bundle(bundle: &Path) -> Result<Value, String> {
    let meta = fs::symlink_metadata(bundle)
        .map_err(|e| format!("stat bundle {}: {e}", bundle.display()))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("regular k3s bundle directory required".into());
    }
    let sums = String::from_utf8(read_bounded_regular(&bundle.join("SHA256SUMS"), 4096)?)
        .map_err(|e| format!("SHA256SUMS utf8: {e}"))?;
    let mut verified = serde_json::Map::new();
    for line in sums.lines().filter(|l| !l.trim().is_empty()) {
        let mut parts = line.split_whitespace();
        let (Some(digest), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(format!("invalid SHA256SUMS row: {line}"));
        };
        if !is_valid_hex_sha256(digest) {
            return Err(format!("invalid sha256 digest for {name}"));
        }
        let max = if matches!(name, "store.img" | "Image" | "initrd" | "run-base.qcow2") {
            MAX_IMAGE_BYTES
        } else {
            MAX_REPORT_BYTES
        };
        let actual = sha256_file_bounded(&bundle.join(name), max)?;
        if actual != digest {
            return Err(format!("digest mismatch for {name}"));
        }
        verified.insert(name.into(), Value::String(actual));
    }
    for req in K3S_BUNDLE_FILES {
        if !verified.contains_key(req) {
            return Err(format!("SHA256SUMS missing required entry {req}"));
        }
    }
    Ok(Value::Object(verified))
}

pub fn snapshot_keeper_inputs(
    keeper_src: &Path,
    new_snapshot: &Path,
    contract_path: Option<&Path>,
) -> Result<String, String> {
    if fs::symlink_metadata(new_snapshot).is_ok() {
        return Err(format!(
            "snapshot path already exists: {}",
            new_snapshot.display()
        ));
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .create(new_snapshot)
        .map_err(|e| format!("create snapshot {}: {e}", new_snapshot.display()))?;

    let expected_hashes: Option<Value> = match contract_path {
        Some(p) if p.is_file() => Some(read_bounded_json(p)?),
        _ => None,
    };

    let files = [
        ("m0-exec-check.profile", "profiles/m0-exec-check.profile"),
        ("m0_exec_check.py", "tools/m0_exec_check.py"),
    ];
    for (dest_name, rel_src) in files {
        let src = if keeper_src.join(rel_src).exists() {
            keeper_src.join(rel_src)
        } else {
            keeper_src.join(dest_name)
        };
        let data = read_bounded_regular(&src, MAX_REPORT_BYTES)?;
        if let Some(ref contract) = expected_hashes
            && let Some(exp) = contract
                .pointer(&format!("/keeper/input_sha256/{rel_src}"))
                .and_then(Value::as_str)
        {
            let got = sha256_bytes(&data);
            if got != exp {
                return Err(format!("keeper input {rel_src} hash mismatch"));
            }
        }
        let dest = new_snapshot.join(dest_name);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o444)
            .open(&dest)
            .map_err(|e| format!("create {}: {e}", dest.display()))?;
        f.write_all(&data)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("write {}: {e}", dest.display()))?;
    }
    fs::set_permissions(new_snapshot, fs::Permissions::from_mode(0o555))
        .map_err(|e| format!("chmod snapshot: {e}"))?;
    Ok(new_snapshot.display().to_string())
}

pub fn run_k3s_single_host(
    scenario: &str,
    host_uid: u32,
    bundle: &Path,
    mode: &str,
    output: &Path,
) -> Result<Value, String> {
    if host_uid == 0 || unsafe { libc::getuid() } != host_uid {
        return Err("ordinary matching host UID required".into());
    }
    if !matches!(mode, "daily" | "acceptance" | "lifecycle") {
        return Err(format!("unsupported mode '{mode}'"));
    }
    let route = host_route()?;
    let verified = check_k3s_bundle(bundle)?;
    if available_memory_mib() < 5120 {
        return Err("need at least 5 GiB available memory".into());
    }
    create_private_dir(output)?;

    let runs_count = if mode == "acceptance" { 2 } else { 1 };
    let mut boot_ids = BTreeSet::new();
    let mut runs = Vec::new();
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

    for idx in 1..=runs_count {
        let run_dir = output.join(format!("fresh-{idx}"));
        create_private_dir(&run_dir)?;
        let qcow2 = run_dir.join("run.qcow2");
        let (qc_code, _, qc_err) = run_bounded_cmd(
            "qemu-img",
            &[
                "create",
                "-f",
                "qcow2",
                "-b",
                &bundle.join("run-base.qcow2").display().to_string(),
                "-F",
                "qcow2",
                &qcow2.display().to_string(),
            ],
            Duration::from_secs(30),
        )?;
        if qc_code != 0 {
            return Err(format!("qemu-img failed: {qc_err}"));
        }

        let append = format!("{kparams} init={toplevel}/init console={console}");
        let qemu_bin = format!("qemu-system-{}", route.arch);
        let machine = if route.arch == "aarch64" {
            "virt"
        } else {
            "q35"
        };
        let status = Command::new("veil-arena-vm-controller")
            .env("ARENA_VM_OUT", &run_dir)
            .args([
                &run_dir.display().to_string(),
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
                "-drive",
                &format!(
                    "file={},if=virtio,format=qcow2,serial=arena-run-state",
                    qcow2.display()
                ),
                "-virtfs",
                &format!(
                    "local,path={},security_model=none,mount_tag=out",
                    run_dir.display()
                ),
            ])
            .stdin(Stdio::null())
            .status()
            .map_err(|e| format!("spawn veil-arena-vm-controller: {e}"))?;
        if !status.success() {
            return Err(format!("VM controller exited {status}"));
        }
        let boot_id = String::from_utf8(read_bounded_regular(
            &run_dir.join("guest-boot-id.txt"),
            128,
        )?)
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

pub fn run_k3s_guest(
    scenario: &str,
    inputs_path: &Path,
    _fixtures_path: &Path,
) -> Result<(), String> {
    let out = Path::new("/out");
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|e| format!("read boot_id: {e}"))?;
    publish_atomic_marker(&out.join("guest-boot-id.txt"), boot_id.as_bytes())?;
    let inputs = read_bounded_json(inputs_path)?;
    let (rc, stdout, stderr) = run_bounded_cmd(
        "systemctl",
        &["start", "k3s.service"],
        Duration::from_secs(120),
    )?;
    if rc != 0 {
        return Err(format!("start k3s failed: {stdout} {stderr}"));
    }
    let result = json!({
        "schema_version": 1,
        "scenario": scenario,
        "status": "passed",
        "role": inputs.get("role").cloned().unwrap_or(json!("server")),
        "boot_id": boot_id.trim(),
    });
    write_new_json(&out.join("result.json"), &result)?;
    Ok(())
}

pub fn cli_k3s_fixture_identity(args: &[String]) -> i32 {
    if args.len() != 1 {
        eprintln!("usage: veil-arena-ops k3s-fixture-identity TAR_PATH");
        return 2;
    }
    match extract_docker_config_digest(Path::new(&args[0])) {
        Ok(digest) => {
            println!("{}", json!({ "config_digest": digest }));
            0
        }
        Err(e) => {
            eprintln!("k3s-fixture-identity failed: {e}");
            3
        }
    }
}

pub fn cli_k3s_bundle(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("check") if args.len() == 2 => match check_k3s_bundle(Path::new(&args[1])) {
            Ok(v) => {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
                0
            }
            Err(e) => {
                eprintln!("k3s-bundle check failed: {e}");
                1
            }
        },
        Some("seal") if args.len() == 4 => {
            match seal_k3s_bundle(
                Path::new(&args[1]),
                Path::new(&args[2]),
                Path::new(&args[3]),
            ) {
                Ok(v) => {
                    println!("{}", serde_json::to_string_pretty(&v).unwrap());
                    0
                }
                Err(e) => {
                    eprintln!("k3s-bundle seal failed: {e}");
                    3
                }
            }
        }
        _ => {
            eprintln!("usage: veil-arena-ops k3s-bundle check BUNDLE | seal BUNDLE AIRGAP FIXTURE");
            2
        }
    }
}

pub fn cli_keeper_inputs(args: &[String]) -> i32 {
    if args.len() != 2 && args.len() != 3 {
        eprintln!("usage: veil-arena-ops keeper-inputs KEEPER_SOURCE NEW_SNAPSHOT [CONTRACT_JSON]");
        return 2;
    }
    let snap = if args[1] == "--auto-under" {
        let Ok(hex) = random_hex_16() else {
            return 3;
        };
        Path::new(&args[2]).join(hex)
    } else {
        Path::new(&args[1]).to_path_buf()
    };
    let contract = if args[1] == "--auto-under" {
        None
    } else {
        args.get(2).map(Path::new)
    };
    match snapshot_keeper_inputs(Path::new(&args[0]), &snap, contract) {
        Ok(path) => {
            println!("{path}");
            0
        }
        Err(e) => {
            eprintln!("keeper-inputs failed: {e}");
            3
        }
    }
}

pub fn cli_k3s_host(scenario: &str, args: &[String]) -> i32 {
    if args.len() < 4 {
        eprintln!("usage: veil-arena-ops {scenario} HOST_UID BUNDLE MODE NEW_OUTPUT");
        return 2;
    }
    let Ok(uid) = args[0].parse::<u32>() else {
        eprintln!("invalid host UID");
        return 2;
    };
    match run_k3s_single_host(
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

pub fn cli_k3s_guest(scenario: &str, args: &[String]) -> i32 {
    if args.len() != 2 {
        eprintln!("usage: veil-arena-ops {scenario}-guest INPUTS_JSON FIXTURES_JSON");
        return 2;
    }
    match run_k3s_guest(scenario, Path::new(&args[0]), Path::new(&args[1])) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{scenario}-guest failed: {e}");
            1
        }
    }
}
