//! Comprehensive pure-Rust unit tests replacing the legacy Python test suite
//! (`tests/test_*.py`).

use super::diagnose_netns::{diagnose_workflow, watchdog_lifecycle_issues};
use super::k3s::{check_k3s_bundle, snapshot_keeper_inputs};
use super::vm_result::{BATCH_CASES, check_guest_bundle, check_vm_result};
use super::warden::{
    finish_warden_preflight_terminal, verify_preflight_strace, verify_warden_preflight,
};
use super::{
    ensure_no_traversal_or_symlink, host_route, publish_atomic_marker, sanitize_console,
    sha256_bytes, sha256_file_bounded, write_new_json,
};
use serde_json::json;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_TMP: AtomicUsize = AtomicUsize::new(0);

fn tmp_dir(tag: &str) -> PathBuf {
    let id = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("veil-arena-ops-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn console_sanitization_strips_controls_and_bidi_overrides() {
    let raw = "ok\x1b[31mred\u{202E}rtl\nline";
    let clean = sanitize_console(raw);
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains('\u{202E}'));
    assert!(!clean.contains('\n'));
    assert!(clean.contains("ok"));
    assert!(clean.contains("rtl"));
}

#[test]
fn traversal_and_symlink_rejection_enforced() {
    let root = tmp_dir("trav");
    fs::write(root.join("ok.json"), b"{}").unwrap();
    symlink(root.join("ok.json"), root.join("link.json")).unwrap();
    assert!(ensure_no_traversal_or_symlink(&root, "ok.json").is_ok());
    assert!(ensure_no_traversal_or_symlink(&root, "link.json").is_err());
    assert!(ensure_no_traversal_or_symlink(&root, "../etc/passwd").is_err());
    assert!(ensure_no_traversal_or_symlink(&root, "/etc/passwd").is_err());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn diagnose_netns_classifies_lifecycle_watchdog_and_case_failures() {
    let root = tmp_dir("diag");
    assert_eq!(
        diagnose_workflow(&root)["classification"],
        "incomplete_evidence"
    );

    // Passed workflow -> not_applicable
    let passed = tmp_dir("diag-pass");
    write_new_json(
        &passed.join("summary.json"),
        &json!({"status": "passed", "mode": "daily"}),
    )
    .unwrap();
    assert_eq!(
        diagnose_workflow(&passed)["classification"],
        "not_applicable"
    );

    // Watchdog 12-field validation
    let good_stop = json!({
        "schema_version": 2,
        "reason": "watchdog",
        "status": "environment_error",
        "lifecycle_exit_code": 3,
        "qemu_reaped": true,
        "qemu_exit_code": 0,
        "escalated": false,
        "evidence_synced_before_stop": true,
        "evidence_synced": true,
        "sync_error": null,
        "watchdog_fixture": true,
        "checkpoint_seen": true
    });
    assert!(watchdog_lifecycle_issues(&good_stop).is_empty());
    let mut bad_stop = good_stop.clone();
    bad_stop["escalated"] = json!(true);
    assert!(!watchdog_lifecycle_issues(&bad_stop).is_empty());

    // VM lifecycle failure takes priority over partial batch case failure
    let lc = tmp_dir("diag-lc");
    write_new_json(
        &lc.join("summary.json"),
        &json!({"status": "environment_error", "mode": "daily", "runs": [{"path": "daily"}]}),
    )
    .unwrap();
    fs::create_dir_all(lc.join("daily/netns-batch")).unwrap();
    write_new_json(
        &lc.join("daily/vm-stop.json"),
        &json!({"reason": "watchdog", "qemu_exit_code": 1, "evidence_synced": false}),
    )
    .unwrap();
    write_new_json(
        &lc.join("daily/netns-batch/result.json"),
        &json!({"cases": [{"id": "normal-001", "status": "failed"}]}),
    )
    .unwrap();
    assert_eq!(
        diagnose_workflow(&lc)["classification"],
        "vm_lifecycle_failure"
    );

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&passed);
    let _ = fs::remove_dir_all(&lc);
}

#[test]
fn check_vm_result_verifies_batch_v8_and_watchdog() {
    let root = tmp_dir("vmres");
    fs::write(root.join("service-result.txt"), "success\n").unwrap();
    fs::create_dir_all(root.join("netns-batch")).unwrap();
    let cases: Vec<_> = BATCH_CASES
        .iter()
        .map(|(id, code)| {
            json!({
                "id": id,
                "status": "passed",
                "expected_exit_code": code,
                "execution": { "exit_code": code }
            })
        })
        .collect();
    write_new_json(
        &root.join("netns-batch/result.json"),
        &json!({
            "schema_version": 8,
            "scenario": "netns-batch",
            "status": "passed",
            "exit_code": 0,
            "cases": cases
        }),
    )
    .unwrap();
    let ok = check_vm_result(&root, "netns-batch").unwrap();
    assert_eq!(ok["cases"], 18);

    // Watchdog verification writes watchdog-verification.json
    let wd = tmp_dir("vmres-wd");
    fs::create_dir_all(wd.join("netns-batch")).unwrap();
    write_new_json(
        &wd.join("vm-stop.json"),
        &json!({
            "schema_version": 2,
            "reason": "watchdog",
            "status": "environment_error",
            "lifecycle_exit_code": 3,
            "qemu_reaped": true,
            "qemu_exit_code": 0,
            "escalated": false,
            "evidence_synced_before_stop": true,
            "evidence_synced": true,
            "sync_error": null,
            "watchdog_fixture": true,
            "checkpoint_seen": true
        }),
    )
    .unwrap();
    write_new_json(
        &wd.join("watchdog-ready.json"),
        &json!({"state": "T", "signal": 19, "batch_pid": 42}),
    )
    .unwrap();
    write_new_json(
        &wd.join("netns-batch/batch-progress.json"),
        &json!({"status": "incomplete", "runner_pid": 42}),
    )
    .unwrap();
    let wres = check_vm_result(&wd, "netns-watchdog").unwrap();
    assert_eq!(wres["status"], "passed");
    assert!(wd.join("watchdog-verification.json").is_file());

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&wd);
}

#[test]
fn guest_bundle_verifies_hashes_and_rejects_tampering() {
    let b = tmp_dir("bundle");
    let mut files = serde_json::Map::new();
    for name in ["store.img", "Image", "initrd", "kernel-params"] {
        let p = b.join(name);
        fs::write(&p, format!("data-{name}")).unwrap();
        let h = sha256_file_bounded(&p, 1024).unwrap();
        files.insert(name.into(), json!(h));
    }
    write_new_json(
        &b.join("original-vm-manifest.json"),
        &json!({"scenario": "netns-batch", "network": "no NIC"}),
    )
    .unwrap();
    write_new_json(
        &b.join("bundle.json"),
        &json!({"schema_version": 1, "files": files}),
    )
    .unwrap();
    assert!(check_guest_bundle(&b).is_ok());

    fs::write(b.join("initrd"), b"tampered").unwrap();
    assert!(check_guest_bundle(&b).is_err());
    let _ = fs::remove_dir_all(&b);
}

#[test]
fn warden_preflight_strace_and_terminal_evidence_enforced() {
    assert!(verify_preflight_strace("socket(AF_UNIX, SOCK_STREAM, 0) = 3\n").is_ok());
    assert!(verify_preflight_strace("bpf(BPF_PROG_LOAD, ...) = -1 EPERM\n").is_err());
    assert!(verify_preflight_strace("socket(AF_INET, SOCK_STREAM, 0) = 3\n").is_err());

    let root = tmp_dir("wpref");
    let nonloading = root.join("nonloading");
    fs::create_dir_all(&nonloading).unwrap();
    for case in ["running", "missing", "protected", "mixed"] {
        fs::write(
            nonloading.join(format!("{case}.strace")),
            "socket(AF_UNIX, SOCK_STREAM, 0) = 3\n",
        )
        .unwrap();
        fs::write(
            nonloading.join(format!("{case}.stdout")),
            "{\"schema\":\"veil-warden-preflight-v1\"}\n",
        )
        .unwrap();
    }
    let term = finish_warden_preflight_terminal(&root, "success").unwrap();
    assert_eq!(term["service_result"], "success");
    assert!(root.join("service-result.txt").is_file());
    let verified = verify_warden_preflight(&nonloading).unwrap();
    assert_eq!(verified["status"], "passed");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn k3s_bundle_keeper_snapshot_and_atomic_readiness_publication() {
    assert!(host_route().is_ok());

    // Atomic marker publication & no-overwrite
    let pub_dir = tmp_dir("pub");
    let marker = pub_dir.join("ready.txt");
    publish_atomic_marker(&marker, b"ready\n").unwrap();
    assert_eq!(fs::read_to_string(&marker).unwrap(), "ready\n");
    assert!(publish_atomic_marker(&marker, b"second\n").is_err());

    // Verify src/readiness-publication.sh helper (replaces test_readiness_publication.py)
    let sh_helper = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/readiness-publication.sh");
    if sh_helper.is_file() {
        let target = pub_dir.join("sh-ready.txt");
        let status = Command::new("sh")
            .arg(&sh_helper)
            .arg(&target)
            .stdin(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(fs::read_to_string(&target).unwrap().trim(), "ready");
    }

    // K3s bundle digest verification
    let kb = tmp_dir("k3sb");
    let mut lines = Vec::new();
    for name in [
        "store.img",
        "Image",
        "initrd",
        "kernel-params",
        "inputs.json",
        "fixtures.json",
        "toplevel",
    ] {
        let data = format!("k3s-{name}");
        fs::write(kb.join(name), &data).unwrap();
        lines.push(format!("{}  {name}", sha256_bytes(data.as_bytes())));
    }
    fs::write(kb.join("SHA256SUMS"), format!("{}\n", lines.join("\n"))).unwrap();
    assert!(check_k3s_bundle(&kb).is_ok());

    // Keeper snapshot copies read-only files
    let ksrc = tmp_dir("ksrc");
    fs::create_dir_all(ksrc.join("profiles")).unwrap();
    fs::create_dir_all(ksrc.join("tools")).unwrap();
    fs::write(ksrc.join("profiles/m0-exec-check.profile"), b"profile\n").unwrap();
    fs::write(ksrc.join("tools/m0_exec_check.py"), b"tool\n").unwrap();
    let snap = ksrc.join("snap");
    let out = snapshot_keeper_inputs(&ksrc, &snap, None).unwrap();
    assert_eq!(Path::new(&out), snap.as_path());
    assert!(snap.join("m0-exec-check.profile").is_file());

    let _ = fs::remove_dir_all(&pub_dir);
    let _ = fs::remove_dir_all(&kb);
    let _ = fs::remove_dir_all(&ksrc);
}
