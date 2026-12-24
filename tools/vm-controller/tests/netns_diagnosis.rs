use std::fs;
use std::path::Path;
use std::process::Command;

#[test]
fn automatic_diagnosis_preserves_workflow_and_owned_resources() {
    let workflow_bin = env!("CARGO_BIN_EXE_veil-arena-netns-workflow");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/fixtures");
    let root = std::env::temp_dir().join(format!(
        "arena-auto-diag-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&root).unwrap();

    // Inside root containers (e.g. nixos/nix CI), veil-arena-netns-workflow
    // deliberately refuses root execution (exit 3) before touching outputs.
    if unsafe { libc::geteuid() } == 0 {
        let out = root.join("root-guard");
        let status = Command::new(workflow_bin)
            .args([
                &fixtures.join("failed-vm.sh").display().to_string(),
                "daily",
                &out.display().to_string(),
                "--diagnose",
                "echo",
                "diag-ran",
            ])
            .output()
            .expect("run workflow as root");
        assert_eq!(status.status.code(), Some(3));
        assert!(String::from_utf8_lossy(&status.stderr).contains("run as an ordinary host user"));
        assert!(!out.exists());
        let _ = fs::remove_dir_all(&root);
        return;
    }

    // 1. Failed workflow retains original exit code (1) even when diagnostic helper runs.
    let out1 = root.join("failed-vm");
    let status1 = Command::new(workflow_bin)
        .args([
            &fixtures.join("failed-vm.sh").display().to_string(),
            "daily",
            &out1.display().to_string(),
            "--diagnose",
            "echo",
            "diag-ran",
        ])
        .output()
        .expect("run workflow with failing launcher");
    assert_eq!(status1.status.code(), Some(1));
    let combined1 = format!(
        "{}{}",
        String::from_utf8_lossy(&status1.stdout),
        String::from_utf8_lossy(&status1.stderr)
    );
    assert!(combined1.contains("diag-ran"));
    assert!(out1.join("summary.json").is_file());

    // 2. Failing diagnostic helper never masks original workflow exit code (3).
    let out2 = root.join("no-evidence");
    let status2 = Command::new(workflow_bin)
        .args([
            &fixtures.join("no-evidence.sh").display().to_string(),
            "daily",
            &out2.display().to_string(),
            "--diagnose",
            "false",
            "ignored",
        ])
        .output()
        .expect("run workflow with failing diagnostician");
    assert_eq!(status2.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&status2.stderr).contains("original workflow exit 3 retained"));

    // 3. Existing output directory is preserved untouched and diagnosis does not inspect it.
    let existing = root.join("existing");
    fs::create_dir_all(&existing).unwrap();
    fs::write(existing.join("keep.txt"), b"preserve-me").unwrap();
    let status3 = Command::new(workflow_bin)
        .args([
            &fixtures.join("no-evidence.sh").display().to_string(),
            "daily",
            &existing.display().to_string(),
            "--diagnose",
            "echo",
            "should-not-run",
        ])
        .output()
        .expect("run workflow on existing dir");
    assert_eq!(status3.status.code(), Some(3));
    assert!(!String::from_utf8_lossy(&status3.stdout).contains("should-not-run"));
    assert_eq!(fs::read(existing.join("keep.txt")).unwrap(), b"preserve-me");

    let _ = fs::remove_dir_all(&root);
}
