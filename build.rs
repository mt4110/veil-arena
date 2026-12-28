use std::path::Path;
use std::process::Command;

fn git_path(rel: &str) -> Option<String> {
    Command::new("git")
        .args(["rev-parse", "--git-path", rel])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

fn main() {
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    if let Some(head_path) = git_path("HEAD")
        && Path::new(&head_path).is_file()
    {
        println!("cargo:rerun-if-changed={head_path}");
        if let Ok(head) = std::fs::read_to_string(&head_path)
            && let Some(ref_name) = head.trim().strip_prefix("ref: ")
        {
            if let Some(ref_path) = git_path(ref_name)
                && Path::new(&ref_path).is_file()
            {
                println!("cargo:rerun-if-changed={ref_path}");
            }
            if let Some(packed_refs) = git_path("packed-refs")
                && Path::new(&packed_refs).is_file()
            {
                println!("cargo:rerun-if-changed={packed_refs}");
            }
        }
    }

    let sha = std::env::var("GITHUB_SHA")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|s| s[..7.min(s.len())].to_string())
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--short=7", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "unknown".to_string());

    println!("cargo:rustc-env=VEIL_BUILD_GIT_SHA={sha}");
}
