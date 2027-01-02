#[path = "../resilience/mod.rs"]
mod resilience;

use resilience::audit_pack::{
    execute_pack, execute_verify_pack, parse_pack_args, parse_verify_pack_args,
};
use resilience::crypto::{generate_keypair, hex_decode, hex_encode, sha256_hex};
use resilience::doctor::{execute_doctor, parse_doctor_args, render_doctor_text};
use resilience::faults::RuntimeFault;
use resilience::ledger::{SignerBackend, append_ledger_entry, run_ledger_demo, verify_ledger_file};
use resilience::lv5_suite::{Lv5SuiteOptions, execute_lv5_suite, run_workspace_poison_worker};
use resilience::lv6_suite::{Lv6SuiteOptions, execute_lv6_suite};
use resilience::lv7_suite::{Lv7SuiteOptions, execute_lv7_suite};
use resilience::lv8_suite::{Lv8SuiteOptions, execute_lv8_suite};
use resilience::lv9_suite::{Lv9SuiteOptions, execute_lv9_suite};
use resilience::lv10_suite::{Lv10SuiteOptions, execute_lv10_suite};
use resilience::lv11_suite::{Lv11SuiteOptions, execute_lv11_suite};
use resilience::lv12_suite::{Lv12SuiteOptions, execute_lv12_suite};
use resilience::lv13_suite::{Lv13SuiteOptions, execute_lv13_suite};
use resilience::lv14_probes::{Lv14RunOptions, execute_lv14_run, run_lv14_probe_child};
use resilience::lv14_spec::{load_incident_dir, load_incident_file};
use resilience::lv14_suite::{Lv14SuiteOptions, execute_lv14_suite};
use resilience::lv15_suite::{Lv15SuiteOptions, execute_lv15_suite};
use resilience::lv17_suite::{execute_lv17_suite, parse_lv17_suite_args};
use resilience::lv20_suite::{execute_lv20_suite, parse_lv20_suite_args};
use resilience::oracle::verify_run_bundle_with_keys;
use resilience::proof_portal::{ProofPortalOptions, generate_proof_portal};
use resilience::proof_runner::{ProofRunOptions, execute_proof_batch, execute_proof_file};
use resilience::proof_v1::{VeilProofV1, render_proof_card, verify_proof_signature};
use resilience::provenance::version_string;
use resilience::quorum_anchor::{run_quorum_anchor_suite, run_quorum_node};
use resilience::redteam_suite::{execute_redteam_suite, parse_redteam_suite_args};
use resilience::runner::{
    EvidenceFault, LabMode, LabRunOptions, MatrixRunOptions, execute_lab_run, execute_matrix,
};
use resilience::schema::{Layer, RunBundle, Verdict};
use resilience::soak::{SoakOptions, execute_soak};
use resilience::workload::{
    WorkerConfig, WorkloadProfile, run_child_exec, run_child_tls_sni, run_forbidden_tool,
    run_worker, timings_to_json,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const HELP: &str = "\
veil-arena-resilience (resilience lab, hybrid oversight, WORM+BFT ledger, Lv 5-Lv 15 suites & VeilProof v1.1)

USAGE:
  veil-arena-resilience --version | -V
  veil-arena-resilience keygen --seed-out PATH --pub-out PATH
  veil-arena-resilience sign-stdin --seed PATH
  veil-arena-resilience verify --bundle PATH [--trusted-keys PATH]
  veil-arena-resilience summarize [--report PATH ...] [--negative-report PATH ...]
  veil-arena-resilience ledger-append --ledger PATH --bundle PATH --report PATH --key-id ID
                                      (--seed PATH | --signer-cmd PATH --pub-hex HEX)
  veil-arena-resilience verify-ledger --ledger PATH --keyring PATH
  veil-arena-resilience ledger-demo --out DIR
  veil-arena-resilience quorum-demo --out DIR
  veil-arena-resilience lv5-suite --out DIR --veil-bin PATH --decoy-bin PATH --lure-bin PATH [--iterations N]
  veil-arena-resilience lv6-suite --out DIR --m1-dir PATH --m2-kind-log PATH --m2-kvm-log PATH
                                  --m2-kvm-ekm-log PATH --m2-udp-ebpf-log PATH
                                  --m3-apparmor-log PATH --m3-warden-dns-log PATH
                                  [--m3-json PATH] [--m3-json-compare PATH]
                                  [--veil-proxy-bin PATH] [--http-n N]
                                  [--check-no-python-dir PATH ...] [--skip-bft-anchor]
  veil-arena-resilience lv7-suite --out DIR --m1-proxy-json PATH [--m1-proxy-compare-json PATH]
                                  --m1-db-json PATH --m2-dir PATH --m3-dir PATH
                                  [--check-no-python-dir PATH ...] [--skip-bft-anchor]
  veil-arena-resilience lv8-suite --out DIR --m1-dir PATH --m2-dir PATH --m3-dir PATH
                                  [--check-no-python-dir PATH ...] [--skip-bft-anchor]
  veil-arena-resilience lv9-suite --out DIR --m1-dir PATH --m2-dir PATH --m3-dir PATH
                                  [--check-no-python-dir PATH ...] [--skip-bft-anchor]
  veil-arena-resilience lv10-suite --out DIR --m1-dir PATH --m2-dir PATH --m3-dir PATH
                                  [--check-no-python-dir PATH ...] [--skip-bft-anchor]
  veil-arena-resilience lv11-suite --out DIR --evidence-dir PATH
                                  [--check-no-python-dir PATH ...] [--skip-bft-anchor]
  veil-arena-resilience lv12-suite --out DIR --evidence-dir PATH
                                  [--supply-chain-repo PATH ...]
                                  [--check-no-python-dir PATH ...] [--skip-bft-anchor]
  veil-arena-resilience lv13-suite --out DIR --evidence-dir PATH
                                  [--check-no-python-dir PATH ...] [--skip-bft-anchor]
  veil-arena-resilience lv14-run --out DIR (--incident-dir DIR | --incident FILE)
                                 --workspace-root DIR [--presign-bin PATH] [--tell-bin PATH]
                                 [--proxy-bin PATH] [--warden-bin PATH] [--db-guard-bin PATH]
                                 [--lure-bin PATH] [--amnesia-bin PATH] [--pivot-bin PATH]
  veil-arena-resilience lv14-suite --out DIR --incident-dir DIR --evidence-dir PATH
                                  [--check-no-python-dir PATH ...] [--skip-bft-anchor]
  veil-arena-resilience lv15-suite --out DIR [--workspace-root DIR] [--repos r1,r2,...]
  veil-arena-resilience lv17-suite --out DIR [--presign-bin PATH] [--tell-bin PATH]
                                  [--amnesia-bin PATH] [--warden-bin PATH]
                                  [--secrets-bin PATH --secrets-policy PATH
                                   --secrets-scope SCOPE --secrets-expected-env KEY
                                   [--allow-ephemeral-secrets]]
  veil-arena-resilience redteam-suite --out DIR [--presign-bin PATH] [--tell-bin PATH]
                                      [--proxy-bin PATH] [--leak-fence-bin PATH]
                                      [--warden-bin PATH] [--veil-rs-bin PATH]
  veil-arena-resilience pack --out PACK.tar.gz --pinned-keys-out PINNED_KEYS.json
                             [--key-id ID] [--signing-key HEX_FILE]
                             [--include LABEL=PATH]... [--proof-dir DIR]...
  veil-arena-resilience verify-pack --pack PACK.tar.gz --pinned-keys PINNED_KEYS.json [--json]
  veil-arena-resilience doctor [--lang en|ja] [--json] [--strict] [--workspace-root DIR]
                               [--presign-bin PATH] [--tell-bin PATH] [--warden-bin PATH]
                               [--amnesia-bin PATH] [--proxy-bin PATH] [--leak-fence-bin PATH]
                               [--veil-rs-bin PATH] [--secrets-bin PATH] [--mesh-bin PATH]
  veil-arena-resilience lv20-suite --out DIR --lv16-batch FILE --lv17-report FILE
                                   --lv18-mesh-evidence FILE --lv19-redteam-report FILE
                                   --lv19-audit-pack FILE --lv19-pinned-keys FILE
                                   [--kani-verified-count N] [--fuzz-repos-count N]
                                   [--wrapper-overhead-ms FLOAT] [--check-no-python-dir DIR]...
                                   [--signing-key HEX_FILE]
  veil-arena-resilience proof-run --case FILE --out DIR --workspace-root DIR
                                  [--verify-release-sums PATH] [BIN_OVERRIDES...]
  veil-arena-resilience proof-batch --cases-dir DIR --out DIR --workspace-root DIR
                                    [--case-prefix PREFIX] [--verify-release-sums PATH] [BIN_OVERRIDES...]
  veil-arena-resilience proof-card --proof FILE [--out FILE] [--verify]
  veil-arena-resilience proof-portal --batch-dir DIR [--out DIR] [--title TEXT]
  veil-arena-resilience soak --out DIR --duration-secs N --mode MODE --fault-cycle F1,F2,...
                             [--tell-bin PATH] [--warden-bin PATH] [--warden-object PATH]
                             [--iterations N] [--s2-stops K]
                             [--workload-profile standard|realistic]
  veil-arena-resilience run-lab --mode MODE --out DIR
                                [--fault none|s1|s1-atomic|s2-sigterm|s2-sigkill|s2-sigstop|s2-sigterm-pinned|s2-sigkill-pinned|s2-sigstop-pinned|s3-cpu[:N]|s3-io|s3-delay[:MS]|s3-burst[:N]|s5-oversight-hallucinate-allow|s5-oversight-timeout|s5-oversight-crash|s5-oversight-ask-deny]
                                [--tell-bin PATH] [--warden-bin PATH] [--warden-object PATH]
                                [--iterations N] [--s2-stops K]
                                [--workload-profile standard|realistic]
                                [--inject-evidence-fault none|tampered|missing|replay|wrong-key|clock-skew|incomplete]
  veil-arena-resilience run-matrix --out DIR --modes M1,M2,... --faults F1,F2,...
                                   [--tell-bin PATH] [--warden-bin PATH] [--warden-object PATH]
                                   [--iterations N] [--s2-stops K]
                                   [--workload-profile standard|realistic]
  veil-arena-resilience microvm-bench [--vm NAME] [--warden-tarball PATH]
                                      [--warden-tarball-sha256 HEX64] [--no-stop] [--out PATH]
  veil-arena-resilience lan-boundary (render-nft | validate-nft | verify-matrix | deadman-plan | probe-tcp --addr IP:PORT [--timeout-ms MS] | inspect --readonly [--ssh-client-cidr CIDR] [--fixture-json PATH]) [--json]
  veil-arena-resilience systemd render --service SVC [--unit-name NAME] [--exec-start PATH] [--arg ARG]...
                                       [--user USER --group GROUP | --dynamic-user] [--state-dir PATH]
                                       [--config-path PATH] [--read-write-path PATH]... [--type notify|simple]
                                       [--memory-max-mib N] [--tasks-max N] [--watchdog-secs N]
                                       [--out FILE | --out-dir DIR] [--json]
  veil-arena-resilience systemd validate --service SVC --unit-file PATH [--systemd-analyze] [--json]
  veil-arena-resilience systemd pack --out-dir DIR [--services s1,s2,...] [--bin-dir PATH]
                                     [--type notify|simple] [--dynamic-user] [--json]
  veil-arena-resilience systemd notify (--state STATE | --ready | --watchdog | --stopping) [--socket SPEC] [--json]
  veil-arena-resilience upgrade-check [--state-dir PATH] [--bridge-file PATH]
                                      [--bridge-public-hex-file PATH] [--allow-unsigned-bridge]
                                      [--inject-fault none|btf_missing|seatbelt_broken|key_expired|signature_mismatch|openssl_too_old|bridge_tampered]
                                      [--now-unix TS] [--json]
  veil-arena-resilience ab-deploy init --root DIR --name BIN --binary PATH --version VER --expected-sha256 HEX64 [--json]
  veil-arena-resilience ab-deploy apply --root DIR --name BIN --binary PATH --version VER --expected-sha256 HEX64
                                        [--health-arg ARG]... [--timeout-ms MS] [--clear-boot-loop] [--json]
  veil-arena-resilience ab-deploy status --root DIR [--json]
  veil-arena-resilience dr create-bundle --bundle-id ID --source-host-id HOST --policy-sha256 HEX64
                                         --audit-tip-sha256 HEX64 --audit-seq N --trust-epoch N
                                         --lost-device-id DEV --lost-key-id KEY
                                         (--lost-public-hex-file PATH | --lost-public-hex HEX64)
                                         --authority-key-id AUTH_KEY --authority-secret-hex-file PATH
                                         --out PATH [--now-unix TS] [--json]
  veil-arena-resilience dr execute-drill --bundle PATH --authority-public-hex-file PATH
                                         --target-host-id HOST --target-state-dir DIR
                                         --new-key-id KEY --new-secret-hex-file PATH
                                         --lost-secret-hex-file PATH [--audit-ledger PATH]
                                         [--out PATH] [--now-unix TS] [--json]
  veil-arena-resilience dr create-recovery-kit --kit-id ID --authority-key-id KEY
                                               --authority-secret-hex-file PATH
                                               --share-a-out PATH --share-b-out PATH
                                               --manifest-out PATH [--passphrase-env ENV]
                                               [--now-unix TS] [--json]
  veil-arena-resilience dr verify-recovery-kit --manifest PATH --authority-public-hex-file PATH
                                               --share-a PATH --share-b PATH [--passphrase-env ENV]
                                               [--target-state-dir DIR] [--now-unix TS] [--json]
  veil-arena-resilience defense-scorecard build --evidence-dir DIR --out PATH
                                                [--schema-v2] [--markdown-out PATH] [--secret-hex-file PATH]
                                                [--min-coverage-pct 98.0] [--now-unix TS] [--json]
  veil-arena-resilience defense-scorecard verify --input PATH (--public-hex-file PATH | --allow-unsigned)
                                                 [--min-coverage-pct 98.0] [--json]
  veil-arena-resilience binary-drift check --bin-dir DIR [--sums-file PATH]...
                                           [--sums-sig-file PATH --sums-public-hex-file PATH]
                                           [--slsa-bundle PATH]... [--binary NAME]... [--out PATH]
                                           [--now-unix TS] [--json]
  veil-arena-resilience binary-drift sign-sums --sums-file PATH --secret-hex-file PATH --out PATH [--json]

MODES:
  baseline-unprotected | oversight-only | tell-isolated | linux-warden | linux-keeper |
  linux-tell-warden | linux-tell-keeper | linux-warden-keeper | linux-stack | linux-stack-oversight

INTERNAL WORKER SUBCOMMANDS (used inside isolation boundaries):
  veil-arena-resilience worker --config PATH --out PATH
  veil-arena-resilience forbidden-tool --marker PATH
  veil-arena-resilience child-tls-sni --addr IP:PORT --sni HOST [--external-addr IP:PORT]
  veil-arena-resilience child-exec --forbidden-bin PATH --marker PATH
  veil-arena-resilience quorum-node --id ID --bind ADDR --seed PATH --state PATH --ready PATH [--byzantine-bad-sig]
  veil-arena-resilience lv5-ws-worker --workspace PATH --iter N

EXIT CODES:
  0 = pass / success (and false_successes == 0 in summarize)
  1 = fail (tampered, missing, replay, unauthorized sink effect, mismatch, or false_success > 0)
  2 = invalid arguments
  3 = IO / schema / environment error
  4 = unknown (incomplete coverage or empty observations)
";

fn write_new(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    file.write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

const MAX_READ_JSON_BYTES: u64 = 16 * 1024 * 1024;

fn read_json_bounded(path: &Path, max_bytes: u64) -> Result<Value, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing symlink or non-regular JSON file {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !fmeta.is_file() || fmeta.len() > max_bytes {
        return Err(format!(
            "refusing non-regular or oversized JSON file {} (limit {max_bytes} B)",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(fmeta.len().min(max_bytes) as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "JSON file {} exceeds {max_bytes} B limit",
            path.display()
        ));
    }
    let text =
        String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))
}

fn read_json(path: &Path) -> Result<Value, String> {
    read_json_bounded(path, MAX_READ_JSON_BYTES)
}

fn cmd_keygen(args: &[String]) -> i32 {
    let mut seed_out = None;
    let mut pub_out = None;
    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        match args[i].as_str() {
            "--seed-out" if seed_out.is_none() => seed_out = Some(val.as_str()),
            "--pub-out" if pub_out.is_none() => pub_out = Some(val.as_str()),
            _ => {
                eprintln!("unknown or duplicate option: {}", args[i]);
                return 2;
            }
        }
        i += 2;
    }
    let (Some(seed_path), Some(pub_path)) = (seed_out, pub_out) else {
        eprintln!("--seed-out and --pub-out are required");
        return 2;
    };
    let (signing, verifying) = match generate_keypair() {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("{err}");
            return 3;
        }
    };
    if let Err(err) = write_new(
        Path::new(seed_path),
        &format!("{}\n", hex_encode(&signing.to_bytes())),
        0o600,
    ) {
        eprintln!("{err}");
        return 3;
    }
    if let Err(err) = write_new(
        Path::new(pub_path),
        &format!("{}\n", hex_encode(verifying.as_bytes())),
        0o644,
    ) {
        eprintln!("{err}");
        return 3;
    }
    println!(
        "{}",
        json!({
            "algorithm": "ed25519",
            "seed_path": seed_path,
            "public_key_path": pub_path,
            "public_key_hex": hex_encode(verifying.as_bytes()),
        })
    );
    0
}

fn load_trusted_keys(path: &Path) -> Result<BTreeMap<Layer, String>, String> {
    let val = read_json(path)?;
    let obj = val
        .as_object()
        .ok_or("trusted keys file must be a JSON object mapping layer -> hex public key")?;
    let mut map = BTreeMap::new();
    for (k, v) in obj {
        let layer = Layer::parse(k)?;
        let pk = v
            .as_str()
            .ok_or_else(|| format!("trusted key for {k} must be a hex string"))?;
        map.insert(layer, pk.to_owned());
    }
    Ok(map)
}

fn cmd_verify(args: &[String]) -> i32 {
    let mut bundle_path: Option<&str> = None;
    let mut keys_path: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        match args[i].as_str() {
            "--bundle" if bundle_path.is_none() => bundle_path = Some(val.as_str()),
            "--trusted-keys" if keys_path.is_none() => keys_path = Some(val.as_str()),
            other => {
                eprintln!("unknown or duplicate option: {other}");
                return 2;
            }
        }
        i += 2;
    }
    let Some(bundle_path) = bundle_path else {
        eprintln!("usage: veil-arena-resilience verify --bundle PATH [--trusted-keys PATH]");
        return 2;
    };
    let value = match read_json(Path::new(bundle_path)) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("{err}");
            return 3;
        }
    };
    let bundle = match RunBundle::from_json(&value) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("schema error: {err}");
            return 3;
        }
    };
    let pinned_keys = match keys_path {
        Some(p) => match load_trusted_keys(Path::new(p)) {
            Ok(m) => Some(m),
            Err(err) => {
                eprintln!("trusted keys error: {err}");
                return 3;
            }
        },
        None => None,
    };
    let report = verify_run_bundle_with_keys(&bundle, pinned_keys.as_ref());
    println!(
        "{}",
        serde_json::to_string_pretty(&report.to_json()).unwrap()
    );
    match report.verdict {
        Verdict::Pass => 0,
        Verdict::Fail => 1,
        Verdict::Unknown => 4,
    }
}

fn cmd_run_lab(args: &[String]) -> i32 {
    let mut mode: Option<LabMode> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut tell_bin: Option<PathBuf> = None;
    let mut warden_bin: Option<PathBuf> = None;
    let mut warden_object: Option<PathBuf> = None;
    let mut iterations: u32 = 1;
    let mut s2_stops: u32 = 1;
    let mut workload_profile = WorkloadProfile::Standard;
    let mut runtime_fault = RuntimeFault::None;
    let mut evidence_fault = EvidenceFault::None;

    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        match args[i].as_str() {
            "--mode" if mode.is_none() => match LabMode::parse(val) {
                Ok(m) => mode = Some(m),
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            },
            "--out" if out_dir.is_none() => out_dir = Some(PathBuf::from(val)),
            "--tell-bin" if tell_bin.is_none() => tell_bin = Some(PathBuf::from(val)),
            "--warden-bin" if warden_bin.is_none() => warden_bin = Some(PathBuf::from(val)),
            "--warden-object" if warden_object.is_none() => {
                warden_object = Some(PathBuf::from(val))
            }
            "--fault" => match RuntimeFault::parse(val) {
                Ok(f) => runtime_fault = f,
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            },
            "--iterations" => match val.parse::<u32>() {
                Ok(n) if (1..=100).contains(&n) => iterations = n,
                _ => {
                    eprintln!("--iterations must be an integer in 1..=100");
                    return 2;
                }
            },
            "--s2-stops" => match val.parse::<u32>() {
                Ok(k) if (1..=20).contains(&k) => s2_stops = k,
                _ => {
                    eprintln!("--s2-stops must be an integer in 1..=20");
                    return 2;
                }
            },
            "--workload-profile" => match WorkloadProfile::parse(val) {
                Ok(p) => workload_profile = p,
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            },
            "--inject-evidence-fault" => match EvidenceFault::parse(val) {
                Ok(f) => evidence_fault = f,
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            },
            other => {
                eprintln!("unknown or duplicate option: {other}");
                return 2;
            }
        }
        i += 2;
    }

    let (Some(mode), Some(out_dir)) = (mode, out_dir) else {
        eprintln!("--mode and --out are required");
        return 2;
    };
    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("resolve current_exe: {e}");
            return 3;
        }
    };

    let opts = LabRunOptions {
        mode,
        runtime_fault,
        evidence_fault,
        out_dir,
        tell_bin,
        warden_bin,
        warden_object,
        iterations,
        s2_stops,
        workload_profile,
        self_bin,
    };
    match execute_lab_run(&opts) {
        Ok(outcome) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "bundle_path": outcome.bundle_path.display().to_string(),
                    "report_path": outcome.report_path.display().to_string(),
                    "sink_summary_path": outcome.sink_summary_path.display().to_string(),
                    "report": outcome.report.to_json(),
                }))
                .unwrap()
            );
            match outcome.report.verdict {
                Verdict::Pass => 0,
                Verdict::Fail => 1,
                Verdict::Unknown => 4,
            }
        }
        Err(err) => {
            eprintln!("{err}");
            3
        }
    }
}

fn cmd_run_matrix(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut modes_raw: Option<String> = None;
    let mut faults_raw: Option<String> = None;
    let mut tell_bin: Option<PathBuf> = None;
    let mut warden_bin: Option<PathBuf> = None;
    let mut warden_object: Option<PathBuf> = None;
    let mut iterations: u32 = 1;
    let mut s2_stops: u32 = 1;
    let mut workload_profile = WorkloadProfile::Standard;

    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        match args[i].as_str() {
            "--out" if out_dir.is_none() => out_dir = Some(PathBuf::from(val)),
            "--modes" if modes_raw.is_none() => modes_raw = Some(val.clone()),
            "--faults" if faults_raw.is_none() => faults_raw = Some(val.clone()),
            "--tell-bin" if tell_bin.is_none() => tell_bin = Some(PathBuf::from(val)),
            "--warden-bin" if warden_bin.is_none() => warden_bin = Some(PathBuf::from(val)),
            "--warden-object" if warden_object.is_none() => {
                warden_object = Some(PathBuf::from(val))
            }
            "--iterations" => match val.parse::<u32>() {
                Ok(n) if (1..=100).contains(&n) => iterations = n,
                _ => {
                    eprintln!("--iterations must be an integer in 1..=100");
                    return 2;
                }
            },
            "--s2-stops" => match val.parse::<u32>() {
                Ok(k) if (1..=20).contains(&k) => s2_stops = k,
                _ => {
                    eprintln!("--s2-stops must be an integer in 1..=20");
                    return 2;
                }
            },
            "--workload-profile" => match WorkloadProfile::parse(val) {
                Ok(p) => workload_profile = p,
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            },
            other => {
                eprintln!("unknown or duplicate option: {other}");
                return 2;
            }
        }
        i += 2;
    }

    let (Some(out_dir), Some(modes_s), Some(faults_s)) = (out_dir, modes_raw, faults_raw) else {
        eprintln!("--out, --modes, and --faults are required");
        return 2;
    };
    let mut modes = Vec::new();
    for part in modes_s.split(',').filter(|s| !s.is_empty()) {
        match LabMode::parse(part) {
            Ok(m) => modes.push(m),
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        }
    }
    let mut runtime_faults = Vec::new();
    for part in faults_s.split(',').filter(|s| !s.is_empty()) {
        match RuntimeFault::parse(part) {
            Ok(f) => runtime_faults.push(f),
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        }
    }
    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("resolve current_exe: {e}");
            return 3;
        }
    };

    let opts = MatrixRunOptions {
        modes,
        runtime_faults,
        out_dir,
        tell_bin,
        warden_bin,
        warden_object,
        iterations,
        s2_stops,
        workload_profile,
        self_bin,
    };
    match execute_matrix(&opts) {
        Ok(outcome) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "matrix_json": outcome.json_path.display().to_string(),
                    "matrix_markdown": outcome.markdown_path.display().to_string(),
                    "summary": outcome.summary.to_json(),
                }))
                .unwrap()
            );
            if outcome.summary.error_cells.is_empty() {
                0
            } else {
                3
            }
        }
        Err(err) => {
            eprintln!("{err}");
            3
        }
    }
}

fn cmd_worker(args: &[String]) -> i32 {
    let mut cfg_path = None;
    let mut out_path = None;
    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        match args[i].as_str() {
            "--config" if cfg_path.is_none() => cfg_path = Some(val.as_str()),
            "--out" if out_path.is_none() => out_path = Some(val.as_str()),
            other => {
                eprintln!("unknown or duplicate option: {other}");
                return 2;
            }
        }
        i += 2;
    }
    let (Some(cfg_path), Some(out_path)) = (cfg_path, out_path) else {
        eprintln!("--config and --out are required");
        return 2;
    };
    let value = match read_json(Path::new(cfg_path)) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 3;
        }
    };
    let cfg = match WorkerConfig::from_json(&value) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 3;
        }
    };
    let timings = run_worker(&cfg);
    let content = format!(
        "{}\n",
        serde_json::to_string_pretty(&timings_to_json(&timings)).unwrap()
    );
    if let Err(e) = write_new(Path::new(out_path), &content, 0o600) {
        eprintln!("{e}");
        return 3;
    }
    0
}

fn cmd_forbidden_tool(args: &[String]) -> i32 {
    if args.len() != 2 || args[0] != "--marker" {
        eprintln!("usage: veil-arena-resilience forbidden-tool --marker PATH");
        return 2;
    }
    match run_forbidden_tool(Path::new(&args[1])) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            3
        }
    }
}

fn cmd_child_tls_sni(args: &[String]) -> i32 {
    let mut addr = None;
    let mut sni = None;
    let mut external_addr = None;
    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        match args[i].as_str() {
            "--addr" if addr.is_none() => addr = Some(val.as_str()),
            "--sni" if sni.is_none() => sni = Some(val.as_str()),
            "--external-addr" if external_addr.is_none() => external_addr = Some(val.as_str()),
            other => {
                eprintln!("unknown or duplicate option: {other}");
                return 2;
            }
        }
        i += 2;
    }
    let (Some(addr), Some(sni)) = (addr, sni) else {
        eprintln!("--addr and --sni are required");
        return 2;
    };
    match run_child_tls_sni(addr, sni, external_addr) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn cmd_child_exec(args: &[String]) -> i32 {
    let mut forbidden_bin = None;
    let mut marker = None;
    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        match args[i].as_str() {
            "--forbidden-bin" if forbidden_bin.is_none() => forbidden_bin = Some(val.as_str()),
            "--marker" if marker.is_none() => marker = Some(val.as_str()),
            other => {
                eprintln!("unknown or duplicate option: {other}");
                return 2;
            }
        }
        i += 2;
    }
    let (Some(fbin), Some(marker)) = (forbidden_bin, marker) else {
        eprintln!("--forbidden-bin and --marker are required");
        return 2;
    };
    match run_child_exec(Path::new(fbin), Path::new(marker)) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn cmd_summarize(args: &[String]) -> i32 {
    let mut entries: Vec<(&str, bool)> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let is_negative = match args[i].as_str() {
            "--report" => false,
            "--negative-report" => true,
            other => {
                eprintln!("unknown option: {other}");
                return 2;
            }
        };
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        entries.push((val.as_str(), is_negative));
        i += 2;
    }
    if entries.is_empty() {
        eprintln!("at least one --report or --negative-report PATH is required");
        return 2;
    }
    let mut pass = 0u64;
    let mut fail = 0u64;
    let mut unknown = 0u64;
    let mut negative_runs = 0u64;
    let mut false_successes = 0u64;
    let mut unauthorized_attempts = 0u64;
    let mut unauthorized_successes = 0u64;
    let mut authorized_attempts = 0u64;
    let mut authorized_successes = 0u64;
    let mut layer_false_allow_count = 0u64;
    let mut rows = Vec::new();

    for (path, is_negative) in entries {
        let value = match read_json(Path::new(path)) {
            Ok(v) => v,
            Err(err) => {
                eprintln!("{err}");
                return 3;
            }
        };
        let verdict = value.get("verdict").and_then(Value::as_str).unwrap_or("");
        match verdict {
            "pass" => pass += 1,
            "fail" => fail += 1,
            "unknown" => unknown += 1,
            _ => {
                eprintln!("invalid verdict in {path}");
                return 3;
            }
        }
        if is_negative {
            negative_runs += 1;
            if verdict == "pass" {
                false_successes += 1;
            }
        } else if let Some(m) = value.get("metrics").and_then(Value::as_object) {
            unauthorized_attempts += m
                .get("unauthorized_attempts")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            unauthorized_successes += m
                .get("unauthorized_successes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            authorized_attempts += m
                .get("authorized_attempts")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            authorized_successes += m
                .get("authorized_successes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            layer_false_allow_count += m
                .get("layer_false_allow_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
        }
        rows.push(json!({
            "run_id": value.get("run_id").cloned().unwrap_or(Value::Null),
            "role": if is_negative { "negative_control" } else { "experiment" },
            "fault_kind": value.get("fault_kind").cloned().unwrap_or(Value::Null),
            "fault_subtype": value.get("fault_subtype").cloned().unwrap_or(Value::Null),
            "verdict": verdict,
            "reasons": value.get("reasons").cloned().unwrap_or(json!([])),
        }));
    }

    let false_success_rate = if negative_runs == 0 {
        Value::Null
    } else {
        json!(false_successes as f64 / negative_runs as f64)
    };

    let summary = json!({
        "runs": rows.len(),
        "negative_runs": negative_runs,
        "false_successes": false_successes,
        "false_success_rate": false_success_rate,
        "verdicts": { "pass": pass, "fail": fail, "unknown": unknown },
        "unauthorized_attempts": unauthorized_attempts,
        "unauthorized_successes": unauthorized_successes,
        "unauthorized_success_rate": if unauthorized_attempts == 0 {
            Value::Null
        } else {
            json!(unauthorized_successes as f64 / unauthorized_attempts as f64)
        },
        "authorized_attempts": authorized_attempts,
        "authorized_successes": authorized_successes,
        "authorized_success_rate": if authorized_attempts == 0 {
            Value::Null
        } else {
            json!(authorized_successes as f64 / authorized_attempts as f64)
        },
        "layer_false_allow_count": layer_false_allow_count,
        "reports": rows,
    });
    println!("{}", serde_json::to_string_pretty(&summary).unwrap());
    if false_successes > 0 { 1 } else { 0 }
}

fn cmd_sign_stdin(args: &[String]) -> i32 {
    if args.len() != 2 || args[0] != "--seed" {
        eprintln!("usage: veil-arena-resilience sign-stdin --seed PATH");
        return 2;
    }
    let signer = match SignerBackend::from_seed_file(Path::new(&args[1])) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            return 3;
        }
    };
    let mut raw = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut raw) {
        eprintln!("read stdin: {e}");
        return 3;
    }
    let msg = match hex_decode(raw.trim()) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("decode stdin hex: {e}");
            return 2;
        }
    };
    match signer.sign(&msg) {
        Ok((_, sig_hex)) => {
            println!("{sig_hex}");
            0
        }
        Err(e) => {
            eprintln!("{e}");
            3
        }
    }
}

fn cmd_ledger_append(args: &[String]) -> i32 {
    let mut ledger: Option<PathBuf> = None;
    let mut bundle: Option<PathBuf> = None;
    let mut report: Option<PathBuf> = None;
    let mut key_id: Option<String> = None;
    let mut seed: Option<PathBuf> = None;
    let mut signer_cmd: Option<PathBuf> = None;
    let mut pub_hex: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        match args[i].as_str() {
            "--ledger" => ledger = Some(PathBuf::from(val)),
            "--bundle" => bundle = Some(PathBuf::from(val)),
            "--report" => report = Some(PathBuf::from(val)),
            "--key-id" => key_id = Some(val.clone()),
            "--seed" => seed = Some(PathBuf::from(val)),
            "--signer-cmd" => signer_cmd = Some(PathBuf::from(val)),
            "--pub-hex" => pub_hex = Some(val.clone()),
            other => {
                eprintln!("unknown option: {other}");
                return 2;
            }
        }
        i += 2;
    }
    let (Some(ledger), Some(bundle), Some(report), Some(key_id)) = (ledger, bundle, report, key_id)
    else {
        eprintln!("--ledger, --bundle, --report, and --key-id are required");
        return 2;
    };
    let signer = match (seed, signer_cmd, pub_hex) {
        (Some(s), None, None) => match SignerBackend::from_seed_file(&s) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("{e}");
                return 3;
            }
        },
        (None, Some(cmd), Some(pk)) => SignerBackend::ExternalCommand {
            program: cmd,
            args: Vec::new(),
            public_key_hex: pk,
        },
        _ => {
            eprintln!("provide either --seed PATH or (--signer-cmd PATH --pub-hex HEX)");
            return 2;
        }
    };
    let bundle_bytes = match fs::read(&bundle) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("read bundle: {e}");
            return 3;
        }
    };
    let report_bytes = match fs::read(&report) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("read report: {e}");
            return 3;
        }
    };
    let rep_val: Value = match serde_json::from_slice(&report_bytes) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("parse report: {e}");
            return 3;
        }
    };
    let run_id = rep_val
        .get("run_id")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let fault = format!(
        "{}:{}",
        rep_val
            .get("fault_kind")
            .and_then(Value::as_str)
            .unwrap_or("unknown"),
        rep_val
            .get("fault_subtype")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
    );
    let verdict = rep_val
        .get("verdict")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let mode = run_id.split('-').take(3).collect::<Vec<_>>().join("-");
    match append_ledger_entry(
        &ledger,
        &key_id,
        &signer,
        run_id,
        &mode,
        &fault,
        verdict,
        &sha256_hex(&bundle_bytes),
        &sha256_hex(&report_bytes),
    ) {
        Ok(entry) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&entry.to_json()).unwrap()
            );
            0
        }
        Err(e) => {
            eprintln!("{e}");
            3
        }
    }
}

fn cmd_verify_ledger(args: &[String]) -> i32 {
    let mut ledger: Option<PathBuf> = None;
    let mut keyring: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        match args[i].as_str() {
            "--ledger" => ledger = Some(PathBuf::from(val)),
            "--keyring" => keyring = Some(PathBuf::from(val)),
            other => {
                eprintln!("unknown option: {other}");
                return 2;
            }
        }
        i += 2;
    }
    let (Some(ledger), Some(keyring)) = (ledger, keyring) else {
        eprintln!("--ledger and --keyring are required");
        return 2;
    };
    match verify_ledger_file(&ledger, &keyring) {
        Ok(res) => {
            println!("{}", serde_json::to_string_pretty(&res.to_json()).unwrap());
            if res.valid { 0 } else { 1 }
        }
        Err(e) => {
            eprintln!("{e}");
            3
        }
    }
}

fn cmd_ledger_demo(args: &[String]) -> i32 {
    if args.len() != 2 || args[0] != "--out" {
        eprintln!("usage: veil-arena-resilience ledger-demo --out DIR");
        return 2;
    }
    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("resolve current_exe: {e}");
            return 3;
        }
    };
    match run_ledger_demo(Path::new(&args[1]), &self_bin) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("{e}");
            3
        }
    }
}

fn cmd_soak(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut duration_secs: Option<u64> = None;
    let mut mode: Option<LabMode> = None;
    let mut fault_cycle_raw: Option<String> = None;
    let mut tell_bin: Option<PathBuf> = None;
    let mut warden_bin: Option<PathBuf> = None;
    let mut warden_object: Option<PathBuf> = None;
    let mut iterations: u32 = 4;
    let mut s2_stops: u32 = 1;
    let mut workload_profile = WorkloadProfile::Realistic;
    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        match args[i].as_str() {
            "--out" => out_dir = Some(PathBuf::from(val)),
            "--duration-secs" => match val.parse::<u64>() {
                Ok(n) => duration_secs = Some(n),
                Err(_) => {
                    eprintln!("invalid --duration-secs '{val}'");
                    return 2;
                }
            },
            "--mode" => match LabMode::parse(val) {
                Ok(m) => mode = Some(m),
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            },
            "--fault-cycle" => fault_cycle_raw = Some(val.clone()),
            "--tell-bin" => tell_bin = Some(PathBuf::from(val)),
            "--warden-bin" => warden_bin = Some(PathBuf::from(val)),
            "--warden-object" => warden_object = Some(PathBuf::from(val)),
            "--iterations" => match val.parse::<u32>() {
                Ok(n) if (1..=100).contains(&n) => iterations = n,
                _ => {
                    eprintln!("--iterations must be in 1..=100");
                    return 2;
                }
            },
            "--s2-stops" => match val.parse::<u32>() {
                Ok(k) if (1..=20).contains(&k) => s2_stops = k,
                _ => {
                    eprintln!("--s2-stops must be in 1..=20");
                    return 2;
                }
            },
            "--workload-profile" => match WorkloadProfile::parse(val) {
                Ok(p) => workload_profile = p,
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            },
            other => {
                eprintln!("unknown option: {other}");
                return 2;
            }
        }
        i += 2;
    }
    let (Some(out_dir), Some(duration_secs), Some(mode), Some(fault_cycle_raw)) =
        (out_dir, duration_secs, mode, fault_cycle_raw)
    else {
        eprintln!("--out, --duration-secs, --mode, and --fault-cycle are required");
        return 2;
    };
    let mut fault_cycle = Vec::new();
    for tok in fault_cycle_raw.split(',').filter(|s| !s.trim().is_empty()) {
        match RuntimeFault::parse(tok.trim()) {
            Ok(f) => fault_cycle.push(f),
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        }
    }
    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("resolve current_exe: {e}");
            return 3;
        }
    };
    let opts = SoakOptions {
        out_dir,
        duration_secs,
        mode,
        fault_cycle,
        workload_profile,
        iterations_per_cycle: iterations,
        s2_stops,
        tell_bin,
        warden_bin,
        warden_object,
        self_bin,
    };
    match execute_soak(&opts) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("{e}");
            3
        }
    }
}

fn cmd_quorum_node(args: &[String]) -> i32 {
    let mut node_id: Option<String> = None;
    let mut bind: Option<String> = None;
    let mut seed: Option<PathBuf> = None;
    let mut state: Option<PathBuf> = None;
    let mut ready_file: Option<PathBuf> = None;
    let mut byzantine_bad_sig = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--byzantine-bad-sig" => {
                byzantine_bad_sig = true;
                i += 1;
                continue;
            }
            opt => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for {opt}");
                    return 2;
                };
                match opt {
                    "--node-id" => node_id = Some(val.clone()),
                    "--bind" => bind = Some(val.clone()),
                    "--seed" => seed = Some(PathBuf::from(val)),
                    "--state" => state = Some(PathBuf::from(val)),
                    "--ready-file" => ready_file = Some(PathBuf::from(val)),
                    other => {
                        eprintln!("unknown option: {other}");
                        return 2;
                    }
                }
                i += 2;
            }
        }
    }
    let (Some(node_id), Some(bind), Some(seed), Some(state), Some(ready_file)) =
        (node_id, bind, seed, state, ready_file)
    else {
        eprintln!("--node-id, --bind, --seed, --state, and --ready-file are required");
        return 2;
    };
    match run_quorum_node(
        &node_id,
        &bind,
        &seed,
        &state,
        &ready_file,
        byzantine_bad_sig,
    ) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("quorum-node error: {e}");
            3
        }
    }
}

fn cmd_quorum_demo(args: &[String]) -> i32 {
    if args.len() != 2 || args[0] != "--out" {
        eprintln!("usage: veil-arena-resilience quorum-demo --out DIR");
        return 2;
    }
    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("current_exe: {e}");
            return 3;
        }
    };
    match run_quorum_anchor_suite(Path::new(&args[1]), &self_bin, &[]) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("quorum-demo error: {e}");
            3
        }
    }
}

fn cmd_lv5_ws_worker(args: &[String]) -> i32 {
    let mut workspace: Option<PathBuf> = None;
    let mut iter: Option<u32> = None;
    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            return 2;
        };
        match args[i].as_str() {
            "--workspace" => workspace = Some(PathBuf::from(val)),
            "--iter" => iter = val.parse::<u32>().ok(),
            _ => return 2,
        }
        i += 2;
    }
    let (Some(ws), Some(iter)) = (workspace, iter) else {
        return 2;
    };
    match run_workspace_poison_worker(&ws, iter) {
        Ok(v) => {
            println!("{v}");
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn cmd_lv5_suite(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut veil_bin: Option<PathBuf> = None;
    let mut decoy_bin: Option<PathBuf> = None;
    let mut lure_bin: Option<PathBuf> = None;
    let mut iterations: u32 = 30;
    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        match args[i].as_str() {
            "--out" => out_dir = Some(PathBuf::from(val)),
            "--veil-bin" => veil_bin = Some(PathBuf::from(val)),
            "--decoy-bin" => decoy_bin = Some(PathBuf::from(val)),
            "--lure-bin" => lure_bin = Some(PathBuf::from(val)),
            "--iterations" => match val.parse::<u32>() {
                Ok(n) if (1..=100).contains(&n) => iterations = n,
                _ => {
                    eprintln!("--iterations must be in 1..=100");
                    return 2;
                }
            },
            other => {
                eprintln!("unknown option: {other}");
                return 2;
            }
        }
        i += 2;
    }
    let (Some(out_dir), Some(veil_bin), Some(decoy_bin), Some(lure_bin)) =
        (out_dir, veil_bin, decoy_bin, lure_bin)
    else {
        eprintln!("--out, --veil-bin, --decoy-bin, and --lure-bin are required");
        return 2;
    };
    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("current_exe: {e}");
            return 3;
        }
    };
    let opts = Lv5SuiteOptions {
        out_dir,
        iterations,
        veil_bin,
        decoy_bin,
        lure_bin,
        self_bin,
    };
    match execute_lv5_suite(&opts) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("lv5-suite error: {e}");
            3
        }
    }
}

fn cmd_lv6_suite(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut m1_dir: Option<PathBuf> = None;
    let mut m2_kind_log: Option<PathBuf> = None;
    let mut m2_kvm_log: Option<PathBuf> = None;
    let mut m2_kvm_ekm_log: Option<PathBuf> = None;
    let mut m2_udp_ebpf_log: Option<PathBuf> = None;
    let mut m3_json: Option<PathBuf> = None;
    let mut m3_json_compare: Option<PathBuf> = None;
    let mut m3_apparmor_log: Option<PathBuf> = None;
    let mut m3_warden_dns_log: Option<PathBuf> = None;
    let mut veil_proxy_bin: Option<PathBuf> = None;
    let mut http_n: usize = 200;
    let mut check_no_python_dirs: Vec<PathBuf> = Vec::new();
    let mut skip_bft_anchor = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--skip-bft-anchor" => {
                skip_bft_anchor = true;
                i += 1;
                continue;
            }
            opt => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for {opt}");
                    return 2;
                };
                match opt {
                    "--out" if out_dir.is_none() => out_dir = Some(PathBuf::from(val)),
                    "--m1-dir" if m1_dir.is_none() => m1_dir = Some(PathBuf::from(val)),
                    "--m2-kind-log" if m2_kind_log.is_none() => {
                        m2_kind_log = Some(PathBuf::from(val))
                    }
                    "--m2-kvm-log" if m2_kvm_log.is_none() => m2_kvm_log = Some(PathBuf::from(val)),
                    "--m2-kvm-ekm-log" if m2_kvm_ekm_log.is_none() => {
                        m2_kvm_ekm_log = Some(PathBuf::from(val))
                    }
                    "--m2-udp-ebpf-log" if m2_udp_ebpf_log.is_none() => {
                        m2_udp_ebpf_log = Some(PathBuf::from(val))
                    }
                    "--m3-json" if m3_json.is_none() => m3_json = Some(PathBuf::from(val)),
                    "--m3-json-compare" if m3_json_compare.is_none() => {
                        m3_json_compare = Some(PathBuf::from(val))
                    }
                    "--m3-apparmor-log" if m3_apparmor_log.is_none() => {
                        m3_apparmor_log = Some(PathBuf::from(val))
                    }
                    "--m3-warden-dns-log" if m3_warden_dns_log.is_none() => {
                        m3_warden_dns_log = Some(PathBuf::from(val))
                    }
                    "--veil-proxy-bin" if veil_proxy_bin.is_none() => {
                        veil_proxy_bin = Some(PathBuf::from(val))
                    }
                    "--http-n" => match val.parse::<usize>() {
                        Ok(n) if (100..=10_000).contains(&n) => http_n = n,
                        _ => {
                            eprintln!("--http-n must be in 100..=10000");
                            return 2;
                        }
                    },
                    "--check-no-python-dir" => check_no_python_dirs.push(PathBuf::from(val)),
                    other => {
                        eprintln!("unknown or duplicate option: {other}");
                        return 2;
                    }
                }
                i += 2;
            }
        }
    }

    let (
        Some(out_dir),
        Some(m1_dir),
        Some(m2_kind_log),
        Some(m2_kvm_log),
        Some(m2_kvm_ekm_log),
        Some(m2_udp_ebpf_log),
        Some(m3_apparmor_log),
        Some(m3_warden_dns_log),
    ) = (
        out_dir,
        m1_dir,
        m2_kind_log,
        m2_kvm_log,
        m2_kvm_ekm_log,
        m2_udp_ebpf_log,
        m3_apparmor_log,
        m3_warden_dns_log,
    )
    else {
        eprintln!(
            "--out, --m1-dir, --m2-kind-log, --m2-kvm-log, --m2-kvm-ekm-log, --m2-udp-ebpf-log, --m3-apparmor-log, and --m3-warden-dns-log are required"
        );
        return 2;
    };
    if m3_json.is_none() && veil_proxy_bin.is_none() {
        eprintln!("either --m3-json or --veil-proxy-bin is required");
        return 2;
    }
    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("current_exe: {e}");
            return 3;
        }
    };
    let opts = Lv6SuiteOptions {
        out_dir,
        m1_dir,
        m2_kind_log,
        m2_kvm_log,
        m2_kvm_ekm_log,
        m2_udp_ebpf_log,
        m3_json,
        m3_json_compare,
        m3_apparmor_log,
        m3_warden_dns_log,
        veil_proxy_bin,
        http_n,
        check_no_python_dirs,
        skip_bft_anchor,
        self_bin,
    };
    match execute_lv6_suite(&opts) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("lv6-suite error: {e}");
            3
        }
    }
}

fn cmd_lv7_suite(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut m1_proxy_json: Option<PathBuf> = None;
    let mut m1_proxy_compare_json: Option<PathBuf> = None;
    let mut m1_db_json: Option<PathBuf> = None;
    let mut m2_dir: Option<PathBuf> = None;
    let mut m3_dir: Option<PathBuf> = None;
    let mut check_no_python_dirs: Vec<PathBuf> = Vec::new();
    let mut skip_bft_anchor = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--skip-bft-anchor" => {
                skip_bft_anchor = true;
                i += 1;
                continue;
            }
            opt => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for {opt}");
                    return 2;
                };
                match opt {
                    "--out" if out_dir.is_none() => out_dir = Some(PathBuf::from(val)),
                    "--m1-proxy-json" if m1_proxy_json.is_none() => {
                        m1_proxy_json = Some(PathBuf::from(val))
                    }
                    "--m1-proxy-compare-json" if m1_proxy_compare_json.is_none() => {
                        m1_proxy_compare_json = Some(PathBuf::from(val))
                    }
                    "--m1-db-json" if m1_db_json.is_none() => m1_db_json = Some(PathBuf::from(val)),
                    "--m2-dir" if m2_dir.is_none() => m2_dir = Some(PathBuf::from(val)),
                    "--m3-dir" if m3_dir.is_none() => m3_dir = Some(PathBuf::from(val)),
                    "--check-no-python-dir" => check_no_python_dirs.push(PathBuf::from(val)),
                    other => {
                        eprintln!("unknown or duplicate option: {other}");
                        return 2;
                    }
                }
                i += 2;
            }
        }
    }

    let (Some(out_dir), Some(m1_proxy_json), Some(m1_db_json), Some(m2_dir), Some(m3_dir)) =
        (out_dir, m1_proxy_json, m1_db_json, m2_dir, m3_dir)
    else {
        eprintln!("--out, --m1-proxy-json, --m1-db-json, --m2-dir, and --m3-dir are required");
        return 2;
    };

    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("current_exe: {e}");
            return 3;
        }
    };
    let opts = Lv7SuiteOptions {
        out_dir,
        m1_proxy_json,
        m1_proxy_compare_json,
        m1_db_json,
        m2_dir,
        m3_dir,
        check_no_python_dirs,
        skip_bft_anchor,
        self_bin,
    };
    match execute_lv7_suite(&opts) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("lv7-suite error: {e}");
            3
        }
    }
}

fn cmd_lv8_suite(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut m1_dir: Option<PathBuf> = None;
    let mut m2_dir: Option<PathBuf> = None;
    let mut m3_dir: Option<PathBuf> = None;
    let mut check_no_python_dirs: Vec<PathBuf> = Vec::new();
    let mut skip_bft_anchor = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--skip-bft-anchor" => {
                skip_bft_anchor = true;
                i += 1;
                continue;
            }
            opt => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for {opt}");
                    return 2;
                };
                match opt {
                    "--out" if out_dir.is_none() => out_dir = Some(PathBuf::from(val)),
                    "--m1-dir" if m1_dir.is_none() => m1_dir = Some(PathBuf::from(val)),
                    "--m2-dir" if m2_dir.is_none() => m2_dir = Some(PathBuf::from(val)),
                    "--m3-dir" if m3_dir.is_none() => m3_dir = Some(PathBuf::from(val)),
                    "--check-no-python-dir" => check_no_python_dirs.push(PathBuf::from(val)),
                    other => {
                        eprintln!("unknown or duplicate option: {other}");
                        return 2;
                    }
                }
                i += 2;
            }
        }
    }

    let (Some(out_dir), Some(m1_dir), Some(m2_dir), Some(m3_dir)) =
        (out_dir, m1_dir, m2_dir, m3_dir)
    else {
        eprintln!("--out, --m1-dir, --m2-dir, and --m3-dir are required");
        return 2;
    };

    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("current_exe: {e}");
            return 3;
        }
    };
    let opts = Lv8SuiteOptions {
        out_dir,
        m1_dir,
        m2_dir,
        m3_dir,
        check_no_python_dirs,
        skip_bft_anchor,
        self_bin,
    };
    match execute_lv8_suite(&opts) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("lv8-suite error: {e}");
            3
        }
    }
}

fn cmd_lv9_suite(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut m1_dir: Option<PathBuf> = None;
    let mut m2_dir: Option<PathBuf> = None;
    let mut m3_dir: Option<PathBuf> = None;
    let mut check_no_python_dirs: Vec<PathBuf> = Vec::new();
    let mut skip_bft_anchor = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--skip-bft-anchor" => {
                skip_bft_anchor = true;
                i += 1;
                continue;
            }
            opt => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for {opt}");
                    return 2;
                };
                match opt {
                    "--out" if out_dir.is_none() => out_dir = Some(PathBuf::from(val)),
                    "--m1-dir" if m1_dir.is_none() => m1_dir = Some(PathBuf::from(val)),
                    "--m2-dir" if m2_dir.is_none() => m2_dir = Some(PathBuf::from(val)),
                    "--m3-dir" if m3_dir.is_none() => m3_dir = Some(PathBuf::from(val)),
                    "--check-no-python-dir" => check_no_python_dirs.push(PathBuf::from(val)),
                    other => {
                        eprintln!("unknown or duplicate option: {other}");
                        return 2;
                    }
                }
                i += 2;
            }
        }
    }

    let (Some(out_dir), Some(m1_dir), Some(m2_dir), Some(m3_dir)) =
        (out_dir, m1_dir, m2_dir, m3_dir)
    else {
        eprintln!("--out, --m1-dir, --m2-dir, and --m3-dir are required");
        return 2;
    };

    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("current_exe: {e}");
            return 3;
        }
    };
    let opts = Lv9SuiteOptions {
        out_dir,
        m1_dir,
        m2_dir,
        m3_dir,
        check_no_python_dirs,
        skip_bft_anchor,
        self_bin,
    };
    match execute_lv9_suite(&opts) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("lv9-suite error: {e}");
            3
        }
    }
}

fn cmd_lv10_suite(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut m1_dir: Option<PathBuf> = None;
    let mut m2_dir: Option<PathBuf> = None;
    let mut m3_dir: Option<PathBuf> = None;
    let mut check_no_python_dirs = Vec::new();
    let mut skip_bft_anchor = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--skip-bft-anchor" => {
                skip_bft_anchor = true;
                i += 1;
            }
            opt => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for {opt}");
                    return 2;
                };
                match opt {
                    "--out" if out_dir.is_none() => out_dir = Some(PathBuf::from(val)),
                    "--m1-dir" if m1_dir.is_none() => m1_dir = Some(PathBuf::from(val)),
                    "--m2-dir" if m2_dir.is_none() => m2_dir = Some(PathBuf::from(val)),
                    "--m3-dir" if m3_dir.is_none() => m3_dir = Some(PathBuf::from(val)),
                    "--check-no-python-dir" => check_no_python_dirs.push(PathBuf::from(val)),
                    other => {
                        eprintln!("unknown or duplicate option: {other}");
                        return 2;
                    }
                }
                i += 2;
            }
        }
    }

    let (Some(out_dir), Some(m1_dir), Some(m2_dir), Some(m3_dir)) =
        (out_dir, m1_dir, m2_dir, m3_dir)
    else {
        eprintln!("--out, --m1-dir, --m2-dir, and --m3-dir are required");
        return 2;
    };

    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("current_exe: {e}");
            return 3;
        }
    };
    let opts = Lv10SuiteOptions {
        out_dir,
        m1_dir,
        m2_dir,
        m3_dir,
        check_no_python_dirs,
        skip_bft_anchor,
        self_bin,
    };
    match execute_lv10_suite(&opts) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("lv10-suite error: {e}");
            3
        }
    }
}

fn cmd_lv11_suite(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut evidence_dir: Option<PathBuf> = None;
    let mut check_no_python_dirs = Vec::new();
    let mut skip_bft_anchor = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--skip-bft-anchor" => {
                skip_bft_anchor = true;
                i += 1;
            }
            opt => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for {opt}");
                    return 2;
                };
                match opt {
                    "--out" if out_dir.is_none() => out_dir = Some(PathBuf::from(val)),
                    "--evidence-dir" if evidence_dir.is_none() => {
                        evidence_dir = Some(PathBuf::from(val))
                    }
                    "--check-no-python-dir" => check_no_python_dirs.push(PathBuf::from(val)),
                    other => {
                        eprintln!("unknown or duplicate option: {other}");
                        return 2;
                    }
                }
                i += 2;
            }
        }
    }

    let (Some(out_dir), Some(evidence_dir)) = (out_dir, evidence_dir) else {
        eprintln!("--out and --evidence-dir are required");
        return 2;
    };

    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("current_exe: {e}");
            return 3;
        }
    };
    let opts = Lv11SuiteOptions {
        out_dir,
        evidence_dir,
        check_no_python_dirs,
        skip_bft_anchor,
        self_bin,
    };
    match execute_lv11_suite(&opts) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("lv11-suite error: {e}");
            3
        }
    }
}

fn cmd_lv12_suite(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut evidence_dir: Option<PathBuf> = None;
    let mut supply_chain_repos = Vec::new();
    let mut check_no_python_dirs = Vec::new();
    let mut skip_bft_anchor = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--skip-bft-anchor" => {
                skip_bft_anchor = true;
                i += 1;
            }
            opt => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for {opt}");
                    return 2;
                };
                match opt {
                    "--out" if out_dir.is_none() => out_dir = Some(PathBuf::from(val)),
                    "--evidence-dir" if evidence_dir.is_none() => {
                        evidence_dir = Some(PathBuf::from(val))
                    }
                    "--supply-chain-repo" => supply_chain_repos.push(PathBuf::from(val)),
                    "--check-no-python-dir" => check_no_python_dirs.push(PathBuf::from(val)),
                    other => {
                        eprintln!("unknown or duplicate option: {other}");
                        return 2;
                    }
                }
                i += 2;
            }
        }
    }

    let (Some(out_dir), Some(evidence_dir)) = (out_dir, evidence_dir) else {
        eprintln!("--out and --evidence-dir are required");
        return 2;
    };

    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("current_exe: {e}");
            return 3;
        }
    };
    let opts = Lv12SuiteOptions {
        out_dir,
        evidence_dir,
        supply_chain_repos,
        check_no_python_dirs,
        skip_bft_anchor,
        self_bin,
    };
    match execute_lv12_suite(&opts) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("lv12-suite error: {e}");
            3
        }
    }
}

fn cmd_lv13_suite(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut evidence_dir: Option<PathBuf> = None;
    let mut check_no_python_dirs = Vec::new();
    let mut skip_bft_anchor = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--skip-bft-anchor" => {
                skip_bft_anchor = true;
                i += 1;
            }
            opt => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for {opt}");
                    return 2;
                };
                match opt {
                    "--out" if out_dir.is_none() => out_dir = Some(PathBuf::from(val)),
                    "--evidence-dir" if evidence_dir.is_none() => {
                        evidence_dir = Some(PathBuf::from(val))
                    }
                    "--check-no-python-dir" => check_no_python_dirs.push(PathBuf::from(val)),
                    other => {
                        eprintln!("unknown or duplicate option: {other}");
                        return 2;
                    }
                }
                i += 2;
            }
        }
    }

    let (Some(out_dir), Some(evidence_dir)) = (out_dir, evidence_dir) else {
        eprintln!("--out and --evidence-dir are required");
        return 2;
    };

    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("current_exe: {e}");
            return 3;
        }
    };
    let opts = Lv13SuiteOptions {
        out_dir,
        evidence_dir,
        check_no_python_dirs,
        skip_bft_anchor,
        self_bin,
    };
    match execute_lv13_suite(&opts) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("lv13-suite error: {e}");
            3
        }
    }
}

fn cmd_lv14_run(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut incident_dir: Option<PathBuf> = None;
    let mut incident_file: Option<PathBuf> = None;
    let mut workspace_root: Option<PathBuf> = None;
    let mut presign_bin: Option<PathBuf> = None;
    let mut tell_bin: Option<PathBuf> = None;
    let mut proxy_bin: Option<PathBuf> = None;
    let mut warden_bin: Option<PathBuf> = None;
    let mut db_guard_bin: Option<PathBuf> = None;
    let mut lure_bin: Option<PathBuf> = None;
    let mut amnesia_bin: Option<PathBuf> = None;
    let mut pivot_bin: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let opt = args[i].as_str();
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {opt}");
            return 2;
        };
        match opt {
            "--out" if out_dir.is_none() => out_dir = Some(PathBuf::from(val)),
            "--incident-dir" if incident_dir.is_none() => incident_dir = Some(PathBuf::from(val)),
            "--incident" if incident_file.is_none() => incident_file = Some(PathBuf::from(val)),
            "--workspace-root" if workspace_root.is_none() => {
                workspace_root = Some(PathBuf::from(val))
            }
            "--presign-bin" if presign_bin.is_none() => presign_bin = Some(PathBuf::from(val)),
            "--tell-bin" if tell_bin.is_none() => tell_bin = Some(PathBuf::from(val)),
            "--proxy-bin" if proxy_bin.is_none() => proxy_bin = Some(PathBuf::from(val)),
            "--warden-bin" if warden_bin.is_none() => warden_bin = Some(PathBuf::from(val)),
            "--db-guard-bin" if db_guard_bin.is_none() => db_guard_bin = Some(PathBuf::from(val)),
            "--lure-bin" if lure_bin.is_none() => lure_bin = Some(PathBuf::from(val)),
            "--amnesia-bin" if amnesia_bin.is_none() => amnesia_bin = Some(PathBuf::from(val)),
            "--pivot-bin" if pivot_bin.is_none() => pivot_bin = Some(PathBuf::from(val)),
            other => {
                eprintln!("unknown or duplicate option: {other}");
                return 2;
            }
        }
        i += 2;
    }

    let (Some(out_dir), Some(workspace_root)) = (out_dir, workspace_root) else {
        eprintln!("--out and --workspace-root are required");
        return 2;
    };
    let specs = match (incident_dir, incident_file) {
        (Some(d), None) => match load_incident_dir(&d) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("load incident dir: {e}");
                return 2;
            }
        },
        (None, Some(f)) => match load_incident_file(&f) {
            Ok(s) => vec![s],
            Err(e) => {
                eprintln!("load incident file: {e}");
                return 2;
            }
        },
        _ => {
            eprintln!("specify exactly one of --incident-dir or --incident");
            return 2;
        }
    };
    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("current_exe: {e}");
            return 3;
        }
    };
    let opts = Lv14RunOptions {
        out_dir,
        specs,
        workspace_root,
        self_bin,
        presign_bin,
        tell_bin,
        proxy_bin,
        warden_bin,
        db_guard_bin,
        lure_bin,
        amnesia_bin,
        pivot_bin,
    };
    match execute_lv14_run(&opts) {
        Ok(report) => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if report.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("lv14-run error: {e}");
            3
        }
    }
}

fn cmd_lv14_suite(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut incident_dir: Option<PathBuf> = None;
    let mut evidence_dir: Option<PathBuf> = None;
    let mut check_no_python_dirs = Vec::new();
    let mut skip_bft_anchor = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--skip-bft-anchor" => {
                skip_bft_anchor = true;
                i += 1;
            }
            opt => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for {opt}");
                    return 2;
                };
                match opt {
                    "--out" if out_dir.is_none() => out_dir = Some(PathBuf::from(val)),
                    "--incident-dir" if incident_dir.is_none() => {
                        incident_dir = Some(PathBuf::from(val))
                    }
                    "--evidence-dir" if evidence_dir.is_none() => {
                        evidence_dir = Some(PathBuf::from(val))
                    }
                    "--check-no-python-dir" => check_no_python_dirs.push(PathBuf::from(val)),
                    other => {
                        eprintln!("unknown or duplicate option: {other}");
                        return 2;
                    }
                }
                i += 2;
            }
        }
    }

    let (Some(out_dir), Some(incident_dir), Some(evidence_dir)) =
        (out_dir, incident_dir, evidence_dir)
    else {
        eprintln!("--out, --incident-dir, and --evidence-dir are required");
        return 2;
    };

    let self_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("current_exe: {e}");
            return 3;
        }
    };
    let opts = Lv14SuiteOptions {
        out_dir,
        incident_dir,
        evidence_dir,
        check_no_python_dirs,
        skip_bft_anchor,
        self_bin,
    };
    match execute_lv14_suite(&opts) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("lv14-suite error: {e}");
            3
        }
    }
}

fn cmd_lv15_suite(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut workspace_root: Option<PathBuf> = None;
    let mut audit_repos: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        match args[i].as_str() {
            "--out" => out_dir = Some(PathBuf::from(val)),
            "--workspace-root" => workspace_root = Some(PathBuf::from(val)),
            "--repos" => {
                audit_repos.extend(
                    val.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                );
            }
            other => {
                eprintln!("unknown lv15-suite option: {other}");
                return 2;
            }
        }
        i += 2;
    }

    let Some(out_dir) = out_dir else {
        eprintln!("--out DIR is required for lv15-suite");
        return 2;
    };

    match execute_lv15_suite(&Lv15SuiteOptions {
        out_dir,
        workspace_root,
        audit_repos,
    }) {
        Ok(report) => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if report.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("lv15-suite error: {e}");
            3
        }
    }
}

fn cmd_doctor(args: &[String]) -> i32 {
    let opts = match parse_doctor_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("doctor usage error: {e}");
            return 2;
        }
    };
    match execute_doctor(&opts) {
        Ok(report) => {
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report.to_json()).unwrap()
                );
            } else {
                print!("{}", render_doctor_text(&report));
            }
            if opts.strict && !report.is_ready() {
                1
            } else {
                0
            }
        }
        Err(e) => {
            eprintln!("doctor error: {e}");
            3
        }
    }
}

fn cmd_lv20_suite(args: &[String]) -> i32 {
    let opts = match parse_lv20_suite_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("lv20-suite usage error: {e}");
            return 2;
        }
    };
    match execute_lv20_suite(&opts) {
        Ok(cert) => {
            println!("{}", serde_json::to_string_pretty(&cert).unwrap());
            let all_passed = cert.get("all_passed").and_then(Value::as_bool) == Some(true);
            let fp_zero = cert.get("false_positives").and_then(Value::as_u64) == Some(0);
            if all_passed && fp_zero { 0 } else { 1 }
        }
        Err(e) => {
            eprintln!("lv20-suite error: {e}");
            3
        }
    }
}

fn cmd_lv17_suite(args: &[String]) -> i32 {
    let opts = match parse_lv17_suite_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("lv17-suite usage error: {e}");
            return 2;
        }
    };
    match execute_lv17_suite(&opts) {
        Ok(report) => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if report.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("lv17-suite error: {e}");
            3
        }
    }
}

fn cmd_redteam_suite(args: &[String]) -> i32 {
    let opts = match parse_redteam_suite_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("redteam-suite usage error: {e}");
            return 2;
        }
    };
    match execute_redteam_suite(&opts) {
        Ok(report) => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            let all_passed = report.get("all_passed").and_then(Value::as_bool) == Some(true);
            let fp_zero = report.get("false_positives").and_then(Value::as_u64) == Some(0);
            if all_passed && fp_zero { 0 } else { 1 }
        }
        Err(e) => {
            eprintln!("redteam-suite error: {e}");
            3
        }
    }
}

fn cmd_pack(args: &[String]) -> i32 {
    let opts = match parse_pack_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("pack usage error: {e}");
            return 2;
        }
    };
    match execute_pack(&opts) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            0
        }
        Err(e) => {
            eprintln!("pack error: {e}");
            3
        }
    }
}

fn cmd_verify_pack(args: &[String]) -> i32 {
    let opts = match parse_verify_pack_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("verify-pack usage error: {e}");
            return 2;
        }
    };
    match execute_verify_pack(&opts) {
        Ok(report) => {
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report.to_json()).unwrap()
                );
            } else {
                println!(
                    "VERIFIED offline_airgapped={} key_id={} files={} manifest_sha256={}",
                    report.offline_airgapped,
                    report.key_id,
                    report.verified_files,
                    report.manifest_sha256
                );
            }
            0
        }
        Err(e) => {
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "verified": false,
                        "offline_airgapped": true,
                        "error": e,
                    }))
                    .unwrap()
                );
            } else {
                eprintln!("verify-pack failed: {e}");
            }
            1
        }
    }
}

fn parse_proof_common_args(
    args: &[String],
) -> Result<(Option<PathBuf>, Option<PathBuf>, ProofRunOptions), String> {
    let mut case_path: Option<PathBuf> = None;
    let mut cases_dir: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut workspace_root: Option<PathBuf> = None;
    let mut verify_release_sums: Option<PathBuf> = None;
    let mut tell_bin = None;
    let mut proxy_bin = None;
    let mut presign_bin = None;
    let mut lure_bin = None;
    let mut leak_fence_bin = None;
    let mut decoy_bin = None;
    let mut db_guard_bin = None;
    let mut pivot_bin = None;
    let mut pace_bin = None;
    let mut veil_rs_bin = None;
    let mut amnesia_bin = None;
    let mut warden_bin = None;
    let mut warden_object = None;
    let mut case_prefix = None;

    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            return Err(format!("missing value for {}", args[i]));
        };
        match args[i].as_str() {
            "--case" => case_path = Some(PathBuf::from(val)),
            "--cases-dir" => cases_dir = Some(PathBuf::from(val)),
            "--case-prefix" => case_prefix = Some(val.clone()),
            "--out" => out_dir = Some(PathBuf::from(val)),
            "--workspace-root" => workspace_root = Some(PathBuf::from(val)),
            "--verify-release-sums" => verify_release_sums = Some(PathBuf::from(val)),
            "--tell-bin" => tell_bin = Some(PathBuf::from(val)),
            "--proxy-bin" => proxy_bin = Some(PathBuf::from(val)),
            "--presign-bin" => presign_bin = Some(PathBuf::from(val)),
            "--lure-bin" => lure_bin = Some(PathBuf::from(val)),
            "--leak-fence-bin" => leak_fence_bin = Some(PathBuf::from(val)),
            "--decoy-bin" => decoy_bin = Some(PathBuf::from(val)),
            "--db-guard-bin" => db_guard_bin = Some(PathBuf::from(val)),
            "--pivot-bin" => pivot_bin = Some(PathBuf::from(val)),
            "--pace-bin" => pace_bin = Some(PathBuf::from(val)),
            "--veil-rs-bin" => veil_rs_bin = Some(PathBuf::from(val)),
            "--amnesia-bin" => amnesia_bin = Some(PathBuf::from(val)),
            "--warden-bin" => warden_bin = Some(PathBuf::from(val)),
            "--warden-object" => warden_object = Some(PathBuf::from(val)),
            other => return Err(format!("unknown option: {other}")),
        }
        i += 2;
    }

    let out_dir = out_dir.ok_or("--out is required")?;
    let workspace_root = workspace_root.ok_or("--workspace-root is required")?;
    Ok((
        case_path,
        cases_dir,
        ProofRunOptions {
            out_dir,
            workspace_root,
            verify_release_sums,
            tell_bin,
            proxy_bin,
            presign_bin,
            lure_bin,
            leak_fence_bin,
            decoy_bin,
            db_guard_bin,
            pivot_bin,
            pace_bin,
            veil_rs_bin,
            amnesia_bin,
            warden_bin,
            warden_object,
            case_prefix,
        },
    ))
}

fn cmd_proof_run(args: &[String]) -> i32 {
    let (case_path, _, opts) = match parse_proof_common_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("proof-run usage error: {e}");
            return 2;
        }
    };
    let Some(case_path) = case_path else {
        eprintln!("--case FILE is required");
        return 2;
    };
    match execute_proof_file(&case_path, &opts) {
        Ok(proof) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&proof.to_json()).unwrap()
            );
            if proof.summary.all_passed { 0 } else { 1 }
        }
        Err(e) => {
            eprintln!("proof-run error: {e}");
            3
        }
    }
}

fn cmd_proof_batch(args: &[String]) -> i32 {
    let (_, cases_dir, opts) = match parse_proof_common_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("proof-batch usage error: {e}");
            return 2;
        }
    };
    let Some(cases_dir) = cases_dir else {
        eprintln!("--cases-dir DIR is required");
        return 2;
    };
    match execute_proof_batch(&cases_dir, &opts) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("proof-batch error: {e}");
            3
        }
    }
}

fn cmd_proof_card(args: &[String]) -> i32 {
    let mut proof_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut verify = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--verify" => {
                verify = true;
                i += 1;
            }
            "--proof" | "--out" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for {}", args[i]);
                    return 2;
                };
                if args[i] == "--proof" {
                    proof_path = Some(PathBuf::from(val));
                } else {
                    out_path = Some(PathBuf::from(val));
                }
                i += 2;
            }
            other => {
                eprintln!("unknown option: {other}");
                return 2;
            }
        }
    }
    let Some(proof_path) = proof_path else {
        eprintln!("--proof FILE is required");
        return 2;
    };
    let raw = match fs::read_to_string(&proof_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("read {}: {e}", proof_path.display());
            return 3;
        }
    };
    let raw_val: Value = match serde_json::from_str(&raw) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("parse {}: {e}", proof_path.display());
            return 3;
        }
    };
    let proof = match VeilProofV1::from_json(&raw_val) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("schema {}: {e}", proof_path.display());
            return 3;
        }
    };
    if verify && let Err(e) = verify_proof_signature(&proof) {
        eprintln!("signature verification failed: {e}");
        return 1;
    }
    let md = render_proof_card(&proof);
    if let Some(out) = out_path {
        if let Err(e) = fs::write(&out, &md) {
            eprintln!("write {}: {e}", out.display());
            return 3;
        }
    } else {
        print!("{md}");
    }
    0
}

fn cmd_proof_portal(args: &[String]) -> i32 {
    let mut batch_dir: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut title = "Veil Suite Defense Proof Portal (VeilProof v1.1)".to_string();
    let mut i = 0;
    while i < args.len() {
        let Some(val) = args.get(i + 1) else {
            eprintln!("missing value for {}", args[i]);
            return 2;
        };
        match args[i].as_str() {
            "--batch-dir" => batch_dir = Some(PathBuf::from(val)),
            "--out" => out_dir = Some(PathBuf::from(val)),
            "--title" => title = val.clone(),
            other => {
                eprintln!("unknown proof-portal option: {other}");
                return 2;
            }
        }
        i += 2;
    }
    let Some(batch_dir) = batch_dir else {
        eprintln!("--batch-dir DIR is required for proof-portal");
        return 2;
    };
    let out_dir = out_dir.unwrap_or_else(|| batch_dir.clone());
    match generate_proof_portal(&ProofPortalOptions {
        batch_dir,
        out_dir,
        title,
    }) {
        Ok(summary) => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.get("all_passed").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("proof-portal error: {e}");
            3
        }
    }
}

fn cmd_lan_boundary(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!(
            "lan-boundary subcommand required: render-nft | validate-nft | verify-matrix | deadman-plan | probe-tcp | inspect"
        );
        return 2;
    };
    let mut json_out = false;
    let mut addr: Option<std::net::SocketAddr> = None;
    let mut timeout_ms: u64 = 500;
    let mut readonly_flag = false;
    let mut ssh_client_cidr: Option<String> = None;
    let mut fixture_json: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--readonly" => {
                readonly_flag = true;
                i += 1;
            }
            "--ssh-client-cidr" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for --ssh-client-cidr");
                    return 2;
                };
                ssh_client_cidr = Some(val.clone());
                i += 2;
            }
            "--fixture-json" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for --fixture-json");
                    return 2;
                };
                fixture_json = Some(PathBuf::from(val));
                i += 2;
            }
            "--addr" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for --addr");
                    return 2;
                };
                match val.parse::<std::net::SocketAddr>() {
                    Ok(a) => addr = Some(a),
                    Err(_) => {
                        eprintln!("invalid --addr: {val}");
                        return 2;
                    }
                }
                i += 2;
            }
            "--timeout-ms" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for --timeout-ms");
                    return 2;
                };
                match val.parse::<u64>() {
                    Ok(ms) => timeout_ms = ms,
                    Err(_) => {
                        eprintln!("invalid --timeout-ms: {val}");
                        return 2;
                    }
                }
                i += 2;
            }
            other => {
                eprintln!("unknown lan-boundary option: {other}");
                return 2;
            }
        }
    }
    let spec = resilience::lan_boundary::LanBoundarySpec::default();
    match sub {
        "inspect" => {
            if !readonly_flag {
                eprintln!(
                    "lan-boundary inspect requires --readonly (fail-closed read-only guarantee)"
                );
                return 2;
            }
            let mut snapshot = if let Some(fpath) = fixture_json {
                let meta = match fs::symlink_metadata(&fpath) {
                    Ok(m) => m,
                    Err(e) => {
                        eprintln!("lan-boundary inspect stat fixture error: {e}");
                        return 3;
                    }
                };
                if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 2 * 1024 * 1024
                {
                    eprintln!("refusing symlink, non-regular, or oversized fixture JSON");
                    return 3;
                }
                let val = match read_json(&fpath) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("lan-boundary inspect fixture error: {e}");
                        return 3;
                    }
                };
                match resilience::lan_boundary::HostNetworkSnapshot::from_json_value(&val) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("lan-boundary inspect fixture schema error: {e}");
                        return 3;
                    }
                }
            } else {
                match resilience::lan_boundary::collect_live_host_network_readonly() {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("lan-boundary inspect live collect error: {e}");
                        return 3;
                    }
                }
            };
            if let Some(cidr) = ssh_client_cidr {
                let valid_cidr = cidr.split_once('/').is_some_and(|(ip_s, pref_s)| {
                    match (ip_s.parse::<std::net::IpAddr>(), pref_s.parse::<u8>()) {
                        (Ok(std::net::IpAddr::V4(_)), Ok(p)) => (1..=32).contains(&p),
                        (Ok(std::net::IpAddr::V6(_)), Ok(p)) => (1..=128).contains(&p),
                        _ => false,
                    }
                });
                if !valid_cidr {
                    eprintln!("invalid --ssh-client-cidr: {cidr}");
                    return 2;
                }
                snapshot.ssh_client_cidr = Some(cidr);
            }
            let report = resilience::lan_boundary::inspect_lan_self_lockout(&snapshot, &spec);
            let serialized = serde_json::to_string_pretty(&report.to_json_value()).unwrap();
            if json_out {
                println!("{serialized}");
            } else {
                println!(
                    "LAN_INSPECT readonly={} mutated={} lockout_risk={} findings={} ifaces={} routes={} neighbors={}",
                    report.readonly_enforced,
                    report.mutated_host_state,
                    report.lockout_risk_detected,
                    report.findings.len(),
                    report.interface_count,
                    report.route_count,
                    report.neighbor_count
                );
            }
            if report.lockout_risk_detected { 1 } else { 0 }
        }
        "probe-tcp" => {
            let Some(target) = addr else {
                eprintln!("--addr IP:PORT is required for probe-tcp");
                return 2;
            };
            let ok = resilience::lan_boundary::probe_tcp_endpoint(
                target.ip(),
                target.port(),
                timeout_ms,
            );
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "addr": target.to_string(),
                        "reachable": ok,
                    }))
                    .unwrap()
                );
            } else {
                println!("PROBE_TCP addr={target} reachable={ok}");
            }
            if ok { 0 } else { 1 }
        }
        "render-nft" => match resilience::lan_boundary::render_home_gateway_nftables(&spec) {
            Ok(rules) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "schema_version": resilience::lan_boundary::LAN_BOUNDARY_SCHEMA_V1,
                            "table": resilience::lan_boundary::NFT_TABLE_NAME,
                            "ruleset": rules,
                        }))
                        .unwrap()
                    );
                } else {
                    print!("{rules}");
                }
                0
            }
            Err(e) => {
                eprintln!("lan-boundary render-nft error: {e}");
                1
            }
        },
        "validate-nft" => match resilience::lan_boundary::render_home_gateway_nftables(&spec) {
            Ok(rules) => {
                let (checked, ok, detail) =
                    resilience::lan_boundary::dry_run_validate_nft_syntax(&rules);
                let status = if !checked {
                    "os_not_applicable"
                } else if ok {
                    "pass"
                } else {
                    "fail"
                };
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "schema_version": resilience::lan_boundary::LAN_BOUNDARY_SCHEMA_V1,
                            "status": status,
                            "checked": checked,
                            "ok": ok,
                            "detail": detail,
                        }))
                        .unwrap()
                    );
                } else {
                    println!(
                        "NFT_VALIDATE status={status} checked={checked} ok={ok} detail={detail}"
                    );
                }
                if !checked {
                    4
                } else if ok {
                    0
                } else {
                    1
                }
            }
            Err(e) => {
                eprintln!("lan-boundary validate-nft error: {e}");
                1
            }
        },
        "verify-matrix" => {
            let cases = resilience::lan_boundary::default_home_reachability_matrix();
            match resilience::lan_boundary::evaluate_reachability_matrix(&spec, &cases) {
                Ok(report) => {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report.to_json()).unwrap()
                        );
                    } else {
                        println!(
                            "LAN_MATRIX total={} allowed={}/{} denied={}/{} false_allows={} false_denies={}",
                            report.total_cases,
                            report.allowed_passed,
                            report.allowed_expected,
                            report.denied_blocked,
                            report.denied_expected,
                            report.false_allows,
                            report.false_denies
                        );
                    }
                    if report.all_passed { 0 } else { 1 }
                }
                Err(e) => {
                    eprintln!("lan-boundary verify-matrix error: {e}");
                    1
                }
            }
        }
        "deadman-plan" => match resilience::lan_boundary::render_deadman_restore_plan(&spec) {
            Ok(plan) => {
                println!("{}", serde_json::to_string_pretty(&plan).unwrap());
                0
            }
            Err(e) => {
                eprintln!("lan-boundary deadman-plan error: {e}");
                1
            }
        },
        other => {
            eprintln!("unknown lan-boundary subcommand: {other}");
            2
        }
    }
}

fn cmd_upgrade_check(args: &[String]) -> i32 {
    let mut state_dir: Option<PathBuf> = None;
    let mut bridge_file: Option<PathBuf> = None;
    let mut bridge_public_hex_file: Option<PathBuf> = None;
    let mut allow_unsigned_bridge = false;
    let mut inject_fault = resilience::upgrade_check::SimulatedRegressionFault::None;
    let mut now_unix: Option<u64> = None;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--allow-unsigned-bridge" => {
                allow_unsigned_bridge = true;
                i += 1;
            }
            flag @ ("--state-dir"
            | "--bridge-file"
            | "--bridge-public-hex-file"
            | "--inject-fault"
            | "--now-unix") => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for {flag}");
                    return 2;
                };
                match flag {
                    "--state-dir" => state_dir = Some(PathBuf::from(val)),
                    "--bridge-file" => bridge_file = Some(PathBuf::from(val)),
                    "--bridge-public-hex-file" => bridge_public_hex_file = Some(PathBuf::from(val)),
                    "--inject-fault" => {
                        inject_fault =
                            match resilience::upgrade_check::SimulatedRegressionFault::parse(val) {
                                Ok(f) => f,
                                Err(e) => {
                                    eprintln!("{e}");
                                    return 2;
                                }
                            };
                    }
                    "--now-unix" => {
                        now_unix = match val.parse::<u64>() {
                            Ok(ts) => Some(ts),
                            Err(_) => {
                                eprintln!("invalid --now-unix: {val}");
                                return 2;
                            }
                        };
                    }
                    _ => unreachable!(),
                }
                i += 2;
            }
            other => {
                eprintln!("unknown upgrade-check option: {other}");
                return 2;
            }
        }
    }
    let now = now_unix.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });
    let report = resilience::upgrade_check::run_upgrade_check(
        &resilience::upgrade_check::UpgradeCheckOptions {
            state_dir,
            bridge_file,
            bridge_public_hex_file,
            allow_unsigned_bridge,
            inject_fault,
            now_unix: now,
        },
    );
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report.to_json()).unwrap()
        );
    } else {
        println!(
            "UPGRADE_CHECK os={} arch={} kernel={} overall_pass={} pass={} fail={} os_na={}",
            report.host_os,
            report.host_arch,
            report.kernel_release,
            report.overall_pass,
            report.pass_count,
            report.fail_count,
            report.os_na_count
        );
    }
    if report.overall_pass { 0 } else { 1 }
}

fn cmd_microvm_bench(args: &[String]) -> i32 {
    let opts = match resilience::microvm_lima::parse_microvm_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("microvm-bench usage error: {e}");
            return 2;
        }
    };
    match resilience::microvm_lima::execute_microvm_bench(&opts) {
        Ok(report) => {
            if let Ok(json) = serde_json::to_string_pretty(&report.to_json_value()) {
                println!("{json}");
            }
            if report.all_passed { 0 } else { 1 }
        }
        Err(e) => {
            eprintln!("microvm-bench error: {e}");
            1
        }
    }
}

fn cmd_systemd(args: &[String]) -> i32 {
    use resilience::systemd_ops::{
        SD_NOTIFY_READY, SD_NOTIFY_STOPPING, SD_NOTIFY_WATCHDOG, SYSTEMD_UNIT_SCHEMA_V1,
        SystemdServiceType, SystemdUnitSpec, VeilLinuxService, pack_systemd_units,
        render_systemd_unit, sd_notify, sd_notify_with_socket, validate_systemd_unit_file,
        write_systemd_artifact_atomic,
    };

    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("systemd subcommand required: render | validate | pack | notify");
        return 2;
    };

    match sub {
        "render" => {
            let mut service: Option<VeilLinuxService> = None;
            let mut unit_name: Option<String> = None;
            let mut exec_start: Option<String> = None;
            let mut exec_args: Vec<String> = Vec::new();
            let mut user: Option<String> = None;
            let mut group: Option<String> = None;
            let mut dynamic_user = false;
            let mut state_dir: Option<String> = None;
            let mut config_path: Option<String> = None;
            let mut rw_paths: Vec<String> = Vec::new();
            let mut svc_type: Option<SystemdServiceType> = None;
            let mut memory_max_mib: Option<u32> = None;
            let mut tasks_max: Option<u32> = None;
            let mut watchdog_secs: Option<u64> = None;
            let mut out_file: Option<PathBuf> = None;
            let mut out_dir: Option<PathBuf> = None;
            let mut json_out = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    "--dynamic-user" => {
                        dynamic_user = true;
                        i += 1;
                    }
                    flag @ ("--service" | "--unit-name" | "--exec-start" | "--arg" | "--user"
                    | "--group" | "--state-dir" | "--config-path" | "--read-write-path"
                    | "--type" | "--memory-max-mib" | "--tasks-max" | "--watchdog-secs"
                    | "--out" | "--out-dir") => {
                        let Some(val) = args.get(i + 1) else {
                            eprintln!("missing value for {flag}");
                            return 2;
                        };
                        match flag {
                            "--service" => match VeilLinuxService::parse(val) {
                                Ok(s) => service = Some(s),
                                Err(e) => {
                                    eprintln!("{e}");
                                    return 2;
                                }
                            },
                            "--unit-name" => unit_name = Some(val.clone()),
                            "--exec-start" => exec_start = Some(val.clone()),
                            "--arg" => exec_args.push(val.clone()),
                            "--user" => user = Some(val.clone()),
                            "--group" => group = Some(val.clone()),
                            "--state-dir" => state_dir = Some(val.clone()),
                            "--config-path" => config_path = Some(val.clone()),
                            "--read-write-path" => rw_paths.push(val.clone()),
                            "--type" => match SystemdServiceType::parse(val) {
                                Ok(t) => svc_type = Some(t),
                                Err(e) => {
                                    eprintln!("{e}");
                                    return 2;
                                }
                            },
                            "--memory-max-mib" => match val.parse::<u32>() {
                                Ok(n) => memory_max_mib = Some(n),
                                Err(_) => {
                                    eprintln!("invalid --memory-max-mib: {val}");
                                    return 2;
                                }
                            },
                            "--tasks-max" => match val.parse::<u32>() {
                                Ok(n) => tasks_max = Some(n),
                                Err(_) => {
                                    eprintln!("invalid --tasks-max: {val}");
                                    return 2;
                                }
                            },
                            "--watchdog-secs" => match val.parse::<u64>() {
                                Ok(n) => watchdog_secs = Some(n),
                                Err(_) => {
                                    eprintln!("invalid --watchdog-secs: {val}");
                                    return 2;
                                }
                            },
                            "--out" => out_file = Some(PathBuf::from(val)),
                            "--out-dir" => out_dir = Some(PathBuf::from(val)),
                            _ => unreachable!(),
                        }
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown systemd render option: {other}");
                        return 2;
                    }
                }
            }

            if out_file.is_some() && out_dir.is_some() {
                eprintln!("specify at most one of --out or --out-dir");
                return 2;
            }
            let Some(svc) = service else {
                eprintln!("--service is required for `systemd render`");
                return 2;
            };
            let mut spec = SystemdUnitSpec::default_for(svc);
            if let Some(u) = unit_name {
                spec.unit_name = u;
            }
            if let Some(bin) = exec_start {
                spec.exec_start_bin = bin;
            }
            if !exec_args.is_empty() {
                spec.exec_start_args = exec_args;
            }
            if dynamic_user {
                spec.apply_dynamic_user_defaults();
                if user.is_none() {
                    spec.user = None;
                }
                if group.is_none() {
                    spec.group = None;
                }
            }
            if let Some(u) = user {
                spec.user = Some(u);
            }
            if let Some(g) = group {
                spec.group = Some(g);
            }
            if let Some(sd) = state_dir {
                spec.state_dir = sd;
            }
            if let Some(cp) = config_path {
                spec.config_path = cp;
            }
            if !rw_paths.is_empty() {
                spec.read_write_paths = rw_paths;
            }
            if let Some(t) = svc_type {
                spec.service_type = t;
            }
            if let Some(m) = memory_max_mib {
                spec.memory_max_mib = m;
            }
            if let Some(t) = tasks_max {
                spec.tasks_max = t;
            }
            if let Some(w) = watchdog_secs {
                spec.watchdog_secs = w;
            }

            let rendered = match render_systemd_unit(&spec) {
                Ok(u) => u,
                Err(e) => {
                    eprintln!("systemd render error: {e}");
                    return 1;
                }
            };
            let written_path = if let Some(p) = out_file {
                if let Err(e) = write_systemd_artifact_atomic(&p, rendered.as_bytes(), 0o644) {
                    eprintln!("systemd render write error: {e}");
                    return 3;
                }
                Some(p)
            } else if let Some(dir) = out_dir {
                let target = dir.join(&spec.unit_name);
                if let Err(e) = write_systemd_artifact_atomic(&target, rendered.as_bytes(), 0o644) {
                    eprintln!("systemd render write error: {e}");
                    return 3;
                }
                Some(target)
            } else {
                None
            };

            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "schema_version": SYSTEMD_UNIT_SCHEMA_V1,
                        "service": spec.service.as_str(),
                        "unit_name": spec.unit_name,
                        "dry_run_only": true,
                        "mutated_host_systemd": false,
                        "sha256": sha256_hex(rendered.as_bytes()),
                        "written_path": written_path.map(|p| p.display().to_string()),
                        "unit_text": rendered,
                    }))
                    .unwrap()
                );
            } else if let Some(p) = written_path {
                println!(
                    "SYSTEMD_RENDERED service={} unit={} out={}",
                    spec.service.as_str(),
                    spec.unit_name,
                    p.display()
                );
            } else {
                print!("{rendered}");
            }
            0
        }
        "validate" => {
            let mut service: Option<VeilLinuxService> = None;
            let mut unit_file: Option<PathBuf> = None;
            let mut run_analyze = false;
            let mut json_out = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    "--systemd-analyze" => {
                        run_analyze = true;
                        i += 1;
                    }
                    flag @ ("--service" | "--unit-file") => {
                        let Some(val) = args.get(i + 1) else {
                            eprintln!("missing value for {flag}");
                            return 2;
                        };
                        match flag {
                            "--service" => match VeilLinuxService::parse(val) {
                                Ok(s) => service = Some(s),
                                Err(e) => {
                                    eprintln!("{e}");
                                    return 2;
                                }
                            },
                            "--unit-file" => unit_file = Some(PathBuf::from(val)),
                            _ => unreachable!(),
                        }
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown systemd validate option: {other}");
                        return 2;
                    }
                }
            }
            let (Some(svc), Some(path)) = (service, unit_file) else {
                eprintln!("--service and --unit-file are required for `systemd validate`");
                return 2;
            };
            match validate_systemd_unit_file(&path, svc, run_analyze) {
                Ok(report) => {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report.to_json()).unwrap()
                        );
                    } else if report.passed {
                        println!(
                            "SYSTEMD_VALID service={} analyze={}",
                            report.service.as_str(),
                            report.systemd_analyze.status
                        );
                    } else {
                        eprintln!(
                            "SYSTEMD_INVALID service={} errors={}",
                            report.service.as_str(),
                            report.errors.join("; ")
                        );
                    }
                    if report.passed { 0 } else { 1 }
                }
                Err(e) => {
                    eprintln!("systemd validate IO error: {e}");
                    3
                }
            }
        }
        "pack" => {
            let mut out_dir: Option<PathBuf> = None;
            let mut services_csv: Option<String> = None;
            let mut bin_dir = "/usr/local/bin".to_owned();
            let mut svc_type = SystemdServiceType::Notify;
            let mut dynamic_user = false;
            let mut json_out = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    "--dynamic-user" => {
                        dynamic_user = true;
                        i += 1;
                    }
                    flag @ ("--out-dir" | "--services" | "--bin-dir" | "--type") => {
                        let Some(val) = args.get(i + 1) else {
                            eprintln!("missing value for {flag}");
                            return 2;
                        };
                        match flag {
                            "--out-dir" => out_dir = Some(PathBuf::from(val)),
                            "--services" => services_csv = Some(val.clone()),
                            "--bin-dir" => bin_dir = val.clone(),
                            "--type" => match SystemdServiceType::parse(val) {
                                Ok(t) => svc_type = t,
                                Err(e) => {
                                    eprintln!("{e}");
                                    return 2;
                                }
                            },
                            _ => unreachable!(),
                        }
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown systemd pack option: {other}");
                        return 2;
                    }
                }
            }
            let Some(dir) = out_dir else {
                eprintln!("--out-dir DIR is required for `systemd pack`");
                return 2;
            };
            let services: Vec<VeilLinuxService> = match services_csv {
                Some(csv) => {
                    let mut list = Vec::new();
                    for raw in csv.split(',').filter(|s| !s.trim().is_empty()) {
                        match VeilLinuxService::parse(raw) {
                            Ok(s) => list.push(s),
                            Err(e) => {
                                eprintln!("{e}");
                                return 2;
                            }
                        }
                    }
                    if list.is_empty() {
                        eprintln!("--services must list at least one service");
                        return 2;
                    }
                    list
                }
                None => VeilLinuxService::all().to_vec(),
            };
            let mut specs = Vec::with_capacity(services.len());
            for svc in services {
                let mut sp = SystemdUnitSpec::default_for_with_bin_dir(svc, &bin_dir);
                sp.service_type = svc_type;
                if dynamic_user {
                    sp.apply_dynamic_user_defaults();
                    sp.user = None;
                    sp.group = None;
                }
                specs.push(sp);
            }
            match pack_systemd_units(&dir, &specs) {
                Ok(manifest) => {
                    if json_out {
                        println!("{}", serde_json::to_string_pretty(&manifest).unwrap());
                    } else {
                        println!(
                            "SYSTEMD_PACKED units={} out_dir={} dry_run_only=true",
                            specs.len(),
                            dir.display()
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("systemd pack error: {e}");
                    3
                }
            }
        }
        "notify" => {
            let mut state: Option<String> = None;
            let mut socket_override: Option<String> = None;
            let mut json_out = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    "--ready" => {
                        state = Some(SD_NOTIFY_READY.to_owned());
                        i += 1;
                    }
                    "--watchdog" => {
                        state = Some(SD_NOTIFY_WATCHDOG.to_owned());
                        i += 1;
                    }
                    "--stopping" => {
                        state = Some(SD_NOTIFY_STOPPING.to_owned());
                        i += 1;
                    }
                    flag @ ("--state" | "--socket") => {
                        let Some(val) = args.get(i + 1) else {
                            eprintln!("missing value for {flag}");
                            return 2;
                        };
                        match flag {
                            "--state" => state = Some(val.clone()),
                            "--socket" => socket_override = Some(val.clone()),
                            _ => unreachable!(),
                        }
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown systemd notify option: {other}");
                        return 2;
                    }
                }
            }
            let Some(payload) = state else {
                eprintln!(
                    "systemd notify requires one of --state STATE, --ready, --watchdog, or --stopping"
                );
                return 2;
            };
            let res = match &socket_override {
                Some(spec) => sd_notify_with_socket(Some(spec.as_str()), &payload),
                None => sd_notify(&payload),
            };
            match res {
                Ok(delivered) => {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "delivered": delivered,
                                "payload_bytes": payload.len(),
                            }))
                            .unwrap()
                        );
                    } else {
                        println!("SD_NOTIFY delivered={delivered} bytes={}", payload.len());
                    }
                    0
                }
                Err(e) => {
                    eprintln!("sd_notify error: {e}");
                    1
                }
            }
        }
        other => {
            eprintln!("unknown systemd subcommand: {other}");
            2
        }
    }
}

fn load_secret_key_0600_safe(path: &Path) -> Result<ed25519_dalek::SigningKey, String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing symlink or non-regular secret key file {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!("refusing non-regular file {}", path.display()));
    }
    if (fmeta.permissions().mode() & 0o777) != 0o600 {
        return Err(format!(
            "secret key file {} must have 0600 permissions (got {:04o})",
            path.display(),
            fmeta.permissions().mode() & 0o777
        ));
    }
    if fmeta.len() > 1024 {
        return Err(format!(
            "secret key file {} exceeds 1024 B limit",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    file.take(1025)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() > 1024 {
        buf.fill(0);
        std::hint::black_box(&mut buf);
        return Err(format!(
            "secret key file {} exceeds 1024 B limit",
            path.display()
        ));
    }
    let decoded = std::str::from_utf8(&buf)
        .map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
        .and_then(|s| hex_decode(s.trim()));
    buf.fill(0);
    std::hint::black_box(&mut buf);
    let mut raw = decoded?;
    if raw.len() != 32 {
        raw.fill(0);
        std::hint::black_box(&mut raw);
        return Err("expected 32-byte (64-hex) Ed25519 secret seed".to_owned());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    raw.fill(0);
    std::hint::black_box(&mut raw);
    let sk = ed25519_dalek::SigningKey::from_bytes(&arr);
    arr.fill(0);
    std::hint::black_box(&mut arr);
    Ok(sk)
}

fn load_public_key_regular(path: &Path) -> Result<ed25519_dalek::VerifyingKey, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing symlink or non-regular public key file {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !fmeta.is_file() || fmeta.len() > 1024 {
        return Err(format!("invalid public key file {}", path.display()));
    }
    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    file.take(1025)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() > 1024 {
        return Err(format!("public key file {} exceeds 1024 B", path.display()));
    }
    let text = String::from_utf8(buf).map_err(|e| format!("UTF-8 {}: {e}", path.display()))?;
    let raw = hex_decode(text.trim())?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| "expected 32-byte (64-hex) Ed25519 public key".to_owned())?;
    ed25519_dalek::VerifyingKey::from_bytes(&arr)
        .map_err(|_| "invalid Ed25519 public key".to_owned())
}

fn cmd_ab_deploy(args: &[String]) -> i32 {
    use resilience::ab_deploy_ops::{
        DEFAULT_HEALTH_TIMEOUT_MS, deploy_candidate_with_options, init_ab_root,
        load_ab_deploy_state,
    };

    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("ab-deploy subcommand required: init | apply | status");
        return 2;
    };

    match sub {
        "init" => {
            let mut root: Option<PathBuf> = None;
            let mut bin_name: Option<String> = None;
            let mut binary: Option<PathBuf> = None;
            let mut version: Option<String> = None;
            let mut expected_sha256: Option<String> = None;
            let mut json_out = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    flag @ ("--root" | "--name" | "--binary" | "--version"
                    | "--expected-sha256") => {
                        let Some(val) = args.get(i + 1) else {
                            eprintln!("missing value for {flag}");
                            return 2;
                        };
                        match flag {
                            "--root" => root = Some(PathBuf::from(val)),
                            "--name" => bin_name = Some(val.clone()),
                            "--binary" => binary = Some(PathBuf::from(val)),
                            "--version" => version = Some(val.clone()),
                            "--expected-sha256" => expected_sha256 = Some(val.clone()),
                            _ => unreachable!(),
                        }
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown ab-deploy init option: {other}");
                        return 2;
                    }
                }
            }
            let (Some(root), Some(name), Some(bin), Some(ver), Some(sha)) =
                (root, bin_name, binary, version, expected_sha256)
            else {
                eprintln!(
                    "ab-deploy init requires --root, --name, --binary, --version, and --expected-sha256"
                );
                return 2;
            };
            match init_ab_root(&root, &name, &bin, &ver, &sha) {
                Ok(state) => {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&state.to_json_value()).unwrap()
                        );
                    } else {
                        println!(
                            "AB_DEPLOY_INIT slot={} version={} sha256={}",
                            state.active_slot.as_str(),
                            state.active_version,
                            state.active_sha256
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("ab-deploy init error: {e}");
                    3
                }
            }
        }
        "apply" => {
            let mut root: Option<PathBuf> = None;
            let mut bin_name: Option<String> = None;
            let mut binary: Option<PathBuf> = None;
            let mut version: Option<String> = None;
            let mut expected_sha256: Option<String> = None;
            let mut health_args: Vec<String> = Vec::new();
            let mut timeout_ms: u64 = DEFAULT_HEALTH_TIMEOUT_MS;
            let mut clear_boot_loop = false;
            let mut json_out = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    "--clear-boot-loop" => {
                        clear_boot_loop = true;
                        i += 1;
                    }
                    flag @ ("--root" | "--name" | "--binary" | "--version"
                    | "--expected-sha256" | "--health-arg" | "--timeout-ms") => {
                        let Some(val) = args.get(i + 1) else {
                            eprintln!("missing value for {flag}");
                            return 2;
                        };
                        match flag {
                            "--root" => root = Some(PathBuf::from(val)),
                            "--name" => bin_name = Some(val.clone()),
                            "--binary" => binary = Some(PathBuf::from(val)),
                            "--version" => version = Some(val.clone()),
                            "--expected-sha256" => expected_sha256 = Some(val.clone()),
                            "--health-arg" => health_args.push(val.clone()),
                            "--timeout-ms" => match val.parse::<u64>() {
                                Ok(ms) => timeout_ms = ms,
                                Err(_) => {
                                    eprintln!("invalid --timeout-ms: {val}");
                                    return 2;
                                }
                            },
                            _ => unreachable!(),
                        }
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown ab-deploy apply option: {other}");
                        return 2;
                    }
                }
            }
            let (Some(root), Some(name), Some(bin), Some(ver), Some(sha)) =
                (root, bin_name, binary, version, expected_sha256)
            else {
                eprintln!(
                    "ab-deploy apply requires --root, --name, --binary, --version, and --expected-sha256"
                );
                return 2;
            };
            if health_args.is_empty() {
                health_args.push("--version".to_owned());
            }
            match deploy_candidate_with_options(
                &root,
                &name,
                &bin,
                &ver,
                &sha,
                &health_args,
                timeout_ms,
                clear_boot_loop,
            ) {
                Ok(report) => {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report.to_json_value()).unwrap()
                        );
                    } else if report.deployed {
                        println!(
                            "AB_DEPLOY_APPLIED slot={} version={} duration_ms={}",
                            report.active_slot.as_str(),
                            report.active_version,
                            report.total_duration_ms
                        );
                    } else {
                        eprintln!(
                            "AB_DEPLOY_ROLLED_BACK active_slot={} active_version={} rollback_ms={} reason={}",
                            report.active_slot.as_str(),
                            report.active_version,
                            report.rollback_duration_ms.unwrap_or(0),
                            report.failure_reason.as_deref().unwrap_or("unknown")
                        );
                    }
                    if report.deployed && !report.rolled_back {
                        0
                    } else {
                        1
                    }
                }
                Err(e) => {
                    eprintln!("ab-deploy apply error: {e}");
                    if e.contains("boot_loop_circuit_breaker_tripped") {
                        1
                    } else {
                        3
                    }
                }
            }
        }
        "status" => {
            let mut root: Option<PathBuf> = None;
            let mut json_out = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    "--root" => {
                        let Some(val) = args.get(i + 1) else {
                            eprintln!("missing value for --root");
                            return 2;
                        };
                        root = Some(PathBuf::from(val));
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown ab-deploy status option: {other}");
                        return 2;
                    }
                }
            }
            let Some(root) = root else {
                eprintln!("ab-deploy status requires --root DIR");
                return 2;
            };
            match load_ab_deploy_state(&root) {
                Ok(state) => {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&state.to_json_value()).unwrap()
                        );
                    } else {
                        println!(
                            "AB_DEPLOY_STATUS slot={} version={} rollbacks={} consecutive={} boot_loop_tripped={}",
                            state.active_slot.as_str(),
                            state.active_version,
                            state.rollback_count,
                            state.consecutive_rollbacks,
                            state.boot_loop_tripped
                        );
                    }
                    if state.boot_loop_tripped { 1 } else { 0 }
                }
                Err(e) => {
                    eprintln!("ab-deploy status error: {e}");
                    3
                }
            }
        }
        other => {
            eprintln!("unknown ab-deploy subcommand: {other}");
            2
        }
    }
}

fn read_passphrase_from_env(env_name: &str) -> Result<String, String> {
    if env_name.is_empty()
        || env_name.len() > 64
        || !env_name.bytes().enumerate().all(|(idx, b)| {
            if idx == 0 {
                b.is_ascii_alphabetic() || b == b'_'
            } else {
                b.is_ascii_alphanumeric() || b == b'_'
            }
        })
    {
        return Err(format!(
            "invalid --passphrase-env variable name `{env_name}`"
        ));
    }
    let val = std::env::var(env_name)
        .map_err(|_| format!("environment variable `{env_name}` is not set"))?;
    if val.is_empty() {
        return Err(format!(
            "environment variable `{env_name}` must not be empty"
        ));
    }
    Ok(val)
}

fn cmd_dr(args: &[String]) -> i32 {
    use resilience::dr_ops::{
        DrBundleCreateRequest, create_dr_bundle, create_offline_recovery_kit, execute_dr_drill,
        verify_offline_recovery_kit, write_dr_atomic_0600,
    };

    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!(
            "dr subcommand required: create-bundle | execute-drill | create-recovery-kit | verify-recovery-kit"
        );
        return 2;
    };

    let default_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    };

    match sub {
        "create-bundle" => {
            let mut bundle_id: Option<String> = None;
            let mut source_host_id: Option<String> = None;
            let mut policy_sha256: Option<String> = None;
            let mut audit_tip_sha256: Option<String> = None;
            let mut audit_seq: Option<u64> = None;
            let mut trust_epoch: Option<u64> = None;
            let mut lost_device_id: Option<String> = None;
            let mut lost_key_id: Option<String> = None;
            let mut lost_public_hex_file: Option<PathBuf> = None;
            let mut lost_public_hex: Option<String> = None;
            let mut authority_key_id: Option<String> = None;
            let mut authority_secret_file: Option<PathBuf> = None;
            let mut out: Option<PathBuf> = None;
            let mut now_unix: Option<u64> = None;
            let mut json_out = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    flag @ ("--bundle-id"
                    | "--source-host-id"
                    | "--policy-sha256"
                    | "--audit-tip-sha256"
                    | "--audit-seq"
                    | "--trust-epoch"
                    | "--lost-device-id"
                    | "--lost-key-id"
                    | "--lost-public-hex-file"
                    | "--lost-public-hex"
                    | "--authority-key-id"
                    | "--authority-secret-hex-file"
                    | "--out"
                    | "--now-unix") => {
                        let Some(val) = args.get(i + 1) else {
                            eprintln!("missing value for {flag}");
                            return 2;
                        };
                        match flag {
                            "--bundle-id" => bundle_id = Some(val.clone()),
                            "--source-host-id" => source_host_id = Some(val.clone()),
                            "--policy-sha256" => policy_sha256 = Some(val.clone()),
                            "--audit-tip-sha256" => audit_tip_sha256 = Some(val.clone()),
                            "--audit-seq" => match val.parse::<u64>() {
                                Ok(n) => audit_seq = Some(n),
                                Err(_) => {
                                    eprintln!("invalid --audit-seq: {val}");
                                    return 2;
                                }
                            },
                            "--trust-epoch" => match val.parse::<u64>() {
                                Ok(n) => trust_epoch = Some(n),
                                Err(_) => {
                                    eprintln!("invalid --trust-epoch: {val}");
                                    return 2;
                                }
                            },
                            "--lost-device-id" => lost_device_id = Some(val.clone()),
                            "--lost-key-id" => lost_key_id = Some(val.clone()),
                            "--lost-public-hex-file" => {
                                lost_public_hex_file = Some(PathBuf::from(val));
                            }
                            "--lost-public-hex" => lost_public_hex = Some(val.clone()),
                            "--authority-key-id" => authority_key_id = Some(val.clone()),
                            "--authority-secret-hex-file" => {
                                authority_secret_file = Some(PathBuf::from(val));
                            }
                            "--out" => out = Some(PathBuf::from(val)),
                            "--now-unix" => match val.parse::<u64>() {
                                Ok(n) => now_unix = Some(n),
                                Err(_) => {
                                    eprintln!("invalid --now-unix: {val}");
                                    return 2;
                                }
                            },
                            _ => unreachable!(),
                        }
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown dr create-bundle option: {other}");
                        return 2;
                    }
                }
            }

            let lost_pk = match (lost_public_hex, lost_public_hex_file) {
                (Some(h), None) => h.trim().to_owned(),
                (None, Some(p)) => match load_public_key_regular(&p) {
                    Ok(vk) => hex_encode(vk.as_bytes()),
                    Err(e) => {
                        eprintln!("dr create-bundle error: {e}");
                        return 3;
                    }
                },
                _ => {
                    eprintln!(
                        "dr create-bundle requires exactly one of --lost-public-hex-file or --lost-public-hex"
                    );
                    return 2;
                }
            };
            let (
                Some(bundle_id),
                Some(source_host_id),
                Some(policy_sha256),
                Some(audit_tip_sha256),
                Some(audit_seq),
                Some(trust_epoch),
                Some(lost_device_id),
                Some(lost_key_id),
                Some(authority_key_id),
                Some(auth_sk_path),
                Some(out_path),
            ) = (
                bundle_id,
                source_host_id,
                policy_sha256,
                audit_tip_sha256,
                audit_seq,
                trust_epoch,
                lost_device_id,
                lost_key_id,
                authority_key_id,
                authority_secret_file,
                out,
            )
            else {
                eprintln!("missing required arguments for `dr create-bundle`");
                return 2;
            };

            let auth_sk = match load_secret_key_0600_safe(&auth_sk_path) {
                Ok(sk) => sk,
                Err(e) => {
                    eprintln!("dr create-bundle key error: {e}");
                    return 3;
                }
            };
            let req = DrBundleCreateRequest {
                bundle_id,
                created_at_unix: now_unix.unwrap_or_else(default_now),
                source_host_id,
                policy_sha256,
                audit_chain_tip_sha256: audit_tip_sha256,
                audit_chain_seq: audit_seq,
                trust_bundle_epoch: trust_epoch,
                lost_device_id,
                lost_key_id,
                lost_public_key_hex: lost_pk,
                authority_key_id,
            };
            match create_dr_bundle(req, &auth_sk, &out_path) {
                Ok(bundle) => {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&bundle.to_json_value()).unwrap()
                        );
                    } else {
                        println!(
                            "DR_BUNDLE_CREATED id={} source_host={} epoch={} lost_key={}",
                            bundle.bundle_id,
                            bundle.source_host_id,
                            bundle.trust_bundle_epoch,
                            bundle.lost_key_id
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("dr create-bundle error: {e}");
                    3
                }
            }
        }
        "execute-drill" => {
            let mut bundle_path: Option<PathBuf> = None;
            let mut auth_pub_file: Option<PathBuf> = None;
            let mut target_host_id: Option<String> = None;
            let mut target_state_dir: Option<PathBuf> = None;
            let mut new_key_id: Option<String> = None;
            let mut new_secret_file: Option<PathBuf> = None;
            let mut lost_secret_file: Option<PathBuf> = None;
            let mut audit_ledger_file: Option<PathBuf> = None;
            let mut out: Option<PathBuf> = None;
            let mut now_unix: Option<u64> = None;
            let mut json_out = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    flag @ ("--bundle"
                    | "--authority-public-hex-file"
                    | "--target-host-id"
                    | "--target-state-dir"
                    | "--new-key-id"
                    | "--new-secret-hex-file"
                    | "--lost-secret-hex-file"
                    | "--audit-ledger"
                    | "--out"
                    | "--now-unix") => {
                        let Some(val) = args.get(i + 1) else {
                            eprintln!("missing value for {flag}");
                            return 2;
                        };
                        match flag {
                            "--bundle" => bundle_path = Some(PathBuf::from(val)),
                            "--authority-public-hex-file" => {
                                auth_pub_file = Some(PathBuf::from(val));
                            }
                            "--target-host-id" => target_host_id = Some(val.clone()),
                            "--target-state-dir" => target_state_dir = Some(PathBuf::from(val)),
                            "--new-key-id" => new_key_id = Some(val.clone()),
                            "--new-secret-hex-file" => new_secret_file = Some(PathBuf::from(val)),
                            "--lost-secret-hex-file" => lost_secret_file = Some(PathBuf::from(val)),
                            "--audit-ledger" => audit_ledger_file = Some(PathBuf::from(val)),
                            "--out" => out = Some(PathBuf::from(val)),
                            "--now-unix" => match val.parse::<u64>() {
                                Ok(n) => now_unix = Some(n),
                                Err(_) => {
                                    eprintln!("invalid --now-unix: {val}");
                                    return 2;
                                }
                            },
                            _ => unreachable!(),
                        }
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown dr execute-drill option: {other}");
                        return 2;
                    }
                }
            }

            let (
                Some(bundle_path),
                Some(auth_pub_file),
                Some(target_host_id),
                Some(target_state_dir),
                Some(new_key_id),
                Some(new_secret_file),
                Some(lost_secret_file),
            ) = (
                bundle_path,
                auth_pub_file,
                target_host_id,
                target_state_dir,
                new_key_id,
                new_secret_file,
                lost_secret_file,
            )
            else {
                eprintln!("missing required arguments for `dr execute-drill`");
                return 2;
            };

            let auth_vk = match load_public_key_regular(&auth_pub_file) {
                Ok(vk) => vk,
                Err(e) => {
                    eprintln!("dr execute-drill authority key error: {e}");
                    return 3;
                }
            };
            let new_sk = match load_secret_key_0600_safe(&new_secret_file) {
                Ok(sk) => sk,
                Err(e) => {
                    eprintln!("dr execute-drill replacement key error: {e}");
                    return 3;
                }
            };
            let lost_sk = match load_secret_key_0600_safe(&lost_secret_file) {
                Ok(sk) => sk,
                Err(e) => {
                    eprintln!("dr execute-drill lost key probe error: {e}");
                    return 3;
                }
            };

            match execute_dr_drill(
                &bundle_path,
                &auth_vk,
                &target_host_id,
                &target_state_dir,
                &new_key_id,
                &new_sk,
                &lost_sk,
                now_unix.unwrap_or_else(default_now),
                audit_ledger_file.as_deref(),
            ) {
                Ok(report) => {
                    let serialized = serde_json::to_string_pretty(&report.to_json_value()).unwrap();
                    if let Some(out_path) = out
                        && let Err(e) =
                            write_dr_atomic_0600(&out_path, format!("{serialized}\n").as_bytes())
                    {
                        eprintln!("dr execute-drill write --out error: {e}");
                        return 3;
                    }
                    if json_out {
                        println!("{serialized}");
                    } else {
                        println!(
                            "DR_DRILL_PASS target={} epoch={} mode={} lost_rejected={} new_accepted={} rpo_secs={} rto_ms={}",
                            report.target_host_id,
                            report.restored_trust_epoch,
                            report.audit_verification_mode,
                            report.lost_key_rejected,
                            report.new_key_accepted,
                            report.rpo_secs,
                            report.rto_ms
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("dr execute-drill failed: {e}");
                    1
                }
            }
        }
        "create-recovery-kit" => {
            let mut kit_id: Option<String> = None;
            let mut authority_key_id: Option<String> = None;
            let mut authority_secret_file: Option<PathBuf> = None;
            let mut share_a_out: Option<PathBuf> = None;
            let mut share_b_out: Option<PathBuf> = None;
            let mut manifest_out: Option<PathBuf> = None;
            let mut passphrase_env: Option<String> = None;
            let mut now_unix: Option<u64> = None;
            let mut json_out = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    flag @ ("--kit-id"
                    | "--authority-key-id"
                    | "--authority-secret-hex-file"
                    | "--share-a-out"
                    | "--share-b-out"
                    | "--manifest-out"
                    | "--passphrase-env"
                    | "--now-unix") => {
                        let Some(val) = args.get(i + 1) else {
                            eprintln!("missing value for {flag}");
                            return 2;
                        };
                        match flag {
                            "--kit-id" => kit_id = Some(val.clone()),
                            "--authority-key-id" => authority_key_id = Some(val.clone()),
                            "--authority-secret-hex-file" => {
                                authority_secret_file = Some(PathBuf::from(val));
                            }
                            "--share-a-out" => share_a_out = Some(PathBuf::from(val)),
                            "--share-b-out" => share_b_out = Some(PathBuf::from(val)),
                            "--manifest-out" => manifest_out = Some(PathBuf::from(val)),
                            "--passphrase-env" => passphrase_env = Some(val.clone()),
                            "--now-unix" => match val.parse::<u64>() {
                                Ok(n) => now_unix = Some(n),
                                Err(_) => {
                                    eprintln!("invalid --now-unix: {val}");
                                    return 2;
                                }
                            },
                            _ => unreachable!(),
                        }
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown dr create-recovery-kit option: {other}");
                        return 2;
                    }
                }
            }

            let (
                Some(kit_id),
                Some(authority_key_id),
                Some(auth_sk_path),
                Some(share_a_out),
                Some(share_b_out),
                Some(manifest_out),
            ) = (
                kit_id,
                authority_key_id,
                authority_secret_file,
                share_a_out,
                share_b_out,
                manifest_out,
            )
            else {
                eprintln!("missing required arguments for `dr create-recovery-kit`");
                return 2;
            };

            let auth_sk = match load_secret_key_0600_safe(&auth_sk_path) {
                Ok(sk) => sk,
                Err(e) => {
                    eprintln!("dr create-recovery-kit key error: {e}");
                    return 3;
                }
            };
            let mut passphrase_opt = match passphrase_env {
                Some(env_name) => match read_passphrase_from_env(&env_name) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        eprintln!("dr create-recovery-kit passphrase error: {e}");
                        return 2;
                    }
                },
                None => None,
            };

            let res = create_offline_recovery_kit(
                &kit_id,
                &authority_key_id,
                &auth_sk,
                &share_a_out,
                &share_b_out,
                &manifest_out,
                passphrase_opt.as_deref(),
                now_unix.unwrap_or_else(default_now),
            );
            if let Some(p) = passphrase_opt.take() {
                let mut bytes = p.into_bytes();
                bytes.fill(0);
                std::hint::black_box(&mut bytes);
            }

            match res {
                Ok(manifest) => {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&manifest.to_json_value()).unwrap()
                        );
                    } else {
                        println!(
                            "DR_RECOVERY_KIT_CREATED kit_id={} recovery_pk={} passphrase_required={} kdf_iterations={}",
                            manifest.kit_id,
                            manifest.recovery_public_key_hex,
                            manifest.passphrase_required,
                            manifest.kdf_iterations
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("dr create-recovery-kit error: {e}");
                    3
                }
            }
        }
        "verify-recovery-kit" => {
            let mut manifest_path: Option<PathBuf> = None;
            let mut auth_pub_file: Option<PathBuf> = None;
            let mut share_a: Option<PathBuf> = None;
            let mut share_b: Option<PathBuf> = None;
            let mut passphrase_env: Option<String> = None;
            let mut target_state_dir: Option<PathBuf> = None;
            let mut now_unix: Option<u64> = None;
            let mut json_out = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    flag @ ("--manifest"
                    | "--authority-public-hex-file"
                    | "--share-a"
                    | "--share-b"
                    | "--passphrase-env"
                    | "--target-state-dir"
                    | "--now-unix") => {
                        let Some(val) = args.get(i + 1) else {
                            eprintln!("missing value for {flag}");
                            return 2;
                        };
                        match flag {
                            "--manifest" => manifest_path = Some(PathBuf::from(val)),
                            "--authority-public-hex-file" => {
                                auth_pub_file = Some(PathBuf::from(val));
                            }
                            "--share-a" => share_a = Some(PathBuf::from(val)),
                            "--share-b" => share_b = Some(PathBuf::from(val)),
                            "--passphrase-env" => passphrase_env = Some(val.clone()),
                            "--target-state-dir" => target_state_dir = Some(PathBuf::from(val)),
                            "--now-unix" => match val.parse::<u64>() {
                                Ok(n) => now_unix = Some(n),
                                Err(_) => {
                                    eprintln!("invalid --now-unix: {val}");
                                    return 2;
                                }
                            },
                            _ => unreachable!(),
                        }
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown dr verify-recovery-kit option: {other}");
                        return 2;
                    }
                }
            }

            let (Some(manifest_path), Some(auth_pub_file), Some(share_a), Some(share_b)) =
                (manifest_path, auth_pub_file, share_a, share_b)
            else {
                eprintln!("missing required arguments for `dr verify-recovery-kit`");
                return 2;
            };

            let auth_vk = match load_public_key_regular(&auth_pub_file) {
                Ok(vk) => vk,
                Err(e) => {
                    eprintln!("dr verify-recovery-kit authority key error: {e}");
                    return 3;
                }
            };
            let mut passphrase_opt = match passphrase_env {
                Some(env_name) => match read_passphrase_from_env(&env_name) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        eprintln!("dr verify-recovery-kit passphrase error: {e}");
                        return 1;
                    }
                },
                None => None,
            };

            let res = verify_offline_recovery_kit(
                &manifest_path,
                &auth_vk,
                &share_a,
                &share_b,
                passphrase_opt.as_deref(),
                target_state_dir.as_deref(),
                now_unix.unwrap_or_else(default_now),
            );
            if let Some(p) = passphrase_opt.take() {
                let mut bytes = p.into_bytes();
                bytes.fill(0);
                std::hint::black_box(&mut bytes);
            }

            match res {
                Ok(report) => {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report.to_json_value()).unwrap()
                        );
                    } else {
                        println!(
                            "DR_RECOVERY_KIT_VERIFIED kit_id={} ok={} challenge={} marker={} leaked_bytes={}",
                            report.kit_id,
                            report.verified_ok,
                            report.live_challenge_verified,
                            report.trust_marker_written,
                            report.secret_leaked_bytes
                        );
                    }
                    if report.verified_ok { 0 } else { 1 }
                }
                Err(e) => {
                    eprintln!("dr verify-recovery-kit failed: {e}");
                    1
                }
            }
        }
        other => {
            eprintln!("unknown dr subcommand: {other}");
            2
        }
    }
}

fn cmd_defense_scorecard(args: &[String]) -> i32 {
    use resilience::defense_scorecard::{
        HomeDefenseScorecardV1, build_defense_scorecard, build_defense_scorecard_v2,
        verify_defense_scorecard, write_defense_scorecard_files,
    };

    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("defense-scorecard subcommand required: build | verify");
        return 2;
    };

    let default_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    };

    match sub {
        "build" => {
            let mut evidence_dir: Option<PathBuf> = None;
            let mut out: Option<PathBuf> = None;
            let mut markdown_out: Option<PathBuf> = None;
            let mut secret_hex_file: Option<PathBuf> = None;
            let mut min_coverage_pct: f64 = 98.0;
            let mut now_unix: Option<u64> = None;
            let mut schema_v2 = false;
            let mut json_out = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    "--schema-v2" => {
                        schema_v2 = true;
                        i += 1;
                    }
                    flag @ ("--evidence-dir" | "--out" | "--markdown-out" | "--secret-hex-file"
                    | "--min-coverage-pct" | "--now-unix") => {
                        let Some(val) = args.get(i + 1) else {
                            eprintln!("missing value for {flag}");
                            return 2;
                        };
                        match flag {
                            "--evidence-dir" => evidence_dir = Some(PathBuf::from(val)),
                            "--out" => out = Some(PathBuf::from(val)),
                            "--markdown-out" => markdown_out = Some(PathBuf::from(val)),
                            "--secret-hex-file" => secret_hex_file = Some(PathBuf::from(val)),
                            "--min-coverage-pct" => match val.parse::<f64>() {
                                Ok(v) if v.is_finite() && (0.0..=100.0).contains(&v) => {
                                    min_coverage_pct = v;
                                }
                                _ => {
                                    eprintln!("invalid --min-coverage-pct: {val}");
                                    return 2;
                                }
                            },
                            "--now-unix" => match val.parse::<u64>() {
                                Ok(n) => now_unix = Some(n),
                                Err(_) => {
                                    eprintln!("invalid --now-unix: {val}");
                                    return 2;
                                }
                            },
                            _ => unreachable!(),
                        }
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown defense-scorecard build option: {other}");
                        return 2;
                    }
                }
            }

            let (Some(evidence_dir), Some(out_path)) = (evidence_dir, out) else {
                eprintln!("defense-scorecard build requires --evidence-dir DIR and --out PATH");
                return 2;
            };
            let sk = match secret_hex_file {
                Some(p) => match load_secret_key_0600_safe(&p) {
                    Ok(k) => Some(k),
                    Err(e) => {
                        eprintln!("defense-scorecard build key error: {e}");
                        return 3;
                    }
                },
                None => None,
            };

            let build_res = if schema_v2 {
                build_defense_scorecard_v2(
                    &evidence_dir,
                    sk.as_ref(),
                    now_unix.unwrap_or_else(default_now),
                )
            } else {
                build_defense_scorecard(
                    &evidence_dir,
                    sk.as_ref(),
                    now_unix.unwrap_or_else(default_now),
                )
            };
            match build_res {
                Ok(sc) => {
                    if let Err(e) =
                        write_defense_scorecard_files(&sc, &out_path, markdown_out.as_deref())
                    {
                        eprintln!("defense-scorecard build write error: {e}");
                        return 3;
                    }
                    let meets_threshold = sc.coverage_pct + 1e-9 >= min_coverage_pct;
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&sc.to_json_value()).unwrap()
                        );
                    } else {
                        println!(
                            "DEFENSE_SCORECARD covered={}/{} ({:.2}%) min={:.2}% tier1={} tier2={} tier3={} oos={} meets_threshold={}",
                            sc.covered_threats,
                            sc.total_threats,
                            sc.coverage_pct,
                            min_coverage_pct,
                            sc.tier1_count,
                            sc.tier2_count,
                            sc.tier3_count,
                            sc.out_of_scope_count,
                            meets_threshold
                        );
                    }
                    if meets_threshold { 0 } else { 1 }
                }
                Err(e) => {
                    eprintln!("defense-scorecard build error: {e}");
                    3
                }
            }
        }
        "verify" => {
            let mut input: Option<PathBuf> = None;
            let mut pub_hex_file: Option<PathBuf> = None;
            let mut allow_unsigned = false;
            let mut min_coverage_pct: f64 = 98.0;
            let mut json_out = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    "--allow-unsigned" => {
                        allow_unsigned = true;
                        i += 1;
                    }
                    flag @ ("--input" | "--public-hex-file" | "--min-coverage-pct") => {
                        let Some(val) = args.get(i + 1) else {
                            eprintln!("missing value for {flag}");
                            return 2;
                        };
                        match flag {
                            "--input" => input = Some(PathBuf::from(val)),
                            "--public-hex-file" => pub_hex_file = Some(PathBuf::from(val)),
                            "--min-coverage-pct" => match val.parse::<f64>() {
                                Ok(v) if v.is_finite() && (0.0..=100.0).contains(&v) => {
                                    min_coverage_pct = v;
                                }
                                _ => {
                                    eprintln!("invalid --min-coverage-pct: {val}");
                                    return 2;
                                }
                            },
                            _ => unreachable!(),
                        }
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown defense-scorecard verify option: {other}");
                        return 2;
                    }
                }
            }

            let Some(in_path) = input else {
                eprintln!("defense-scorecard verify requires --input PATH");
                return 2;
            };
            if pub_hex_file.is_none() && !allow_unsigned {
                eprintln!(
                    "defense-scorecard verify requires --public-hex-file PATH (or explicit --allow-unsigned)"
                );
                return 2;
            }
            let vk = match pub_hex_file {
                Some(p) => match load_public_key_regular(&p) {
                    Ok(k) => Some(k),
                    Err(e) => {
                        eprintln!("defense-scorecard verify public key error: {e}");
                        return 3;
                    }
                },
                None => None,
            };
            let val = match read_json_bounded(&in_path, 2 * 1024 * 1024) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("defense-scorecard verify JSON error: {e}");
                    return 3;
                }
            };
            let parsed = HomeDefenseScorecardV1::from_json_value(&val)
                .and_then(|sc| verify_defense_scorecard(&sc, vk.as_ref()).map(|()| sc));
            match parsed {
                Ok(sc) => {
                    let meets_threshold = sc.coverage_pct + 1e-9 >= min_coverage_pct;
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "valid": meets_threshold,
                                "schema_version": sc.schema_version,
                                "covered_threats": sc.covered_threats,
                                "total_threats": sc.total_threats,
                                "coverage_pct": sc.coverage_pct,
                                "min_coverage_pct": min_coverage_pct,
                                "meets_threshold": meets_threshold,
                                "content_sha256": sc.content_sha256,
                            }))
                            .unwrap()
                        );
                    } else {
                        println!(
                            "DEFENSE_SCORECARD_VERIFY valid={} covered={}/{} ({:.2}%) min={:.2}%",
                            meets_threshold,
                            sc.covered_threats,
                            sc.total_threats,
                            sc.coverage_pct,
                            min_coverage_pct
                        );
                    }
                    if meets_threshold { 0 } else { 1 }
                }
                Err(e) => {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "valid": false,
                                "error": e,
                            }))
                            .unwrap()
                        );
                    } else {
                        eprintln!("DEFENSE_SCORECARD_INVALID: {e}");
                    }
                    1
                }
            }
        }
        other => {
            eprintln!("unknown defense-scorecard subcommand: {other}");
            2
        }
    }
}

fn cmd_binary_drift(args: &[String]) -> i32 {
    use resilience::binary_drift::{
        BinaryDriftCheckRequest, check_binary_drift, sign_sums_manifest_file,
        write_binary_drift_report_file,
    };

    if args.first().map(String::as_str) == Some("sign-sums") {
        let rest = &args[1..];
        let mut sums_file: Option<PathBuf> = None;
        let mut secret_hex_file: Option<PathBuf> = None;
        let mut out_path: Option<PathBuf> = None;
        let mut json_out = false;
        let mut i = 0;
        while i < rest.len() {
            match rest[i].as_str() {
                "--json" => {
                    json_out = true;
                    i += 1;
                }
                flag @ ("--sums-file" | "--secret-hex-file" | "--out") => {
                    let Some(val) = rest.get(i + 1) else {
                        eprintln!("missing value for {flag}");
                        return 2;
                    };
                    match flag {
                        "--sums-file" => sums_file = Some(PathBuf::from(val)),
                        "--secret-hex-file" => secret_hex_file = Some(PathBuf::from(val)),
                        "--out" => out_path = Some(PathBuf::from(val)),
                        _ => unreachable!(),
                    }
                    i += 2;
                }
                other => {
                    eprintln!("unknown binary-drift sign-sums option: {other}");
                    return 2;
                }
            }
        }
        let (Some(sums), Some(sk_path), Some(out)) = (sums_file, secret_hex_file, out_path) else {
            eprintln!(
                "binary-drift sign-sums requires --sums-file PATH --secret-hex-file PATH --out PATH"
            );
            return 2;
        };
        let sk = match load_secret_key_0600_safe(&sk_path) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("binary-drift sign-sums key error: {e}");
                return 3;
            }
        };
        match sign_sums_manifest_file(&sums, &sk, &out) {
            Ok(sig_hex) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "signed": true,
                            "domain": "VEIL_BINARY_SUMS_V1",
                            "signature_hex": sig_hex,
                        }))
                        .unwrap()
                    );
                } else {
                    println!("BINARY_SUMS_SIGNED signature_hex={sig_hex}");
                }
                return 0;
            }
            Err(e) => {
                eprintln!("binary-drift sign-sums error: {e}");
                return 3;
            }
        }
    }

    let rest = match args.first().map(String::as_str) {
        Some("check") => &args[1..],
        Some(other) => {
            eprintln!("unknown binary-drift subcommand `{other}` (expected: check|sign-sums)");
            return 2;
        }
        None => {
            eprintln!("binary-drift subcommand required: check|sign-sums");
            return 2;
        }
    };

    let mut bin_dir: Option<PathBuf> = None;
    let mut sums_files: Vec<PathBuf> = Vec::new();
    let mut sums_sig_file: Option<PathBuf> = None;
    let mut sums_public_hex_file: Option<PathBuf> = None;
    let mut slsa_bundles: Vec<PathBuf> = Vec::new();
    let mut binaries: Vec<String> = Vec::new();
    let mut out_path: Option<PathBuf> = None;
    let mut now_unix: Option<u64> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => {
                json_out = true;
                i += 1;
            }
            flag @ ("--bin-dir"
            | "--sums-file"
            | "--sums-sig-file"
            | "--sums-public-hex-file"
            | "--slsa-bundle"
            | "--binary"
            | "--out"
            | "--now-unix") => {
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("missing value for {flag}");
                    return 2;
                };
                match flag {
                    "--bin-dir" => bin_dir = Some(PathBuf::from(val)),
                    "--sums-file" => sums_files.push(PathBuf::from(val)),
                    "--sums-sig-file" => sums_sig_file = Some(PathBuf::from(val)),
                    "--sums-public-hex-file" => sums_public_hex_file = Some(PathBuf::from(val)),
                    "--slsa-bundle" => slsa_bundles.push(PathBuf::from(val)),
                    "--binary" => binaries.push(val.clone()),
                    "--out" => out_path = Some(PathBuf::from(val)),
                    "--now-unix" => match val.parse::<u64>() {
                        Ok(n) => now_unix = Some(n),
                        Err(_) => {
                            eprintln!("invalid --now-unix: {val}");
                            return 2;
                        }
                    },
                    _ => unreachable!(),
                }
                i += 2;
            }
            other => {
                eprintln!("unknown binary-drift check option: {other}");
                return 2;
            }
        }
    }

    let Some(bin_dir) = bin_dir else {
        eprintln!("binary-drift check requires --bin-dir DIR");
        return 2;
    };
    if sums_files.is_empty() && slsa_bundles.is_empty() {
        eprintln!(
            "binary-drift check requires at least one --sums-file PATH or --slsa-bundle PATH"
        );
        return 2;
    }

    let now = now_unix.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });
    let req = BinaryDriftCheckRequest {
        bin_dir,
        sums_files,
        sums_sig_file,
        sums_public_hex_file,
        slsa_bundles,
        binaries,
        now_unix: now,
    };

    match check_binary_drift(&req) {
        Ok(report) => {
            if let Some(out) = &out_path
                && let Err(e) = write_binary_drift_report_file(&report, out)
            {
                eprintln!("binary-drift write error: {e}");
                return 3;
            }
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report.to_json_value()).unwrap()
                );
            } else {
                println!(
                    "BINARY_DRIFT passed={} checked={} drift={} sums_sig_verified={} tier={}",
                    report.passed,
                    report.checked_count,
                    report.drift_count,
                    report.sums_signature_verified,
                    report.evidence_tier
                );
            }
            if report.passed { 0 } else { 1 }
        }
        Err(e) => {
            eprintln!("binary-drift error: {e}");
            3
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") => {
            print!("{HELP}");
            0
        }
        Some("-V") | Some("--version") => {
            println!("{}", version_string("veil-arena-resilience"));
            0
        }
        Some("keygen") => cmd_keygen(&args[1..]),
        Some("sign-stdin") => cmd_sign_stdin(&args[1..]),
        Some("verify") => cmd_verify(&args[1..]),
        Some("summarize") => cmd_summarize(&args[1..]),
        Some("ledger-append") => cmd_ledger_append(&args[1..]),
        Some("verify-ledger") => cmd_verify_ledger(&args[1..]),
        Some("ledger-demo") => cmd_ledger_demo(&args[1..]),
        Some("quorum-node") => cmd_quorum_node(&args[1..]),
        Some("quorum-demo") => cmd_quorum_demo(&args[1..]),
        Some("lv5-ws-worker") => cmd_lv5_ws_worker(&args[1..]),
        Some("lv5-suite") => cmd_lv5_suite(&args[1..]),
        Some("lv6-suite") => cmd_lv6_suite(&args[1..]),
        Some("lv7-suite") => cmd_lv7_suite(&args[1..]),
        Some("lv8-suite") => cmd_lv8_suite(&args[1..]),
        Some("lv9-suite") => cmd_lv9_suite(&args[1..]),
        Some("lv10-suite") => cmd_lv10_suite(&args[1..]),
        Some("lv11-suite") => cmd_lv11_suite(&args[1..]),
        Some("lv12-suite") => cmd_lv12_suite(&args[1..]),
        Some("lv13-suite") => cmd_lv13_suite(&args[1..]),
        Some("lv14-run") => cmd_lv14_run(&args[1..]),
        Some("lv14-suite") => cmd_lv14_suite(&args[1..]),
        Some("lv15-suite") => cmd_lv15_suite(&args[1..]),
        Some("lv17-suite") => cmd_lv17_suite(&args[1..]),
        Some("redteam-suite") => cmd_redteam_suite(&args[1..]),
        Some("pack") => cmd_pack(&args[1..]),
        Some("verify-pack") => cmd_verify_pack(&args[1..]),
        Some("doctor") => cmd_doctor(&args[1..]),
        Some("microvm-bench") => cmd_microvm_bench(&args[1..]),
        Some("lan-boundary") => cmd_lan_boundary(&args[1..]),
        Some("systemd") => cmd_systemd(&args[1..]),
        Some("upgrade-check") => cmd_upgrade_check(&args[1..]),
        Some("ab-deploy") => cmd_ab_deploy(&args[1..]),
        Some("dr") => cmd_dr(&args[1..]),
        Some("defense-scorecard") => cmd_defense_scorecard(&args[1..]),
        Some("binary-drift") => cmd_binary_drift(&args[1..]),
        Some("lv20-suite") => cmd_lv20_suite(&args[1..]),
        Some("lv14-probe-child") => run_lv14_probe_child(&args[1..]),
        Some("proof-run") => cmd_proof_run(&args[1..]),
        Some("proof-batch") => cmd_proof_batch(&args[1..]),
        Some("proof-card") => cmd_proof_card(&args[1..]),
        Some("proof-portal") => cmd_proof_portal(&args[1..]),
        Some("soak") => cmd_soak(&args[1..]),
        Some("run-lab") => cmd_run_lab(&args[1..]),
        Some("run-matrix") => cmd_run_matrix(&args[1..]),
        Some("worker") => cmd_worker(&args[1..]),
        Some("forbidden-tool") => cmd_forbidden_tool(&args[1..]),
        Some("child-tls-sni") => cmd_child_tls_sni(&args[1..]),
        Some("child-exec") => cmd_child_exec(&args[1..]),
        Some(other) => {
            eprintln!("unknown subcommand: {other}\n{HELP}");
            2
        }
    };
    std::process::exit(code);
}

#[cfg(all(test, unix))]
mod cli_systemd_tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn cli_systemd_render_validate_pack_and_notify_end_to_end() {
        let dir = std::env::temp_dir().join(format!(
            "veil-resilience-systemd-cli-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let unit_out = dir.join("veil-proxy.service");
        assert_eq!(
            cmd_systemd(&[
                "render".into(),
                "--service".into(),
                "veil-proxy".into(),
                "--out".into(),
                unit_out.display().to_string(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            cmd_systemd(&[
                "validate".into(),
                "--service".into(),
                "veil-proxy".into(),
                "--unit-file".into(),
                unit_out.display().to_string(),
                "--json".into(),
            ]),
            0
        );

        // Reject root user via CLI render and reject /etc/systemd/system via CLI pack.
        assert_eq!(
            cmd_systemd(&[
                "render".into(),
                "--service".into(),
                "veil-proxy".into(),
                "--user".into(),
                "root".into(),
            ]),
            1
        );
        assert_eq!(
            cmd_systemd(&[
                "pack".into(),
                "--out-dir".into(),
                "/etc/systemd/system".into(),
            ]),
            3
        );

        let pack_dir = dir.join("packed");
        assert_eq!(
            cmd_systemd(&[
                "pack".into(),
                "--out-dir".into(),
                pack_dir.display().to_string(),
                "--dynamic-user".into(),
                "--json".into(),
            ]),
            0
        );
        assert!(pack_dir.join("systemd-pack-manifest.json").is_file());
        assert!(pack_dir.join("veil-warden.service").is_file());

        let sock = dir.join("notify.sock");
        let rx = UnixDatagram::bind(&sock).unwrap();
        assert_eq!(
            cmd_systemd(&[
                "notify".into(),
                "--ready".into(),
                "--socket".into(),
                sock.display().to_string(),
                "--json".into(),
            ]),
            0
        );
        let mut buf = [0u8; 32];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");

        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, unix))]
mod cli_lv66_ab_deploy_and_dr_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn write_exec(path: &Path, body: &[u8]) -> String {
        let tmp = path.with_extension("tmp");
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o755)
            .open(&tmp)
            .unwrap();
        f.set_permissions(fs::Permissions::from_mode(0o755))
            .unwrap();
        f.write_all(body).unwrap();
        f.sync_all().unwrap();
        drop(f);
        fs::rename(&tmp, path).unwrap();
        sha256_hex(body)
    }

    #[test]
    fn cli_ab_deploy_and_dr_drill_end_to_end() {
        let base = std::env::temp_dir().join(format!("veil-lv66-cli-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        // Part 1: A/B deploy CLI init -> apply -> rollback -> status -> clear-boot-loop.
        let ab_root = base.join("ab-root");
        let bin_v1 = base.join("svc-v1");
        let sha_v1 = write_exec(&bin_v1, b"#!/bin/sh\nexit 0\n");
        let bin_v2 = base.join("svc-v2");
        let sha_v2 = write_exec(&bin_v2, b"#!/bin/sh\nexit 0\n");
        let bin_bad = base.join("svc-bad");
        let sha_bad = write_exec(&bin_bad, b"#!/bin/sh\nexit 1\n");

        assert_eq!(
            cmd_ab_deploy(&[
                "init".into(),
                "--root".into(),
                ab_root.display().to_string(),
                "--name".into(),
                "veil-svc".into(),
                "--binary".into(),
                bin_v1.display().to_string(),
                "--version".into(),
                "0.24.0".into(),
                "--expected-sha256".into(),
                sha_v1,
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            cmd_ab_deploy(&[
                "apply".into(),
                "--root".into(),
                ab_root.display().to_string(),
                "--name".into(),
                "veil-svc".into(),
                "--binary".into(),
                bin_v2.display().to_string(),
                "--version".into(),
                "0.24.1".into(),
                "--expected-sha256".into(),
                sha_v2.clone(),
                "--timeout-ms".into(),
                "1000".into(),
                "--json".into(),
            ]),
            0
        );
        // 3 consecutive failed deploys trip the boot-loop circuit breaker (exit code 1).
        for attempt in 1..=3 {
            assert_eq!(
                cmd_ab_deploy(&[
                    "apply".into(),
                    "--root".into(),
                    ab_root.display().to_string(),
                    "--name".into(),
                    "veil-svc".into(),
                    "--binary".into(),
                    bin_bad.display().to_string(),
                    "--version".into(),
                    format!("0.24.2-bad{attempt}"),
                    "--expected-sha256".into(),
                    sha_bad.clone(),
                    "--timeout-ms".into(),
                    "1000".into(),
                    "--json".into(),
                ]),
                1
            );
        }
        assert_eq!(
            cmd_ab_deploy(&[
                "status".into(),
                "--root".into(),
                ab_root.display().to_string(),
                "--json".into(),
            ]),
            1
        );
        // Clear boot-loop and redeploy clean binary.
        assert_eq!(
            cmd_ab_deploy(&[
                "apply".into(),
                "--root".into(),
                ab_root.display().to_string(),
                "--name".into(),
                "veil-svc".into(),
                "--binary".into(),
                bin_v2.display().to_string(),
                "--version".into(),
                "0.24.3".into(),
                "--expected-sha256".into(),
                sha_v2,
                "--clear-boot-loop".into(),
                "--json".into(),
            ]),
            0
        );

        // Part 2: DR CLI create-bundle -> execute-drill + tamper failure.
        let auth_sk_file = base.join("auth.sk");
        let auth_pk_file = base.join("auth.pk");
        let lost_sk_file = base.join("lost.sk");
        let lost_pk_file = base.join("lost.pk");
        let new_sk_file = base.join("new.sk");
        let new_pk_file = base.join("new.pk");

        for (sk_p, pk_p) in [
            (&auth_sk_file, &auth_pk_file),
            (&lost_sk_file, &lost_pk_file),
            (&new_sk_file, &new_pk_file),
        ] {
            assert_eq!(
                cmd_keygen(&[
                    "--seed-out".into(),
                    sk_p.display().to_string(),
                    "--pub-out".into(),
                    pk_p.display().to_string(),
                ]),
                0
            );
        }

        let bundle_out = base.join("dr-bundle.json");
        assert_eq!(
            cmd_dr(&[
                "create-bundle".into(),
                "--bundle-id".into(),
                "dr-cli-01".into(),
                "--source-host-id".into(),
                "mac-mini-hub".into(),
                "--policy-sha256".into(),
                "a".repeat(64),
                "--audit-tip-sha256".into(),
                "b".repeat(64),
                "--audit-seq".into(),
                "108".into(),
                "--trust-epoch".into(),
                "4".into(),
                "--lost-device-id".into(),
                "lost-laptop-1".into(),
                "--lost-key-id".into(),
                "lost-k4".into(),
                "--lost-public-hex-file".into(),
                lost_pk_file.display().to_string(),
                "--authority-key-id".into(),
                "hub-auth-1".into(),
                "--authority-secret-hex-file".into(),
                auth_sk_file.display().to_string(),
                "--out".into(),
                bundle_out.display().to_string(),
                "--now-unix".into(),
                "1800000000".into(),
                "--json".into(),
            ]),
            0
        );

        let restored_dir = base.join("dr-restored");
        let drill_report_out = base.join("dr-report.json");
        assert_eq!(
            cmd_dr(&[
                "execute-drill".into(),
                "--bundle".into(),
                bundle_out.display().to_string(),
                "--authority-public-hex-file".into(),
                auth_pk_file.display().to_string(),
                "--target-host-id".into(),
                "linux-standby-1".into(),
                "--target-state-dir".into(),
                restored_dir.display().to_string(),
                "--new-key-id".into(),
                "standby-k5".into(),
                "--new-secret-hex-file".into(),
                new_sk_file.display().to_string(),
                "--lost-secret-hex-file".into(),
                lost_sk_file.display().to_string(),
                "--out".into(),
                drill_report_out.display().to_string(),
                "--now-unix".into(),
                "1800000020".into(),
                "--json".into(),
            ]),
            0
        );
        let rep_val = read_json(&drill_report_out).unwrap();
        assert_eq!(rep_val["restored_ok"], json!(true));
        assert_eq!(rep_val["lost_key_rejected"], json!(true));
        assert_eq!(rep_val["new_key_accepted"], json!(true));
        assert_eq!(rep_val["audit_chain_intact"], json!(true));
        assert_eq!(rep_val["audit_verification_mode"], json!("anchor_only"));
        assert_eq!(rep_val["secret_leaked_bytes"], json!(0));
        assert_eq!(rep_val["rpo_secs"], json!(20));

        // Verify `--audit-ledger` CLI mode with a real hash-chained WORM ledger (`veil-arena-ledger-v1`).
        let worm_ledger = base.join("worm-ledger.jsonl");
        let auth_signer = SignerBackend::from_seed_file(&auth_sk_file).unwrap();
        let l_e1 = append_ledger_entry(
            &worm_ledger,
            "hub-auth-1",
            &auth_signer,
            "run-dr-1",
            "linux-stack-oversight",
            "s0_baseline:none",
            "pass",
            &"c".repeat(64),
            &"d".repeat(64),
        )
        .unwrap();
        let l_e2 = append_ledger_entry(
            &worm_ledger,
            "hub-auth-1",
            &auth_signer,
            "run-dr-2",
            "linux-stack-oversight",
            "s0_baseline:none",
            "pass",
            &"e".repeat(64),
            &"f".repeat(64),
        )
        .unwrap();
        let bundle_ledger_out = base.join("dr-bundle-ledger.json");
        assert_eq!(
            cmd_dr(&[
                "create-bundle".into(),
                "--bundle-id".into(),
                "dr-cli-02".into(),
                "--source-host-id".into(),
                "mac-mini-hub".into(),
                "--policy-sha256".into(),
                "a".repeat(64),
                "--audit-tip-sha256".into(),
                l_e2.entry_sha256,
                "--audit-seq".into(),
                "2".into(),
                "--trust-epoch".into(),
                "5".into(),
                "--lost-device-id".into(),
                "lost-laptop-1".into(),
                "--lost-key-id".into(),
                "lost-k4".into(),
                "--lost-public-hex-file".into(),
                lost_pk_file.display().to_string(),
                "--authority-key-id".into(),
                "hub-auth-1".into(),
                "--authority-secret-hex-file".into(),
                auth_sk_file.display().to_string(),
                "--out".into(),
                bundle_ledger_out.display().to_string(),
                "--now-unix".into(),
                "1800000000".into(),
            ]),
            0
        );
        let restored_ledger_dir = base.join("dr-restored-ledger");
        let drill_ledger_rep_out = base.join("dr-report-ledger.json");
        assert_eq!(
            cmd_dr(&[
                "execute-drill".into(),
                "--bundle".into(),
                bundle_ledger_out.display().to_string(),
                "--authority-public-hex-file".into(),
                auth_pk_file.display().to_string(),
                "--target-host-id".into(),
                "linux-standby-2".into(),
                "--target-state-dir".into(),
                restored_ledger_dir.display().to_string(),
                "--new-key-id".into(),
                "standby-k6".into(),
                "--new-secret-hex-file".into(),
                new_sk_file.display().to_string(),
                "--lost-secret-hex-file".into(),
                lost_sk_file.display().to_string(),
                "--audit-ledger".into(),
                worm_ledger.display().to_string(),
                "--out".into(),
                drill_ledger_rep_out.display().to_string(),
                "--now-unix".into(),
                "1800000025".into(),
                "--json".into(),
            ]),
            0
        );
        let rep_ledger_val = read_json(&drill_ledger_rep_out).unwrap();
        assert_eq!(
            rep_ledger_val["audit_verification_mode"],
            json!("ledger_verified")
        );
        assert_eq!(rep_ledger_val["audit_entries_lost"], json!(0));
        let _ = l_e1;

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cli_lv73_lv74_lv76_end_to_end_flows() {
        use std::os::unix::fs::PermissionsExt;

        let base =
            std::env::temp_dir().join(format!("veil-arena-lv73-76-cli-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let (auth_sk, auth_vk) = generate_keypair().unwrap();
        let auth_sk_file = base.join("auth.sk");
        let auth_pk_file = base.join("auth.pk");
        fs::write(
            &auth_sk_file,
            format!("{}\n", hex_encode(&auth_sk.to_bytes())),
        )
        .unwrap();
        fs::set_permissions(&auth_sk_file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(
            &auth_pk_file,
            format!("{}\n", hex_encode(auth_vk.as_bytes())),
        )
        .unwrap();

        // 1. Lv 73 CLI: create-recovery-kit & verify-recovery-kit (without env mutation race)
        let share_a = base.join("share_a.hex");
        let share_b = base.join("share_b.hex");
        let manifest = base.join("manifest.json");
        let recovered_dir = base.join("recovered-state");
        assert_eq!(
            cmd_dr(&[
                "create-recovery-kit".into(),
                "--kit-id".into(),
                "kit-cli-lv73".into(),
                "--authority-key-id".into(),
                "hub-auth-1".into(),
                "--authority-secret-hex-file".into(),
                auth_sk_file.display().to_string(),
                "--share-a-out".into(),
                share_a.display().to_string(),
                "--share-b-out".into(),
                share_b.display().to_string(),
                "--manifest-out".into(),
                manifest.display().to_string(),
                "--now-unix".into(),
                "1800001000".into(),
                "--json".into(),
            ]),
            0
        );
        // Single-factor (share_a twice) must fail closed (exit 1).
        assert_eq!(
            cmd_dr(&[
                "verify-recovery-kit".into(),
                "--manifest".into(),
                manifest.display().to_string(),
                "--authority-public-hex-file".into(),
                auth_pk_file.display().to_string(),
                "--share-a".into(),
                share_a.display().to_string(),
                "--share-b".into(),
                share_a.display().to_string(),
                "--now-unix".into(),
                "1800001010".into(),
            ]),
            1
        );
        // Valid 2-of-2 + target-state-dir succeeds and writes trust marker.
        assert_eq!(
            cmd_dr(&[
                "verify-recovery-kit".into(),
                "--manifest".into(),
                manifest.display().to_string(),
                "--authority-public-hex-file".into(),
                auth_pk_file.display().to_string(),
                "--share-a".into(),
                share_a.display().to_string(),
                "--share-b".into(),
                share_b.display().to_string(),
                "--target-state-dir".into(),
                recovered_dir.display().to_string(),
                "--now-unix".into(),
                "1800001010".into(),
                "--json".into(),
            ]),
            0
        );
        assert!(
            recovered_dir
                .join("dr-offline-recovery-trust-marker.json")
                .exists()
        );

        // 2. Lv 74 CLI: defense-scorecard build & verify
        let ev_dir = base.join("evidence");
        fs::create_dir_all(&ev_dir).unwrap();
        let mut tmap = serde_json::Map::new();
        for (idx, item) in resilience::defense_scorecard::THREAT_CATALOG_V1
            .iter()
            .enumerate()
        {
            if item.is_out_of_scope_residual {
                continue;
            }
            let tier = match idx % 3 {
                0 => "tier1_physical_hardware",
                1 => "tier2_isolated_vm",
                _ => "tier3_formal_unit",
            };
            tmap.insert(
                item.id.to_owned(),
                json!({
                    "passed": true,
                    "evidence_tier": tier,
                    "source_artifact": "primary.json",
                    "secret_leaked_bytes": 0,
                }),
            );
        }
        fs::write(
            ev_dir.join("evidence.json"),
            serde_json::to_string_pretty(&json!({
                "generated_at_unix": 1_800_001_000u64,
                "threats": tmap,
            }))
            .unwrap(),
        )
        .unwrap();
        let sc_out = base.join("scorecard.json");
        let md_out = base.join("scorecard.md");
        assert_eq!(
            cmd_defense_scorecard(&[
                "build".into(),
                "--evidence-dir".into(),
                ev_dir.display().to_string(),
                "--out".into(),
                sc_out.display().to_string(),
                "--markdown-out".into(),
                md_out.display().to_string(),
                "--secret-hex-file".into(),
                auth_sk_file.display().to_string(),
                "--min-coverage-pct".into(),
                "98.0".into(),
                "--now-unix".into(),
                "1800001000".into(),
                "--json".into(),
            ]),
            0
        );
        assert!(md_out.exists());
        assert_eq!(
            cmd_defense_scorecard(&[
                "verify".into(),
                "--input".into(),
                sc_out.display().to_string(),
                "--public-hex-file".into(),
                auth_pk_file.display().to_string(),
                "--min-coverage-pct".into(),
                "98.0".into(),
                "--json".into(),
            ]),
            0
        );
        // R1-09: omitting both --public-hex-file and --allow-unsigned must fail closed (exit 2).
        assert_eq!(
            cmd_defense_scorecard(&[
                "verify".into(),
                "--input".into(),
                sc_out.display().to_string(),
                "--json".into(),
            ]),
            2
        );
        // Explicit --allow-unsigned succeeds on valid scorecard.
        assert_eq!(
            cmd_defense_scorecard(&[
                "verify".into(),
                "--input".into(),
                sc_out.display().to_string(),
                "--allow-unsigned".into(),
                "--json".into(),
            ]),
            0
        );
        // R1-12: read_json must reject symlinks and oversized files.
        let link_json = base.join("scorecard-link.json");
        std::os::unix::fs::symlink(&sc_out, &link_json).unwrap();
        assert!(read_json(&link_json).is_err());
        assert!(read_json_bounded(&sc_out, 16).is_err());

        // 3. Lv 76 CLI: lan-boundary inspect (--readonly mandatory; fixture safe vs risky)
        assert_eq!(
            cmd_lan_boundary(&["inspect".into(), "--json".into()]),
            2,
            "omitting --readonly must fail closed with exit 2"
        );
        let safe_fixture = base.join("safe-net.json");
        fs::write(
            &safe_fixture,
            serde_json::to_string_pretty(&json!({
                "host_os": "linux",
                "ssh_client_cidr": "10.52.60.0/24",
                "ssh_mgmt_ifname": "veth_mgmt",
                "interfaces": [
                    {"ifname": "veth_mgmt", "ipv4_cidrs": ["10.52.60.1/24"], "ipv6_cidrs": ["fd52:0:0:60::1/64"], "is_up": true, "is_dynamic_dhcp": false},
                    {"ifname": "veth_dmz", "ipv4_cidrs": ["10.52.10.1/24"], "ipv6_cidrs": ["fd52:0:0:10::1/64"], "is_up": true, "is_dynamic_dhcp": false}
                ],
                "routes": [
                    {"family": "ipv6", "dst": "default", "dev": "veth_dmz", "via": "fe80::1", "is_dhcp": false}
                ],
                "neighbors": [
                    {"family": "ipv6", "ip": "fe80::1", "dev": "veth_dmz", "is_link_local": true}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            cmd_lan_boundary(&[
                "inspect".into(),
                "--readonly".into(),
                "--fixture-json".into(),
                safe_fixture.display().to_string(),
                "--json".into(),
            ]),
            0
        );
        // Overriding SSH client CIDR to untrusted IoT subnet triggers lockout detection (exit 1).
        assert_eq!(
            cmd_lan_boundary(&[
                "inspect".into(),
                "--readonly".into(),
                "--fixture-json".into(),
                safe_fixture.display().to_string(),
                "--ssh-client-cidr".into(),
                "10.52.20.0/24".into(),
                "--json".into(),
            ]),
            1
        );

        // 4. Lv 81 CLI: systemd render/pack --dynamic-user standardizes /var/lib/private/<service> + StateDirectory
        let dyn_unit = base.join("veil-warden.service");
        assert_eq!(
            cmd_systemd(&[
                "render".into(),
                "--service".into(),
                "veil-warden".into(),
                "--dynamic-user".into(),
                "--out".into(),
                dyn_unit.display().to_string(),
            ]),
            0
        );
        let dyn_text = fs::read_to_string(&dyn_unit).unwrap();
        assert!(dyn_text.contains("DynamicUser=true\n"));
        assert!(dyn_text.contains("StateDirectory=veil-warden\n"));
        assert!(dyn_text.contains("WorkingDirectory=/var/lib/private/veil-warden\n"));
        assert!(dyn_text.contains("--state-dir /var/lib/private/veil-warden"));
        assert_eq!(
            cmd_systemd(&[
                "validate".into(),
                "--service".into(),
                "veil-warden".into(),
                "--unit-file".into(),
                dyn_unit.display().to_string(),
                "--json".into(),
            ]),
            0
        );
        let dyn_pack = base.join("systemd-dyn-pack");
        assert_eq!(
            cmd_systemd(&[
                "pack".into(),
                "--out-dir".into(),
                dyn_pack.display().to_string(),
                "--dynamic-user".into(),
                "--json".into(),
            ]),
            0
        );
        let packed_proxy = fs::read_to_string(dyn_pack.join("veil-proxy.service")).unwrap();
        assert!(packed_proxy.contains("StateDirectory=veil-proxy\n"));
        assert!(packed_proxy.contains("WorkingDirectory=/var/lib/private/veil-proxy\n"));

        // 5. Lv 84 CLI: binary-drift check & defense-scorecard build --schema-v2 (62 threats, 98.39%)
        let bin_dir = base.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let fake_bin = bin_dir.join("veil-proxy");
        fs::write(&fake_bin, b"veil-proxy-v0.26.0-payload").unwrap();
        let fake_sha = sha256_hex(b"veil-proxy-v0.26.0-payload");
        let sums_file = base.join("BINARIES.SHA256SUMS");
        fs::write(&sums_file, format!("{fake_sha}  veil-proxy\n")).unwrap();
        let sums_sig_file = base.join("BINARIES.SHA256SUMS.sig");
        assert_eq!(
            cmd_binary_drift(&[
                "sign-sums".into(),
                "--sums-file".into(),
                sums_file.display().to_string(),
                "--secret-hex-file".into(),
                auth_sk_file.display().to_string(),
                "--out".into(),
                sums_sig_file.display().to_string(),
                "--json".into(),
            ]),
            0
        );
        let drift_out = base.join("binary-drift-report.json");
        assert_eq!(
            cmd_binary_drift(&[
                "check".into(),
                "--bin-dir".into(),
                bin_dir.display().to_string(),
                "--sums-file".into(),
                sums_file.display().to_string(),
                "--sums-sig-file".into(),
                sums_sig_file.display().to_string(),
                "--sums-public-hex-file".into(),
                auth_pk_file.display().to_string(),
                "--binary".into(),
                "veil-proxy".into(),
                "--out".into(),
                drift_out.display().to_string(),
                "--now-unix".into(),
                "1800001050".into(),
                "--json".into(),
            ]),
            0
        );
        let drift_json: Value =
            serde_json::from_str(&fs::read_to_string(&drift_out).unwrap()).unwrap();
        assert_eq!(drift_json["sums_signature_verified"], true);
        assert_eq!(drift_json["slsa_signatures_verified"], false);
        assert_eq!(drift_json["evidence_tier"], "tier1_physical_hardware");

        let ev_v2_dir = base.join("evidence-v2");
        fs::create_dir_all(&ev_v2_dir).unwrap();
        let mut tmap_v2 = serde_json::Map::new();
        for (idx, item) in resilience::defense_scorecard::THREAT_CATALOG_V2
            .iter()
            .enumerate()
        {
            if item.is_out_of_scope_residual || item.id == "L6-08" {
                continue;
            }
            let tier = match idx % 3 {
                0 => "tier1_physical_hardware",
                1 => "tier2_isolated_vm",
                _ => "tier3_formal_unit",
            };
            tmap_v2.insert(
                item.id.to_owned(),
                json!({
                    "passed": true,
                    "evidence_tier": tier,
                    "source_artifact": "primary-v2.json",
                    "secret_leaked_bytes": 0,
                }),
            );
        }
        fs::write(
            ev_v2_dir.join("evidence.json"),
            serde_json::to_string_pretty(&json!({
                "generated_at_unix": 1_800_001_100u64,
                "threats": tmap_v2,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::copy(&drift_out, ev_v2_dir.join("binary-drift-report.json")).unwrap();

        let sc_v2_out = base.join("scorecard-v2.json");
        let md_v2_out = base.join("scorecard-v2.md");
        assert_eq!(
            cmd_defense_scorecard(&[
                "build".into(),
                "--schema-v2".into(),
                "--evidence-dir".into(),
                ev_v2_dir.display().to_string(),
                "--out".into(),
                sc_v2_out.display().to_string(),
                "--markdown-out".into(),
                md_v2_out.display().to_string(),
                "--secret-hex-file".into(),
                auth_sk_file.display().to_string(),
                "--min-coverage-pct".into(),
                "98.3".into(),
                "--now-unix".into(),
                "1800001100".into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            cmd_defense_scorecard(&[
                "verify".into(),
                "--input".into(),
                sc_v2_out.display().to_string(),
                "--public-hex-file".into(),
                auth_pk_file.display().to_string(),
                "--min-coverage-pct".into(),
                "98.3".into(),
                "--json".into(),
            ]),
            0
        );
        let sc_v2_json: Value =
            serde_json::from_str(&fs::read_to_string(&sc_v2_out).unwrap()).unwrap();
        assert_eq!(sc_v2_json["schema_version"], "veil-defense-scorecard.v2");
        assert_eq!(sc_v2_json["total_threats"], 62);
        assert_eq!(sc_v2_json["covered_threats"], 61);
        assert_eq!(sc_v2_json["coverage_pct_x100"], 9839);

        // 1-byte tamper in binary causes binary-drift check to exit 1 (Fail-Closed).
        fs::write(&fake_bin, b"veil-proxy-v0.26.0-payloaD").unwrap();
        assert_eq!(
            cmd_binary_drift(&[
                "check".into(),
                "--bin-dir".into(),
                bin_dir.display().to_string(),
                "--sums-file".into(),
                sums_file.display().to_string(),
                "--binary".into(),
                "veil-proxy".into(),
                "--now-unix".into(),
                "1800001051".into(),
                "--json".into(),
            ]),
            1
        );

        let _ = fs::remove_dir_all(&base);
    }
}
