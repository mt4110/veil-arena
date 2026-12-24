#[path = "../ops/mod.rs"]
mod ops;

const HELP: &str = "\
veil-arena-ops (pure-Rust VM verification, diagnosis, bundle, K3s, and Warden runners)

SUBCOMMANDS:
  diagnose-netns WORKFLOW_DIR [--json]
  check-vm-result ROOT [SCENARIO]
  guest-bundle check BUNDLE
  volume-guest METADATA TRUSTED_BUNDLE BUNDLE VOLUME [NEW_OUTPUT]
  blackhole-workflow --project DIR --artifacts DIR [--timeout-seconds N]
  k3s-fixture-identity TAR_PATH
  k3s-bundle check BUNDLE | seal BUNDLE AIRGAP FIXTURE
  keeper-inputs KEEPER_SOURCE NEW_SNAPSHOT [CONTRACT_JSON]
  k3s-host | k3s-f2-host | k3s-f3-host | k3s-f4-host ...
  k3s-guest | k3s-f2-guest | k3s-f3-guest INPUTS_JSON FIXTURES_JSON
  warden-preflight verify DIR | guest PACKAGE [VERIFIER] OUT
  warden-preflight-terminal EVIDENCE_ROOT
  warden-preflight-host HOST_UID BUNDLE NEW_OUTPUT
  warden-host HOST_UID BUNDLE daily|acceptance NEW_OUTPUT
  warden-guest WARDEN_BIN INPUTS_DIR OUT_DIR
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") => {
            print!("{HELP}");
            0
        }
        Some("diagnose-netns") => ops::diagnose_netns::cli(&args[1..]),
        Some("check-vm-result") => ops::vm_result::cli_check_vm_result(&args[1..]),
        Some("guest-bundle") => ops::vm_result::cli_guest_bundle(&args[1..]),
        Some("volume-guest") => ops::vm_result::cli_volume_guest(&args[1..]),
        Some("blackhole-workflow") => ops::vm_result::cli_blackhole_workflow(&args[1..]),
        Some("k3s-fixture-identity") => ops::k3s::cli_k3s_fixture_identity(&args[1..]),
        Some("k3s-bundle") => ops::k3s::cli_k3s_bundle(&args[1..]),
        Some("keeper-inputs") => ops::k3s::cli_keeper_inputs(&args[1..]),
        Some("k3s-host") => ops::k3s::cli_k3s_host("k3s-f1", &args[1..]),
        Some("k3s-f2-host") => ops::k3s::cli_k3s_host("k3s-f2", &args[1..]),
        Some("k3s-f3-host") => ops::k3s::cli_k3s_host("k3s-f3", &args[1..]),
        Some("k3s-f4-host") => ops::k3s::cli_k3s_host("k3s-f4", &args[1..]),
        Some("k3s-guest") => ops::k3s::cli_k3s_guest("k3s-f1", &args[1..]),
        Some("k3s-f2-guest") => ops::k3s::cli_k3s_guest("k3s-f2", &args[1..]),
        Some("k3s-f3-guest") => ops::k3s::cli_k3s_guest("k3s-f3", &args[1..]),
        Some("warden-preflight") => ops::warden::cli_warden_preflight(&args[1..]),
        Some("warden-preflight-terminal") => ops::warden::cli_warden_preflight_terminal(&args[1..]),
        Some("warden-preflight-host") => {
            ops::warden::cli_warden_host("warden-nonloading-v1", &args[1..])
        }
        Some("warden-host") => ops::warden::cli_warden_host("warden-policy", &args[1..]),
        Some("warden-guest") => ops::warden::cli_warden_guest(&args[1..]),
        Some(other) => {
            eprintln!("unknown subcommand: {other}\n{HELP}");
            2
        }
    };
    std::process::exit(code);
}
