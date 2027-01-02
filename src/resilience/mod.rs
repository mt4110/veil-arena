#[allow(dead_code)]
pub mod ab_deploy_ops;
pub mod audit_pack;
#[allow(dead_code)]
pub mod binary_drift;
#[allow(dead_code)]
pub mod breakglass_ops;
pub mod crypto;
#[allow(dead_code)]
pub mod deadman_ops;
#[allow(dead_code)]
pub mod defense_scorecard;
pub mod doctor;
#[allow(dead_code)]
pub mod dr_ops;
pub mod faults;
#[cfg(test)]
mod fuzz_regression;
#[allow(dead_code)]
pub mod home_bridge;
#[cfg(kani)]
mod kani_proofs;
#[cfg(any(target_os = "linux", test))]
pub mod keeper_adapter;
pub mod lan_boundary;
pub mod ledger;
pub mod linux_layers;
pub mod lv10_suite;
pub mod lv11_suite;
pub mod lv12_suite;
pub mod lv13_suite;
pub mod lv14_probes;
pub mod lv14_spec;
pub mod lv14_suite;
pub mod lv15_suite;
pub mod lv17_suite;
pub mod lv20_suite;
pub mod lv5_suite;
pub mod lv6_suite;
pub mod lv7_suite;
pub mod lv8_suite;
pub mod lv9_suite;
pub mod matrix;
pub mod microvm_lima;
pub mod oracle;
pub mod oversight;
pub mod proof_portal;
pub mod proof_runner;
pub mod proof_v1;
pub mod provenance;
pub mod quorum_anchor;
pub mod redteam_suite;
pub mod runner;
pub mod schema;
pub mod sink;
pub mod soak;
#[allow(dead_code)]
pub mod status_ops;
pub mod systemd_ops;
pub mod tell_adapter;
pub mod upgrade_check;
#[cfg(any(target_os = "linux", test))]
pub mod warden_adapter;
pub mod workload;

#[cfg(test)]
mod tests;
