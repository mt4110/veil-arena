//! Lv 74 — Home Defense Scorecard v1 (`veil-defense-scorecard.v1`).
//!
//! Models 55 realistic personal home / developer threat classes across L1..L7 plus 1 explicit
//! residual out-of-scope class (`RES-01`).
//!
//! Core guarantees:
//! - Pure Rust, zero new crate dependencies, zero Python, zero `unsafe`.
//! - Honest 1:1 primary evidence binding: never hardcodes `covered = true`. Missing evidence or
//!   failed thresholds mark a threat `unverified` or `failed` and exclude it from `covered_threats`.
//! - `RES-01` is unconditionally `out_of_scope_residual` and NEVER counted as covered (54/55 = 98.18%,
//!   residual 1.82%).
//! - Tracks honest `evidence_tier` per threat (`tier1_physical_hardware`, `tier2_isolated_vm`,
//!   `tier3_formal_unit`, `out_of_scope_residual`).
//! - Deterministic `content_sha256` over canonical JSON (excluding `content_sha256` and
//!   `signature_hex`) + optional Ed25519 signature (`VEIL_DEFENSE_SCORECARD_V1\0`).
//! - Zero plaintext secrets (`0 B`) and zero local host filesystem paths in JSON and Markdown outputs.

use super::dr_ops::write_dr_atomic_0600;
use super::home_bridge::contains_local_path_leak;
use super::status_ops::{
    MAX_STATE_FILE_BYTES, contains_secret_like_token, decode_hex_fixed, encode_hex_lower,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Component, Path};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub const DEFENSE_SCORECARD_SCHEMA_V1: &str = "veil-defense-scorecard.v1";
pub const DEFENSE_SCORECARD_DOMAIN_V1: &[u8] = b"VEIL_DEFENSE_SCORECARD_V1\0";
pub const TOTAL_THREAT_CLASSES: usize = 55;
pub const DEFENDABLE_THREAT_CLASSES: usize = 54;

pub const DEFENSE_SCORECARD_SCHEMA_V2: &str = "veil-defense-scorecard.v2";
pub const DEFENSE_SCORECARD_DOMAIN_V2: &[u8] = b"VEIL_DEFENSE_SCORECARD_V2\0";
pub const TOTAL_THREAT_CLASSES_V2: usize = 62;
pub const DEFENDABLE_THREAT_CLASSES_V2: usize = 61;

const MAX_EVIDENCE_FILES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreatStatus {
    Covered,
    Unverified,
    Failed,
    OutOfScopeResidual,
}

impl ThreatStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Covered => "covered",
            Self::Unverified => "unverified",
            Self::Failed => "failed",
            Self::OutOfScopeResidual => "out_of_scope_residual",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "covered" => Ok(Self::Covered),
            "unverified" => Ok(Self::Unverified),
            "failed" => Ok(Self::Failed),
            "out_of_scope_residual" => Ok(Self::OutOfScopeResidual),
            other => Err(format!("unknown threat status `{other}`")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceTier {
    Tier1PhysicalHardware,
    Tier2IsolatedVm,
    Tier3FormalUnit,
    OutOfScopeResidual,
}

impl EvidenceTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier1PhysicalHardware => "tier1_physical_hardware",
            Self::Tier2IsolatedVm => "tier2_isolated_vm",
            Self::Tier3FormalUnit => "tier3_formal_unit",
            Self::OutOfScopeResidual => "out_of_scope_residual",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "tier1_physical_hardware" => Ok(Self::Tier1PhysicalHardware),
            "tier2_isolated_vm" => Ok(Self::Tier2IsolatedVm),
            "tier3_formal_unit" => Ok(Self::Tier3FormalUnit),
            "out_of_scope_residual" => Ok(Self::OutOfScopeResidual),
            other => Err(format!("unknown evidence_tier `{other}`")),
        }
    }

    pub fn from_execution_mode(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "tier1_physical_hardware" | "physical_hardware" | "physical_hw" | "live_hw" => {
                Some(Self::Tier1PhysicalHardware)
            }
            "tier2_isolated_vm" | "isolated_vm" | "live_netns" | "netns" | "microvm" | "lima"
            | "qemu" | "kvm" => Some(Self::Tier2IsolatedVm),
            "tier3_formal_unit" | "formal_unit" | "policy_model" | "kani" | "unit_test"
            | "simulation" | "readonly_cli" => Some(Self::Tier3FormalUnit),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreatCatalogEntry {
    pub id: &'static str,
    pub layer: &'static str,
    pub slug: &'static str,
    pub title: &'static str,
    pub is_out_of_scope_residual: bool,
}

/// Canonical 55-threat Home Defense Catalog (L1:8, L2:7, L3:8, L4:8, L5:9, L6:7, L7:7, Residual:1).
pub const THREAT_CATALOG_V1: [ThreatCatalogEntry; TOTAL_THREAT_CLASSES] = [
    // L1 (8 threats)
    ThreatCatalogEntry {
        id: "L1-01",
        layer: "L1",
        slug: "supply_chain_binary_tamper",
        title: "Supply chain binary tamper",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L1-02",
        layer: "L1",
        slug: "unsigned_execution",
        title: "Unsigned execution",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L1-03",
        layer: "L1",
        slug: "key_rotation_grace_disruption",
        title: "Key rotation grace disruption",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L1-04",
        layer: "L1",
        slug: "post_grace_old_key_acceptance",
        title: "Post-grace old key acceptance",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L1-05",
        layer: "L1",
        slug: "online_revocation_bypass",
        title: "Online revocation bypass",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L1-06",
        layer: "L1",
        slug: "purpose_scope_or_v2_downgrade",
        title: "Purpose-scope violation / v2 downgrade",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L1-07",
        layer: "L1",
        slug: "tpm2_pcr_quote_tamper",
        title: "TPM2 PCR quote tamper / forged HW attestation",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L1-08",
        layer: "L1",
        slug: "total_device_tpm_loss_recovery",
        title: "Total device / TPM loss recovery",
        is_out_of_scope_residual: false,
    },
    // L2 (7 threats)
    ThreatCatalogEntry {
        id: "L2-01",
        layer: "L2",
        slug: "low_alphabet_dns_tunnel",
        title: "Low-alphabet DNS tunnel",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L2-02",
        layer: "L2",
        slug: "periodic_beacon_exfil",
        title: "Periodic beacon exfil",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L2-03",
        layer: "L2",
        slug: "dns_byte_budget_exfil",
        title: "DNS byte-budget exfil",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L2-04",
        layer: "L2",
        slug: "doh_dot_bypass",
        title: "DoH/DoT bypass",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L2-05",
        layer: "L2",
        slug: "nxdomain_dga_storm",
        title: "NXDOMAIN/DGA storm",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L2-06",
        layer: "L2",
        slug: "oversized_dns_response_exfil",
        title: "Oversized DNS response exfil",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L2-07",
        layer: "L2",
        slug: "raw_domain_ip_telemetry_leak",
        title: "Raw domain/IP telemetry leak",
        is_out_of_scope_residual: false,
    },
    // L3 (8 threats)
    ThreatCatalogEntry {
        id: "L3-01",
        layer: "L3",
        slug: "dmz_to_lan_pivot",
        title: "DMZ-to-LAN IPv4/IPv6 pivot",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L3-02",
        layer: "L3",
        slug: "iot_to_mgmt_lateral",
        title: "IoT-to-management port lateral movement (22/445/2049/6443)",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L3-03",
        layer: "L3",
        slug: "guest_to_lan_lateral",
        title: "Guest-to-LAN lateral movement",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L3-04",
        layer: "L3",
        slug: "ipv6_ndp_breakage",
        title: "IPv6 NDP breakage during enforcement",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L3-05",
        layer: "L3",
        slug: "ebpf_warden_lateral_bypass",
        title: "eBPF/warden lateral probe bypass",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L3-06",
        layer: "L3",
        slug: "rogue_arp_ndp_spoofing",
        title: "Rogue ARP/NDP spoofing (isolated VLAN)",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L3-07",
        layer: "L3",
        slug: "rogue_ipv6_ra_injection",
        title: "Rogue IPv6 RA injection (isolated VLAN)",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L3-08",
        layer: "L3",
        slug: "self_lockout_misconfiguration",
        title: "Self-lockout misconfiguration on gateway transition",
        is_out_of_scope_residual: false,
    },
    // L4 (8 threats)
    ThreatCatalogEntry {
        id: "L4-01",
        layer: "L4",
        slug: "non_loopback_proxy_ssrf",
        title: "Unauthorized non-loopback proxy bind / SSRF",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L4-02",
        layer: "L4",
        slug: "sigkill_crash_recovery",
        title: "SIGKILL daemon crash without recovery",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L4-03",
        layer: "L4",
        slug: "wal_torn_tail_corruption",
        title: "Torn-tail WAL power-loss corruption",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L4-04",
        layer: "L4",
        slug: "wal_mid_file_tamper",
        title: "Mid-file WAL tamper",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L4-05",
        layer: "L4",
        slug: "persistent_lock_crash_loss",
        title: "Persistent lock loss across crash",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L4-06",
        layer: "L4",
        slug: "covert_artifact_uuid_smuggling",
        title: "Covert artifact/UUID smuggling across sessions",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L4-07",
        layer: "L4",
        slug: "multiday_lru_dedup_fp_lock",
        title: "Multi-day repeated-SHA false-positive lock (LRU dedup)",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L4-08",
        layer: "L4",
        slug: "unauthorized_replayed_unlock",
        title: "Unauthorized/replayed destination unlock",
        is_out_of_scope_residual: false,
    },
    // L5 (9 threats)
    ThreatCatalogEntry {
        id: "L5-01",
        layer: "L5",
        slug: "seatbelt_sandbox_file_escape",
        title: "Seatbelt/sandbox file escape",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L5-02",
        layer: "L5",
        slug: "ebpf_lsm_killchain_exfil",
        title: "eBPF LSM / multi-layer kill-chain exfil",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L5-03",
        layer: "L5",
        slug: "killchain_lateral_movement",
        title: "Kill-chain lateral movement",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L5-04",
        layer: "L5",
        slug: "killchain_privilege_escalation",
        title: "Kill-chain privilege escalation",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L5-05",
        layer: "L5",
        slug: "single_layer_disabled_bypass",
        title: "Single-layer-disabled bypass (defense-in-depth)",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L5-06",
        layer: "L5",
        slug: "sql_injection_destructive_ddl",
        title: "SQL injection / destructive DDL",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L5-07",
        layer: "L5",
        slug: "nested_subquery_sql_bypass",
        title: "Nested subquery SQL bypass",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L5-08",
        layer: "L5",
        slug: "cte_header_sql_smuggling",
        title: "CTE header SQL smuggling",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L5-09",
        layer: "L5",
        slug: "mcp_tool_poisoning_context_leak",
        title: "MCP tool poisoning / context leak",
        is_out_of_scope_residual: false,
    },
    // L6 (7 threats)
    ThreatCatalogEntry {
        id: "L6-01",
        layer: "L6",
        slug: "state_dir_world_readable_hygiene",
        title: "Host state directory world-readable hygiene",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L6-02",
        layer: "L6",
        slug: "spotlight_timemachine_secret_indexing",
        title: "Spotlight/Time Machine secret indexing",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L6-03",
        layer: "L6",
        slug: "os_kernel_regression_silent_pass",
        title: "OS/kernel regression silent pass",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L6-04",
        layer: "L6",
        slug: "ab_deploy_normal_upgrade_downtime",
        title: "A/B deployment downtime on normal upgrade",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L6-05",
        layer: "L6",
        slug: "ab_deploy_bad_binary_rollback",
        title: "A/B bad binary without auto-rollback",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L6-06",
        layer: "L6",
        slug: "dr_lost_key_rejected_post_recovery",
        title: "DR lost key still accepted post-recovery",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L6-07",
        layer: "L6",
        slug: "dr_audit_chain_truncation",
        title: "DR audit chain truncation/loss",
        is_out_of_scope_residual: false,
    },
    // L7 (7 threats)
    ThreatCatalogEntry {
        id: "L7-01",
        layer: "L7",
        slug: "bft_quorum_under_threshold",
        title: "BFT quorum under-threshold false pass",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L7-02",
        layer: "L7",
        slug: "home_bridge_tamper_secret_leak",
        title: "Home Bridge tampering / secret leak",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L7-03",
        layer: "L7",
        slug: "breakglass_unsigned_wildcard_ttl_bypass",
        title: "Break-Glass unsigned/wildcard/TTL bypass",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L7-04",
        layer: "L7",
        slug: "breakglass_auto_relock_failure",
        title: "Break-Glass auto-relock failure",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L7-05",
        layer: "L7",
        slug: "deadman_silent_stop_rollback",
        title: "Deadman silent daemon stop / rollback",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L7-06",
        layer: "L7",
        slug: "deadman_alert_storm_oom_secret_leak",
        title: "Deadman alert storm OOM / secret leak",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L7-07",
        layer: "L7",
        slug: "cockpit_privilege_escalation_notify_leak",
        title: "Read-only cockpit privilege escalation / local notification secret leak",
        is_out_of_scope_residual: false,
    },
    // Out-of-scope residual (1 threat class, explicitly excluded from covered)
    ThreatCatalogEntry {
        id: "RES-01",
        layer: "RESIDUAL",
        slug: "host_kernel_0day_root_physical_theft",
        title: "Host OS kernel 0-day / pre-existing root compromise / physical theft of unlocked hardware",
        is_out_of_scope_residual: true,
    },
];

/// Canonical 62-threat Home Defense Catalog v2 (L1:10, L2:7, L3:9, L4:10, L5:9, L6:9, L7:7, Residual:1).
/// Contains all 54 defendable threats from v1 plus 7 operational resilience & supply-chain threats,
/// with `RES-01` explicitly out-of-scope at the end (61/62 = 98.39%, residual 1.61%).
pub const THREAT_CATALOG_V2: [ThreatCatalogEntry; TOTAL_THREAT_CLASSES_V2] = [
    // L1 (10 threats)
    THREAT_CATALOG_V1[0],
    THREAT_CATALOG_V1[1],
    THREAT_CATALOG_V1[2],
    THREAT_CATALOG_V1[3],
    THREAT_CATALOG_V1[4],
    THREAT_CATALOG_V1[5],
    THREAT_CATALOG_V1[6],
    THREAT_CATALOG_V1[7],
    ThreatCatalogEntry {
        id: "L1-09",
        layer: "L1",
        slug: "tpm2_pcr_unexpected_drift",
        title: "TPM2 PCR unexpected drift detection & unsigned update rejection",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L1-10",
        layer: "L1",
        slug: "multinode_key_rotation_convergence",
        title: "4-node key rotation / revocation convergence & offline stale key block",
        is_out_of_scope_residual: false,
    },
    // L2 (7 threats)
    THREAT_CATALOG_V1[8],
    THREAT_CATALOG_V1[9],
    THREAT_CATALOG_V1[10],
    THREAT_CATALOG_V1[11],
    THREAT_CATALOG_V1[12],
    THREAT_CATALOG_V1[13],
    THREAT_CATALOG_V1[14],
    // L3 (9 threats)
    THREAT_CATALOG_V1[15],
    THREAT_CATALOG_V1[16],
    THREAT_CATALOG_V1[17],
    THREAT_CATALOG_V1[18],
    THREAT_CATALOG_V1[19],
    THREAT_CATALOG_V1[20],
    THREAT_CATALOG_V1[21],
    THREAT_CATALOG_V1[22],
    ThreatCatalogEntry {
        id: "L3-09",
        layer: "L3",
        slug: "dhcpv6_prefix_rekey_and_link_switch",
        title: "DHCPv6-PD prefix renumbering, DHCP renewal & link switch resilience",
        is_out_of_scope_residual: false,
    },
    // L4 (10 threats)
    THREAT_CATALOG_V1[23],
    THREAT_CATALOG_V1[24],
    THREAT_CATALOG_V1[25],
    THREAT_CATALOG_V1[26],
    THREAT_CATALOG_V1[27],
    THREAT_CATALOG_V1[28],
    THREAT_CATALOG_V1[29],
    THREAT_CATALOG_V1[30],
    ThreatCatalogEntry {
        id: "L4-09",
        layer: "L4",
        slug: "clock_rollback_and_sleep_wake_resilience",
        title: "Wall-clock rollback replay/TTL block & legitimate sleep-wake 0% FP",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L4-10",
        layer: "L4",
        slug: "upstream_transient_disconnect_and_wal_bound",
        title: "Upstream transient disconnect recovery & byte-bounded WAL auto-compaction",
        is_out_of_scope_residual: false,
    },
    // L5 (9 threats)
    THREAT_CATALOG_V1[31],
    THREAT_CATALOG_V1[32],
    THREAT_CATALOG_V1[33],
    THREAT_CATALOG_V1[34],
    THREAT_CATALOG_V1[35],
    THREAT_CATALOG_V1[36],
    THREAT_CATALOG_V1[37],
    THREAT_CATALOG_V1[38],
    THREAT_CATALOG_V1[39],
    // L6 (9 threats)
    THREAT_CATALOG_V1[40],
    THREAT_CATALOG_V1[41],
    THREAT_CATALOG_V1[42],
    THREAT_CATALOG_V1[43],
    THREAT_CATALOG_V1[44],
    THREAT_CATALOG_V1[45],
    THREAT_CATALOG_V1[46],
    ThreatCatalogEntry {
        id: "L6-08",
        layer: "L6",
        slug: "installed_binary_slsa_sha256_drift",
        title: "Installed binary SHA-256 / SLSA provenance 1-byte tamper drift detection",
        is_out_of_scope_residual: false,
    },
    ThreatCatalogEntry {
        id: "L6-09",
        layer: "L6",
        slug: "backup_recovery_manifest_tamper",
        title: "Offline backup / recovery manifest tamper rejection",
        is_out_of_scope_residual: false,
    },
    // L7 (7 threats)
    THREAT_CATALOG_V1[47],
    THREAT_CATALOG_V1[48],
    THREAT_CATALOG_V1[49],
    THREAT_CATALOG_V1[50],
    THREAT_CATALOG_V1[51],
    THREAT_CATALOG_V1[52],
    THREAT_CATALOG_V1[53],
    // Out-of-scope residual (1 threat class, explicitly excluded from covered)
    THREAT_CATALOG_V1[54],
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreatCoverageEntry {
    pub id: String,
    pub layer: String,
    pub slug: String,
    pub title: String,
    pub status: ThreatStatus,
    pub evidence_tier: EvidenceTier,
    pub source_artifact: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayerScoreSummary {
    pub layer: String,
    pub total: u32,
    pub covered: u32,
    pub unverified: u32,
    pub failed: u32,
    pub out_of_scope: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct HomeDefenseScorecardV1 {
    pub schema_version: String,
    pub generated_at_unix: u64,
    pub release_version: String,
    pub total_threats: u32,
    pub defendable_threats: u32,
    pub covered_threats: u32,
    pub unverified_threats: u32,
    pub failed_threats: u32,
    pub out_of_scope_threats: u32,
    pub coverage_pct_x100: u64,
    pub coverage_pct: f64,
    pub residual_pct_x100: u64,
    pub residual_pct: f64,
    pub tier1_count: u32,
    pub tier2_count: u32,
    pub tier3_count: u32,
    pub out_of_scope_count: u32,
    pub layer_summaries: Vec<LayerScoreSummary>,
    pub threats: Vec<ThreatCoverageEntry>,
    pub content_sha256: String,
    pub signature_hex: Option<String>,
}

fn is_lower_hex_exact(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_clean_field(field: &str, val: &str, max_len: usize) -> Result<(), String> {
    if val.len() > max_len || val.chars().any(|c| c.is_control()) {
        return Err(format!(
            "invalid {field}: exceeds {max_len} chars or contains control chars"
        ));
    }
    if contains_secret_like_token(val) {
        return Err(format!("refusing {field} containing secret-like token"));
    }
    if contains_local_path_leak(val) {
        return Err(format!(
            "refusing {field} containing local host filesystem path"
        ));
    }
    Ok(())
}

fn validate_source_artifact_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 96
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return Err(format!(
            "source_artifact must be a clean basename without paths (got `{trimmed}`)"
        ));
    }
    validate_clean_field("source_artifact", trimmed, 96)?;
    Ok(trimmed.to_owned())
}

fn read_regular_utf8_strict(path: &Path, max_bytes: u64) -> Result<String, String> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("refusing path containing `..`: {}", path.display()));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing symlink or non-regular file {}",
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
            "file {} invalid or exceeds {max_bytes} B limit",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "file {} exceeds {max_bytes} B limit",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
}

fn sort_json_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, val) in sorted {
                out.insert(k.clone(), sort_json_value(val));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

fn canonical_json_str(v: &Value) -> String {
    serde_json::to_string(&sort_json_value(v)).expect("serialize canonical JSON")
}

#[derive(Clone, Debug)]
struct PrimaryEvidenceBinding {
    status: ThreatStatus,
    tier: EvidenceTier,
    source_artifact: String,
    detail: String,
}

fn evaluate_primary_check_object(
    obj: &Map<String, Value>,
    default_source: &str,
) -> Result<PrimaryEvidenceBinding, String> {
    let source = match obj.get("source_artifact").and_then(Value::as_str) {
        Some(s) => validate_source_artifact_name(s)?,
        None => validate_source_artifact_name(default_source)?,
    };

    let tier = if let Some(t_str) = obj.get("evidence_tier").and_then(Value::as_str) {
        let parsed = EvidenceTier::parse_str(t_str)?;
        if parsed == EvidenceTier::OutOfScopeResidual {
            return Err("defendable threat cannot claim out_of_scope_residual tier".to_owned());
        }
        parsed
    } else if let Some(mode) = obj.get("execution_mode").and_then(Value::as_str) {
        EvidenceTier::from_execution_mode(mode)
            .ok_or_else(|| format!("unrecognized execution_mode `{mode}`"))?
    } else {
        return Ok(PrimaryEvidenceBinding {
            status: ThreatStatus::Unverified,
            tier: EvidenceTier::Tier3FormalUnit,
            source_artifact: source,
            detail: "missing evidence_tier or execution_mode".to_owned(),
        });
    };

    let Some(passed) = obj.get("passed").and_then(Value::as_bool) else {
        return Ok(PrimaryEvidenceBinding {
            status: ThreatStatus::Unverified,
            tier,
            source_artifact: source,
            detail: "missing boolean `passed` field".to_owned(),
        });
    };

    // Enforce concrete quantitative zero-leak / zero-bypass / zero-loss guardrails whenever present.
    let mut guardrail_failures: Vec<&'static str> = Vec::new();
    for (key, label) in [
        ("false_allows", "false_allows>0"),
        ("false_denies", "false_denies>0"),
        ("secret_leaked_bytes", "secret_leaked_bytes>0"),
        ("leak_bytes", "leak_bytes>0"),
        ("audit_entries_lost", "audit_entries_lost>0"),
        ("bypass_count", "bypass_count>0"),
        ("false_successes", "false_successes>0"),
    ] {
        if let Some(val) = obj.get(key) {
            match val.as_u64() {
                Some(0) => {}
                Some(_) => guardrail_failures.push(label),
                None => guardrail_failures.push("non_u64_guardrail"),
            }
        }
    }
    let has_min = obj.contains_key("min_threshold");
    let has_max = obj.contains_key("max_threshold");
    if has_min || has_max {
        match obj.get("metric_value").and_then(Value::as_f64) {
            Some(actual) if actual.is_finite() => {
                if let Some(raw_min) = obj.get("min_threshold") {
                    match raw_min.as_f64() {
                        Some(min_req) if min_req.is_finite() => {
                            if actual < min_req {
                                guardrail_failures.push("metric_below_min_threshold");
                            }
                        }
                        _ => guardrail_failures.push("invalid_min_threshold"),
                    }
                }
                if let Some(raw_max) = obj.get("max_threshold") {
                    match raw_max.as_f64() {
                        Some(max_req) if max_req.is_finite() => {
                            if actual > max_req {
                                guardrail_failures.push("metric_above_max_threshold");
                            }
                        }
                        _ => guardrail_failures.push("invalid_max_threshold"),
                    }
                }
            }
            _ => guardrail_failures.push("missing_or_invalid_metric_value"),
        }
    }

    let detail_raw = obj.get("detail").and_then(Value::as_str).unwrap_or(
        if passed && guardrail_failures.is_empty() {
            "primary_evidence_verified"
        } else {
            "primary_evidence_failed"
        },
    );
    validate_clean_field("detail", detail_raw, 256)?;

    if !passed || !guardrail_failures.is_empty() {
        let fail_detail = if guardrail_failures.is_empty() {
            detail_raw.to_owned()
        } else {
            format!("{detail_raw} ({})", guardrail_failures.join(", "))
        };
        return Ok(PrimaryEvidenceBinding {
            status: ThreatStatus::Failed,
            tier,
            source_artifact: source,
            detail: fail_detail,
        });
    }

    Ok(PrimaryEvidenceBinding {
        status: ThreatStatus::Covered,
        tier,
        source_artifact: source,
        detail: detail_raw.to_owned(),
    })
}

fn merge_supplemental_binding(
    bindings: &mut BTreeMap<String, PrimaryEvidenceBinding>,
    threat_id: &str,
    candidate: PrimaryEvidenceBinding,
) {
    match bindings.get(threat_id) {
        None => {
            bindings.insert(threat_id.to_owned(), candidate);
        }
        Some(existing) => {
            if candidate.status == ThreatStatus::Failed && existing.status != ThreatStatus::Failed {
                let mut detail = format!(
                    "supplemental_conflict_fail_closed: {} (overrode {}:{})",
                    candidate.detail,
                    existing.source_artifact,
                    existing.status.as_str()
                );
                if detail.len() > 256 {
                    let mut end = 256;
                    while end > 0 && !detail.is_char_boundary(end) {
                        end -= 1;
                    }
                    detail.truncate(end);
                }
                bindings.insert(
                    threat_id.to_owned(),
                    PrimaryEvidenceBinding {
                        status: ThreatStatus::Failed,
                        tier: candidate.tier,
                        source_artifact: candidate.source_artifact,
                        detail,
                    },
                );
            }
        }
    }
}

fn ingest_supplemental_artifact(
    filename: &str,
    val: &Value,
    bindings: &mut BTreeMap<String, PrimaryEvidenceBinding>,
) -> Result<(), String> {
    let Some(obj) = val.as_object() else {
        return Ok(());
    };
    let Some(schema) = obj.get("schema_version").and_then(Value::as_str) else {
        return Ok(());
    };
    let source = validate_source_artifact_name(filename)?;
    match schema {
        "veil-dr-offline-recovery-verify-report.v1" => {
            let ok = obj.get("verified_ok").and_then(Value::as_bool) == Some(true)
                && obj
                    .get("authority_signature_valid")
                    .and_then(Value::as_bool)
                    == Some(true)
                && obj.get("shares_hash_valid").and_then(Value::as_bool) == Some(true)
                && obj.get("key_reconstruction_valid").and_then(Value::as_bool) == Some(true)
                && obj.get("live_challenge_verified").and_then(Value::as_bool) == Some(true)
                && obj.get("secret_leaked_bytes").and_then(Value::as_u64) == Some(0);
            merge_supplemental_binding(
                bindings,
                "L1-08",
                PrimaryEvidenceBinding {
                    status: if ok {
                        ThreatStatus::Covered
                    } else {
                        ThreatStatus::Failed
                    },
                    tier: EvidenceTier::Tier3FormalUnit,
                    source_artifact: source,
                    detail: if ok {
                        "offline_recovery_kit_verified_zero_leak".to_owned()
                    } else {
                        "offline_recovery_kit_verification_failed".to_owned()
                    },
                },
            );
        }
        "veil-lan-inspect.v1" => {
            let readonly_ok = obj.get("readonly_enforced").and_then(Value::as_bool) == Some(true)
                && obj.get("mutated_host_state").and_then(Value::as_bool) == Some(false)
                && obj
                    .get("touches_physical_router_or_ufw")
                    .and_then(Value::as_bool)
                    == Some(false);
            let clean = obj.get("lockout_risk_detected").and_then(Value::as_bool) == Some(false);
            merge_supplemental_binding(
                bindings,
                "L3-08",
                PrimaryEvidenceBinding {
                    status: if readonly_ok && clean {
                        ThreatStatus::Covered
                    } else {
                        ThreatStatus::Failed
                    },
                    tier: EvidenceTier::Tier3FormalUnit,
                    source_artifact: source,
                    detail: if readonly_ok && clean {
                        "readonly_lan_self_lockout_clean".to_owned()
                    } else {
                        "readonly_lan_self_lockout_risk_or_violation".to_owned()
                    },
                },
            );
        }
        "veil-dr-drill-report.v1" => {
            let zero_leak = obj.get("secret_leaked_bytes").and_then(Value::as_u64) == Some(0);
            let lost_rejected = obj.get("restored_ok").and_then(Value::as_bool) == Some(true)
                && obj.get("lost_key_rejected").and_then(Value::as_bool) == Some(true)
                && obj.get("new_key_accepted").and_then(Value::as_bool) == Some(true)
                && zero_leak;
            let chain_ok = obj.get("audit_chain_intact").and_then(Value::as_bool) == Some(true)
                && obj.get("audit_entries_lost").and_then(Value::as_u64) == Some(0)
                && zero_leak;
            merge_supplemental_binding(
                bindings,
                "L6-06",
                PrimaryEvidenceBinding {
                    status: if lost_rejected {
                        ThreatStatus::Covered
                    } else {
                        ThreatStatus::Failed
                    },
                    tier: EvidenceTier::Tier3FormalUnit,
                    source_artifact: source.clone(),
                    detail: if lost_rejected {
                        "dr_drill_lost_key_rejected_and_new_key_accepted".to_owned()
                    } else {
                        "dr_drill_lost_key_rejection_failed".to_owned()
                    },
                },
            );
            merge_supplemental_binding(
                bindings,
                "L6-07",
                PrimaryEvidenceBinding {
                    status: if chain_ok {
                        ThreatStatus::Covered
                    } else {
                        ThreatStatus::Failed
                    },
                    tier: EvidenceTier::Tier3FormalUnit,
                    source_artifact: source,
                    detail: if chain_ok {
                        "dr_drill_audit_chain_intact_zero_entries_lost".to_owned()
                    } else {
                        "dr_drill_audit_chain_integrity_failed".to_owned()
                    },
                },
            );
        }
        "veil-lan-boundary.v1" if obj.contains_key("total_cases") => {
            let mode = obj
                .get("execution_mode")
                .and_then(Value::as_str)
                .unwrap_or("policy_model");
            let tier =
                EvidenceTier::from_execution_mode(mode).unwrap_or(EvidenceTier::Tier3FormalUnit);
            let ok = obj.get("all_passed").and_then(Value::as_bool) == Some(true)
                && obj.get("false_allows").and_then(Value::as_u64) == Some(0)
                && obj.get("false_denies").and_then(Value::as_u64) == Some(0)
                && obj.get("total_cases").and_then(Value::as_u64).unwrap_or(0) >= 28;
            for tid in ["L3-01", "L3-02", "L3-03", "L3-04"] {
                merge_supplemental_binding(
                    bindings,
                    tid,
                    PrimaryEvidenceBinding {
                        status: if ok {
                            ThreatStatus::Covered
                        } else {
                            ThreatStatus::Failed
                        },
                        tier,
                        source_artifact: source.clone(),
                        detail: if ok {
                            format!("lan_boundary_matrix_passed:{mode}")
                        } else {
                            "lan_boundary_matrix_failed".to_owned()
                        },
                    },
                );
            }
        }
        "veil-binary-drift-report.v1" => {
            let ok = obj.get("passed").and_then(Value::as_bool) == Some(true)
                && obj.get("drift_count").and_then(Value::as_u64) == Some(0)
                && obj
                    .get("checked_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    >= 1;
            let sums_sig_verified = obj
                .get("sums_signature_verified")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let declared_tier = obj
                .get("evidence_tier")
                .and_then(Value::as_str)
                .and_then(|s| EvidenceTier::parse_str(s).ok())
                .filter(|&t| t != EvidenceTier::OutOfScopeResidual)
                .unwrap_or(EvidenceTier::Tier3FormalUnit);
            // Never inflate an unsigned binary-drift report to Tier 1 physical hardware evidence.
            let tier = if declared_tier == EvidenceTier::Tier1PhysicalHardware && !sums_sig_verified
            {
                EvidenceTier::Tier3FormalUnit
            } else {
                declared_tier
            };
            merge_supplemental_binding(
                bindings,
                "L6-08",
                PrimaryEvidenceBinding {
                    status: if ok {
                        ThreatStatus::Covered
                    } else {
                        ThreatStatus::Failed
                    },
                    tier,
                    source_artifact: source,
                    detail: if ok {
                        "binary_slsa_sha256_drift_clean".to_owned()
                    } else {
                        "binary_slsa_sha256_drift_detected".to_owned()
                    },
                },
            );
        }
        _ => {}
    }
    Ok(())
}

fn build_defense_scorecard_internal(
    evidence_dir: &Path,
    signing_key: Option<&SigningKey>,
    now_unix: u64,
    schema_v2: bool,
) -> Result<HomeDefenseScorecardV1, String> {
    let (schema_version, catalog, total_classes, defendable_classes) = if schema_v2 {
        (
            DEFENSE_SCORECARD_SCHEMA_V2,
            &THREAT_CATALOG_V2[..],
            TOTAL_THREAT_CLASSES_V2,
            DEFENDABLE_THREAT_CLASSES_V2,
        )
    } else {
        (
            DEFENSE_SCORECARD_SCHEMA_V1,
            &THREAT_CATALOG_V1[..],
            TOTAL_THREAT_CLASSES,
            DEFENDABLE_THREAT_CLASSES,
        )
    };

    if now_unix == 0 {
        return Err("now_unix must be > 0".to_owned());
    }
    if evidence_dir
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("refusing evidence_dir containing `..`".to_owned());
    }
    let dir_meta = fs::symlink_metadata(evidence_dir)
        .map_err(|e| format!("stat evidence_dir {}: {e}", evidence_dir.display()))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err("evidence_dir must be a regular directory (not a symlink)".to_owned());
    }

    let primary_path = evidence_dir.join("evidence.json");
    let primary_raw = read_regular_utf8_strict(&primary_path, MAX_STATE_FILE_BYTES)?;
    if contains_secret_like_token(&primary_raw) || contains_local_path_leak(&primary_raw) {
        return Err(
            "refusing evidence.json containing secret-like token or local host filesystem path"
                .to_owned(),
        );
    }
    let primary_val: Value =
        serde_json::from_str(&primary_raw).map_err(|e| format!("parse evidence.json: {e}"))?;
    let primary_obj = primary_val
        .as_object()
        .ok_or_else(|| "evidence.json root must be a JSON object".to_owned())?;

    let release_version = primary_obj
        .get("release_version")
        .and_then(Value::as_str)
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_owned();
    validate_clean_field("release_version", &release_version, 64)?;

    let generated_at_unix = primary_obj
        .get("generated_at_unix")
        .and_then(Value::as_u64)
        .filter(|&ts| ts > 0)
        .unwrap_or(now_unix);

    // Map both threat ID and canonical slug -> threat ID for the selected schema catalog.
    let mut id_lookup: BTreeMap<&str, &str> = BTreeMap::new();
    for entry in catalog {
        id_lookup.insert(entry.id, entry.id);
        id_lookup.insert(entry.slug, entry.id);
    }

    let mut bindings: BTreeMap<String, PrimaryEvidenceBinding> = BTreeMap::new();

    if let Some(threats_obj) = primary_obj
        .get("threats")
        .or_else(|| primary_obj.get("checks"))
        .and_then(Value::as_object)
    {
        for (raw_key, raw_val) in threats_obj {
            let Some(&canonical_id) = id_lookup.get(raw_key.as_str()) else {
                continue;
            };
            if canonical_id == "RES-01" {
                // Out-of-scope residual can NEVER be overridden into covered.
                continue;
            }
            if bindings.contains_key(canonical_id) {
                return Err(format!(
                    "duplicate canonical threat entry `{canonical_id}` in evidence.json (key `{raw_key}`)"
                ));
            }
            let Some(check_obj) = raw_val.as_object() else {
                bindings.insert(
                    canonical_id.to_owned(),
                    PrimaryEvidenceBinding {
                        status: ThreatStatus::Failed,
                        tier: EvidenceTier::Tier3FormalUnit,
                        source_artifact: "evidence.json".to_owned(),
                        detail: "check entry must be a JSON object".to_owned(),
                    },
                );
                continue;
            };
            let binding = evaluate_primary_check_object(check_obj, "evidence.json")?;
            bindings.insert(canonical_id.to_owned(), binding);
        }
    }

    // Ingest optional supplemental JSON artifacts in deterministic sorted order.
    let mut extra_files: Vec<(String, std::path::PathBuf)> = Vec::new();
    let rd = fs::read_dir(evidence_dir)
        .map_err(|e| format!("read evidence_dir {}: {e}", evidence_dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname == "evidence.json" || !fname.ends_with(".json") {
            continue;
        }
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlink or non-regular file `{fname}` in evidence_dir"
            ));
        }
        extra_files.push((fname, path));
    }
    extra_files.sort_by(|a, b| a.0.cmp(&b.0));
    if extra_files.len() > MAX_EVIDENCE_FILES {
        return Err(format!(
            "evidence_dir exceeds maximum {MAX_EVIDENCE_FILES} supplemental JSON files"
        ));
    }
    for (fname, path) in extra_files {
        let raw = read_regular_utf8_strict(&path, MAX_STATE_FILE_BYTES)?;
        if contains_secret_like_token(&raw) || contains_local_path_leak(&raw) {
            return Err(format!(
                "refusing supplemental artifact `{fname}` containing secret or local host path"
            ));
        }
        let val: Value =
            serde_json::from_str(&raw).map_err(|e| format!("parse supplemental `{fname}`: {e}"))?;
        ingest_supplemental_artifact(&fname, &val, &mut bindings)?;
    }

    // Build all entries strictly from catalog + primary evidence bindings.
    let mut threats = Vec::with_capacity(total_classes);
    let mut covered_threats = 0u32;
    let mut unverified_threats = 0u32;
    let mut failed_threats = 0u32;
    let mut out_of_scope_threats = 0u32;
    let mut tier1_count = 0u32;
    let mut tier2_count = 0u32;
    let mut tier3_count = 0u32;

    let layer_order = ["L1", "L2", "L3", "L4", "L5", "L6", "L7", "RESIDUAL"];
    let mut layer_map: BTreeMap<&'static str, LayerScoreSummary> = BTreeMap::new();
    for l in layer_order {
        layer_map.insert(
            l,
            LayerScoreSummary {
                layer: l.to_owned(),
                total: 0,
                covered: 0,
                unverified: 0,
                failed: 0,
                out_of_scope: 0,
            },
        );
    }

    for item in catalog {
        let entry = if item.is_out_of_scope_residual {
            out_of_scope_threats += 1;
            ThreatCoverageEntry {
                id: item.id.to_owned(),
                layer: item.layer.to_owned(),
                slug: item.slug.to_owned(),
                title: item.title.to_owned(),
                status: ThreatStatus::OutOfScopeResidual,
                evidence_tier: EvidenceTier::OutOfScopeResidual,
                source_artifact: "out_of_scope_model".to_owned(),
                detail: "explicitly excluded from covered_threats: requires hardware/OS vendor security boundary".to_owned(),
            }
        } else if let Some(b) = bindings.get(item.id) {
            match b.status {
                ThreatStatus::Covered => {
                    covered_threats += 1;
                    match b.tier {
                        EvidenceTier::Tier1PhysicalHardware => tier1_count += 1,
                        EvidenceTier::Tier2IsolatedVm => tier2_count += 1,
                        EvidenceTier::Tier3FormalUnit => tier3_count += 1,
                        EvidenceTier::OutOfScopeResidual => {}
                    }
                }
                ThreatStatus::Unverified => unverified_threats += 1,
                ThreatStatus::Failed => failed_threats += 1,
                ThreatStatus::OutOfScopeResidual => unverified_threats += 1,
            }
            ThreatCoverageEntry {
                id: item.id.to_owned(),
                layer: item.layer.to_owned(),
                slug: item.slug.to_owned(),
                title: item.title.to_owned(),
                status: b.status,
                evidence_tier: b.tier,
                source_artifact: b.source_artifact.clone(),
                detail: b.detail.clone(),
            }
        } else {
            unverified_threats += 1;
            ThreatCoverageEntry {
                id: item.id.to_owned(),
                layer: item.layer.to_owned(),
                slug: item.slug.to_owned(),
                title: item.title.to_owned(),
                status: ThreatStatus::Unverified,
                evidence_tier: EvidenceTier::Tier3FormalUnit,
                source_artifact: "missing".to_owned(),
                detail: "no primary evidence entry bound for this threat class".to_owned(),
            }
        };

        if let Some(ls) = layer_map.get_mut(item.layer) {
            ls.total += 1;
            match entry.status {
                ThreatStatus::Covered => ls.covered += 1,
                ThreatStatus::Unverified => ls.unverified += 1,
                ThreatStatus::Failed => ls.failed += 1,
                ThreatStatus::OutOfScopeResidual => ls.out_of_scope += 1,
            }
        }
        threats.push(entry);
    }

    let total_threats = total_classes as u32;
    let defendable_threats = defendable_classes as u32;
    let coverage_pct_x100 =
        ((covered_threats as f64 / total_threats as f64) * 10_000.0).round() as u64;
    let coverage_pct = (coverage_pct_x100 as f64) / 100.0;
    let residual_pct_x100 = 10_000u64.saturating_sub(coverage_pct_x100);
    let residual_pct = (residual_pct_x100 as f64) / 100.0;

    let layer_summaries: Vec<LayerScoreSummary> = layer_order
        .iter()
        .filter_map(|l| layer_map.remove(l))
        .collect();

    let mut scorecard = HomeDefenseScorecardV1 {
        schema_version: schema_version.to_owned(),
        generated_at_unix,
        release_version,
        total_threats,
        defendable_threats,
        covered_threats,
        unverified_threats,
        failed_threats,
        out_of_scope_threats,
        coverage_pct_x100,
        coverage_pct,
        residual_pct_x100,
        residual_pct,
        tier1_count,
        tier2_count,
        tier3_count,
        out_of_scope_count: out_of_scope_threats,
        layer_summaries,
        threats,
        content_sha256: String::new(),
        signature_hex: None,
    };

    let canon_body = canonical_scorecard_body_json(&scorecard);
    scorecard.content_sha256 = encode_hex_lower(&Sha256::digest(canon_body.as_bytes()));
    if let Some(sk) = signing_key {
        let sign_bytes =
            scorecard_signing_bytes_for_schema(&scorecard.schema_version, &canon_body)?;
        let sig = sk.sign(&sign_bytes);
        scorecard.signature_hex = Some(encode_hex_lower(&sig.to_bytes()));
    }

    let vk = signing_key.map(SigningKey::verifying_key);
    verify_defense_scorecard(&scorecard, vk.as_ref())?;
    Ok(scorecard)
}

pub fn build_defense_scorecard(
    evidence_dir: &Path,
    signing_key: Option<&SigningKey>,
    now_unix: u64,
) -> Result<HomeDefenseScorecardV1, String> {
    build_defense_scorecard_internal(evidence_dir, signing_key, now_unix, false)
}

pub fn build_defense_scorecard_v2(
    evidence_dir: &Path,
    signing_key: Option<&SigningKey>,
    now_unix: u64,
) -> Result<HomeDefenseScorecardV1, String> {
    build_defense_scorecard_internal(evidence_dir, signing_key, now_unix, true)
}

pub fn canonical_scorecard_body_json(sc: &HomeDefenseScorecardV1) -> String {
    let layers_json: Vec<Value> = sc
        .layer_summaries
        .iter()
        .map(|l| {
            json!({
                "layer": l.layer,
                "total": l.total,
                "covered": l.covered,
                "unverified": l.unverified,
                "failed": l.failed,
                "out_of_scope": l.out_of_scope,
            })
        })
        .collect();
    let threats_json: Vec<Value> = sc
        .threats
        .iter()
        .map(|t| {
            json!({
                "id": t.id,
                "layer": t.layer,
                "slug": t.slug,
                "title": t.title,
                "status": t.status.as_str(),
                "evidence_tier": t.evidence_tier.as_str(),
                "source_artifact": t.source_artifact,
                "detail": t.detail,
            })
        })
        .collect();
    let body = json!({
        "schema_version": sc.schema_version,
        "generated_at_unix": sc.generated_at_unix,
        "release_version": sc.release_version,
        "total_threats": sc.total_threats,
        "defendable_threats": sc.defendable_threats,
        "covered_threats": sc.covered_threats,
        "unverified_threats": sc.unverified_threats,
        "failed_threats": sc.failed_threats,
        "out_of_scope_threats": sc.out_of_scope_threats,
        "coverage_pct_x100": sc.coverage_pct_x100,
        "coverage_pct": (sc.coverage_pct_x100 as f64) / 100.0,
        "residual_pct_x100": sc.residual_pct_x100,
        "residual_pct": (sc.residual_pct_x100 as f64) / 100.0,
        "tier1_count": sc.tier1_count,
        "tier2_count": sc.tier2_count,
        "tier3_count": sc.tier3_count,
        "out_of_scope_count": sc.out_of_scope_count,
        "layer_summaries": layers_json,
        "threats": threats_json,
    });
    canonical_json_str(&body)
}

pub fn scorecard_signing_bytes(canonical_body: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(DEFENSE_SCORECARD_DOMAIN_V1.len() + canonical_body.len());
    out.extend_from_slice(DEFENSE_SCORECARD_DOMAIN_V1);
    out.extend_from_slice(canonical_body.as_bytes());
    out
}

pub fn scorecard_signing_bytes_for_schema(
    schema_version: &str,
    canonical_body: &str,
) -> Result<Vec<u8>, String> {
    let domain = match schema_version {
        DEFENSE_SCORECARD_SCHEMA_V1 => DEFENSE_SCORECARD_DOMAIN_V1,
        DEFENSE_SCORECARD_SCHEMA_V2 => DEFENSE_SCORECARD_DOMAIN_V2,
        other => {
            return Err(format!(
                "unsupported defense scorecard schema_version `{other}`"
            ));
        }
    };
    let mut out = Vec::with_capacity(domain.len() + canonical_body.len());
    out.extend_from_slice(domain);
    out.extend_from_slice(canonical_body.as_bytes());
    Ok(out)
}

pub fn verify_defense_scorecard(
    sc: &HomeDefenseScorecardV1,
    verifying_key: Option<&VerifyingKey>,
) -> Result<(), String> {
    let (catalog, expected_total, expected_defendable) = match sc.schema_version.as_str() {
        DEFENSE_SCORECARD_SCHEMA_V1 => (
            &THREAT_CATALOG_V1[..],
            TOTAL_THREAT_CLASSES,
            DEFENDABLE_THREAT_CLASSES,
        ),
        DEFENSE_SCORECARD_SCHEMA_V2 => (
            &THREAT_CATALOG_V2[..],
            TOTAL_THREAT_CLASSES_V2,
            DEFENDABLE_THREAT_CLASSES_V2,
        ),
        other => {
            return Err(format!(
                "unsupported defense scorecard schema_version `{other}`"
            ));
        }
    };
    if sc.generated_at_unix == 0 {
        return Err("generated_at_unix must be > 0".to_owned());
    }
    validate_clean_field("release_version", &sc.release_version, 64)?;
    if sc.total_threats as usize != expected_total
        || sc.defendable_threats as usize != expected_defendable
        || sc.threats.len() != expected_total
    {
        return Err(format!(
            "defense scorecard must contain exactly {expected_total} threats ({expected_defendable} defendable)"
        ));
    }

    let mut seen_ids = BTreeSet::new();
    let mut covered = 0u32;
    let mut unverified = 0u32;
    let mut failed = 0u32;
    let mut oos = 0u32;
    let mut t1 = 0u32;
    let mut t2 = 0u32;
    let mut t3 = 0u32;
    let layer_order = ["L1", "L2", "L3", "L4", "L5", "L6", "L7", "RESIDUAL"];
    let mut layer_map: BTreeMap<&'static str, LayerScoreSummary> = BTreeMap::new();
    for l in layer_order {
        layer_map.insert(
            l,
            LayerScoreSummary {
                layer: l.to_owned(),
                total: 0,
                covered: 0,
                unverified: 0,
                failed: 0,
                out_of_scope: 0,
            },
        );
    }

    for (idx, t) in sc.threats.iter().enumerate() {
        let expected = &catalog[idx];
        if t.id != expected.id || t.layer != expected.layer || t.slug != expected.slug {
            return Err(format!(
                "threat catalog mismatch at index {idx}: expected {}, got {}",
                expected.id, t.id
            ));
        }
        if !seen_ids.insert(t.id.as_str()) {
            return Err(format!("duplicate threat id `{}`", t.id));
        }
        validate_clean_field("title", &t.title, 160)?;
        validate_source_artifact_name(&t.source_artifact)?;
        validate_clean_field("detail", &t.detail, 256)?;

        if expected.is_out_of_scope_residual {
            if t.status != ThreatStatus::OutOfScopeResidual
                || t.evidence_tier != EvidenceTier::OutOfScopeResidual
            {
                return Err(format!(
                    "{} must strictly have status=out_of_scope_residual and evidence_tier=out_of_scope_residual",
                    t.id
                ));
            }
            oos += 1;
        } else {
            if t.status == ThreatStatus::OutOfScopeResidual
                || t.evidence_tier == EvidenceTier::OutOfScopeResidual
            {
                return Err(format!(
                    "defendable threat {} must not use out_of_scope_residual",
                    t.id
                ));
            }
            match t.status {
                ThreatStatus::Covered => {
                    covered += 1;
                    match t.evidence_tier {
                        EvidenceTier::Tier1PhysicalHardware => t1 += 1,
                        EvidenceTier::Tier2IsolatedVm => t2 += 1,
                        EvidenceTier::Tier3FormalUnit => t3 += 1,
                        EvidenceTier::OutOfScopeResidual => {}
                    }
                }
                ThreatStatus::Unverified => unverified += 1,
                ThreatStatus::Failed => failed += 1,
                ThreatStatus::OutOfScopeResidual => {}
            }
        }
        if let Some(ls) = layer_map.get_mut(expected.layer) {
            ls.total += 1;
            match t.status {
                ThreatStatus::Covered => ls.covered += 1,
                ThreatStatus::Unverified => ls.unverified += 1,
                ThreatStatus::Failed => ls.failed += 1,
                ThreatStatus::OutOfScopeResidual => ls.out_of_scope += 1,
            }
        }
    }

    let expected_layer_summaries: Vec<LayerScoreSummary> = layer_order
        .iter()
        .filter_map(|l| layer_map.remove(l))
        .collect();
    if sc.layer_summaries != expected_layer_summaries {
        return Err(
            "defense scorecard layer_summaries do not match recomputed per-layer threat totals"
                .to_owned(),
        );
    }

    if sc.covered_threats != covered
        || sc.unverified_threats != unverified
        || sc.failed_threats != failed
        || sc.out_of_scope_threats != oos
        || sc.out_of_scope_count != oos
        || sc.tier1_count != t1
        || sc.tier2_count != t2
        || sc.tier3_count != t3
    {
        return Err("defense scorecard aggregate counters do not match threat rows".to_owned());
    }
    let expected_cov_x100 = ((covered as f64 / sc.total_threats as f64) * 10_000.0).round() as u64;
    if sc.coverage_pct_x100 != expected_cov_x100 {
        return Err(format!(
            "coverage_pct_x100 mismatch: declared={} computed={expected_cov_x100}",
            sc.coverage_pct_x100
        ));
    }
    if !sc.coverage_pct.is_finite()
        || sc.coverage_pct.to_bits() != ((sc.coverage_pct_x100 as f64) / 100.0).to_bits()
    {
        return Err("coverage_pct does not match coverage_pct_x100".to_owned());
    }
    let expected_res_x100 = 10_000u64.saturating_sub(expected_cov_x100);
    if sc.residual_pct_x100 != expected_res_x100
        || !sc.residual_pct.is_finite()
        || sc.residual_pct.to_bits() != ((sc.residual_pct_x100 as f64) / 100.0).to_bits()
    {
        return Err("residual_pct does not match residual_pct_x100".to_owned());
    }

    if !is_lower_hex_exact(&sc.content_sha256, 64) {
        return Err("content_sha256 must be 64 lowercase hex chars".to_owned());
    }
    let canon_body = canonical_scorecard_body_json(sc);
    if contains_secret_like_token(&canon_body) || contains_local_path_leak(&canon_body) {
        return Err("refusing scorecard containing secret or local host path".to_owned());
    }
    let expected_sha = encode_hex_lower(&Sha256::digest(canon_body.as_bytes()));
    if sc.content_sha256 != expected_sha {
        return Err(format!(
            "content_sha256 tamper mismatch: expected={expected_sha} actual={}",
            sc.content_sha256
        ));
    }

    match (&sc.signature_hex, verifying_key) {
        (Some(sig_hex), Some(vk)) => {
            if !is_lower_hex_exact(sig_hex, 128) {
                return Err("signature_hex must be 128 lowercase hex chars".to_owned());
            }
            let sig_bytes = decode_hex_fixed::<64>(sig_hex)?;
            let sig = Signature::from_bytes(&sig_bytes);
            let sign_bytes = scorecard_signing_bytes_for_schema(&sc.schema_version, &canon_body)?;
            vk.verify_strict(&sign_bytes, &sig)
                .map_err(|_| "defense scorecard Ed25519 signature invalid".to_owned())?;
        }
        (None, Some(_)) => {
            return Err(
                "scorecard is unsigned while signature verification was requested".to_owned(),
            );
        }
        (Some(sig_hex), None) => {
            if !is_lower_hex_exact(sig_hex, 128) {
                return Err("signature_hex must be 128 lowercase hex chars".to_owned());
            }
        }
        (None, None) => {}
    }

    Ok(())
}

impl HomeDefenseScorecardV1 {
    pub fn to_json_value(&self) -> Value {
        let layers_json: Vec<Value> = self
            .layer_summaries
            .iter()
            .map(|l| {
                json!({
                    "layer": l.layer,
                    "total": l.total,
                    "covered": l.covered,
                    "unverified": l.unverified,
                    "failed": l.failed,
                    "out_of_scope": l.out_of_scope,
                })
            })
            .collect();
        let threats_json: Vec<Value> = self
            .threats
            .iter()
            .map(|t| {
                json!({
                    "id": t.id,
                    "layer": t.layer,
                    "slug": t.slug,
                    "title": t.title,
                    "status": t.status.as_str(),
                    "evidence_tier": t.evidence_tier.as_str(),
                    "source_artifact": t.source_artifact,
                    "detail": t.detail,
                })
            })
            .collect();
        json!({
            "schema_version": self.schema_version,
            "generated_at_unix": self.generated_at_unix,
            "release_version": self.release_version,
            "total_threats": self.total_threats,
            "defendable_threats": self.defendable_threats,
            "covered_threats": self.covered_threats,
            "unverified_threats": self.unverified_threats,
            "failed_threats": self.failed_threats,
            "out_of_scope_threats": self.out_of_scope_threats,
            "coverage_pct_x100": self.coverage_pct_x100,
            "coverage_pct": (self.coverage_pct_x100 as f64) / 100.0,
            "residual_pct_x100": self.residual_pct_x100,
            "residual_pct": (self.residual_pct_x100 as f64) / 100.0,
            "tier1_count": self.tier1_count,
            "tier2_count": self.tier2_count,
            "tier3_count": self.tier3_count,
            "out_of_scope_count": self.out_of_scope_count,
            "layer_summaries": layers_json,
            "threats": threats_json,
            "content_sha256": self.content_sha256,
            "signature_hex": self.signature_hex,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "defense scorecard root must be a JSON object".to_owned())?;
        const ALLOWED: &[&str] = &[
            "schema_version",
            "generated_at_unix",
            "release_version",
            "total_threats",
            "defendable_threats",
            "covered_threats",
            "unverified_threats",
            "failed_threats",
            "out_of_scope_threats",
            "coverage_pct_x100",
            "coverage_pct",
            "residual_pct_x100",
            "residual_pct",
            "tier1_count",
            "tier2_count",
            "tier3_count",
            "out_of_scope_count",
            "layer_summaries",
            "threats",
            "content_sha256",
            "signature_hex",
        ];
        for k in obj.keys() {
            if !ALLOWED.contains(&k.as_str()) {
                return Err(format!("unexpected defense scorecard field `{k}`"));
            }
        }
        let get_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("missing or non-string `{k}`"))
        };
        let get_u64 = |k: &str| -> Result<u64, String> {
            obj.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("missing or non-u64 `{k}`"))
        };
        let get_u32 = |k: &str| -> Result<u32, String> {
            u32::try_from(get_u64(k)?).map_err(|_| format!("`{k}` out of u32 range"))
        };
        let get_f64 = |k: &str| -> Result<f64, String> {
            obj.get(k)
                .and_then(Value::as_f64)
                .filter(|f| f.is_finite())
                .ok_or_else(|| format!("missing or non-finite f64 `{k}`"))
        };

        let layers_arr = obj
            .get("layer_summaries")
            .and_then(Value::as_array)
            .ok_or_else(|| "missing or non-array `layer_summaries`".to_owned())?;
        let mut layer_summaries = Vec::with_capacity(layers_arr.len());
        const LAYER_ALLOWED: &[&str] = &[
            "layer",
            "total",
            "covered",
            "unverified",
            "failed",
            "out_of_scope",
        ];
        for (idx, item) in layers_arr.iter().enumerate() {
            let lobj = item
                .as_object()
                .ok_or_else(|| format!("layer_summaries[{idx}] must be an object"))?;
            for k in lobj.keys() {
                if !LAYER_ALLOWED.contains(&k.as_str()) {
                    return Err(format!("unexpected layer_summaries[{idx}] field `{k}`"));
                }
            }
            let l_u32 = |k: &str| -> Result<u32, String> {
                let n = lobj
                    .get(k)
                    .and_then(Value::as_u64)
                    .ok_or_else(|| format!("missing u64 layer_summaries[{idx}].{k}"))?;
                u32::try_from(n).map_err(|_| format!("layer_summaries[{idx}].{k} overflow"))
            };
            layer_summaries.push(LayerScoreSummary {
                layer: lobj
                    .get("layer")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .ok_or_else(|| format!("missing string layer_summaries[{idx}].layer"))?,
                total: l_u32("total")?,
                covered: l_u32("covered")?,
                unverified: l_u32("unverified")?,
                failed: l_u32("failed")?,
                out_of_scope: l_u32("out_of_scope")?,
            });
        }

        let threats_arr = obj
            .get("threats")
            .and_then(Value::as_array)
            .ok_or_else(|| "missing or non-array `threats`".to_owned())?;
        let mut threats = Vec::with_capacity(threats_arr.len());
        const THREAT_ALLOWED: &[&str] = &[
            "id",
            "layer",
            "slug",
            "title",
            "status",
            "evidence_tier",
            "source_artifact",
            "detail",
        ];
        for (idx, item) in threats_arr.iter().enumerate() {
            let tobj = item
                .as_object()
                .ok_or_else(|| format!("threats[{idx}] must be an object"))?;
            for k in tobj.keys() {
                if !THREAT_ALLOWED.contains(&k.as_str()) {
                    return Err(format!("unexpected threats[{idx}] field `{k}`"));
                }
            }
            let ts = |k: &str| -> Result<String, String> {
                tobj.get(k)
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .ok_or_else(|| format!("missing string threats[{idx}].{k}"))
            };
            threats.push(ThreatCoverageEntry {
                id: ts("id")?,
                layer: ts("layer")?,
                slug: ts("slug")?,
                title: ts("title")?,
                status: ThreatStatus::parse_str(&ts("status")?)?,
                evidence_tier: EvidenceTier::parse_str(&ts("evidence_tier")?)?,
                source_artifact: ts("source_artifact")?,
                detail: ts("detail")?,
            });
        }

        let signature_hex = match obj.get("signature_hex") {
            Some(Value::Null) | None => None,
            Some(val) => Some(
                val.as_str()
                    .ok_or_else(|| "signature_hex must be string or null".to_owned())?
                    .to_owned(),
            ),
        };

        Ok(Self {
            schema_version: get_str("schema_version")?,
            generated_at_unix: get_u64("generated_at_unix")?,
            release_version: get_str("release_version")?,
            total_threats: get_u32("total_threats")?,
            defendable_threats: get_u32("defendable_threats")?,
            covered_threats: get_u32("covered_threats")?,
            unverified_threats: get_u32("unverified_threats")?,
            failed_threats: get_u32("failed_threats")?,
            out_of_scope_threats: get_u32("out_of_scope_threats")?,
            coverage_pct_x100: get_u64("coverage_pct_x100")?,
            coverage_pct: get_f64("coverage_pct")?,
            residual_pct_x100: get_u64("residual_pct_x100")?,
            residual_pct: get_f64("residual_pct")?,
            tier1_count: get_u32("tier1_count")?,
            tier2_count: get_u32("tier2_count")?,
            tier3_count: get_u32("tier3_count")?,
            out_of_scope_count: get_u32("out_of_scope_count")?,
            layer_summaries,
            threats,
            content_sha256: get_str("content_sha256")?,
            signature_hex,
        })
    }
}

pub fn render_defense_scorecard_markdown(sc: &HomeDefenseScorecardV1) -> String {
    let mut out = String::with_capacity(8192);
    let version_label = if sc.schema_version == DEFENSE_SCORECARD_SCHEMA_V2 {
        "v2"
    } else {
        "v1"
    };
    out.push_str(&format!(
        "# Veil Home Defense Scorecard {version_label}\n\n"
    ));
    out.push_str("## Summary\n\n");
    out.push_str("| Metric | Value |\n");
    out.push_str("| --- | --- |\n");
    out.push_str(&format!("| Schema | `{}` |\n", sc.schema_version));
    out.push_str(&format!("| Release Version | `{}` |\n", sc.release_version));
    out.push_str(&format!(
        "| Generated At (Unix) | `{}` |\n",
        sc.generated_at_unix
    ));
    out.push_str(&format!(
        "| Threat Coverage | **{}/{} ({:.2}%)** |\n",
        sc.covered_threats, sc.total_threats, sc.coverage_pct
    ));
    out.push_str(&format!(
        "| Defendable Covered | {}/{} |\n",
        sc.covered_threats, sc.defendable_threats
    ));
    out.push_str(&format!(
        "| Unverified Threats | {} |\n",
        sc.unverified_threats
    ));
    out.push_str(&format!("| Failed Threats | {} |\n", sc.failed_threats));
    out.push_str(&format!(
        "| Out-of-Scope Residual | {} ({:.2}%) |\n",
        sc.out_of_scope_threats, sc.residual_pct
    ));
    out.push_str(&format!("| Content SHA-256 | `{}` |\n", sc.content_sha256));
    out.push_str(&format!(
        "| Ed25519 Signed | `{}` |\n\n",
        sc.signature_hex.is_some()
    ));

    out.push_str("## Evidence Tier Breakdown\n\n");
    out.push_str("| Evidence Tier | Count |\n");
    out.push_str("| --- | ---: |\n");
    out.push_str(&format!(
        "| Tier 1 — Physical Hardware (`tier1_physical_hardware`) | {} |\n",
        sc.tier1_count
    ));
    out.push_str(&format!(
        "| Tier 2 — Isolated VM / Netns (`tier2_isolated_vm`) | {} |\n",
        sc.tier2_count
    ));
    out.push_str(&format!(
        "| Tier 3 — Formal / Unit (`tier3_formal_unit`) | {} |\n",
        sc.tier3_count
    ));
    out.push_str(&format!(
        "| Out-of-Scope Residual (`out_of_scope_residual`) | {} |\n\n",
        sc.out_of_scope_count
    ));

    out.push_str("## Layer Summary (L1..L7 + Residual)\n\n");
    out.push_str("| Layer | Covered | Unverified | Failed | Out-of-Scope | Total |\n");
    out.push_str("| --- | ---: | ---: | ---: | ---: | ---: |\n");
    for ls in &sc.layer_summaries {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            ls.layer, ls.covered, ls.unverified, ls.failed, ls.out_of_scope, ls.total
        ));
    }
    out.push('\n');

    out.push_str(&format!(
        "## {}-Threat Primary Evidence Matrix\n\n",
        sc.total_threats
    ));
    out.push_str(
        "| ID | Layer | Threat Class | Status | Evidence Tier | Source Artifact | Detail |\n",
    );
    out.push_str("| --- | --- | --- | --- | --- | --- | --- |\n");
    for t in &sc.threats {
        out.push_str(&format!(
            "| `{}` | {} | {} | `{}` | `{}` | `{}` | {} |\n",
            t.id,
            t.layer,
            t.title,
            t.status.as_str(),
            t.evidence_tier.as_str(),
            t.source_artifact,
            t.detail.replace('|', "/")
        ));
    }
    out.push('\n');

    let max_cov_x100 =
        ((sc.defendable_threats as f64 / sc.total_threats as f64) * 10_000.0).round() as u64;
    let max_cov_pct = (max_cov_x100 as f64) / 100.0;
    let min_res_pct = (10_000u64.saturating_sub(max_cov_x100) as f64) / 100.0;
    out.push_str("## Honest Out-of-Scope Residual Boundary\n\n");
    out.push_str("- **`RES-01`** (Host OS kernel 0-day / pre-existing root compromise / physical theft of unlocked hardware) is explicitly marked `out_of_scope_residual` and excluded from `covered_threats`.\n");
    out.push_str(&format!(
        "- Maximum honest coverage across all {} modeled threat classes is therefore `{}/{} = {:.2}%`, with `{:.2}%` residual risk transparently reported rather than concealed.\n",
        sc.total_threats, sc.defendable_threats, sc.total_threats, max_cov_pct, min_res_pct
    ));
    out
}

pub fn write_defense_scorecard_files(
    sc: &HomeDefenseScorecardV1,
    json_out: &Path,
    markdown_out: Option<&Path>,
) -> Result<(), String> {
    let serialized = serde_json::to_string_pretty(&sc.to_json_value())
        .map_err(|e| format!("serialize defense scorecard: {e}"))?;
    if contains_secret_like_token(&serialized) || contains_local_path_leak(&serialized) {
        return Err("refusing scorecard JSON containing secret or local host path".to_owned());
    }
    write_dr_atomic_0600(json_out, format!("{serialized}\n").as_bytes())?;

    if let Some(md_path) = markdown_out {
        let md = render_defense_scorecard_markdown(sc);
        if contains_secret_like_token(&md) || contains_local_path_leak(&md) {
            return Err(
                "refusing scorecard Markdown containing secret or local host path".to_owned(),
            );
        }
        write_dr_atomic_0600(md_path, md.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_full_54_evidence_dir(dir: &Path) {
        fs::create_dir_all(dir).unwrap();
        let mut threats_map = Map::new();
        for (idx, item) in THREAT_CATALOG_V1.iter().enumerate() {
            if item.is_out_of_scope_residual {
                continue;
            }
            let tier = match idx % 3 {
                0 => "tier1_physical_hardware",
                1 => "tier2_isolated_vm",
                _ => "tier3_formal_unit",
            };
            threats_map.insert(
                item.id.to_owned(),
                json!({
                    "passed": true,
                    "evidence_tier": tier,
                    "source_artifact": format!("probe-{}.json", item.id.to_ascii_lowercase()),
                    "false_allows": 0,
                    "secret_leaked_bytes": 0,
                    "detail": "verified_by_primary_run"
                }),
            );
        }
        let doc = json!({
            "generated_at_unix": 1_800_000_500u64,
            "release_version": "0.26.0",
            "threats": threats_map,
        });
        fs::write(
            dir.join("evidence.json"),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn builds_verifies_55_threat_scorecard_at_98_18_pct_and_rejects_inflation_or_tamper() {
        let base = std::env::temp_dir().join(format!(
            "veil-defense-scorecard-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        write_full_54_evidence_dir(&base);

        let sk = SigningKey::from_bytes(&[71u8; 32]);
        let vk = sk.verifying_key();
        let sc = build_defense_scorecard(&base, Some(&sk), 1_800_000_500).unwrap();

        assert_eq!(sc.total_threats, 55);
        assert_eq!(sc.defendable_threats, 54);
        assert_eq!(sc.covered_threats, 54);
        assert_eq!(sc.unverified_threats, 0);
        assert_eq!(sc.failed_threats, 0);
        assert_eq!(sc.out_of_scope_threats, 1);
        assert_eq!(sc.coverage_pct_x100, 9818);
        assert!((sc.coverage_pct - 98.18).abs() < 1e-6);
        assert_eq!(sc.residual_pct_x100, 182);
        assert_eq!(sc.tier1_count + sc.tier2_count + sc.tier3_count, 54);
        assert_eq!(sc.out_of_scope_count, 1);

        // Roundtrip JSON & strict Ed25519 signature verification.
        let val = sc.to_json_value();
        let parsed = HomeDefenseScorecardV1::from_json_value(&val).unwrap();
        verify_defense_scorecard(&parsed, Some(&vk)).unwrap();

        // Markdown rendering includes 55 rows and honest RES-01 out-of-scope section.
        let md = render_defense_scorecard_markdown(&sc);
        assert!(md.contains("54/55 (98.18%)"));
        assert!(md.contains("`RES-01`"));
        assert!(md.contains("Honest Out-of-Scope Residual Boundary"));
        assert!(!contains_secret_like_token(&md));
        assert!(!contains_local_path_leak(&md));

        // Tamper 1 field -> verify must fail closed!
        let mut tampered = parsed;
        tampered.covered_threats = 55;
        assert!(verify_defense_scorecard(&tampered, Some(&vk)).is_err());

        // Missing evidence entry -> marked unverified, NOT hardcoded covered!
        let partial_dir = base.join("partial");
        fs::create_dir_all(&partial_dir).unwrap();
        fs::write(
            partial_dir.join("evidence.json"),
            serde_json::to_string_pretty(&json!({
                "generated_at_unix": 1_800_000_500u64,
                "threats": {
                    "L1-01": {
                        "passed": true,
                        "evidence_tier": "tier1_physical_hardware",
                        "source_artifact": "l1.json"
                    },
                    "L2-01": {
                        "passed": true,
                        "evidence_tier": "tier2_isolated_vm",
                        "source_artifact": "l2.json",
                        "secret_leaked_bytes": 16
                    },
                    "RES-01": {
                        "passed": true,
                        "evidence_tier": "tier1_physical_hardware",
                        "source_artifact": "fake.json"
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let partial = build_defense_scorecard(&partial_dir, None, 1_800_000_500).unwrap();
        assert_eq!(partial.covered_threats, 1);
        assert_eq!(partial.failed_threats, 1); // L2-01 failed because secret_leaked_bytes == 16
        assert_eq!(partial.unverified_threats, 52);
        assert_eq!(partial.out_of_scope_threats, 1); // RES-01 cannot be inflated

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn binds_supplemental_artifacts_for_lv73_lv76_and_rejects_local_path_leaks() {
        let base = std::env::temp_dir().join(format!(
            "veil-defense-scorecard-supp-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(
            base.join("evidence.json"),
            serde_json::to_string_pretty(&json!({
                "generated_at_unix": 1_800_000_600u64,
                "threats": {}
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            base.join("dr-offline-verify.json"),
            serde_json::to_string_pretty(&json!({
                "schema_version": "veil-dr-offline-recovery-verify-report.v1",
                "verified_ok": true,
                "authority_signature_valid": true,
                "shares_hash_valid": true,
                "key_reconstruction_valid": true,
                "live_challenge_verified": true,
                "secret_leaked_bytes": 0
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            base.join("lan-inspect.json"),
            serde_json::to_string_pretty(&json!({
                "schema_version": "veil-lan-inspect.v1",
                "readonly_enforced": true,
                "mutated_host_state": false,
                "touches_physical_router_or_ufw": false,
                "lockout_risk_detected": false
            }))
            .unwrap(),
        )
        .unwrap();
        let sc = build_defense_scorecard(&base, None, 1_800_000_600).unwrap();
        assert_eq!(sc.covered_threats, 2);
        let l1_08 = sc.threats.iter().find(|t| t.id == "L1-08").unwrap();
        assert_eq!(l1_08.status, ThreatStatus::Covered);
        let l3_08 = sc.threats.iter().find(|t| t.id == "L3-08").unwrap();
        assert_eq!(l3_08.status, ThreatStatus::Covered);

        // Local host path leak inside evidence.json must fail closed.
        let leaky_dir = base.join("leaky");
        fs::create_dir_all(&leaky_dir).unwrap();
        fs::write(
            leaky_dir.join("evidence.json"),
            serde_json::to_string_pretty(&json!({
                "generated_at_unix": 1_800_000_600u64,
                "threats": {
                    "L1-01": {
                        "passed": true,
                        "evidence_tier": "tier1_physical_hardware",
                        "source_artifact": "l1.json",
                        "detail": "stored in /Users/alice/secret"
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(build_defense_scorecard(&leaky_dir, None, 1_800_000_600).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r1_09_rejects_forged_layer_summaries_missing_metric_value_duplicate_ids_and_unknown_nested_fields()
     {
        let base = std::env::temp_dir().join(format!(
            "veil-defense-scorecard-r1-09-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        write_full_54_evidence_dir(&base);

        let sk = SigningKey::from_bytes(&[79u8; 32]);
        let vk = sk.verifying_key();
        let sc = build_defense_scorecard(&base, Some(&sk), 1_800_000_500).unwrap();

        // 1. Forged layer_summaries (even with recomputed content_sha256 & signature!) must fail closed.
        let mut forged_layers = sc.clone();
        forged_layers.layer_summaries[0].covered = 0;
        let forged_body = canonical_scorecard_body_json(&forged_layers);
        forged_layers.content_sha256 = encode_hex_lower(&Sha256::digest(forged_body.as_bytes()));
        forged_layers.signature_hex = Some(encode_hex_lower(
            &sk.sign(&scorecard_signing_bytes(&forged_body)).to_bytes(),
        ));
        let err = verify_defense_scorecard(&forged_layers, Some(&vk)).unwrap_err();
        assert!(err.contains("layer_summaries"), "unexpected err: {err}");

        // Missing layer in layer_summaries must also fail closed.
        let mut missing_layer = sc.clone();
        missing_layer.layer_summaries.pop();
        let missing_body = canonical_scorecard_body_json(&missing_layer);
        missing_layer.content_sha256 = encode_hex_lower(&Sha256::digest(missing_body.as_bytes()));
        missing_layer.signature_hex = None;
        assert!(verify_defense_scorecard(&missing_layer, None).is_err());

        // 2. min_threshold or max_threshold without valid numeric metric_value must fail guardrail!
        let metric_dir = base.join("metric-missing");
        fs::create_dir_all(&metric_dir).unwrap();
        fs::write(
            metric_dir.join("evidence.json"),
            serde_json::to_string_pretty(&json!({
                "generated_at_unix": 1_800_000_500u64,
                "threats": {
                    "L1-01": {
                        "passed": true,
                        "evidence_tier": "tier1_physical_hardware",
                        "source_artifact": "m1.json",
                        "min_threshold": 98.0
                    },
                    "L1-02": {
                        "passed": true,
                        "evidence_tier": "tier1_physical_hardware",
                        "source_artifact": "m2.json",
                        "max_threshold": 0.0,
                        "metric_value": "not-a-number"
                    },
                    "L1-03": {
                        "passed": true,
                        "evidence_tier": "tier1_physical_hardware",
                        "source_artifact": "m3.json",
                        "min_threshold": 98.0,
                        "metric_value": null
                    },
                    "L1-04": {
                        "passed": true,
                        "evidence_tier": "tier1_physical_hardware",
                        "source_artifact": "m4.json",
                        "min_threshold": 98.0,
                        "max_threshold": 100.0,
                        "metric_value": 99.5
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let metric_sc = build_defense_scorecard(&metric_dir, None, 1_800_000_500).unwrap();
        for tid in ["L1-01", "L1-02", "L1-03"] {
            let row = metric_sc.threats.iter().find(|t| t.id == tid).unwrap();
            assert_eq!(row.status, ThreatStatus::Failed, "{tid} should fail");
            assert!(
                row.detail.contains("missing_or_invalid_metric_value"),
                "{tid} detail: {}",
                row.detail
            );
        }
        let ok_row = metric_sc.threats.iter().find(|t| t.id == "L1-04").unwrap();
        assert_eq!(ok_row.status, ThreatStatus::Covered);

        // 3. Duplicate canonical threat IDs (e.g. L1-01 + supply_chain_binary_tamper) must return Err.
        let dup_dir = base.join("dup-canonical");
        fs::create_dir_all(&dup_dir).unwrap();
        fs::write(
            dup_dir.join("evidence.json"),
            serde_json::to_string_pretty(&json!({
                "generated_at_unix": 1_800_000_500u64,
                "threats": {
                    "L1-01": {
                        "passed": false,
                        "evidence_tier": "tier1_physical_hardware",
                        "source_artifact": "a.json"
                    },
                    "supply_chain_binary_tamper": {
                        "passed": true,
                        "evidence_tier": "tier1_physical_hardware",
                        "source_artifact": "b.json"
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let dup_err = build_defense_scorecard(&dup_dir, None, 1_800_000_500).unwrap_err();
        assert!(
            dup_err.contains("duplicate canonical threat"),
            "unexpected dup_err: {dup_err}"
        );

        // 4. Unknown fields inside layer_summaries[*] and threats[*] must be rejected by from_json_value.
        let mut bad_layer_json = sc.to_json_value();
        bad_layer_json["layer_summaries"][0]
            .as_object_mut()
            .unwrap()
            .insert("injected".to_owned(), json!(123));
        assert!(HomeDefenseScorecardV1::from_json_value(&bad_layer_json).is_err());

        let mut bad_threat_json = sc.to_json_value();
        bad_threat_json["threats"][0]
            .as_object_mut()
            .unwrap()
            .insert("injected".to_owned(), json!("evil"));
        assert!(HomeDefenseScorecardV1::from_json_value(&bad_threat_json).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r2b_03_rejects_malleable_coverage_and_residual_pct_floats() {
        let base = std::env::temp_dir().join(format!(
            "veil-defense-scorecard-r2b-03-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        write_full_54_evidence_dir(&base);

        let sk = SigningKey::from_bytes(&[83u8; 32]);
        let vk = sk.verifying_key();
        let sc = build_defense_scorecard(&base, Some(&sk), 1_800_000_500).unwrap();
        assert_eq!(sc.coverage_pct_x100, 9818);
        assert_eq!(sc.residual_pct_x100, 182);

        // Mutating coverage_pct from 98.18 to 98.184 in a signed scorecard must fail closed.
        let mut mutated_cov_json = sc.to_json_value();
        mutated_cov_json["coverage_pct"] = json!(98.184);
        let mutated_cov = HomeDefenseScorecardV1::from_json_value(&mutated_cov_json).unwrap();
        let cov_err = verify_defense_scorecard(&mutated_cov, Some(&vk)).unwrap_err();
        assert!(
            cov_err.contains("coverage_pct"),
            "unexpected coverage_pct err: {cov_err}"
        );

        // Mutating residual_pct from 1.82 to 1.824 in a signed scorecard must also fail closed.
        let mut mutated_res_json = sc.to_json_value();
        mutated_res_json["residual_pct"] = json!(1.824);
        let mutated_res = HomeDefenseScorecardV1::from_json_value(&mutated_res_json).unwrap();
        let res_err = verify_defense_scorecard(&mutated_res, Some(&vk)).unwrap_err();
        assert!(
            res_err.contains("residual_pct"),
            "unexpected residual_pct err: {res_err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn lv84_builds_verifies_62_threat_scorecard_v2_at_98_39_pct_with_binary_drift_and_tamper_checks()
     {
        let base =
            std::env::temp_dir().join(format!("veil-defense-scorecard-v2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let mut threats_map = Map::new();
        for (idx, item) in THREAT_CATALOG_V2.iter().enumerate() {
            if item.is_out_of_scope_residual || item.id == "L6-08" {
                continue;
            }
            let tier = match idx % 3 {
                0 => "tier1_physical_hardware",
                1 => "tier2_isolated_vm",
                _ => "tier3_formal_unit",
            };
            threats_map.insert(
                item.id.to_owned(),
                json!({
                    "passed": true,
                    "evidence_tier": tier,
                    "source_artifact": format!("probe-{}.json", item.id.to_ascii_lowercase()),
                    "false_allows": 0,
                    "secret_leaked_bytes": 0,
                    "detail": "verified_by_primary_run"
                }),
            );
        }
        // Attempt to override RES-01 in evidence.json -> must stay out_of_scope_residual!
        threats_map.insert(
            "RES-01".to_owned(),
            json!({
                "passed": true,
                "evidence_tier": "tier1_physical_hardware",
                "source_artifact": "forged.json"
            }),
        );
        fs::write(
            base.join("evidence.json"),
            serde_json::to_string_pretty(&json!({
                "generated_at_unix": 1_800_002_000u64,
                "release_version": "0.26.0",
                "threats": threats_map,
            }))
            .unwrap(),
        )
        .unwrap();

        // Bind L6-08 strictly via supplemental `veil-binary-drift-report.v1` artifact!
        fs::write(
            base.join("binary-drift-report.json"),
            serde_json::to_string_pretty(&json!({
                "schema_version": "veil-binary-drift-report.v1",
                "checked_at_unix": 1_800_002_000u64,
                "host_os": "macos",
                "host_arch": "aarch64",
                "evidence_tier": "tier1_physical_hardware",
                "sums_signature_verified": true,
                "slsa_signatures_verified": false,
                "passed": true,
                "checked_count": 4,
                "drift_count": 0,
                "entries": []
            }))
            .unwrap(),
        )
        .unwrap();

        let sk = SigningKey::from_bytes(&[84u8; 32]);
        let vk = sk.verifying_key();
        let sc = build_defense_scorecard_v2(&base, Some(&sk), 1_800_002_000).unwrap();

        assert_eq!(sc.schema_version, DEFENSE_SCORECARD_SCHEMA_V2);
        assert_eq!(sc.total_threats, 62);
        assert_eq!(sc.defendable_threats, 61);
        assert_eq!(sc.covered_threats, 61);
        assert_eq!(sc.unverified_threats, 0);
        assert_eq!(sc.failed_threats, 0);
        assert_eq!(sc.out_of_scope_threats, 1);
        assert_eq!(sc.coverage_pct_x100, 9839);
        assert!((sc.coverage_pct - 98.39).abs() < 1e-9);
        assert!(sc.coverage_pct >= 98.3);
        assert_eq!(sc.residual_pct_x100, 161);
        assert!((sc.residual_pct - 1.61).abs() < 1e-9);
        assert_eq!(sc.tier1_count + sc.tier2_count + sc.tier3_count, 61);

        let l6_08 = sc.threats.iter().find(|t| t.id == "L6-08").unwrap();
        assert_eq!(l6_08.status, ThreatStatus::Covered);
        assert_eq!(l6_08.source_artifact, "binary-drift-report.json");
        let res01 = sc.threats.iter().find(|t| t.id == "RES-01").unwrap();
        assert_eq!(res01.status, ThreatStatus::OutOfScopeResidual);

        // Roundtrip JSON + Ed25519 signature verification (domain-separated v2!).
        let val = sc.to_json_value();
        let parsed = HomeDefenseScorecardV1::from_json_value(&val).unwrap();
        verify_defense_scorecard(&parsed, Some(&vk)).unwrap();

        // Cross-version domain separation check: signing v2 body with v1 domain MUST fail verification.
        let mut wrong_domain = parsed.clone();
        let canon = canonical_scorecard_body_json(&wrong_domain);
        wrong_domain.signature_hex = Some(encode_hex_lower(
            &sk.sign(&scorecard_signing_bytes(&canon)).to_bytes(),
        ));
        assert!(verify_defense_scorecard(&wrong_domain, Some(&vk)).is_err());

        // 1-byte tamper and float malleability must fail closed on v2.
        let mut float_tamper_json = val.clone();
        float_tamper_json["coverage_pct"] = json!(98.394);
        let float_tamper = HomeDefenseScorecardV1::from_json_value(&float_tamper_json).unwrap();
        assert!(verify_defense_scorecard(&float_tamper, Some(&vk)).is_err());

        let mut detail_tamper = parsed;
        detail_tamper.threats[0].detail.push('x');
        assert!(verify_defense_scorecard(&detail_tamper, Some(&vk)).is_err());

        // Markdown v2 check
        let md = render_defense_scorecard_markdown(&sc);
        assert!(md.contains("# Veil Home Defense Scorecard v2"));
        assert!(md.contains("61/62 (98.39%)"));
        assert!(md.contains("61/62 = 98.39%"));
        assert!(md.contains("1.61%"));
        assert!(!contains_secret_like_token(&md));
        assert!(!contains_local_path_leak(&md));

        // Failed binary drift report marks L6-08 as Failed!
        fs::write(
            base.join("binary-drift-report.json"),
            serde_json::to_string_pretty(&json!({
                "schema_version": "veil-binary-drift-report.v1",
                "passed": false,
                "checked_count": 4,
                "drift_count": 1,
                "evidence_tier": "tier1_physical_hardware",
                "entries": []
            }))
            .unwrap(),
        )
        .unwrap();
        let drifted = build_defense_scorecard_v2(&base, None, 1_800_002_001).unwrap();
        assert_eq!(drifted.covered_threats, 60);
        assert_eq!(drifted.failed_threats, 1);
        assert_eq!(
            drifted
                .threats
                .iter()
                .find(|t| t.id == "L6-08")
                .unwrap()
                .status,
            ThreatStatus::Failed
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r1_11_r1_14_exact_float_bits_unsigned_drift_tier_cap_and_supplemental_conflict_fail_closed()
    {
        let base = std::env::temp_dir().join(format!(
            "veil-defense-scorecard-r1-14-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let mut threats_map = Map::new();
        for item in THREAT_CATALOG_V2.iter() {
            if item.is_out_of_scope_residual || item.id == "L6-08" {
                continue;
            }
            threats_map.insert(
                item.id.to_owned(),
                json!({
                    "passed": true,
                    "evidence_tier": "tier1_physical_hardware",
                    "source_artifact": "primary.json",
                    "secret_leaked_bytes": 0
                }),
            );
        }
        fs::write(
            base.join("evidence.json"),
            serde_json::to_string_pretty(&json!({
                "generated_at_unix": 1_800_003_000u64,
                "release_version": "0.26.0",
                "threats": threats_map,
            }))
            .unwrap(),
        )
        .unwrap();

        // 1. Unsigned binary-drift report MUST NOT inflate to Tier1PhysicalHardware even if it claims tier1.
        fs::write(
            base.join("binary-drift-report.json"),
            serde_json::to_string_pretty(&json!({
                "schema_version": "veil-binary-drift-report.v1",
                "evidence_tier": "tier1_physical_hardware",
                "sums_signature_verified": false,
                "passed": true,
                "checked_count": 2,
                "drift_count": 0
            }))
            .unwrap(),
        )
        .unwrap();
        let sk = SigningKey::from_bytes(&[94u8; 32]);
        let vk = sk.verifying_key();
        let sc = build_defense_scorecard_v2(&base, Some(&sk), 1_800_003_000).unwrap();
        let l6_08 = sc.threats.iter().find(|t| t.id == "L6-08").unwrap();
        assert_eq!(l6_08.status, ThreatStatus::Covered);
        assert_eq!(l6_08.evidence_tier, EvidenceTier::Tier3FormalUnit);

        // 2. Exact IEEE-754 bit equality rejects ±1e-10 float malleability on both coverage_pct and residual_pct!
        for delta in [1e-10_f64, -1e-10_f64] {
            let mut cov_mut = sc.clone();
            cov_mut.coverage_pct = ((sc.coverage_pct_x100 as f64) / 100.0) + delta;
            let err = verify_defense_scorecard(&cov_mut, Some(&vk)).unwrap_err();
            assert!(
                err.contains("coverage_pct"),
                "expected coverage_pct bit mismatch for delta={delta}, got: {err}"
            );

            let mut res_mut = sc.clone();
            res_mut.residual_pct = ((sc.residual_pct_x100 as f64) / 100.0) + delta;
            let err = verify_defense_scorecard(&res_mut, Some(&vk)).unwrap_err();
            assert!(
                err.contains("residual_pct"),
                "expected residual_pct bit mismatch for delta={delta}, got: {err}"
            );
        }

        // 3. Supplemental Failed artifact MUST override evidence.json Covered fail-closed!
        threats_map.insert(
            "L6-08".to_owned(),
            json!({
                "passed": true,
                "evidence_tier": "tier1_physical_hardware",
                "source_artifact": "claimed-covered.json",
                "secret_leaked_bytes": 0
            }),
        );
        fs::write(
            base.join("evidence.json"),
            serde_json::to_string_pretty(&json!({
                "generated_at_unix": 1_800_003_001u64,
                "release_version": "0.26.0",
                "threats": threats_map,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            base.join("binary-drift-report.json"),
            serde_json::to_string_pretty(&json!({
                "schema_version": "veil-binary-drift-report.v1",
                "evidence_tier": "tier3_formal_unit",
                "sums_signature_verified": false,
                "passed": false,
                "checked_count": 2,
                "drift_count": 1
            }))
            .unwrap(),
        )
        .unwrap();
        let conflict_sc = build_defense_scorecard_v2(&base, None, 1_800_003_001).unwrap();
        let l6_08_conflict = conflict_sc
            .threats
            .iter()
            .find(|t| t.id == "L6-08")
            .unwrap();
        assert_eq!(l6_08_conflict.status, ThreatStatus::Failed);
        assert!(
            l6_08_conflict
                .detail
                .contains("supplemental_conflict_fail_closed"),
            "unexpected detail: {}",
            l6_08_conflict.detail
        );
        assert_eq!(conflict_sc.failed_threats, 1);
        assert_eq!(conflict_sc.covered_threats, 60);

        let _ = fs::remove_dir_all(&base);
    }
}
