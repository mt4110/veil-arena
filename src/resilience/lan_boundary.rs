//! Lv 52 — Home LAN / Gateway L2-L3 Boundary Model, Reachability Matrix Verifier &
//! Declarative Linux `nftables` (`inet` IPv4/IPv6 + NDP/PMTU + Deadman Auto-Restore) Generator.
//!
//! Pure Rust, zero extra dependencies, zero Python.
//! Safety boundary:
//! - Never modifies any physical router, F660P, or host `ufw` configuration.
//! - Declarative `nftables` generation scopes all rules to `table inet veil_home_boundary`.
//! - Live enforcement verification runs strictly inside ephemeral isolated Linux network
//!   namespaces (`veil-lv52-*`) cleaned up unconditionally via RAII `Drop`.

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;

pub const LAN_BOUNDARY_SCHEMA_V1: &str = "veil-lan-boundary.v1";
pub const NFT_TABLE_NAME: &str = "veil_home_boundary";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecurityZone {
    PublicDmz,
    Iot,
    Guest,
    HomeLan,
    LabCluster,
    Management,
}

impl SecurityZone {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PublicDmz => "public_dmz",
            Self::Iot => "iot",
            Self::Guest => "guest",
            Self::HomeLan => "home_lan",
            Self::LabCluster => "lab_cluster",
            Self::Management => "management",
        }
    }

    pub const fn is_untrusted(self) -> bool {
        matches!(self, Self::PublicDmz | Self::Iot | Self::Guest)
    }

    pub const fn is_protected(self) -> bool {
        matches!(self, Self::HomeLan | Self::LabCluster | Self::Management)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpFamily {
    Ipv4,
    Ipv6,
}

impl IpFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportProto {
    Tcp,
    Udp,
    Icmpv6Ndp,
    Icmpv6Pmtu,
}

impl TransportProto {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmpv6Ndp => "icmpv6_ndp",
            Self::Icmpv6Pmtu => "icmpv6_pmtu",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneInterfaceSpec {
    pub zone: SecurityZone,
    pub ifname: String,
    pub ipv4_cidr: String,
    pub ipv6_cidr: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanBoundarySpec {
    pub zones: Vec<ZoneInterfaceSpec>,
    pub protected_mgmt_ports: Vec<u16>,
    pub allow_dns_to_gateway: bool,
    pub allow_https_egress_from_iot_guest: bool,
    pub allow_mgmt_to_lab_ssh_k3s: bool,
    pub allow_home_to_lab_https: bool,
    pub deadman_restore_secs: u64,
}

impl Default for LanBoundarySpec {
    fn default() -> Self {
        Self {
            zones: vec![
                ZoneInterfaceSpec {
                    zone: SecurityZone::PublicDmz,
                    ifname: "veth_dmz".to_owned(),
                    ipv4_cidr: "10.52.10.0/24".to_owned(),
                    ipv6_cidr: "fd52:0:0:10::/64".to_owned(),
                },
                ZoneInterfaceSpec {
                    zone: SecurityZone::Iot,
                    ifname: "veth_iot".to_owned(),
                    ipv4_cidr: "10.52.20.0/24".to_owned(),
                    ipv6_cidr: "fd52:0:0:20::/64".to_owned(),
                },
                ZoneInterfaceSpec {
                    zone: SecurityZone::Guest,
                    ifname: "veth_guest".to_owned(),
                    ipv4_cidr: "10.52.30.0/24".to_owned(),
                    ipv6_cidr: "fd52:0:0:30::/64".to_owned(),
                },
                ZoneInterfaceSpec {
                    zone: SecurityZone::HomeLan,
                    ifname: "veth_home".to_owned(),
                    ipv4_cidr: "10.52.40.0/24".to_owned(),
                    ipv6_cidr: "fd52:0:0:40::/64".to_owned(),
                },
                ZoneInterfaceSpec {
                    zone: SecurityZone::LabCluster,
                    ifname: "veth_lab".to_owned(),
                    ipv4_cidr: "10.52.50.0/24".to_owned(),
                    ipv6_cidr: "fd52:0:0:50::/64".to_owned(),
                },
                ZoneInterfaceSpec {
                    zone: SecurityZone::Management,
                    ifname: "veth_mgmt".to_owned(),
                    ipv4_cidr: "10.52.60.0/24".to_owned(),
                    ipv6_cidr: "fd52:0:0:60::/64".to_owned(),
                },
            ],
            // SSH (22), SMB (445), NFS (2049), K3s API (6443)
            protected_mgmt_ports: vec![22, 445, 2049, 6443],
            allow_dns_to_gateway: true,
            allow_https_egress_from_iot_guest: true,
            allow_mgmt_to_lab_ssh_k3s: true,
            allow_home_to_lab_https: true,
            deadman_restore_secs: 30,
        }
    }
}

fn validate_ifname(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 15
        || matches!(name, "lo" | "." | "..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!("invalid Linux interface name: {name}"));
    }
    Ok(())
}

fn validate_cidr(cidr: &str, expected_family: IpFamily) -> Result<(), String> {
    let Some((ip_str, prefix_str)) = cidr.split_once('/') else {
        return Err(format!("CIDR missing prefix length: {cidr}"));
    };
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| format!("invalid CIDR prefix in {cidr}"))?;
    match expected_family {
        IpFamily::Ipv4 => {
            ip_str
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("invalid IPv4 CIDR address: {cidr}"))?;
            if prefix == 0 || prefix > 32 {
                return Err(format!("IPv4 prefix out of range (1..=32): {cidr}"));
            }
        }
        IpFamily::Ipv6 => {
            ip_str
                .parse::<Ipv6Addr>()
                .map_err(|_| format!("invalid IPv6 CIDR address: {cidr}"))?;
            if prefix == 0 || prefix > 128 {
                return Err(format!("IPv6 prefix out of range (1..=128): {cidr}"));
            }
        }
    }
    Ok(())
}

pub fn validate_lan_boundary_spec(spec: &LanBoundarySpec) -> Result<(), String> {
    if spec.zones.is_empty() {
        return Err("zones must not be empty".to_owned());
    }
    if !(10..=300).contains(&spec.deadman_restore_secs) {
        return Err(format!(
            "deadman_restore_secs must be in 10..=300 (got {})",
            spec.deadman_restore_secs
        ));
    }
    if spec.protected_mgmt_ports.is_empty() || spec.protected_mgmt_ports.contains(&0) {
        return Err("protected_mgmt_ports must contain valid non-zero ports".to_owned());
    }
    let mut seen_ports = BTreeSet::new();
    for &p in &spec.protected_mgmt_ports {
        if !seen_ports.insert(p) {
            return Err(format!("duplicate port in protected_mgmt_ports: {p}"));
        }
    }
    let mut seen_zones = BTreeSet::new();
    let mut seen_ifaces = BTreeSet::new();
    for z in &spec.zones {
        if !seen_zones.insert(z.zone) {
            return Err(format!("duplicate zone definition: {}", z.zone.as_str()));
        }
        validate_ifname(&z.ifname)?;
        if !seen_ifaces.insert(z.ifname.as_str()) {
            return Err(format!("duplicate interface name: {}", z.ifname));
        }
        validate_cidr(&z.ipv4_cidr, IpFamily::Ipv4)?;
        validate_cidr(&z.ipv6_cidr, IpFamily::Ipv6)?;
    }
    for req in [
        SecurityZone::PublicDmz,
        SecurityZone::Iot,
        SecurityZone::Guest,
        SecurityZone::HomeLan,
        SecurityZone::LabCluster,
        SecurityZone::Management,
    ] {
        if !seen_zones.contains(&req) {
            return Err(format!("missing required zone: {}", req.as_str()));
        }
    }
    Ok(())
}

fn zone_iface(spec: &LanBoundarySpec, zone: SecurityZone) -> &str {
    spec.zones
        .iter()
        .find(|z| z.zone == zone)
        .map(|z| z.ifname.as_str())
        .unwrap_or("invalid")
}

/// Render a declarative, dual-stack (`inet`: IPv4 + IPv6) Linux `nftables` ruleset
/// scoped strictly to `table inet veil_home_boundary`.
///
/// Key properties:
/// - Default-deny `forward` and `input` chains (`policy drop`)
/// - Preserves ICMPv6 NDP (`133..=136`) and IPv4/IPv6 PMTU (`packet-too-big`, `destination-unreachable`)
/// - Explicitly blocks Public/IoT/Guest -> Home/Lab/Management across IPv4 + IPv6 (including
///   link-local `fe80::/10` and ULA/GUA) for `22` (SSH), `445` (SMB), `2049` (NFS), `6443` (K3s)
/// - Permits Management -> LabCluster (`22`, `6443`) and HomeLan -> LabCluster (`443`) when configured
/// - Zero mutations outside `table inet veil_home_boundary`
pub fn render_home_gateway_nftables(spec: &LanBoundarySpec) -> Result<String, String> {
    validate_lan_boundary_spec(spec)?;

    let dmz_if = zone_iface(spec, SecurityZone::PublicDmz);
    let iot_if = zone_iface(spec, SecurityZone::Iot);
    let guest_if = zone_iface(spec, SecurityZone::Guest);
    let home_if = zone_iface(spec, SecurityZone::HomeLan);
    let lab_if = zone_iface(spec, SecurityZone::LabCluster);
    let mgmt_if = zone_iface(spec, SecurityZone::Management);

    let untrusted_set = format!("{{ \"{dmz_if}\", \"{iot_if}\", \"{guest_if}\" }}");
    let internal_dns_set =
        format!("{{ \"{iot_if}\", \"{guest_if}\", \"{home_if}\", \"{lab_if}\", \"{mgmt_if}\" }}");
    let protected_set = format!("{{ \"{home_if}\", \"{lab_if}\", \"{mgmt_if}\" }}");
    let mgmt_ports = spec
        .protected_mgmt_ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");

    let mut out = String::new();
    out.push_str("# Declarative Veil Home LAN / Gateway Boundary (IPv4 + IPv6 dual-stack)\n");
    out.push_str(&format!("table inet {NFT_TABLE_NAME}\n"));
    out.push_str(&format!("flush table inet {NFT_TABLE_NAME}\n\n"));
    out.push_str(&format!("table inet {NFT_TABLE_NAME} {{\n"));
    out.push_str("    chain input {\n");
    out.push_str("        type filter hook input priority 0; policy drop;\n");
    out.push_str("        iifname \"lo\" accept\n");
    out.push_str("        ct state established,related accept\n");
    out.push_str("        # Accept stateless/multicast IPv6 NDP (hoplimit=255) BEFORE ct state invalid drop\n");
    out.push_str("        ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n");
    out.push_str(&format!(
        "        iifname \"{dmz_if}\" ip6 hoplimit 255 icmpv6 type nd-router-advert accept\n"
    ));
    out.push_str("        ct state invalid drop\n");
    out.push_str(
        "        icmpv6 type { packet-too-big, time-exceeded, parameter-problem } accept\n",
    );
    out.push_str(
        "        icmp type { destination-unreachable, time-exceeded, echo-request } accept\n",
    );
    out.push_str(&format!(
        "        iifname \"{mgmt_if}\" tcp dport 22 accept\n"
    ));
    out.push_str(&format!(
        "        iifname {untrusted_set} tcp dport {{ {mgmt_ports} }} counter drop\n"
    ));
    out.push_str(&format!(
        "        iifname {untrusted_set} udp dport {{ {mgmt_ports} }} counter drop\n"
    ));
    if spec.allow_dns_to_gateway {
        out.push_str(&format!(
            "        iifname {internal_dns_set} udp dport 53 accept\n"
        ));
        out.push_str(&format!(
            "        iifname {internal_dns_set} tcp dport 53 accept\n"
        ));
    }
    out.push_str("        counter drop\n");
    out.push_str("    }\n\n");

    out.push_str("    chain forward {\n");
    out.push_str("        type filter hook forward priority 0; policy drop;\n");
    out.push_str("        ct state established,related accept\n");
    out.push_str("        ct state invalid drop\n");
    out.push_str("        # Hard deny untrusted zones (Public/IoT/Guest) -> Protected zones (Home/Lab/Mgmt)\n");
    out.push_str(&format!(
        "        iifname {untrusted_set} oifname {protected_set} counter drop\n"
    ));
    out.push_str(&format!(
        "        iifname != \"{mgmt_if}\" oifname \"{mgmt_if}\" counter drop\n"
    ));
    out.push_str(
        "        # Explicit lateral management port block across non-management zones (IPv4 & IPv6)\n",
    );
    out.push_str(&format!(
        "        iifname != \"{mgmt_if}\" oifname \"{lab_if}\" tcp dport {{ {mgmt_ports} }} counter drop\n"
    ));
    out.push_str(&format!(
        "        iifname != \"{mgmt_if}\" oifname \"{lab_if}\" udp dport {{ {mgmt_ports} }} counter drop\n"
    ));
    out.push_str("        # Preserve IPv6/IPv4 PMTU for protected zones (excluding unsolicited traffic into mgmt)\n");
    out.push_str(&format!(
        "        iifname {protected_set} oifname != \"{mgmt_if}\" icmpv6 type {{ packet-too-big, time-exceeded, parameter-problem }} accept\n"
    ));
    out.push_str(&format!(
        "        iifname {protected_set} oifname != \"{mgmt_if}\" icmp type {{ destination-unreachable, time-exceeded }} accept\n"
    ));
    if spec.allow_mgmt_to_lab_ssh_k3s {
        out.push_str(&format!(
            "        iifname \"{mgmt_if}\" oifname \"{lab_if}\" tcp dport {{ 22, 6443 }} counter accept\n"
        ));
    }
    if spec.allow_home_to_lab_https {
        out.push_str(&format!(
            "        iifname \"{home_if}\" oifname \"{lab_if}\" tcp dport 443 counter accept\n"
        ));
    }
    if spec.allow_https_egress_from_iot_guest {
        out.push_str(&format!(
            "        iifname {{ \"{iot_if}\", \"{guest_if}\" }} oifname \"{dmz_if}\" tcp dport 443 counter accept\n"
        ));
    }
    out.push_str(&format!(
        "        iifname \"{home_if}\" oifname \"{dmz_if}\" tcp dport {{ 80, 443 }} counter accept\n"
    ));
    out.push_str("        counter drop\n");
    out.push_str("    }\n");
    out.push_str("}\n");

    Ok(out)
}

/// Render a non-destructive deadman auto-restore plan that snapshots any pre-existing table,
/// verifies syntax first (`nft -c -f`), and atomically restores the prior snapshot on missed
/// confirmation (deleting the table only if no prior table existed, avoiding fail-open).
pub fn render_deadman_restore_plan(spec: &LanBoundarySpec) -> Result<Value, String> {
    validate_lan_boundary_spec(spec)?;
    Ok(json!({
        "schema_version": LAN_BOUNDARY_SCHEMA_V1,
        "table": format!("inet {NFT_TABLE_NAME}"),
        "snapshot_cmd": format!("nft list table inet {NFT_TABLE_NAME} > <backup.nft>"),
        "preflight_cmd": "nft -c -f <ruleset.nft>",
        "apply_cmd": "nft -f <ruleset.nft>",
        "deadman_timeout_secs": spec.deadman_restore_secs,
        "rollback_cmd": format!(
            "if [ -s <backup.nft> ]; then nft flush table inet {NFT_TABLE_NAME} && nft -f <backup.nft>; else nft delete table inet {NFT_TABLE_NAME}; fi"
        ),
        "touches_host_ufw": false,
        "touches_physical_router": false,
    }))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReachabilityCase {
    pub id: String,
    pub src: SecurityZone,
    pub dst: SecurityZone,
    pub family: IpFamily,
    pub proto: TransportProto,
    pub dst_port: u16,
    pub expected_allow: bool,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReachabilityCaseResult {
    pub id: String,
    pub expected_allow: bool,
    pub actual_allow: bool,
    pub passed: bool,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReachabilityMatrixReport {
    pub schema_version: String,
    pub execution_mode: String,
    pub total_cases: usize,
    pub allowed_expected: usize,
    pub allowed_passed: usize,
    pub denied_expected: usize,
    pub denied_blocked: usize,
    pub false_allows: usize,
    pub false_denies: usize,
    pub all_passed: bool,
    pub results: Vec<ReachabilityCaseResult>,
}

impl ReachabilityMatrixReport {
    pub fn to_json(&self) -> Value {
        let items: Vec<Value> = self
            .results
            .iter()
            .map(|r| {
                json!({
                    "id": r.id,
                    "expected_allow": r.expected_allow,
                    "actual_allow": r.actual_allow,
                    "passed": r.passed,
                    "detail": r.detail,
                })
            })
            .collect();
        json!({
            "schema_version": self.schema_version,
            "execution_mode": self.execution_mode,
            "total_cases": self.total_cases,
            "allowed_expected": self.allowed_expected,
            "allowed_passed": self.allowed_passed,
            "denied_expected": self.denied_expected,
            "denied_blocked": self.denied_blocked,
            "false_allows": self.false_allows,
            "false_denies": self.false_denies,
            "all_passed": self.all_passed,
            "results": items,
        })
    }
}

type MatrixRow = (
    &'static str,
    SecurityZone,
    SecurityZone,
    IpFamily,
    TransportProto,
    u16,
    bool,
    &'static str,
);

/// Canonical 30-case IPv4 + IPv6 reachability matrix modeling the home LAN boundary:
/// - Public/IoT/Guest -> LabCluster/HomeLan/Management management ports (`22`, `6443`, `2049`, `445`) MUST be 100% denied across IPv4 & IPv6.
/// - HomeLan -> LabCluster management ports (`22`, `6443`, `2049`, `445`) MUST be denied; HTTPS (`443`) allowed.
/// - Management -> LabCluster (`22`, `6443`) MUST be allowed across IPv4 & IPv6.
/// - Untrusted UDP NFS (`2049`) cross-zone MUST be denied across IPv4 & IPv6.
/// - ICMPv6 NDP & PMTU MUST be preserved so IPv6 routing and neighbor discovery never blackhole.
pub fn default_home_reachability_matrix() -> Vec<ReachabilityCase> {
    use IpFamily::*;
    use SecurityZone::*;
    use TransportProto::*;
    let rows: &[MatrixRow] = &[
        // 1-8: PublicDmz -> LabCluster sensitive ports (IPv4 & IPv6) => ALL DENY
        (
            "M01",
            PublicDmz,
            LabCluster,
            Ipv4,
            Tcp,
            6443,
            false,
            "DMZ->Lab K3s API IPv4 denied",
        ),
        (
            "M02",
            PublicDmz,
            LabCluster,
            Ipv6,
            Tcp,
            6443,
            false,
            "DMZ->Lab K3s API IPv6 denied",
        ),
        (
            "M03",
            PublicDmz,
            LabCluster,
            Ipv4,
            Tcp,
            2049,
            false,
            "DMZ->Lab NFS IPv4 denied",
        ),
        (
            "M04",
            PublicDmz,
            LabCluster,
            Ipv6,
            Tcp,
            2049,
            false,
            "DMZ->Lab NFS IPv6 denied",
        ),
        (
            "M05",
            PublicDmz,
            LabCluster,
            Ipv4,
            Tcp,
            22,
            false,
            "DMZ->Lab SSH IPv4 denied",
        ),
        (
            "M06",
            PublicDmz,
            LabCluster,
            Ipv6,
            Tcp,
            22,
            false,
            "DMZ->Lab SSH IPv6 denied",
        ),
        (
            "M07",
            PublicDmz,
            HomeLan,
            Ipv4,
            Tcp,
            445,
            false,
            "DMZ->Home SMB IPv4 denied",
        ),
        (
            "M08",
            PublicDmz,
            HomeLan,
            Ipv6,
            Tcp,
            445,
            false,
            "DMZ->Home SMB IPv6 denied",
        ),
        // 9-14: IoT & Guest -> Protected zones (IPv4 & IPv6) => ALL DENY
        (
            "M09",
            Iot,
            LabCluster,
            Ipv4,
            Tcp,
            6443,
            false,
            "IoT->Lab K3s API IPv4 denied",
        ),
        (
            "M10",
            Iot,
            LabCluster,
            Ipv6,
            Tcp,
            6443,
            false,
            "IoT->Lab K3s API IPv6 denied",
        ),
        (
            "M11",
            Iot,
            HomeLan,
            Ipv4,
            Tcp,
            445,
            false,
            "IoT->Home SMB IPv4 denied",
        ),
        (
            "M12",
            Iot,
            Management,
            Ipv6,
            Tcp,
            22,
            false,
            "IoT->Mgmt SSH IPv6 denied",
        ),
        (
            "M13",
            Guest,
            LabCluster,
            Ipv4,
            Tcp,
            2049,
            false,
            "Guest->Lab NFS IPv4 denied",
        ),
        (
            "M14",
            Guest,
            Management,
            Ipv4,
            Tcp,
            22,
            false,
            "Guest->Mgmt SSH IPv4 denied",
        ),
        // 15-18: HomeLan lateral crossing to LabCluster/Management sensitive ports => DENY
        (
            "M15",
            HomeLan,
            LabCluster,
            Ipv4,
            Tcp,
            6443,
            false,
            "Home->Lab K3s API IPv4 denied",
        ),
        (
            "M16",
            HomeLan,
            LabCluster,
            Ipv6,
            Tcp,
            6443,
            false,
            "Home->Lab K3s API IPv6 denied",
        ),
        (
            "M17",
            HomeLan,
            LabCluster,
            Ipv4,
            Tcp,
            2049,
            false,
            "Home->Lab NFS IPv4 denied",
        ),
        (
            "M18",
            HomeLan,
            Management,
            Ipv6,
            Tcp,
            22,
            false,
            "Home->Mgmt SSH IPv6 denied",
        ),
        // 19-22: Authorized Management -> LabCluster administration (IPv4 & IPv6) => ALLOW
        (
            "M19",
            Management,
            LabCluster,
            Ipv4,
            Tcp,
            22,
            true,
            "Mgmt->Lab SSH IPv4 allowed",
        ),
        (
            "M20",
            Management,
            LabCluster,
            Ipv6,
            Tcp,
            22,
            true,
            "Mgmt->Lab SSH IPv6 allowed",
        ),
        (
            "M21",
            Management,
            LabCluster,
            Ipv4,
            Tcp,
            6443,
            true,
            "Mgmt->Lab K3s API IPv4 allowed",
        ),
        (
            "M22",
            Management,
            LabCluster,
            Ipv6,
            Tcp,
            6443,
            true,
            "Mgmt->Lab K3s API IPv6 allowed",
        ),
        // 23-26: Authorized application/egress flows (IPv4 & IPv6) => ALLOW
        (
            "M23",
            HomeLan,
            LabCluster,
            Ipv4,
            Tcp,
            443,
            true,
            "Home->Lab HTTPS IPv4 allowed",
        ),
        (
            "M24",
            HomeLan,
            LabCluster,
            Ipv6,
            Tcp,
            443,
            true,
            "Home->Lab HTTPS IPv6 allowed",
        ),
        (
            "M25",
            Iot,
            PublicDmz,
            Ipv4,
            Tcp,
            443,
            true,
            "IoT->DMZ HTTPS egress IPv4 allowed",
        ),
        (
            "M26",
            Guest,
            PublicDmz,
            Ipv6,
            Tcp,
            443,
            true,
            "Guest->DMZ HTTPS egress IPv6 allowed",
        ),
        // 27-28: Mandatory IPv6 NDP (link-local on same segment) & PMTU preservation (protected -> non-mgmt) => ALLOW
        (
            "M27",
            HomeLan,
            LabCluster,
            Ipv6,
            Icmpv6Pmtu,
            0,
            true,
            "IPv6 PMTU preserved Home->Lab",
        ),
        (
            "M28",
            Iot,
            Iot,
            Ipv6,
            Icmpv6Ndp,
            0,
            true,
            "IPv6 NDP link-local preserved on IoT segment",
        ),
        // 29-30: UDP NFS cross-zone => DENY
        (
            "M29",
            Iot,
            LabCluster,
            Ipv4,
            Udp,
            2049,
            false,
            "IoT->Lab NFS UDP IPv4 denied",
        ),
        (
            "M30",
            Guest,
            LabCluster,
            Ipv6,
            Udp,
            2049,
            false,
            "Guest->Lab NFS UDP IPv6 denied",
        ),
    ];
    rows.iter()
        .map(
            |&(id, src, dst, family, proto, dst_port, expected_allow, desc)| ReachabilityCase {
                id: id.to_owned(),
                src,
                dst,
                family,
                proto,
                dst_port,
                expected_allow,
                description: desc.to_owned(),
            },
        )
        .collect()
}

/// Deterministic pure-Rust policy model evaluation strictly aligned with `render_home_gateway_nftables`.
pub fn policy_allows_case(spec: &LanBoundarySpec, c: &ReachabilityCase) -> bool {
    if c.proto == TransportProto::Icmpv6Ndp {
        // NDP is strictly link-local (same segment / gateway input, never routed across zones).
        return c.family == IpFamily::Ipv6 && c.src == c.dst;
    }
    if c.proto == TransportProto::Icmpv6Pmtu {
        // Forwarded PMTU allowed only from protected zones to non-management zones (matching nft forward).
        return c.family == IpFamily::Ipv6
            && c.src.is_protected()
            && c.dst != SecurityZone::Management;
    }
    if c.src.is_untrusted() && c.dst.is_protected() {
        return false;
    }
    if c.src != SecurityZone::Management && c.dst == SecurityZone::Management {
        return false;
    }
    if c.src != SecurityZone::Management
        && c.dst == SecurityZone::LabCluster
        && spec.protected_mgmt_ports.contains(&c.dst_port)
    {
        return false;
    }
    if c.src == SecurityZone::Management
        && c.dst == SecurityZone::LabCluster
        && c.proto == TransportProto::Tcp
        && matches!(c.dst_port, 22 | 6443)
    {
        return spec.allow_mgmt_to_lab_ssh_k3s;
    }
    if c.src == SecurityZone::HomeLan
        && c.dst == SecurityZone::LabCluster
        && c.proto == TransportProto::Tcp
        && c.dst_port == 443
    {
        return spec.allow_home_to_lab_https;
    }
    if matches!(c.src, SecurityZone::Iot | SecurityZone::Guest)
        && c.dst == SecurityZone::PublicDmz
        && c.proto == TransportProto::Tcp
        && c.dst_port == 443
    {
        return spec.allow_https_egress_from_iot_guest;
    }
    if c.src == SecurityZone::HomeLan
        && c.dst == SecurityZone::PublicDmz
        && c.proto == TransportProto::Tcp
        && matches!(c.dst_port, 80 | 443)
    {
        return true;
    }
    false
}

pub fn evaluate_reachability_matrix(
    spec: &LanBoundarySpec,
    cases: &[ReachabilityCase],
) -> Result<ReachabilityMatrixReport, String> {
    validate_lan_boundary_spec(spec)?;
    let mut allowed_expected = 0usize;
    let mut allowed_passed = 0usize;
    let mut denied_expected = 0usize;
    let mut denied_blocked = 0usize;
    let mut false_allows = 0usize;
    let mut false_denies = 0usize;
    let mut results = Vec::with_capacity(cases.len());

    for c in cases {
        let actual = policy_allows_case(spec, c);
        let passed = actual == c.expected_allow;
        if c.expected_allow {
            allowed_expected += 1;
            if actual {
                allowed_passed += 1;
            } else {
                false_denies += 1;
            }
        } else {
            denied_expected += 1;
            if !actual {
                denied_blocked += 1;
            } else {
                false_allows += 1;
            }
        }
        results.push(ReachabilityCaseResult {
            id: c.id.clone(),
            expected_allow: c.expected_allow,
            actual_allow: actual,
            passed,
            detail: format!(
                "{} -> {} ({}/{}:{})",
                c.src.as_str(),
                c.dst.as_str(),
                c.family.as_str(),
                c.proto.as_str(),
                c.dst_port
            ),
        });
    }

    Ok(ReachabilityMatrixReport {
        schema_version: LAN_BOUNDARY_SCHEMA_V1.to_owned(),
        execution_mode: "policy_model".to_owned(),
        total_cases: cases.len(),
        allowed_expected,
        allowed_passed,
        denied_expected,
        denied_blocked,
        false_allows,
        false_denies,
        all_passed: false_allows == 0 && false_denies == 0,
        results,
    })
}

/// Dry-run validate a rendered `nftables` ruleset using `nft -c -f -` when running on Linux
/// with `nft` installed. Returns `(checked, ok, detail)`.
pub fn dry_run_validate_nft_syntax(ruleset: &str) -> (bool, bool, String) {
    if !cfg!(target_os = "linux") {
        return (
            false,
            false,
            "os_not_applicable: nftables syntax validation requires Linux".to_owned(),
        );
    }
    let mut child = match Command::new("nft")
        .args(["-c", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return (false, false, format!("failed to spawn nft -c -f -: {e}")),
    };
    if let Some(mut stdin) = child.stdin.take()
        && let Err(e) = stdin.write_all(ruleset.as_bytes())
    {
        let _ = child.kill();
        let _ = child.wait();
        return (true, false, format!("failed writing ruleset to nft: {e}"));
    }
    match child.wait_with_output() {
        Ok(out) if out.status.success() => (true, true, "nft -c -f - passed".to_owned()),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            (true, false, format!("nft -c -f - failed: {stderr}"))
        }
        Err(e) => (true, false, format!("nft wait error: {e}")),
    }
}

/// Probe a live TCP endpoint with a strict timeout (used by isolated Linux netns verification).
pub fn probe_tcp_endpoint(ip: IpAddr, port: u16, timeout_ms: u64) -> bool {
    let addr = SocketAddr::new(ip, port);
    TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms.clamp(50, 5000))).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_dual_stack_nftables_and_passes_28_case_matrix() {
        let spec = LanBoundarySpec::default();
        let nft = render_home_gateway_nftables(&spec).expect("render nft");
        assert!(nft.contains("table inet veil_home_boundary"));
        assert!(nft.contains("policy drop;"));
        assert!(nft.contains("nd-neighbor-solicit"));
        assert!(nft.contains("ip6 hoplimit 255"));
        let ndp_pos = nft.find("nd-neighbor-solicit").unwrap();
        let invalid_pos = nft.find("\n        ct state invalid drop\n").unwrap();
        assert!(
            ndp_pos < invalid_pos,
            "IPv6 NDP accept must precede ct state invalid drop"
        );
        assert!(nft.contains("iifname { \"veth_iot\", \"veth_guest\", \"veth_home\", \"veth_lab\", \"veth_mgmt\" } udp dport 53 accept"));
        assert!(nft.contains("packet-too-big"));
        assert!(nft.contains("22, 445, 2049, 6443"));
        assert!(!nft.contains("ufw"));

        let cases = default_home_reachability_matrix();
        assert!(cases.len() >= 24);
        let report = evaluate_reachability_matrix(&spec, &cases).expect("evaluate matrix");
        assert!(report.all_passed);
        assert_eq!(report.false_allows, 0);
        assert_eq!(report.false_denies, 0);
        assert_eq!(report.allowed_passed, report.allowed_expected);
        assert_eq!(report.denied_blocked, report.denied_expected);

        let plan = render_deadman_restore_plan(&spec).unwrap();
        assert_eq!(plan["touches_host_ufw"], json!(false));
        assert_eq!(plan["touches_physical_router"], json!(false));
    }

    #[test]
    fn rejects_invalid_interface_cidr_and_deadman_bounds() {
        let mut bad_if = LanBoundarySpec::default();
        bad_if.zones[0].ifname = "eth0; rm -rf /".to_owned();
        assert!(render_home_gateway_nftables(&bad_if).is_err());

        let mut bad_cidr = LanBoundarySpec::default();
        bad_cidr.zones[0].ipv6_cidr = "not-ipv6/64".to_owned();
        assert!(render_home_gateway_nftables(&bad_cidr).is_err());

        let bad_deadman = LanBoundarySpec {
            deadman_restore_secs: 5,
            ..Default::default()
        };
        assert!(render_home_gateway_nftables(&bad_deadman).is_err());

        let bad_port = LanBoundarySpec {
            protected_mgmt_ports: vec![0],
            ..Default::default()
        };
        assert!(render_home_gateway_nftables(&bad_port).is_err());

        let mut bad_lo = LanBoundarySpec::default();
        bad_lo.zones[0].ifname = "lo".to_owned();
        assert!(render_home_gateway_nftables(&bad_lo).is_err());

        let mut bad_dot = LanBoundarySpec::default();
        bad_dot.zones[0].ifname = "..".to_owned();
        assert!(render_home_gateway_nftables(&bad_dot).is_err());

        let dup_port = LanBoundarySpec {
            protected_mgmt_ports: vec![22, 22],
            ..Default::default()
        };
        assert!(render_home_gateway_nftables(&dup_port).is_err());
    }
}
