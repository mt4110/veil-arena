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

/// Pure byte-level Linux interface name validator (`IFNAMSIZ - 1 == 15` max bytes).
/// Rejects empty names, `> 15` bytes, `"lo"`, `"."`, `".."`, NUL/control bytes,
/// whitespace, shell metacharacters, and any byte outside `[A-Za-z0-9_.-]`.
pub fn validate_ifname_bytes(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 15 {
        return false;
    }
    if matches!(name, b"lo" | b"." | b"..") {
        return false;
    }
    let mut i = 0;
    while i < name.len() {
        let b = name[i];
        if !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.') {
            return false;
        }
        i += 1;
    }
    true
}

fn validate_ifname(name: &str) -> Result<(), String> {
    if !validate_ifname_bytes(name.as_bytes()) {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputRulePhase {
    AcceptLoopback,
    AcceptEstablishedRelated,
    AcceptIpv6NdpStateless,
    AcceptIpv6NdpDmzRa,
    DropCtInvalid,
    AcceptIcmpPmtuAndDiag,
    AcceptMgmtSsh,
    DropUntrustedMgmtPorts,
    AcceptInternalDns,
    FinalCounterDrop,
}

pub const MAX_INPUT_RULE_PHASES: usize = 10;

const fn input_phase_bit(p: InputRulePhase) -> u16 {
    match p {
        InputRulePhase::AcceptLoopback => 1 << 0,
        InputRulePhase::AcceptEstablishedRelated => 1 << 1,
        InputRulePhase::AcceptIpv6NdpStateless => 1 << 2,
        InputRulePhase::AcceptIpv6NdpDmzRa => 1 << 3,
        InputRulePhase::DropCtInvalid => 1 << 4,
        InputRulePhase::AcceptIcmpPmtuAndDiag => 1 << 5,
        InputRulePhase::AcceptMgmtSsh => 1 << 6,
        InputRulePhase::DropUntrustedMgmtPorts => 1 << 7,
        InputRulePhase::AcceptInternalDns => 1 << 8,
        InputRulePhase::FinalCounterDrop => 1 << 9,
    }
}

/// Pure deterministic `chain input` rule phase schedule used directly by `render_home_gateway_nftables`.
pub const fn input_chain_schedule(
    allow_dns_to_gateway: bool,
) -> ([InputRulePhase; MAX_INPUT_RULE_PHASES], usize) {
    let mut phases = [InputRulePhase::FinalCounterDrop; MAX_INPUT_RULE_PHASES];
    phases[0] = InputRulePhase::AcceptLoopback;
    phases[1] = InputRulePhase::AcceptEstablishedRelated;
    phases[2] = InputRulePhase::AcceptIpv6NdpStateless;
    phases[3] = InputRulePhase::AcceptIpv6NdpDmzRa;
    phases[4] = InputRulePhase::DropCtInvalid;
    phases[5] = InputRulePhase::AcceptIcmpPmtuAndDiag;
    phases[6] = InputRulePhase::AcceptMgmtSsh;
    phases[7] = InputRulePhase::DropUntrustedMgmtPorts;
    if allow_dns_to_gateway {
        phases[8] = InputRulePhase::AcceptInternalDns;
        phases[9] = InputRulePhase::FinalCounterDrop;
        (phases, 10)
    } else {
        phases[8] = InputRulePhase::FinalCounterDrop;
        (phases, 9)
    }
}

/// Verifies `chain input` rule-ordering invariants:
/// - No duplicate phases and `FinalCounterDrop` is strictly last.
/// - Stateless IPv6 NDP (`hoplimit 255` RS/NS/NA) and DMZ-only RA strictly precede `ct state invalid drop`.
/// - Service/diagnostic accepts strictly follow `ct state invalid drop`, and internal DNS accept follows
///   explicit untrusted management-port drops.
pub fn verify_input_phase_order(phases: &[InputRulePhase]) -> bool {
    if phases.is_empty() || phases[phases.len() - 1] != InputRulePhase::FinalCounterDrop {
        return false;
    }
    let mut seen_mask: u16 = 0;
    let mut ndp_stateless_idx: Option<usize> = None;
    let mut ndp_dmz_ra_idx: Option<usize> = None;
    let mut ct_invalid_idx: Option<usize> = None;
    let mut untrusted_mgmt_drop_idx: Option<usize> = None;
    let mut first_post_invalid_accept_idx: Option<usize> = None;
    let mut dns_idx: Option<usize> = None;

    let mut i = 0;
    while i < phases.len() {
        let p = phases[i];
        let bit = input_phase_bit(p);
        if (seen_mask & bit) != 0 {
            return false;
        }
        seen_mask |= bit;
        match p {
            InputRulePhase::AcceptLoopback | InputRulePhase::AcceptEstablishedRelated => {}
            InputRulePhase::AcceptIpv6NdpStateless => ndp_stateless_idx = Some(i),
            InputRulePhase::AcceptIpv6NdpDmzRa => ndp_dmz_ra_idx = Some(i),
            InputRulePhase::DropCtInvalid => ct_invalid_idx = Some(i),
            InputRulePhase::DropUntrustedMgmtPorts => untrusted_mgmt_drop_idx = Some(i),
            InputRulePhase::AcceptIcmpPmtuAndDiag | InputRulePhase::AcceptMgmtSsh => {
                if first_post_invalid_accept_idx.is_none() {
                    first_post_invalid_accept_idx = Some(i);
                }
            }
            InputRulePhase::AcceptInternalDns => {
                if first_post_invalid_accept_idx.is_none() {
                    first_post_invalid_accept_idx = Some(i);
                }
                dns_idx = Some(i);
            }
            InputRulePhase::FinalCounterDrop => {}
        }
        i += 1;
    }

    let (Some(ndp_s), Some(ndp_ra), Some(ct_inv), Some(untrusted_drop)) = (
        ndp_stateless_idx,
        ndp_dmz_ra_idx,
        ct_invalid_idx,
        untrusted_mgmt_drop_idx,
    ) else {
        return false;
    };

    if !(ndp_s < ct_inv && ndp_ra < ct_inv) {
        return false;
    }
    if let Some(first_acc) = first_post_invalid_accept_idx
        && ct_inv >= first_acc
    {
        return false;
    }
    if let Some(dns) = dns_idx
        && untrusted_drop >= dns
    {
        return false;
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardRulePhase {
    AcceptEstablishedRelated,
    DropCtInvalid,
    DropUntrustedToProtected,
    DropNonMgmtToMgmt,
    DropNonMgmtLateralMgmtPorts,
    AcceptProtectedPmtu,
    AcceptMgmtToLabSshK3s,
    AcceptHomeToLabHttps,
    AcceptIotGuestHttpsEgress,
    AcceptHomeWebEgress,
    FinalCounterDrop,
}

pub const MAX_FORWARD_RULE_PHASES: usize = 11;

const fn forward_phase_bit(p: ForwardRulePhase) -> u16 {
    match p {
        ForwardRulePhase::AcceptEstablishedRelated => 1 << 0,
        ForwardRulePhase::DropCtInvalid => 1 << 1,
        ForwardRulePhase::DropUntrustedToProtected => 1 << 2,
        ForwardRulePhase::DropNonMgmtToMgmt => 1 << 3,
        ForwardRulePhase::DropNonMgmtLateralMgmtPorts => 1 << 4,
        ForwardRulePhase::AcceptProtectedPmtu => 1 << 5,
        ForwardRulePhase::AcceptMgmtToLabSshK3s => 1 << 6,
        ForwardRulePhase::AcceptHomeToLabHttps => 1 << 7,
        ForwardRulePhase::AcceptIotGuestHttpsEgress => 1 << 8,
        ForwardRulePhase::AcceptHomeWebEgress => 1 << 9,
        ForwardRulePhase::FinalCounterDrop => 1 << 10,
    }
}

/// Pure deterministic `chain forward` rule phase schedule used directly by `render_home_gateway_nftables`.
pub const fn forward_chain_schedule(
    allow_mgmt_to_lab_ssh_k3s: bool,
    allow_home_to_lab_https: bool,
    allow_https_egress_from_iot_guest: bool,
) -> ([ForwardRulePhase; MAX_FORWARD_RULE_PHASES], usize) {
    let mut phases = [ForwardRulePhase::FinalCounterDrop; MAX_FORWARD_RULE_PHASES];
    phases[0] = ForwardRulePhase::AcceptEstablishedRelated;
    phases[1] = ForwardRulePhase::DropCtInvalid;
    phases[2] = ForwardRulePhase::DropUntrustedToProtected;
    phases[3] = ForwardRulePhase::DropNonMgmtToMgmt;
    phases[4] = ForwardRulePhase::DropNonMgmtLateralMgmtPorts;
    phases[5] = ForwardRulePhase::AcceptProtectedPmtu;
    let mut len = 6;
    if allow_mgmt_to_lab_ssh_k3s {
        phases[len] = ForwardRulePhase::AcceptMgmtToLabSshK3s;
        len += 1;
    }
    if allow_home_to_lab_https {
        phases[len] = ForwardRulePhase::AcceptHomeToLabHttps;
        len += 1;
    }
    if allow_https_egress_from_iot_guest {
        phases[len] = ForwardRulePhase::AcceptIotGuestHttpsEgress;
        len += 1;
    }
    phases[len] = ForwardRulePhase::AcceptHomeWebEgress;
    len += 1;
    phases[len] = ForwardRulePhase::FinalCounterDrop;
    len += 1;
    (phases, len)
}

/// Verifies `chain forward` rule-ordering invariants:
/// - No duplicate phases and `FinalCounterDrop` is strictly last.
/// - `ct state invalid drop` precedes zone boundary drops.
/// - `untrusted -> protected`, `!= mgmt -> mgmt`, and lateral management-port drops strictly precede
///   forwarded PMTU accepts and all application/egress accepts.
pub fn verify_forward_phase_order(phases: &[ForwardRulePhase]) -> bool {
    if phases.is_empty() || phases[phases.len() - 1] != ForwardRulePhase::FinalCounterDrop {
        return false;
    }
    let mut seen_mask: u16 = 0;
    let mut ct_invalid_idx: Option<usize> = None;
    let mut untrusted_drop_idx: Option<usize> = None;
    let mut mgmt_drop_idx: Option<usize> = None;
    let mut lateral_mgmt_drop_idx: Option<usize> = None;
    let mut pmtu_idx: Option<usize> = None;
    let mut first_forward_accept_idx: Option<usize> = None;

    let mut i = 0;
    while i < phases.len() {
        let p = phases[i];
        let bit = forward_phase_bit(p);
        if (seen_mask & bit) != 0 {
            return false;
        }
        seen_mask |= bit;
        match p {
            ForwardRulePhase::AcceptEstablishedRelated => {}
            ForwardRulePhase::DropCtInvalid => ct_invalid_idx = Some(i),
            ForwardRulePhase::DropUntrustedToProtected => untrusted_drop_idx = Some(i),
            ForwardRulePhase::DropNonMgmtToMgmt => mgmt_drop_idx = Some(i),
            ForwardRulePhase::DropNonMgmtLateralMgmtPorts => lateral_mgmt_drop_idx = Some(i),
            ForwardRulePhase::AcceptProtectedPmtu => {
                pmtu_idx = Some(i);
                if first_forward_accept_idx.is_none() {
                    first_forward_accept_idx = Some(i);
                }
            }
            ForwardRulePhase::AcceptMgmtToLabSshK3s
            | ForwardRulePhase::AcceptHomeToLabHttps
            | ForwardRulePhase::AcceptIotGuestHttpsEgress
            | ForwardRulePhase::AcceptHomeWebEgress => {
                if first_forward_accept_idx.is_none() {
                    first_forward_accept_idx = Some(i);
                }
            }
            ForwardRulePhase::FinalCounterDrop => {}
        }
        i += 1;
    }

    let (Some(ct_inv), Some(untrusted_drop), Some(mgmt_drop), Some(lateral_drop), Some(pmtu)) = (
        ct_invalid_idx,
        untrusted_drop_idx,
        mgmt_drop_idx,
        lateral_mgmt_drop_idx,
        pmtu_idx,
    ) else {
        return false;
    };

    if !(ct_inv < untrusted_drop
        && untrusted_drop < pmtu
        && mgmt_drop < pmtu
        && lateral_drop < pmtu)
    {
        return false;
    }
    if let Some(first_acc) = first_forward_accept_idx
        && (ct_inv >= first_acc
            || untrusted_drop >= first_acc
            || mgmt_drop >= first_acc
            || lateral_drop >= first_acc)
    {
        return false;
    }
    true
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

    let (in_phases, in_len) = input_chain_schedule(spec.allow_dns_to_gateway);
    if !verify_input_phase_order(&in_phases[..in_len]) {
        return Err("internal invariant failure: invalid input chain phase order".to_owned());
    }
    let (fwd_phases, fwd_len) = forward_chain_schedule(
        spec.allow_mgmt_to_lab_ssh_k3s,
        spec.allow_home_to_lab_https,
        spec.allow_https_egress_from_iot_guest,
    );
    if !verify_forward_phase_order(&fwd_phases[..fwd_len]) {
        return Err("internal invariant failure: invalid forward chain phase order".to_owned());
    }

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
    for &phase in &in_phases[..in_len] {
        match phase {
            InputRulePhase::AcceptLoopback => {
                out.push_str("        iifname \"lo\" accept\n");
            }
            InputRulePhase::AcceptEstablishedRelated => {
                out.push_str("        ct state established,related accept\n");
            }
            InputRulePhase::AcceptIpv6NdpStateless => {
                out.push_str("        # Accept stateless/multicast IPv6 NDP (hoplimit=255) BEFORE ct state invalid drop\n");
                out.push_str("        ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n");
            }
            InputRulePhase::AcceptIpv6NdpDmzRa => {
                out.push_str(&format!(
                    "        iifname \"{dmz_if}\" ip6 hoplimit 255 icmpv6 type nd-router-advert accept\n"
                ));
            }
            InputRulePhase::DropCtInvalid => {
                out.push_str("        ct state invalid drop\n");
            }
            InputRulePhase::AcceptIcmpPmtuAndDiag => {
                out.push_str(
                    "        icmpv6 type { packet-too-big, time-exceeded, parameter-problem } accept\n",
                );
                out.push_str(
                    "        icmp type { destination-unreachable, time-exceeded, echo-request } accept\n",
                );
            }
            InputRulePhase::AcceptMgmtSsh => {
                out.push_str(&format!(
                    "        iifname \"{mgmt_if}\" tcp dport 22 accept\n"
                ));
            }
            InputRulePhase::DropUntrustedMgmtPorts => {
                out.push_str(&format!(
                    "        iifname {untrusted_set} tcp dport {{ {mgmt_ports} }} counter drop\n"
                ));
                out.push_str(&format!(
                    "        iifname {untrusted_set} udp dport {{ {mgmt_ports} }} counter drop\n"
                ));
            }
            InputRulePhase::AcceptInternalDns => {
                out.push_str(&format!(
                    "        iifname {internal_dns_set} udp dport 53 accept\n"
                ));
                out.push_str(&format!(
                    "        iifname {internal_dns_set} tcp dport 53 accept\n"
                ));
            }
            InputRulePhase::FinalCounterDrop => {
                out.push_str("        counter drop\n");
            }
        }
    }
    out.push_str("    }\n\n");

    out.push_str("    chain forward {\n");
    out.push_str("        type filter hook forward priority 0; policy drop;\n");
    for &phase in &fwd_phases[..fwd_len] {
        match phase {
            ForwardRulePhase::AcceptEstablishedRelated => {
                out.push_str("        ct state established,related accept\n");
            }
            ForwardRulePhase::DropCtInvalid => {
                out.push_str("        ct state invalid drop\n");
            }
            ForwardRulePhase::DropUntrustedToProtected => {
                out.push_str("        # Hard deny untrusted zones (Public/IoT/Guest) -> Protected zones (Home/Lab/Mgmt)\n");
                out.push_str(&format!(
                    "        iifname {untrusted_set} oifname {protected_set} counter drop\n"
                ));
            }
            ForwardRulePhase::DropNonMgmtToMgmt => {
                out.push_str(&format!(
                    "        iifname != \"{mgmt_if}\" oifname \"{mgmt_if}\" counter drop\n"
                ));
            }
            ForwardRulePhase::DropNonMgmtLateralMgmtPorts => {
                out.push_str(
                    "        # Explicit lateral management port block across non-management zones (IPv4 & IPv6)\n",
                );
                out.push_str(&format!(
                    "        iifname != \"{mgmt_if}\" oifname \"{lab_if}\" tcp dport {{ {mgmt_ports} }} counter drop\n"
                ));
                out.push_str(&format!(
                    "        iifname != \"{mgmt_if}\" oifname \"{lab_if}\" udp dport {{ {mgmt_ports} }} counter drop\n"
                ));
            }
            ForwardRulePhase::AcceptProtectedPmtu => {
                out.push_str("        # Preserve IPv6/IPv4 PMTU for protected zones (excluding unsolicited traffic into mgmt)\n");
                out.push_str(&format!(
                    "        iifname {protected_set} oifname != \"{mgmt_if}\" icmpv6 type {{ packet-too-big, time-exceeded, parameter-problem }} accept\n"
                ));
                out.push_str(&format!(
                    "        iifname {protected_set} oifname != \"{mgmt_if}\" icmp type {{ destination-unreachable, time-exceeded }} accept\n"
                ));
            }
            ForwardRulePhase::AcceptMgmtToLabSshK3s => {
                out.push_str(&format!(
                    "        iifname \"{mgmt_if}\" oifname \"{lab_if}\" tcp dport {{ 22, 6443 }} counter accept\n"
                ));
            }
            ForwardRulePhase::AcceptHomeToLabHttps => {
                out.push_str(&format!(
                    "        iifname \"{home_if}\" oifname \"{lab_if}\" tcp dport 443 counter accept\n"
                ));
            }
            ForwardRulePhase::AcceptIotGuestHttpsEgress => {
                out.push_str(&format!(
                    "        iifname {{ \"{iot_if}\", \"{guest_if}\" }} oifname \"{dmz_if}\" tcp dport 443 counter accept\n"
                ));
            }
            ForwardRulePhase::AcceptHomeWebEgress => {
                out.push_str(&format!(
                    "        iifname \"{home_if}\" oifname \"{dmz_if}\" tcp dport {{ 80, 443 }} counter accept\n"
                ));
            }
            ForwardRulePhase::FinalCounterDrop => {
                out.push_str("        counter drop\n");
            }
        }
    }
    out.push_str("    }\n");
    out.push_str("}\n");

    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeadmanRollbackAction {
    /// Pre-apply snapshot exists (`backup_snapshot_bytes > 0`): flush and reload snapshot atomically.
    RestoreSnapshot,
    /// No prior table existed (`backup_snapshot_bytes == 0`): delete the newly created table (never fail-open on empty flush).
    DeleteTable,
}

/// Pure deadman rollback decision selector: restores prior snapshot whenever non-empty and deletes
/// the table only when no prior table existed, never leaving an empty flushed table in place.
pub const fn decide_deadman_rollback_action(backup_snapshot_bytes: u64) -> DeadmanRollbackAction {
    if backup_snapshot_bytes > 0 {
        DeadmanRollbackAction::RestoreSnapshot
    } else {
        DeadmanRollbackAction::DeleteTable
    }
}

fn render_deadman_rollback_branch_cmd(action: DeadmanRollbackAction) -> String {
    match action {
        DeadmanRollbackAction::RestoreSnapshot => {
            format!("nft flush table inet {NFT_TABLE_NAME} && nft -f <backup.nft>")
        }
        DeadmanRollbackAction::DeleteTable => {
            format!("nft delete table inet {NFT_TABLE_NAME}")
        }
    }
}

/// Render a non-destructive deadman auto-restore plan that snapshots any pre-existing table,
/// verifies syntax first (`nft -c -f`), and atomically restores the prior snapshot on missed
/// confirmation (deleting the table only if no prior table existed, avoiding fail-open).
pub fn render_deadman_restore_plan(spec: &LanBoundarySpec) -> Result<Value, String> {
    validate_lan_boundary_spec(spec)?;
    let non_empty_cmd = render_deadman_rollback_branch_cmd(decide_deadman_rollback_action(1));
    let empty_cmd = render_deadman_rollback_branch_cmd(decide_deadman_rollback_action(0));
    Ok(json!({
        "schema_version": LAN_BOUNDARY_SCHEMA_V1,
        "table": format!("inet {NFT_TABLE_NAME}"),
        "snapshot_cmd": format!("nft list table inet {NFT_TABLE_NAME} > <backup.nft>"),
        "preflight_cmd": "nft -c -f <ruleset.nft>",
        "apply_cmd": "nft -f <ruleset.nft>",
        "deadman_timeout_secs": spec.deadman_restore_secs,
        "rollback_cmd": format!(
            "if [ -s <backup.nft> ]; then {non_empty_cmd}; else {empty_cmd}; fi"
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

/// Allocation-free pure policy decision kernel invoked directly by `policy_allows_case`
/// and formally verified via Kani across all zones, IP families, protocols, and ports.
#[allow(clippy::too_many_arguments)]
pub fn policy_allows_flow(
    protected_mgmt_ports: &[u16],
    allow_mgmt_to_lab_ssh_k3s: bool,
    allow_home_to_lab_https: bool,
    allow_https_egress_from_iot_guest: bool,
    src: SecurityZone,
    dst: SecurityZone,
    family: IpFamily,
    proto: TransportProto,
    dst_port: u16,
) -> bool {
    if proto == TransportProto::Icmpv6Ndp {
        // NDP is strictly link-local (same segment / gateway input, never routed across zones).
        return family == IpFamily::Ipv6 && src == dst;
    }
    if proto == TransportProto::Icmpv6Pmtu {
        // Forwarded PMTU allowed only from protected zones to non-management zones (matching nft forward).
        return family == IpFamily::Ipv6 && src.is_protected() && dst != SecurityZone::Management;
    }
    if src.is_untrusted() && dst.is_protected() {
        return false;
    }
    if src != SecurityZone::Management && dst == SecurityZone::Management {
        return false;
    }
    let mut is_protected_mgmt_port = false;
    let mut i = 0;
    while i < protected_mgmt_ports.len() {
        if protected_mgmt_ports[i] == dst_port {
            is_protected_mgmt_port = true;
            break;
        }
        i += 1;
    }
    if src != SecurityZone::Management && dst == SecurityZone::LabCluster && is_protected_mgmt_port
    {
        return false;
    }
    if src == SecurityZone::Management
        && dst == SecurityZone::LabCluster
        && proto == TransportProto::Tcp
        && matches!(dst_port, 22 | 6443)
    {
        return allow_mgmt_to_lab_ssh_k3s;
    }
    if src == SecurityZone::HomeLan
        && dst == SecurityZone::LabCluster
        && proto == TransportProto::Tcp
        && dst_port == 443
    {
        return allow_home_to_lab_https;
    }
    if matches!(src, SecurityZone::Iot | SecurityZone::Guest)
        && dst == SecurityZone::PublicDmz
        && proto == TransportProto::Tcp
        && dst_port == 443
    {
        return allow_https_egress_from_iot_guest;
    }
    if src == SecurityZone::HomeLan
        && dst == SecurityZone::PublicDmz
        && proto == TransportProto::Tcp
        && matches!(dst_port, 80 | 443)
    {
        return true;
    }
    false
}

/// Deterministic pure-Rust policy model evaluation strictly aligned with `render_home_gateway_nftables`.
pub fn policy_allows_case(spec: &LanBoundarySpec, c: &ReachabilityCase) -> bool {
    policy_allows_flow(
        &spec.protected_mgmt_ports,
        spec.allow_mgmt_to_lab_ssh_k3s,
        spec.allow_home_to_lab_https,
        spec.allow_https_egress_from_iot_guest,
        c.src,
        c.dst,
        c.family,
        c.proto,
        c.dst_port,
    )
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

// ============================================================================
// Lv 76 — Read-Only LAN Self-Lockout Inspector (`veil-lan-inspect.v1`)
// ============================================================================

pub const LAN_INSPECT_SCHEMA_V1: &str = "veil-lan-inspect.v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostInterfaceInfo {
    pub ifname: String,
    pub ipv4_cidrs: Vec<String>,
    pub ipv6_cidrs: Vec<String>,
    pub is_up: bool,
    pub is_dynamic_dhcp: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRouteInfo {
    pub family: IpFamily,
    pub dst: String,
    pub dev: String,
    pub via: Option<String>,
    pub is_dhcp: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostNeighborInfo {
    pub family: IpFamily,
    pub ip: String,
    pub dev: String,
    pub is_link_local: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostNetworkSnapshot {
    pub host_os: String,
    pub ssh_client_ip: Option<String>,
    pub ssh_client_cidr: Option<String>,
    pub ssh_mgmt_ifname: Option<String>,
    pub interfaces: Vec<HostInterfaceInfo>,
    pub routes: Vec<HostRouteInfo>,
    pub neighbors: Vec<HostNeighborInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfLockoutFinding {
    pub code: String,
    pub severity: String,
    pub detail: String,
    pub remediation: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanInspectReportV1 {
    pub schema_version: String,
    pub host_os: String,
    pub readonly_enforced: bool,
    pub mutated_host_state: bool,
    pub touches_physical_router_or_ufw: bool,
    pub interface_count: usize,
    pub route_count: usize,
    pub neighbor_count: usize,
    pub ipv6_active: bool,
    pub dhcp_active: bool,
    pub ssh_session_detected: bool,
    pub lockout_risk_detected: bool,
    pub findings: Vec<SelfLockoutFinding>,
}

impl HostNetworkSnapshot {
    #[allow(dead_code)]
    pub fn to_json_value(&self) -> Value {
        let ifaces: Vec<Value> = self
            .interfaces
            .iter()
            .map(|i| {
                json!({
                    "ifname": i.ifname,
                    "ipv4_cidrs": i.ipv4_cidrs,
                    "ipv6_cidrs": i.ipv6_cidrs,
                    "is_up": i.is_up,
                    "is_dynamic_dhcp": i.is_dynamic_dhcp,
                })
            })
            .collect();
        let routes: Vec<Value> = self
            .routes
            .iter()
            .map(|r| {
                json!({
                    "family": r.family.as_str(),
                    "dst": r.dst,
                    "dev": r.dev,
                    "via": r.via,
                    "is_dhcp": r.is_dhcp,
                })
            })
            .collect();
        let neighs: Vec<Value> = self
            .neighbors
            .iter()
            .map(|n| {
                json!({
                    "family": n.family.as_str(),
                    "ip": n.ip,
                    "dev": n.dev,
                    "is_link_local": n.is_link_local,
                })
            })
            .collect();
        json!({
            "host_os": self.host_os,
            "ssh_client_ip": self.ssh_client_ip,
            "ssh_client_cidr": self.ssh_client_cidr,
            "ssh_mgmt_ifname": self.ssh_mgmt_ifname,
            "interfaces": ifaces,
            "routes": routes,
            "neighbors": neighs,
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "host network snapshot root must be a JSON object".to_owned())?;
        let host_os = obj
            .get("host_os")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let opt_str = |k: &str| -> Result<Option<String>, String> {
            match obj.get(k) {
                Some(Value::Null) | None => Ok(None),
                Some(val) => val
                    .as_str()
                    .map(|s| Some(s.to_owned()))
                    .ok_or_else(|| format!("field `{k}` must be string or null")),
            }
        };
        let mut interfaces = Vec::new();
        if let Some(arr) = obj.get("interfaces").and_then(Value::as_array) {
            for (idx, item) in arr.iter().enumerate() {
                let iobj = item
                    .as_object()
                    .ok_or_else(|| format!("interfaces[{idx}] must be an object"))?;
                let ifname = iobj
                    .get("ifname")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .ok_or_else(|| format!("interfaces[{idx}].ifname missing"))?;
                let parse_str_vec = |k: &str| -> Vec<String> {
                    iobj.get(k)
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(ToOwned::to_owned)
                                .collect()
                        })
                        .unwrap_or_default()
                };
                interfaces.push(HostInterfaceInfo {
                    ifname,
                    ipv4_cidrs: parse_str_vec("ipv4_cidrs"),
                    ipv6_cidrs: parse_str_vec("ipv6_cidrs"),
                    is_up: iobj.get("is_up").and_then(Value::as_bool).unwrap_or(true),
                    is_dynamic_dhcp: iobj
                        .get("is_dynamic_dhcp")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                });
            }
        }
        let parse_family = |raw: &str| -> Result<IpFamily, String> {
            match raw {
                "ipv4" => Ok(IpFamily::Ipv4),
                "ipv6" => Ok(IpFamily::Ipv6),
                other => Err(format!("invalid IP family `{other}`")),
            }
        };
        let mut routes = Vec::new();
        if let Some(arr) = obj.get("routes").and_then(Value::as_array) {
            for (idx, item) in arr.iter().enumerate() {
                let robj = item
                    .as_object()
                    .ok_or_else(|| format!("routes[{idx}] must be an object"))?;
                let fam =
                    parse_family(robj.get("family").and_then(Value::as_str).unwrap_or("ipv4"))?;
                let dst = robj
                    .get("dst")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .ok_or_else(|| format!("routes[{idx}].dst missing"))?;
                let dev = robj
                    .get("dev")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .unwrap_or_default();
                let via = robj
                    .get("via")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let is_dhcp = robj
                    .get("is_dhcp")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                routes.push(HostRouteInfo {
                    family: fam,
                    dst,
                    dev,
                    via,
                    is_dhcp,
                });
            }
        }
        let mut neighbors = Vec::new();
        if let Some(arr) = obj.get("neighbors").and_then(Value::as_array) {
            for (idx, item) in arr.iter().enumerate() {
                let nobj = item
                    .as_object()
                    .ok_or_else(|| format!("neighbors[{idx}] must be an object"))?;
                let fam =
                    parse_family(nobj.get("family").and_then(Value::as_str).unwrap_or("ipv4"))?;
                let ip = nobj
                    .get("ip")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .ok_or_else(|| format!("neighbors[{idx}].ip missing"))?;
                let dev = nobj
                    .get("dev")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .unwrap_or_default();
                let is_link_local = nobj
                    .get("is_link_local")
                    .and_then(Value::as_bool)
                    .unwrap_or_else(|| ip.to_ascii_lowercase().starts_with("fe80:"));
                neighbors.push(HostNeighborInfo {
                    family: fam,
                    ip,
                    dev,
                    is_link_local,
                });
            }
        }
        Ok(Self {
            host_os,
            ssh_client_ip: opt_str("ssh_client_ip")?,
            ssh_client_cidr: opt_str("ssh_client_cidr")?,
            ssh_mgmt_ifname: opt_str("ssh_mgmt_ifname")?,
            interfaces,
            routes,
            neighbors,
        })
    }
}

impl LanInspectReportV1 {
    pub fn to_json_value(&self) -> Value {
        let findings: Vec<Value> = self
            .findings
            .iter()
            .map(|f| {
                json!({
                    "code": f.code,
                    "severity": f.severity,
                    "detail": f.detail,
                    "remediation": f.remediation,
                })
            })
            .collect();
        json!({
            "schema_version": self.schema_version,
            "host_os": self.host_os,
            "readonly_enforced": self.readonly_enforced,
            "mutated_host_state": self.mutated_host_state,
            "touches_physical_router_or_ufw": self.touches_physical_router_or_ufw,
            "interface_count": self.interface_count,
            "route_count": self.route_count,
            "neighbor_count": self.neighbor_count,
            "ipv6_active": self.ipv6_active,
            "dhcp_active": self.dhcp_active,
            "ssh_session_detected": self.ssh_session_detected,
            "lockout_risk_detected": self.lockout_risk_detected,
            "findings": findings,
        })
    }
}

fn ip_matches_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return false;
    };
    match (ip, net_str.parse::<IpAddr>()) {
        (IpAddr::V4(a), Ok(IpAddr::V4(net))) if prefix <= 32 => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(a) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(a), Ok(IpAddr::V6(net))) if prefix <= 128 => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(a) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

fn cidr_within_cidr(candidate: &str, container: &str) -> bool {
    let (Some((c_ip_str, c_pref_str)), Some((_, p_pref_str))) =
        (candidate.split_once('/'), container.split_once('/'))
    else {
        return false;
    };
    let (Ok(c_ip), Ok(c_pref), Ok(p_pref)) = (
        c_ip_str.parse::<IpAddr>(),
        c_pref_str.parse::<u32>(),
        p_pref_str.parse::<u32>(),
    ) else {
        return false;
    };
    c_pref >= p_pref && ip_matches_cidr(c_ip, container)
}

fn extract_chain_block<'a>(ruleset: &'a str, chain_name: &str) -> Option<&'a str> {
    let marker = format!("chain {chain_name} {{");
    let start = ruleset.find(&marker)?;
    let rest = &ruleset[start + marker.len()..];
    let mut depth = 1i32;
    let mut end = rest.len();
    for (idx, ch) in rest.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end = idx;
                    break;
                }
            }
            _ => {}
        }
    }
    Some(&rest[..end])
}

/// Pure read-only self-lockout analyzer comparing a collected `HostNetworkSnapshot` against a
/// candidate `LanBoundarySpec` and its rendered `nftables` ruleset.
pub fn inspect_lan_self_lockout(
    snapshot: &HostNetworkSnapshot,
    spec: &LanBoundarySpec,
) -> LanInspectReportV1 {
    let rendered_nft = render_home_gateway_nftables(spec).ok();
    inspect_lan_self_lockout_with_ruleset(snapshot, spec, rendered_nft.as_deref())
}

fn rule_has_token(rule: &str, token: &str) -> bool {
    rule.split(|c: char| c.is_whitespace() || matches!(c, '{' | '}' | ','))
        .any(|tok| tok == token)
}

fn rule_is_accept_verdict(rule: &str) -> bool {
    rule_has_token(rule, "accept")
        && !rule_has_token(rule, "drop")
        && !rule_has_token(rule, "reject")
}

fn rule_allows_dhcpv4(rule: &str) -> bool {
    if !rule_is_accept_verdict(rule) {
        return false;
    }
    if rule_has_token(rule, "bootpc") {
        return true;
    }
    rule.contains("udp dport") && (rule_has_token(rule, "67") || rule_has_token(rule, "68"))
}

fn rule_allows_dhcpv6(rule: &str) -> bool {
    if !rule_is_accept_verdict(rule) {
        return false;
    }
    if rule_has_token(rule, "dhcpv6-client") {
        return true;
    }
    rule.contains("udp dport") && (rule_has_token(rule, "546") || rule_has_token(rule, "547"))
}

/// Same as `inspect_lan_self_lockout`, allowing explicit ruleset inspection in tests or custom
/// preflight checks without ever mutating host state.
pub fn inspect_lan_self_lockout_with_ruleset(
    snapshot: &HostNetworkSnapshot,
    spec: &LanBoundarySpec,
    rendered_nft: Option<&str>,
) -> LanInspectReportV1 {
    let mut findings: Vec<SelfLockoutFinding> = Vec::new();
    let input_chain_raw = rendered_nft.and_then(|r| extract_chain_block(r, "input"));
    // Split `chain input` body into individual rule statements (stripping `#` comments, splitting
    // on `\n` and `;`, trimming whitespace, and skipping empty lines/bare braces).
    let input_rules: Option<Vec<String>> = input_chain_raw.map(|block| {
        block
            .lines()
            .map(|l| l.split('#').next().unwrap_or(""))
            .flat_map(|l| l.split(';'))
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "{" && *s != "}")
            .map(ToOwned::to_owned)
            .collect()
    });

    let ipv6_default_devs: Vec<&str> = snapshot
        .routes
        .iter()
        .filter(|r| {
            r.family == IpFamily::Ipv6
                && matches!(r.dst.as_str(), "default" | "::/0")
                && !r.dev.is_empty()
        })
        .map(|r| r.dev.as_str())
        .collect();

    let ipv6_active = !ipv6_default_devs.is_empty()
        || snapshot.neighbors.iter().any(|n| {
            n.family == IpFamily::Ipv6
                && (n.is_link_local || n.ip.to_ascii_lowercase().starts_with("fe80:"))
        })
        || snapshot
            .interfaces
            .iter()
            .any(|i| i.ifname != "lo" && i.ifname != "lo0" && !i.ipv6_cidrs.is_empty());

    let dhcp_v4_ifaces: Vec<&str> = snapshot
        .interfaces
        .iter()
        .filter(|i| i.is_dynamic_dhcp && !i.ipv4_cidrs.is_empty())
        .map(|i| i.ifname.as_str())
        .collect();
    let dhcp_v6_ifaces: Vec<&str> = snapshot
        .interfaces
        .iter()
        .filter(|i| i.is_dynamic_dhcp && !i.ipv6_cidrs.is_empty())
        .map(|i| i.ifname.as_str())
        .collect();
    let dhcp_route_v4 = snapshot
        .routes
        .iter()
        .any(|r| r.is_dhcp && r.family == IpFamily::Ipv4);
    let dhcp_route_v6 = snapshot
        .routes
        .iter()
        .any(|r| r.is_dhcp && r.family == IpFamily::Ipv6);
    let dhcp_active = !dhcp_v4_ifaces.is_empty()
        || !dhcp_v6_ifaces.is_empty()
        || dhcp_route_v4
        || dhcp_route_v6
        || snapshot.interfaces.iter().any(|i| i.is_dynamic_dhcp);

    let ssh_session_detected = snapshot.ssh_client_ip.is_some()
        || snapshot.ssh_client_cidr.is_some()
        || snapshot.ssh_mgmt_ifname.is_some();

    // 1. Check `ssh_mgmt_lockout`: active SSH management interface/subnet vs spec & input chain.
    let mgmt_spec = spec
        .zones
        .iter()
        .find(|z| z.zone == SecurityZone::Management);

    let mut ssh_lockout_reason: Option<String> = None;
    if let Some(ssh_if) = snapshot.ssh_mgmt_ifname.as_deref() {
        match spec.zones.iter().find(|z| z.ifname == ssh_if) {
            None => {
                ssh_lockout_reason = Some(format!(
                    "active SSH interface `{ssh_if}` is missing from spec.zones (default-deny input drops TCP/22)"
                ));
            }
            Some(z) if z.zone.is_untrusted() => {
                ssh_lockout_reason = Some(format!(
                    "active SSH interface `{ssh_if}` is mapped to untrusted zone `{}` where protected_mgmt_ports drops TCP/22",
                    z.zone.as_str()
                ));
            }
            Some(z) if z.zone != SecurityZone::Management => {
                ssh_lockout_reason = Some(format!(
                    "active SSH interface `{ssh_if}` is mapped to non-management zone `{}` without gateway input TCP/22 accept",
                    z.zone.as_str()
                ));
            }
            Some(_) => {}
        }
    }

    if ssh_lockout_reason.is_none()
        && let Some(cidr) = snapshot.ssh_client_cidr.as_deref()
    {
        let matched_zone = spec
            .zones
            .iter()
            .find(|z| cidr_within_cidr(cidr, &z.ipv4_cidr) || cidr_within_cidr(cidr, &z.ipv6_cidr));
        match matched_zone {
            None => {
                ssh_lockout_reason = Some(format!(
                    "SSH client subnet `{cidr}` does not match any zone in spec.zones (gateway input drops TCP/22)"
                ));
            }
            Some(z) if z.zone.is_untrusted() => {
                ssh_lockout_reason = Some(format!(
                    "SSH client subnet `{cidr}` falls in untrusted zone `{}` blocked by protected_mgmt_ports",
                    z.zone.as_str()
                ));
            }
            Some(z) if z.zone != SecurityZone::Management => {
                ssh_lockout_reason = Some(format!(
                    "SSH client subnet `{cidr}` falls in non-management zone `{}` without input TCP/22 allow",
                    z.zone.as_str()
                ));
            }
            Some(_) => {}
        }
    }

    if ssh_lockout_reason.is_none()
        && let Some(ip_str) = snapshot.ssh_client_ip.as_deref()
        && let Ok(ip) = ip_str.parse::<IpAddr>()
    {
        let matched_zone = spec
            .zones
            .iter()
            .find(|z| ip_matches_cidr(ip, &z.ipv4_cidr) || ip_matches_cidr(ip, &z.ipv6_cidr));
        match matched_zone {
            None => {
                ssh_lockout_reason = Some(
                    "active SSH_CONNECTION client address is outside all configured spec.zones (management TCP/22 lockout)"
                        .to_owned(),
                );
            }
            Some(z) if z.zone != SecurityZone::Management => {
                ssh_lockout_reason = Some(format!(
                    "active SSH_CONNECTION client falls in zone `{}` instead of `management`",
                    z.zone.as_str()
                ));
            }
            Some(_) => {}
        }
    }

    if ssh_lockout_reason.is_none() {
        match (mgmt_spec, input_rules.as_deref()) {
            (Some(ms), Some(rules)) => {
                let expected_rule = format!("iifname \"{}\" tcp dport 22 accept", ms.ifname);
                let has_ssh_accept = rules
                    .iter()
                    .any(|r| r.contains(&expected_rule) && rule_is_accept_verdict(r));
                if !has_ssh_accept {
                    ssh_lockout_reason = Some(format!(
                        "rendered nftables input chain lacks `{expected_rule}` for management zone"
                    ));
                } else if !ssh_session_detected
                    && !snapshot.interfaces.is_empty()
                    && !snapshot.interfaces.iter().any(|i| i.ifname == ms.ifname)
                {
                    ssh_lockout_reason = Some(format!(
                        "management zone interface `{}` is absent from live host interfaces",
                        ms.ifname
                    ));
                }
            }
            _ => {
                ssh_lockout_reason = Some(
                    "management zone or rendered nftables input chain missing; cannot guarantee SSH reachability"
                        .to_owned(),
                );
            }
        }
    }

    if let Some(reason) = ssh_lockout_reason {
        findings.push(SelfLockoutFinding {
            code: "ssh_mgmt_lockout".to_owned(),
            severity: "critical".to_owned(),
            detail: reason,
            remediation: "Map the active management NIC/CIDR to SecurityZone::Management in LanBoundarySpec and verify with deadman auto-restore before apply".to_owned(),
        });
    }

    // 2. Check `ipv6_ndp_ra_lockout`: IPv6 active on host, verify ICMPv6 NDP + RA accept rules above `ct state invalid drop`.
    if ipv6_active {
        let mut ndp_lockout_reason: Option<String> = None;
        match input_rules.as_deref() {
            None => {
                ndp_lockout_reason = Some(
                    "rendered nftables input chain missing while host has active IPv6 routes/neighbors"
                        .to_owned(),
                );
            }
            Some(rules) => {
                let invalid_idx = rules
                    .iter()
                    .position(|r| r.contains("ct state invalid") && rule_has_token(r, "drop"));
                let required_tokens = [
                    "nd-router-solicit",
                    "nd-neighbor-solicit",
                    "nd-neighbor-advert",
                    "nd-router-advert",
                ];
                let all_before_invalid = match invalid_idx {
                    Some(inv_idx) => required_tokens.iter().all(|tok| {
                        rules[..inv_idx]
                            .iter()
                            .any(|r| rule_has_token(r, tok) && rule_is_accept_verdict(r))
                    }),
                    None => false,
                };
                if !all_before_invalid {
                    ndp_lockout_reason = Some(
                        "rendered nftables input chain does not permit ICMPv6 NDP (RS/NS/NA/RA) with accept strictly before `ct state invalid drop`"
                            .to_owned(),
                    );
                } else if !ipv6_default_devs.is_empty() {
                    let pre_invalid = &rules[..invalid_idx.unwrap_or(0)];
                    let dmz_if = zone_iface(spec, SecurityZone::PublicDmz);
                    let ra_unscoped = pre_invalid.iter().any(|r| {
                        rule_has_token(r, "nd-router-advert")
                            && rule_is_accept_verdict(r)
                            && !r.contains("iifname")
                    });
                    if !ra_unscoped {
                        let missing_devs: Vec<&str> = ipv6_default_devs
                            .iter()
                            .copied()
                            .filter(|&dev| {
                                let dev_ra_accept = pre_invalid.iter().any(|r| {
                                    r.contains(&format!("iifname \"{dev}\""))
                                        && rule_has_token(r, "nd-router-advert")
                                        && rule_is_accept_verdict(r)
                                });
                                !dev_ra_accept
                            })
                            .collect();
                        if !missing_devs.is_empty() {
                            ndp_lockout_reason = Some(format!(
                                "IPv6 default route interface(s) [{}] lack a per-interface `nd-router-advert` accept rule before `ct state invalid drop` (configured DMZ interface `{dmz_if}`); RA renewal would be dropped",
                                missing_devs.join(", ")
                            ));
                        }
                    }
                }
            }
        }
        if let Some(reason) = ndp_lockout_reason {
            findings.push(SelfLockoutFinding {
                code: "ipv6_ndp_ra_lockout".to_owned(),
                severity: "critical".to_owned(),
                detail: reason,
                remediation: "Ensure ICMPv6 NDP (hoplimit 255 RS/NS/NA) and upstream interface RA accept rules appear before `ct state invalid drop`".to_owned(),
            });
        }
    }

    // 3. Check `dhcp_lease_lockout`: dynamic/DHCP interface present and input chain blocks DHCPv4 (67/68) or DHCPv6 (546/547).
    if dhcp_active {
        let mut dhcp_reasons: Vec<String> = Vec::new();
        let rules = input_rules.as_deref().unwrap_or(&[]);
        let allows_dhcpv4 = rules.iter().any(|r| rule_allows_dhcpv4(r));
        let allows_dhcpv6 = rules.iter().any(|r| rule_allows_dhcpv6(r));

        let needs_v4 = !dhcp_v4_ifaces.is_empty()
            || dhcp_route_v4
            || (dhcp_v6_ifaces.is_empty() && !dhcp_route_v6);
        let needs_v6 = !dhcp_v6_ifaces.is_empty() || dhcp_route_v6;

        if needs_v4 && !allows_dhcpv4 {
            dhcp_reasons.push(
                "dynamic DHCPv4 interface/route detected but input chain policy drop does not allow UDP 67/68 lease renewal"
                    .to_owned(),
            );
        }
        if needs_v6 && !allows_dhcpv6 {
            dhcp_reasons.push(
                "dynamic DHCPv6 interface/route detected but input chain policy drop does not allow UDP 546/547 lease renewal"
                    .to_owned(),
            );
        }
        if !dhcp_reasons.is_empty() {
            findings.push(SelfLockoutFinding {
                code: "dhcp_lease_lockout".to_owned(),
                severity: "high".to_owned(),
                detail: dhcp_reasons.join("; "),
                remediation: "Use static addressing on gateway NICs or explicitly permit DHCPv4 (UDP 67/68) and DHCPv6 (UDP 546/547) on dynamic WAN/LAN interfaces".to_owned(),
            });
        }
    }

    let lockout_risk_detected = !findings.is_empty();
    LanInspectReportV1 {
        schema_version: LAN_INSPECT_SCHEMA_V1.to_owned(),
        host_os: snapshot.host_os.clone(),
        readonly_enforced: true,
        mutated_host_state: false,
        touches_physical_router_or_ufw: false,
        interface_count: snapshot.interfaces.len(),
        route_count: snapshot.routes.len(),
        neighbor_count: snapshot.neighbors.len(),
        ipv6_active,
        dhcp_active,
        ssh_session_detected,
        lockout_risk_detected,
        findings,
    }
}

fn detect_ssh_client_ip_from_env() -> Option<String> {
    let raw = std::env::var("SSH_CONNECTION").ok()?;
    let client_ip = raw.split_whitespace().next()?;
    client_ip.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

/// Strictly read-only live host network collector.
/// - Linux: executes `ip -j addr`, `ip -j route`, `ip -j -6 route`, `ip -j neigh` (read-only).
/// - macOS: executes `ifconfig` and `netstat -rn` (read-only).
///
/// NEVER mutates NICs, routes, nftables, pf, or ufw.
pub fn collect_live_host_network_readonly() -> Result<HostNetworkSnapshot, String> {
    let ssh_client_ip = detect_ssh_client_ip_from_env();
    #[cfg(target_os = "linux")]
    {
        collect_linux_network_readonly(ssh_client_ip)
    }
    #[cfg(target_os = "macos")]
    {
        collect_macos_network_readonly(ssh_client_ip)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Ok(HostNetworkSnapshot {
            host_os: std::env::consts::OS.to_owned(),
            ssh_client_ip,
            ssh_client_cidr: None,
            ssh_mgmt_ifname: None,
            interfaces: Vec::new(),
            routes: Vec::new(),
            neighbors: Vec::new(),
        })
    }
}

#[cfg(target_os = "linux")]
fn run_readonly_cmd(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

#[cfg(target_os = "linux")]
fn collect_linux_network_readonly(
    ssh_client_ip: Option<String>,
) -> Result<HostNetworkSnapshot, String> {
    let mut interfaces = Vec::new();
    if let Some(raw) = run_readonly_cmd("ip", &["-j", "addr"])
        && let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(&raw)
    {
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let Some(ifname) = obj.get("ifname").and_then(Value::as_str) else {
                continue;
            };
            let is_up = obj
                .get("operstate")
                .and_then(Value::as_str)
                .map(|s| s.eq_ignore_ascii_case("UP"))
                .unwrap_or_else(|| {
                    obj.get("flags")
                        .and_then(Value::as_array)
                        .is_some_and(|f| f.iter().any(|x| x.as_str() == Some("UP")))
                });
            let mut ipv4_cidrs = Vec::new();
            let mut ipv6_cidrs = Vec::new();
            let mut is_dynamic_dhcp = false;
            if let Some(addrs) = obj.get("addr_info").and_then(Value::as_array) {
                for a in addrs {
                    let Some(aobj) = a.as_object() else {
                        continue;
                    };
                    let fam = aobj.get("family").and_then(Value::as_str).unwrap_or("");
                    let local = aobj.get("local").and_then(Value::as_str).unwrap_or("");
                    let pref = aobj.get("prefixlen").and_then(Value::as_u64).unwrap_or(0);
                    if aobj.get("dynamic").and_then(Value::as_bool) == Some(true) {
                        is_dynamic_dhcp = true;
                    }
                    if fam == "inet" && !local.is_empty() && pref > 0 {
                        ipv4_cidrs.push(format!("{local}/{pref}"));
                    } else if fam == "inet6" && !local.is_empty() && pref > 0 {
                        ipv6_cidrs.push(format!("{local}/{pref}"));
                    }
                }
            }
            interfaces.push(HostInterfaceInfo {
                ifname: ifname.to_owned(),
                ipv4_cidrs,
                ipv6_cidrs,
                is_up,
                is_dynamic_dhcp,
            });
        }
    }

    let mut routes = Vec::new();
    for (family, args) in [
        (IpFamily::Ipv4, &["-j", "route"][..]),
        (IpFamily::Ipv6, &["-j", "-6", "route"][..]),
    ] {
        if let Some(raw) = run_readonly_cmd("ip", args)
            && let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(&raw)
        {
            for item in arr {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let dst = obj
                    .get("dst")
                    .and_then(Value::as_str)
                    .unwrap_or("default")
                    .to_owned();
                let dev = obj
                    .get("dev")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let via = obj
                    .get("gateway")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let is_dhcp = obj
                    .get("protocol")
                    .and_then(Value::as_str)
                    .is_some_and(|p| p.eq_ignore_ascii_case("dhcp"));
                routes.push(HostRouteInfo {
                    family,
                    dst,
                    dev,
                    via,
                    is_dhcp,
                });
            }
        }
    }

    let mut neighbors = Vec::new();
    if let Some(raw) = run_readonly_cmd("ip", &["-j", "neigh"])
        && let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(&raw)
    {
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let Some(dst) = obj.get("dst").and_then(Value::as_str) else {
                continue;
            };
            let Ok(ip) = dst.parse::<IpAddr>() else {
                continue;
            };
            let family = match ip {
                IpAddr::V4(_) => IpFamily::Ipv4,
                IpAddr::V6(_) => IpFamily::Ipv6,
            };
            let dev = obj
                .get("dev")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let is_link_local =
                matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80);
            neighbors.push(HostNeighborInfo {
                family,
                ip: dst.to_owned(),
                dev,
                is_link_local,
            });
        }
    }

    Ok(HostNetworkSnapshot {
        host_os: "linux".to_owned(),
        ssh_client_ip,
        ssh_client_cidr: None,
        ssh_mgmt_ifname: None,
        interfaces,
        routes,
        neighbors,
    })
}

#[cfg(target_os = "macos")]
fn collect_macos_network_readonly(
    ssh_client_ip: Option<String>,
) -> Result<HostNetworkSnapshot, String> {
    let mut interfaces: Vec<HostInterfaceInfo> = Vec::new();
    if let Ok(out) = Command::new("ifconfig").output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut current: Option<HostInterfaceInfo> = None;
        for line in text.lines() {
            if !line.starts_with('\t') && !line.starts_with(' ') && line.contains(':') {
                if let Some(prev) = current.take() {
                    interfaces.push(prev);
                }
                let ifname = line.split(':').next().unwrap_or("").trim().to_owned();
                let is_up = line.contains("<UP") || line.contains(",UP");
                current = Some(HostInterfaceInfo {
                    ifname,
                    ipv4_cidrs: Vec::new(),
                    ipv6_cidrs: Vec::new(),
                    is_up,
                    is_dynamic_dhcp: false,
                });
            } else if let Some(ref mut cur) = current {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("inet ") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if let Some(ip_s) = parts.first()
                        && ip_s.parse::<Ipv4Addr>().is_ok()
                    {
                        let prefix = parts
                            .iter()
                            .position(|&p| p == "netmask")
                            .and_then(|idx| parts.get(idx + 1))
                            .and_then(|m| u32::from_str_radix(m.trim_start_matches("0x"), 16).ok())
                            .map(u32::count_ones)
                            .unwrap_or(24);
                        cur.ipv4_cidrs.push(format!("{ip_s}/{prefix}"));
                    }
                } else if let Some(rest) = trimmed.strip_prefix("inet6 ") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if let Some(raw_ip) = parts.first() {
                        let ip_clean = raw_ip.split('%').next().unwrap_or(raw_ip);
                        if ip_clean.parse::<Ipv6Addr>().is_ok() {
                            let prefix = parts
                                .iter()
                                .position(|&p| p == "prefixlen")
                                .and_then(|idx| parts.get(idx + 1))
                                .and_then(|p| p.parse::<u32>().ok())
                                .unwrap_or(64);
                            cur.ipv6_cidrs.push(format!("{ip_clean}/{prefix}"));
                            if trimmed.contains("autoconf") {
                                cur.is_dynamic_dhcp = true;
                            }
                        }
                    }
                } else if trimmed.contains("status: active") {
                    cur.is_up = true;
                }
            }
        }
        if let Some(last) = current {
            interfaces.push(last);
        }
    }

    let mut routes: Vec<HostRouteInfo> = Vec::new();
    if let Ok(out) = Command::new("netstat").args(["-rn"]).output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut family = IpFamily::Ipv4;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("Internet6:") {
                family = IpFamily::Ipv6;
                continue;
            }
            if trimmed.starts_with("Internet:") {
                family = IpFamily::Ipv4;
                continue;
            }
            if trimmed.is_empty()
                || trimmed.starts_with("Routing")
                || trimmed.starts_with("Destination")
            {
                continue;
            }
            let cols: Vec<&str> = trimmed.split_whitespace().collect();
            if cols.len() >= 4 {
                let dst = cols[0].to_owned();
                let gw = cols[1];
                let dev = cols[3].to_owned();
                let via = if gw.starts_with("link#") {
                    None
                } else {
                    Some(gw.to_owned())
                };
                routes.push(HostRouteInfo {
                    family,
                    dst,
                    dev,
                    via,
                    is_dhcp: false,
                });
            }
        }
    }

    Ok(HostNetworkSnapshot {
        host_os: "macos".to_owned(),
        ssh_client_ip,
        ssh_client_cidr: None,
        ssh_mgmt_ifname: None,
        interfaces,
        routes,
        neighbors: Vec::new(),
    })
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

    #[test]
    fn lv76_readonly_self_lockout_inspector_detects_ssh_ndp_and_dhcp_risks_and_passes_safe_host() {
        let spec = LanBoundarySpec::default();

        // 1. Safe static host matching Management & DMZ zones -> 0 findings.
        let safe_snap = HostNetworkSnapshot {
            host_os: "linux".to_owned(),
            ssh_client_ip: Some("10.52.60.15".to_owned()),
            ssh_client_cidr: Some("10.52.60.0/24".to_owned()),
            ssh_mgmt_ifname: Some("veth_mgmt".to_owned()),
            interfaces: vec![
                HostInterfaceInfo {
                    ifname: "veth_mgmt".to_owned(),
                    ipv4_cidrs: vec!["10.52.60.1/24".to_owned()],
                    ipv6_cidrs: vec!["fd52:0:0:60::1/64".to_owned()],
                    is_up: true,
                    is_dynamic_dhcp: false,
                },
                HostInterfaceInfo {
                    ifname: "veth_dmz".to_owned(),
                    ipv4_cidrs: vec!["10.52.10.1/24".to_owned()],
                    ipv6_cidrs: vec!["fd52:0:0:10::1/64".to_owned()],
                    is_up: true,
                    is_dynamic_dhcp: false,
                },
            ],
            routes: vec![HostRouteInfo {
                family: IpFamily::Ipv6,
                dst: "default".to_owned(),
                dev: "veth_dmz".to_owned(),
                via: Some("fe80::1".to_owned()),
                is_dhcp: false,
            }],
            neighbors: vec![HostNeighborInfo {
                family: IpFamily::Ipv6,
                ip: "fe80::1".to_owned(),
                dev: "veth_dmz".to_owned(),
                is_link_local: true,
            }],
        };
        let safe_rep = inspect_lan_self_lockout(&safe_snap, &spec);
        assert!(
            !safe_rep.lockout_risk_detected,
            "findings: {:?}",
            safe_rep.findings
        );
        assert!(safe_rep.readonly_enforced);
        assert!(!safe_rep.mutated_host_state);
        assert!(!safe_rep.touches_physical_router_or_ufw);
        assert!(safe_rep.ipv6_active);
        assert!(!safe_rep.dhcp_active);
        assert!(safe_rep.ssh_session_detected);

        // JSON roundtrip for fixture loading.
        let roundtrip = HostNetworkSnapshot::from_json_value(&safe_snap.to_json_value()).unwrap();
        assert_eq!(roundtrip, safe_snap);

        // 2. Untrusted SSH interface + non-DMZ IPv6 default route + dynamic DHCP -> all 3 findings triggered!
        let risky_snap = HostNetworkSnapshot {
            host_os: "linux".to_owned(),
            ssh_client_ip: Some("10.52.20.42".to_owned()),
            ssh_client_cidr: Some("10.52.20.0/24".to_owned()),
            ssh_mgmt_ifname: Some("veth_iot".to_owned()),
            interfaces: vec![HostInterfaceInfo {
                ifname: "eth0".to_owned(),
                ipv4_cidrs: vec!["192.168.1.50/24".to_owned()],
                ipv6_cidrs: vec!["fe80::10/64".to_owned()],
                is_up: true,
                is_dynamic_dhcp: true,
            }],
            routes: vec![HostRouteInfo {
                family: IpFamily::Ipv6,
                dst: "default".to_owned(),
                dev: "eth0".to_owned(),
                via: Some("fe80::1".to_owned()),
                is_dhcp: true,
            }],
            neighbors: vec![HostNeighborInfo {
                family: IpFamily::Ipv6,
                ip: "fe80::1".to_owned(),
                dev: "eth0".to_owned(),
                is_link_local: true,
            }],
        };
        let risky_rep = inspect_lan_self_lockout(&risky_snap, &spec);
        assert!(risky_rep.lockout_risk_detected);
        let codes: Vec<&str> = risky_rep.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains(&"ssh_mgmt_lockout"));
        assert!(codes.contains(&"ipv6_ndp_ra_lockout"));
        assert!(codes.contains(&"dhcp_lease_lockout"));

        // 3. Broken ruleset putting `ct state invalid drop` before NDP triggers `ipv6_ndp_ra_lockout`.
        let broken_nft = "table inet veil_home_boundary {\n    chain input {\n        type filter hook input priority 0; policy drop;\n        ct state invalid drop\n        ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept\n        iifname \"veth_mgmt\" tcp dport 22 accept\n        counter drop\n    }\n}\n";
        let ndp_bad = inspect_lan_self_lockout_with_ruleset(&safe_snap, &spec, Some(broken_nft));
        assert!(ndp_bad.lockout_risk_detected);
        assert!(
            ndp_bad
                .findings
                .iter()
                .any(|f| f.code == "ipv6_ndp_ra_lockout")
        );

        // 4. Live read-only collection executes safely without error.
        let live = collect_live_host_network_readonly().expect("live readonly collect");
        assert!(!live.host_os.is_empty());
    }

    #[test]
    fn r1_10_per_rule_evaluation_rejects_dhcp_drop_with_unrelated_accept_and_ndp_drop_before_invalid()
     {
        let spec = LanBoundarySpec::default();

        // Dynamic DHCPv4 + IPv6 host matching Management/DMZ interfaces.
        let dhcp_and_v6_snap = HostNetworkSnapshot {
            host_os: "linux".to_owned(),
            ssh_client_ip: Some("10.52.60.15".to_owned()),
            ssh_client_cidr: Some("10.52.60.0/24".to_owned()),
            ssh_mgmt_ifname: Some("veth_mgmt".to_owned()),
            interfaces: vec![
                HostInterfaceInfo {
                    ifname: "veth_mgmt".to_owned(),
                    ipv4_cidrs: vec!["10.52.60.1/24".to_owned()],
                    ipv6_cidrs: vec!["fd52:0:0:60::1/64".to_owned()],
                    is_up: true,
                    is_dynamic_dhcp: false,
                },
                HostInterfaceInfo {
                    ifname: "veth_dmz".to_owned(),
                    ipv4_cidrs: vec!["10.52.10.1/24".to_owned()],
                    ipv6_cidrs: vec!["fd52:0:0:10::1/64".to_owned()],
                    is_up: true,
                    is_dynamic_dhcp: true,
                },
            ],
            routes: vec![HostRouteInfo {
                family: IpFamily::Ipv6,
                dst: "default".to_owned(),
                dev: "veth_dmz".to_owned(),
                via: Some("fe80::1".to_owned()),
                is_dhcp: true,
            }],
            neighbors: vec![HostNeighborInfo {
                family: IpFamily::Ipv6,
                ip: "fe80::1".to_owned(),
                dev: "veth_dmz".to_owned(),
                is_link_local: true,
            }],
        };

        // 1. Ruleset with `udp dport 68 drop` and `udp dport 546 reject` alongside `iifname "lo" accept`
        //    MUST trigger `dhcp_lease_lockout` (no cross-line false pass).
        let dhcp_drop_nft = r#"table inet veil_home_boundary {
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept
        iifname "veth_dmz" ip6 hoplimit 255 icmpv6 type nd-router-advert accept
        ct state invalid drop
        iifname "veth_mgmt" tcp dport 22 accept
        udp dport 68 drop
        udp dport 546 reject
        counter drop
    }
}"#;
        let dhcp_rep =
            inspect_lan_self_lockout_with_ruleset(&dhcp_and_v6_snap, &spec, Some(dhcp_drop_nft));
        assert!(dhcp_rep.lockout_risk_detected);
        let dhcp_finding = dhcp_rep
            .findings
            .iter()
            .find(|f| f.code == "dhcp_lease_lockout")
            .expect("udp dport 68 drop + unrelated accept must trigger dhcp_lease_lockout");
        assert!(dhcp_finding.detail.contains("DHCPv4"));
        assert!(dhcp_finding.detail.contains("DHCPv6"));

        // 2. Ruleset with explicit per-rule DHCPv4 & DHCPv6 accept statements clears `dhcp_lease_lockout`.
        let dhcp_allow_nft = r#"table inet veil_home_boundary {
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept
        iifname "veth_dmz" ip6 hoplimit 255 icmpv6 type nd-router-advert accept
        ct state invalid drop
        iifname "veth_mgmt" tcp dport 22 accept
        iifname "veth_dmz" udp dport { 67, 68 } accept
        iifname "veth_dmz" udp dport { 546, 547 } accept
        counter drop
    }
}"#;
        let clean_rep =
            inspect_lan_self_lockout_with_ruleset(&dhcp_and_v6_snap, &spec, Some(dhcp_allow_nft));
        assert!(
            !clean_rep.lockout_risk_detected,
            "explicit DHCPv4/v6 + NDP accepts should pass: {:?}",
            clean_rep.findings
        );

        // 3. Ruleset with `icmpv6 type nd-neighbor-solicit drop` BEFORE `ct state invalid drop`
        //    MUST trigger `ipv6_ndp_ra_lockout`!
        let ndp_drop_nft = r#"table inet veil_home_boundary {
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        icmpv6 type nd-neighbor-solicit drop
        ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-advert } accept
        iifname "veth_dmz" ip6 hoplimit 255 icmpv6 type nd-router-advert accept
        ct state invalid drop
        iifname "veth_mgmt" tcp dport 22 accept
        iifname "veth_dmz" udp dport { 67, 68 } accept
        iifname "veth_dmz" udp dport { 546, 547 } accept
        counter drop
    }
}"#;
        let ndp_rep =
            inspect_lan_self_lockout_with_ruleset(&dhcp_and_v6_snap, &spec, Some(ndp_drop_nft));
        assert!(ndp_rep.lockout_risk_detected);
        assert!(
            ndp_rep
                .findings
                .iter()
                .any(|f| f.code == "ipv6_ndp_ra_lockout"),
            "nd-neighbor-solicit drop before ct state invalid drop must trigger ipv6_ndp_ra_lockout"
        );
    }

    #[test]
    fn r2b_02_ipv6_default_route_on_dmz_without_dmz_ra_accept_flags_lockout() {
        let spec = LanBoundarySpec::default();
        let snap = HostNetworkSnapshot {
            host_os: "linux".to_owned(),
            ssh_client_ip: Some("10.52.60.15".to_owned()),
            ssh_client_cidr: Some("10.52.60.0/24".to_owned()),
            ssh_mgmt_ifname: Some("veth_mgmt".to_owned()),
            interfaces: vec![
                HostInterfaceInfo {
                    ifname: "veth_mgmt".to_owned(),
                    ipv4_cidrs: vec!["10.52.60.1/24".to_owned()],
                    ipv6_cidrs: vec!["fd52:0:0:60::1/64".to_owned()],
                    is_up: true,
                    is_dynamic_dhcp: false,
                },
                HostInterfaceInfo {
                    ifname: "veth_dmz".to_owned(),
                    ipv4_cidrs: vec!["10.52.10.1/24".to_owned()],
                    ipv6_cidrs: vec!["fd52:0:0:10::1/64".to_owned()],
                    is_up: true,
                    is_dynamic_dhcp: false,
                },
            ],
            routes: vec![HostRouteInfo {
                family: IpFamily::Ipv6,
                dst: "default".to_owned(),
                dev: "veth_dmz".to_owned(),
                via: Some("fe80::1".to_owned()),
                is_dhcp: false,
            }],
            neighbors: vec![HostNeighborInfo {
                family: IpFamily::Ipv6,
                ip: "fe80::1".to_owned(),
                dev: "veth_dmz".to_owned(),
                is_link_local: true,
            }],
        };

        // Ruleset accepts nd-router-advert ONLY on `veth_iot`, NOT on `veth_dmz`.
        let wrong_if_ra_nft = r#"table inet veil_home_boundary {
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept
        iifname "veth_iot" ip6 hoplimit 255 icmpv6 type nd-router-advert accept
        ct state invalid drop
        iifname "veth_mgmt" tcp dport 22 accept
        counter drop
    }
}"#;

        let rep = inspect_lan_self_lockout_with_ruleset(&snap, &spec, Some(wrong_if_ra_nft));
        assert!(rep.lockout_risk_detected);
        let finding = rep
            .findings
            .iter()
            .find(|f| f.code == "ipv6_ndp_ra_lockout")
            .expect("missing veth_dmz RA accept must trigger ipv6_ndp_ra_lockout even when default route is on dmz_if");
        assert!(
            finding.detail.contains("veth_dmz"),
            "unexpected finding detail: {}",
            finding.detail
        );
    }
}
