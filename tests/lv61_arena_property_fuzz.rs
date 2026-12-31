//! Lv 61 — Deterministic Zero-Dependency Property & Differential Fuzzing Suite for `veil-arena`.
//!
//! Uses a seeded `SplitMix64` PRNG (>= 14,500 deterministic property/fuzz cases total across
//! `lan_boundary` and `deadman_ops`) to verify:
//! 1. Rendered dual-stack `nftables` rulesets from 5,000 randomized valid `LanBoundarySpec`
//!    configurations ALWAYS place IPv6 NDP (`hoplimit 255`) accepts strictly before
//!    `ct state invalid drop`, ALWAYS place `untrusted -> protected` and `!= mgmt` drops
//!    strictly before forwarded PMTU and application accepts, agree with `policy_allows_case`,
//!    and pass `render_deadman_restore_plan` non-fail-open checks.
//! 2. `validate_ifname_bytes` and `validate_lan_boundary_spec` fail closed across 2,000
//!    randomized byte-slice and structural boundary mutations.
//! 3. `FlapController` over 7,500 randomized multi-subject alert events (250 streams x 30 events,
//!    including clock rollbacks, hot-subject bursts, LRU evictions, and `Tampered`/`Rollback`
//!    escalations) NEVER suppresses a critical escalation, ALWAYS alerts on backward clock jumps,
//!    NEVER exceeds `max_subjects` or `max_queue_len`, and matches the reference LRU oracle.

#[allow(dead_code)]
#[path = "../src/resilience/deadman_ops.rs"]
mod deadman_ops;
#[allow(dead_code)]
#[path = "../src/resilience/lan_boundary.rs"]
mod lan_boundary;
#[allow(dead_code)]
#[path = "../src/resilience/status_ops.rs"]
mod status_ops;

use deadman_ops::{
    DEADMAN_ALERT_SCHEMA_V1, DeadmanAlertV1, DeadmanEvaluation, DeadmanState, FlapController,
    MAX_FLAP_QUEUE_HARD_CAP, MAX_FLAP_SUBJECTS_HARD_CAP, build_zero_secret_alert,
    decide_flap_notification,
};
use lan_boundary::{
    DeadmanRollbackAction, IpFamily, LanBoundarySpec, NFT_TABLE_NAME, ReachabilityCase,
    SecurityZone, TransportProto, ZoneInterfaceSpec, decide_deadman_rollback_action,
    policy_allows_case, render_deadman_restore_plan, render_home_gateway_nftables,
    validate_ifname_bytes, validate_lan_boundary_spec,
};
use serde_json::json;
use std::collections::{BTreeSet, VecDeque};

const SEED_LAN_SPECS: u64 = 0x6152_4152_454E_4101;
const SEED_IFNAME_MUTATIONS: u64 = 0x6152_4152_454E_4102;
const SEED_DEADMAN_STREAMS: u64 = 0x6152_4152_454E_4103;

const LAN_SPEC_CASES: usize = 5_000;
const IFNAME_MUTATION_CASES: usize = 2_000;
const FLAP_STREAM_COUNT: usize = 250;
const FLAP_EVENTS_PER_STREAM: usize = 30; // 250 * 30 = 7,500 alert events

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn range_u64(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        let span = hi_inclusive - lo + 1;
        lo + (self.next_u64() % span)
    }

    fn range_u16(&mut self, lo: u16, hi_inclusive: u16) -> u16 {
        let span = u64::from(hi_inclusive) - u64::from(lo) + 1;
        (u64::from(lo) + (self.next_u64() % span)) as u16
    }
}

const ALL_ZONES: [SecurityZone; 6] = [
    SecurityZone::PublicDmz,
    SecurityZone::Iot,
    SecurityZone::Guest,
    SecurityZone::HomeLan,
    SecurityZone::LabCluster,
    SecurityZone::Management,
];

const IFNAME_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.";

fn gen_valid_unique_ifname(rng: &mut SplitMix64, used: &mut BTreeSet<String>) -> String {
    loop {
        let len = 1 + rng.next_usize(15);
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            let idx = rng.next_usize(IFNAME_ALPHABET.len());
            bytes.push(IFNAME_ALPHABET[idx]);
        }
        if !validate_ifname_bytes(&bytes) {
            continue;
        }
        let s = String::from_utf8(bytes).expect("ASCII alphabet");
        if used.insert(s.clone()) {
            return s;
        }
    }
}

fn gen_valid_ipv4_cidr(rng: &mut SplitMix64) -> String {
    let a = rng.range_u64(10, 223);
    let b = rng.range_u64(0, 255);
    let c = rng.range_u64(0, 255);
    let d = rng.range_u64(0, 255);
    let prefix = rng.range_u64(1, 32);
    format!("{a}.{b}.{c}.{d}/{prefix}")
}

fn gen_valid_ipv6_cidr(rng: &mut SplitMix64) -> String {
    let h1 = rng.range_u64(0xfd00, 0xfdff);
    let h2 = rng.range_u64(0, 0xffff);
    let h3 = rng.range_u64(0, 0xffff);
    let h4 = rng.range_u64(0, 0xffff);
    let prefix = rng.range_u64(1, 128);
    if rng.next_bool() {
        format!("{h1:x}:{h2:x}:{h3:x}:{h4:x}::/{prefix}")
    } else {
        format!("fe80::{h2:x}:{h3:x}/{prefix}")
    }
}

fn gen_valid_lan_spec(rng: &mut SplitMix64) -> LanBoundarySpec {
    let mut zones_order = ALL_ZONES;
    // Fisher-Yates shuffle to test permutation invariance of zone definitions.
    for i in (1..zones_order.len()).rev() {
        let j = rng.next_usize(i + 1);
        zones_order.swap(i, j);
    }

    let mut used_ifaces = BTreeSet::new();
    let zones: Vec<ZoneInterfaceSpec> = zones_order
        .iter()
        .map(|&zone| ZoneInterfaceSpec {
            zone,
            ifname: gen_valid_unique_ifname(rng, &mut used_ifaces),
            ipv4_cidr: gen_valid_ipv4_cidr(rng),
            ipv6_cidr: gen_valid_ipv6_cidr(rng),
        })
        .collect();

    let port_count = 1 + rng.next_usize(6);
    let mut port_set = BTreeSet::new();
    const INTERESTING_PORTS: [u16; 7] = [22, 80, 443, 445, 2049, 6443, 8443];
    while port_set.len() < port_count {
        let p = if rng.next_bool() {
            INTERESTING_PORTS[rng.next_usize(INTERESTING_PORTS.len())]
        } else {
            rng.range_u16(1, 65535)
        };
        port_set.insert(p);
    }
    let mut protected_mgmt_ports: Vec<u16> = port_set.into_iter().collect();
    for i in (1..protected_mgmt_ports.len()).rev() {
        let j = rng.next_usize(i + 1);
        protected_mgmt_ports.swap(i, j);
    }

    LanBoundarySpec {
        zones,
        protected_mgmt_ports,
        allow_dns_to_gateway: rng.next_bool(),
        allow_https_egress_from_iot_guest: rng.next_bool(),
        allow_mgmt_to_lab_ssh_k3s: rng.next_bool(),
        allow_home_to_lab_https: rng.next_bool(),
        deadman_restore_secs: rng.range_u64(10, 300),
    }
}

fn extract_chain_block<'a>(nft: &'a str, header: &str) -> &'a str {
    let start = nft.find(header).expect("chain header present");
    let rest = &nft[start..];
    let end = rest.find("\n    }\n").expect("chain closing brace present");
    &rest[..end + "\n    }\n".len()]
}

fn zone_if(spec: &LanBoundarySpec, z: SecurityZone) -> &str {
    spec.zones
        .iter()
        .find(|item| item.zone == z)
        .map(|item| item.ifname.as_str())
        .expect("zone exists")
}

#[test]
fn prop_fuzz_lan_boundary_nftables_ordering_and_deadman_plan() {
    let mut rng = SplitMix64::new(SEED_LAN_SPECS);

    for case_idx in 0..LAN_SPEC_CASES {
        let spec = gen_valid_lan_spec(&mut rng);
        let nft = render_home_gateway_nftables(&spec)
            .unwrap_or_else(|e| panic!("valid spec #{case_idx} failed to render: {e}"));

        assert!(nft.contains(&format!("table inet {NFT_TABLE_NAME}")));
        for line in nft.lines() {
            let trimmed = line.trim();
            assert!(
                !trimmed.starts_with("ufw"),
                "rendered nftables must never invoke ufw: {trimmed}"
            );
            if let Some(rest) = trimmed
                .strip_prefix("table ")
                .or_else(|| trimmed.strip_prefix("flush table "))
            {
                assert!(
                    rest == format!("inet {NFT_TABLE_NAME}")
                        || rest == format!("inet {NFT_TABLE_NAME} {{"),
                    "unexpected table mutation outside {NFT_TABLE_NAME}: {trimmed}"
                );
            }
        }

        let dmz_if = zone_if(&spec, SecurityZone::PublicDmz);
        let iot_if = zone_if(&spec, SecurityZone::Iot);
        let guest_if = zone_if(&spec, SecurityZone::Guest);
        let home_if = zone_if(&spec, SecurityZone::HomeLan);
        let lab_if = zone_if(&spec, SecurityZone::LabCluster);
        let mgmt_if = zone_if(&spec, SecurityZone::Management);

        // 1. Verify chain input ordering: NDP (RS/NS/NA and DMZ-only RA) strictly before ct state invalid drop.
        let input_block = extract_chain_block(&nft, "    chain input {\n");
        assert!(input_block.contains("policy drop;"));

        let ndp_stateless_needle = "ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept";
        let ndp_dmz_ra_needle =
            format!("iifname \"{dmz_if}\" ip6 hoplimit 255 icmpv6 type nd-router-advert accept");
        let invalid_drop_needle = "\n        ct state invalid drop\n";
        let final_drop_needle = "\n        counter drop\n    }\n";

        let ndp_s_pos = input_block
            .find(ndp_stateless_needle)
            .expect("stateless NDP rule present");
        let ndp_ra_pos = input_block
            .find(&ndp_dmz_ra_needle)
            .expect("DMZ RA NDP rule present");
        let in_invalid_pos = input_block
            .find(invalid_drop_needle)
            .expect("input ct state invalid drop present");
        let in_final_drop_pos = input_block
            .find(final_drop_needle)
            .expect("input final drop present");

        assert!(
            ndp_s_pos < in_invalid_pos && ndp_ra_pos < in_invalid_pos,
            "case #{case_idx}: NDP rules must strictly precede ct state invalid drop"
        );
        assert!(in_invalid_pos < in_final_drop_pos);
        assert_eq!(
            input_block.contains("dport 53 accept"),
            spec.allow_dns_to_gateway,
            "case #{case_idx}: DNS gateway rules must match allow_dns_to_gateway"
        );

        // 2. Verify chain forward ordering: untrusted->protected & non-mgmt drops strictly before PMTU & accepts.
        let fwd_block = extract_chain_block(&nft, "    chain forward {\n");
        assert!(fwd_block.contains("policy drop;"));

        let untrusted_set = format!("{{ \"{dmz_if}\", \"{iot_if}\", \"{guest_if}\" }}");
        let protected_set = format!("{{ \"{home_if}\", \"{lab_if}\", \"{mgmt_if}\" }}");
        let mgmt_ports_str = spec
            .protected_mgmt_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");

        let untrusted_drop_needle =
            format!("iifname {untrusted_set} oifname {protected_set} counter drop");
        let mgmt_drop_needle =
            format!("iifname != \"{mgmt_if}\" oifname \"{mgmt_if}\" counter drop");
        let lateral_tcp_drop_needle = format!(
            "iifname != \"{mgmt_if}\" oifname \"{lab_if}\" tcp dport {{ {mgmt_ports_str} }} counter drop"
        );
        let lateral_udp_drop_needle = format!(
            "iifname != \"{mgmt_if}\" oifname \"{lab_if}\" udp dport {{ {mgmt_ports_str} }} counter drop"
        );
        let pmtu_v6_needle = format!(
            "iifname {protected_set} oifname != \"{mgmt_if}\" icmpv6 type {{ packet-too-big, time-exceeded, parameter-problem }} accept"
        );
        let pmtu_v4_needle = format!(
            "iifname {protected_set} oifname != \"{mgmt_if}\" icmp type {{ destination-unreachable, time-exceeded }} accept"
        );

        let fwd_invalid_pos = fwd_block
            .find(invalid_drop_needle)
            .expect("forward ct state invalid drop present");
        let untrusted_drop_pos = fwd_block
            .find(&untrusted_drop_needle)
            .expect("untrusted->protected drop present");
        let mgmt_drop_pos = fwd_block
            .find(&mgmt_drop_needle)
            .expect("!= mgmt -> mgmt drop present");
        let lateral_tcp_pos = fwd_block
            .find(&lateral_tcp_drop_needle)
            .expect("lateral TCP mgmt port drop present");
        let lateral_udp_pos = fwd_block
            .find(&lateral_udp_drop_needle)
            .expect("lateral UDP mgmt port drop present");
        let pmtu_v6_pos = fwd_block
            .find(&pmtu_v6_needle)
            .expect("forward IPv6 PMTU accept present");
        let pmtu_v4_pos = fwd_block
            .find(&pmtu_v4_needle)
            .expect("forward IPv4 PMTU accept present");
        let fwd_final_drop_pos = fwd_block
            .find(final_drop_needle)
            .expect("forward final drop present");

        let max_boundary_drop_pos = untrusted_drop_pos
            .max(mgmt_drop_pos)
            .max(lateral_tcp_pos)
            .max(lateral_udp_pos);
        assert!(fwd_invalid_pos < untrusted_drop_pos);
        assert!(
            max_boundary_drop_pos < pmtu_v6_pos && max_boundary_drop_pos < pmtu_v4_pos,
            "case #{case_idx}: untrusted and mgmt drops must strictly precede forward PMTU accepts"
        );
        assert!(pmtu_v6_pos < fwd_final_drop_pos && pmtu_v4_pos < fwd_final_drop_pos);

        // 3. Verify deadman auto-restore plan is non-fail-open.
        let plan = render_deadman_restore_plan(&spec)
            .unwrap_or_else(|e| panic!("deadman plan #{case_idx} failed: {e}"));
        assert_eq!(plan["touches_host_ufw"], json!(false));
        assert_eq!(plan["touches_physical_router"], json!(false));
        assert_eq!(
            plan["deadman_timeout_secs"],
            json!(spec.deadman_restore_secs)
        );
        let rollback_cmd = plan["rollback_cmd"].as_str().expect("rollback_cmd string");
        assert!(rollback_cmd.contains("if [ -s <backup.nft> ]; then"));
        assert!(rollback_cmd.contains(&format!(
            "nft flush table inet {NFT_TABLE_NAME} && nft -f <backup.nft>"
        )));
        assert!(rollback_cmd.contains(&format!("else nft delete table inet {NFT_TABLE_NAME}; fi")));
        assert_eq!(
            decide_deadman_rollback_action(1 + (case_idx as u64)),
            DeadmanRollbackAction::RestoreSnapshot
        );
        assert_eq!(
            decide_deadman_rollback_action(0),
            DeadmanRollbackAction::DeleteTable
        );

        // 4. Differential policy probes on randomized flows.
        let src = ALL_ZONES[rng.next_usize(ALL_ZONES.len())];
        let dst = ALL_ZONES[rng.next_usize(ALL_ZONES.len())];
        let family = if rng.next_bool() {
            IpFamily::Ipv6
        } else {
            IpFamily::Ipv4
        };
        let proto = match rng.next_usize(4) {
            0 => TransportProto::Tcp,
            1 => TransportProto::Udp,
            2 => TransportProto::Icmpv6Ndp,
            _ => TransportProto::Icmpv6Pmtu,
        };
        let dst_port = if rng.next_bool() {
            spec.protected_mgmt_ports[rng.next_usize(spec.protected_mgmt_ports.len())]
        } else {
            [0u16, 22, 80, 443, 445, 2049, 6443, 9000][rng.next_usize(8)]
        };
        let probe = ReachabilityCase {
            id: String::new(),
            src,
            dst,
            family,
            proto,
            dst_port,
            expected_allow: false,
            description: String::new(),
        };
        let allowed = policy_allows_case(&spec, &probe);
        if src.is_untrusted() && dst.is_protected() {
            assert!(!allowed, "case #{case_idx}: untrusted -> protected leaked");
        }
        if src != SecurityZone::Management && dst == SecurityZone::Management {
            assert!(!allowed, "case #{case_idx}: non-mgmt -> mgmt leaked");
        }
        if src != SecurityZone::Management
            && dst == SecurityZone::LabCluster
            && matches!(proto, TransportProto::Tcp | TransportProto::Udp)
            && spec.protected_mgmt_ports.contains(&dst_port)
        {
            assert!(
                !allowed,
                "case #{case_idx}: non-mgmt -> lab protected mgmt port leaked"
            );
        }
    }
}

#[test]
fn prop_fuzz_ifname_and_invalid_boundary_specs_fail_closed() {
    let mut rng = SplitMix64::new(SEED_IFNAME_MUTATIONS);

    for _ in 0..IFNAME_MUTATION_CASES {
        let len = rng.next_usize(24);
        let mut raw = Vec::with_capacity(len);
        for _ in 0..len {
            let b = if rng.next_bool() {
                IFNAME_ALPHABET[rng.next_usize(IFNAME_ALPHABET.len())]
            } else {
                (rng.next_u64() & 0xff) as u8
            };
            raw.push(b);
        }

        let reference_ok = !raw.is_empty()
            && raw.len() <= 15
            && raw != b"lo"
            && raw != b"."
            && raw != b".."
            && raw
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));

        assert_eq!(validate_ifname_bytes(&raw), reference_ok);
    }

    // Structural fail-closed boundary checks on LanBoundarySpec.
    let bad_timeout_low = LanBoundarySpec {
        deadman_restore_secs: 9,
        ..Default::default()
    };
    assert!(validate_lan_boundary_spec(&bad_timeout_low).is_err());

    let bad_timeout_high = LanBoundarySpec {
        deadman_restore_secs: 301,
        ..Default::default()
    };
    assert!(validate_lan_boundary_spec(&bad_timeout_high).is_err());

    let mut dup_iface = LanBoundarySpec::default();
    dup_iface.zones[1].ifname = dup_iface.zones[0].ifname.clone();
    assert!(validate_lan_boundary_spec(&dup_iface).is_err());

    let mut missing_zone = LanBoundarySpec::default();
    missing_zone.zones.pop();
    assert!(validate_lan_boundary_spec(&missing_zone).is_err());
}

fn make_fast_alert(subject_id: &str, state: DeadmanState, ts: u64, seq: usize) -> DeadmanAlertV1 {
    let severity = match state {
        DeadmanState::Tampered | DeadmanState::Rollback => "critical",
        _ => "high",
    };
    DeadmanAlertV1 {
        schema_version: DEADMAN_ALERT_SCHEMA_V1.to_owned(),
        alert_id: format!("dm-fuzz-{seq}"),
        subject_id: subject_id.to_owned(),
        state,
        severity: severity.to_owned(),
        detected_at_unix: ts,
        age_secs: Some(45),
        summary: "fuzz_probe".to_owned(),
        signature_hex: None,
    }
}

#[test]
fn prop_fuzz_deadman_flap_controller_streams() {
    let mut rng = SplitMix64::new(SEED_DEADMAN_STREAMS);
    const ALERT_STATES: [DeadmanState; 5] = [
        DeadmanState::Missing,
        DeadmanState::Stale,
        DeadmanState::ProcessDead,
        DeadmanState::Tampered,
        DeadmanState::Rollback,
    ];

    // Reject out-of-range capacities fail-closed.
    assert!(FlapController::new(10, 60, 0, 4).is_err());
    assert!(FlapController::new(10, 60, MAX_FLAP_QUEUE_HARD_CAP + 1, 4).is_err());
    assert!(FlapController::new(10, 60, 4, 0).is_err());
    assert!(FlapController::new(10, 60, 4, MAX_FLAP_SUBJECTS_HARD_CAP + 1).is_err());

    let mut total_events = 0usize;

    for stream_idx in 0..FLAP_STREAM_COUNT {
        let min_interval = rng.range_u64(0, 120);
        let dedup_window = rng.range_u64(0, 300);
        let max_queue_len = 1 + rng.next_usize(MAX_FLAP_QUEUE_HARD_CAP);
        let max_subjects = 1 + rng.next_usize(MAX_FLAP_SUBJECTS_HARD_CAP);

        let mut ctrl = FlapController::new(min_interval, dedup_window, max_queue_len, max_subjects)
            .expect("valid FlapController bounds");

        // Subject pool occasionally exceeds max_subjects to exercise LRU eviction.
        let subject_pool_size = (max_subjects / 2).max(1) + 1 + rng.next_usize(12);
        let mut oracle_lru: VecDeque<(String, DeadmanState, u64)> = VecDeque::new();
        let mut expected_suppressed = 0u64;
        let mut expected_enqueued = 0usize;
        let mut expected_dropped = 0u64;
        let mut current_ts = 1_800_000_000u64;

        for step in 0..FLAP_EVENTS_PER_STREAM {
            total_events += 1;
            let subj_idx = if rng.next_usize(4) == 0 {
                0 // hot flapping subject
            } else {
                rng.next_usize(subject_pool_size)
            };
            let subject_id = format!("svc-{stream_idx}-{subj_idx}");
            let state = ALERT_STATES[rng.next_usize(ALERT_STATES.len())];

            // Exercise bursts (+0s), small deltas (+1..15s), large advances (+400s), and clock rollbacks.
            match rng.next_usize(5) {
                0 => {} // identical timestamp burst
                1 => current_ts = current_ts.saturating_add(rng.range_u64(1, 15)),
                2 => current_ts = current_ts.saturating_add(rng.range_u64(60, 400)),
                3 => current_ts = current_ts.saturating_sub(rng.range_u64(1, 250)),
                _ => current_ts = current_ts.saturating_add(rng.range_u64(0, 5)),
            }

            // Periodically exercise full `build_zero_secret_alert` constructor too.
            let alert = if step % 10 == 0 {
                let eval = DeadmanEvaluation {
                    subject_id: subject_id.clone(),
                    state,
                    age_secs: Some(45),
                    detail: "heartbeat_stale_or_tampered".to_owned(),
                };
                build_zero_secret_alert(&eval, current_ts, None).expect("valid zero-secret alert")
            } else {
                make_fast_alert(&subject_id, state, current_ts, total_events)
            };

            let tracked_before = oracle_lru
                .iter()
                .position(|(s, _, _)| s == &subject_id)
                .map(|idx| (idx, oracle_lru[idx].1, oracle_lru[idx].2));

            let actual_notify = ctrl.should_notify(&alert);

            if let Some((idx, prev_state, prev_ts)) = tracked_before {
                let mut entry = oracle_lru.remove(idx).unwrap();
                let is_critical_escalation = prev_state != state
                    && matches!(state, DeadmanState::Tampered | DeadmanState::Rollback);
                let is_clock_rollback = current_ts < prev_ts;

                if is_critical_escalation {
                    assert!(
                        actual_notify,
                        "stream #{stream_idx} step #{step}: critical escalation {prev_state:?} -> {state:?} was suppressed"
                    );
                }
                if is_clock_rollback {
                    assert!(
                        actual_notify,
                        "stream #{stream_idx} step #{step}: backward clock jump ({prev_ts} -> {current_ts}) was suppressed"
                    );
                }

                let expected_notify = decide_flap_notification(
                    prev_state,
                    state,
                    prev_ts,
                    current_ts,
                    min_interval,
                    dedup_window,
                );
                assert_eq!(actual_notify, expected_notify);

                if expected_notify {
                    entry.1 = state;
                    entry.2 = current_ts;
                } else {
                    expected_suppressed += 1;
                }
                oracle_lru.push_back(entry);
            } else {
                assert!(actual_notify, "untracked subject must always notify");
                if oracle_lru.len() >= max_subjects {
                    oracle_lru.pop_front();
                }
                oracle_lru.push_back((subject_id, state, current_ts));
            }

            if actual_notify {
                ctrl.enqueue_for_retry(alert);
                if expected_enqueued >= max_queue_len {
                    expected_dropped += 1;
                } else {
                    expected_enqueued += 1;
                }
            }

            assert_eq!(ctrl.tracked_subjects(), oracle_lru.len());
            assert!(ctrl.tracked_subjects() <= max_subjects);
            assert!(ctrl.tracked_subjects() <= MAX_FLAP_SUBJECTS_HARD_CAP);
            assert_eq!(ctrl.queue_len(), expected_enqueued);
            assert!(ctrl.queue_len() <= max_queue_len);
            assert!(ctrl.queue_len() <= MAX_FLAP_QUEUE_HARD_CAP);
            assert_eq!(ctrl.suppressed_count(), expected_suppressed);
            assert_eq!(ctrl.dropped_overflow_count(), expected_dropped);
        }
    }

    assert!(total_events >= 5_000);
}
