//! Lv 61 / Lv 81 — Production-direct Kani formal verification harnesses for `lan_boundary`,
//! `deadman_ops`, and `systemd_ops`.
//!
//! Kani 0.69.0 fast-convergence discipline:
//! - Calls production helper functions directly (zero shadow models).
//! - Uses plain `assert!(...)` rather than `assert_eq!` to avoid `Debug` formatting unwinding.
//! - Avoids `std::str::from_utf8` and heap formatting on symbolic byte slices.

use super::deadman_ops::{
    DeadmanState, MAX_FLAP_QUEUE_HARD_CAP, MAX_FLAP_SUBJECTS_HARD_CAP, decide_flap_notification,
    plan_outage_queue_insert, plan_subject_insert, validate_flap_bounds,
};
use super::lan_boundary::{
    DeadmanRollbackAction, ForwardRulePhase, InputRulePhase, IpFamily, SecurityZone,
    TransportProto, decide_deadman_rollback_action, forward_chain_schedule, input_chain_schedule,
    policy_allows_flow, validate_ifname_bytes, verify_forward_phase_order,
    verify_input_phase_order,
};
use super::systemd_ops::{
    MAX_MEMORY_MAX_MIB, MAX_TASKS_MAX, MAX_WATCHDOG_SECS, MIN_MEMORY_MAX_MIB, MIN_TASKS_MAX,
    MIN_WATCHDOG_SECS, validate_dynamic_user_state_dir_consistency,
    validate_systemd_resource_bounds,
};

fn any_security_zone() -> SecurityZone {
    let tag: u8 = kani::any();
    kani::assume(tag < 6);
    match tag {
        0 => SecurityZone::PublicDmz,
        1 => SecurityZone::Iot,
        2 => SecurityZone::Guest,
        3 => SecurityZone::HomeLan,
        4 => SecurityZone::LabCluster,
        _ => SecurityZone::Management,
    }
}

fn any_ip_family() -> IpFamily {
    if kani::any::<bool>() {
        IpFamily::Ipv6
    } else {
        IpFamily::Ipv4
    }
}

fn any_transport_proto() -> TransportProto {
    let tag: u8 = kani::any();
    kani::assume(tag < 4);
    match tag {
        0 => TransportProto::Tcp,
        1 => TransportProto::Udp,
        2 => TransportProto::Icmpv6Ndp,
        _ => TransportProto::Icmpv6Pmtu,
    }
}

fn any_input_phase() -> InputRulePhase {
    let tag: u8 = kani::any();
    kani::assume(tag < 10);
    match tag {
        0 => InputRulePhase::AcceptLoopback,
        1 => InputRulePhase::AcceptEstablishedRelated,
        2 => InputRulePhase::AcceptIpv6NdpStateless,
        3 => InputRulePhase::AcceptIpv6NdpDmzRa,
        4 => InputRulePhase::DropCtInvalid,
        5 => InputRulePhase::AcceptIcmpPmtuAndDiag,
        6 => InputRulePhase::AcceptMgmtSsh,
        7 => InputRulePhase::DropUntrustedMgmtPorts,
        8 => InputRulePhase::AcceptInternalDns,
        _ => InputRulePhase::FinalCounterDrop,
    }
}

fn any_forward_phase() -> ForwardRulePhase {
    let tag: u8 = kani::any();
    kani::assume(tag < 11);
    match tag {
        0 => ForwardRulePhase::AcceptEstablishedRelated,
        1 => ForwardRulePhase::DropCtInvalid,
        2 => ForwardRulePhase::DropUntrustedToProtected,
        3 => ForwardRulePhase::DropNonMgmtToMgmt,
        4 => ForwardRulePhase::DropNonMgmtLateralMgmtPorts,
        5 => ForwardRulePhase::AcceptProtectedPmtu,
        6 => ForwardRulePhase::AcceptMgmtToLabSshK3s,
        7 => ForwardRulePhase::AcceptHomeToLabHttps,
        8 => ForwardRulePhase::AcceptIotGuestHttpsEgress,
        9 => ForwardRulePhase::AcceptHomeWebEgress,
        _ => ForwardRulePhase::FinalCounterDrop,
    }
}

fn any_deadman_state() -> DeadmanState {
    let tag: u8 = kani::any();
    kani::assume(tag < 6);
    match tag {
        0 => DeadmanState::Alive,
        1 => DeadmanState::Missing,
        2 => DeadmanState::Stale,
        3 => DeadmanState::Tampered,
        4 => DeadmanState::Rollback,
        _ => DeadmanState::ProcessDead,
    }
}

#[kani::proof]
#[kani::unwind(20)]
fn kani_lan_validate_ifname_bytes_fail_closed() {
    let raw: [u8; 18] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 18);

    let slice = &raw[..len];
    let ok = validate_ifname_bytes(slice);

    let is_reserved = (len == 2 && raw[0] == b'l' && raw[1] == b'o')
        || (len == 1 && raw[0] == b'.')
        || (len == 2 && raw[0] == b'.' && raw[1] == b'.');

    let mut all_allowed_chars = true;
    let mut has_control_or_non_ascii = false;
    let mut i = 0;
    while i < len {
        let b = raw[i];
        if b <= 0x1f || b >= 0x7f {
            has_control_or_non_ascii = true;
        }
        if !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.') {
            all_allowed_chars = false;
        }
        i += 1;
    }

    if len == 0 || len > 15 || is_reserved || has_control_or_non_ascii {
        assert!(!ok);
    }
    let expected = len >= 1 && len <= 15 && !is_reserved && all_allowed_chars;
    assert!(ok == expected);

    // Concrete boundary checks.
    assert!(!validate_ifname_bytes(b""));
    assert!(!validate_ifname_bytes(b"lo"));
    assert!(!validate_ifname_bytes(b"."));
    assert!(!validate_ifname_bytes(b".."));
    assert!(!validate_ifname_bytes(b"eth0\0"));
    assert!(!validate_ifname_bytes(b"eth0;rm"));
    assert!(!validate_ifname_bytes(b"0123456789abcdef"));
    assert!(validate_ifname_bytes(b"0123456789abcde"));
    assert!(validate_ifname_bytes(b"veth_dmz"));
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_lan_policy_zero_leak_and_ndp_preservation() {
    let ports: [u16; 4] = kani::any();
    let ports_len: usize = kani::any();
    kani::assume(ports_len >= 1 && ports_len <= 4);

    let mut i = 0;
    let mut dst_is_mgmt_port = false;
    let dst_port: u16 = kani::any();
    while i < ports_len {
        kani::assume(ports[i] != 0);
        if ports[i] == dst_port {
            dst_is_mgmt_port = true;
        }
        i += 1;
    }

    let allow_mgmt_to_lab_ssh_k3s: bool = kani::any();
    let allow_home_to_lab_https: bool = kani::any();
    let allow_https_egress_from_iot_guest: bool = kani::any();
    let src = any_security_zone();
    let dst = any_security_zone();
    let family = any_ip_family();
    let proto = any_transport_proto();

    let allow = policy_allows_flow(
        &ports[..ports_len],
        allow_mgmt_to_lab_ssh_k3s,
        allow_home_to_lab_https,
        allow_https_egress_from_iot_guest,
        src,
        dst,
        family,
        proto,
        dst_port,
    );

    // 1. Untrusted (PublicDmz/Iot/Guest) -> Protected (HomeLan/LabCluster/Management) NEVER leaks.
    if src.is_untrusted() && dst.is_protected() {
        assert!(!allow);
    }

    // 2. Non-Management -> Management NEVER leaks across any protocol or family.
    if src != SecurityZone::Management && dst == SecurityZone::Management {
        assert!(!allow);
    }

    // 3. Non-Management -> LabCluster protected management ports NEVER leak over TCP/UDP.
    if src != SecurityZone::Management
        && dst == SecurityZone::LabCluster
        && matches!(proto, TransportProto::Tcp | TransportProto::Udp)
        && dst_is_mgmt_port
    {
        assert!(!allow);
    }

    // 4. IPv6 NDP is preserved on every link-local same-zone IPv6 segment and never routed cross-zone.
    if proto == TransportProto::Icmpv6Ndp {
        assert!(allow == (family == IpFamily::Ipv6 && src == dst));
    }

    // 5. IPv6 PMTU is preserved strictly for protected -> non-management zones.
    if proto == TransportProto::Icmpv6Pmtu {
        assert!(
            allow
                == (family == IpFamily::Ipv6
                    && src.is_protected()
                    && dst != SecurityZone::Management)
        );
    }
}

#[kani::proof]
#[kani::unwind(14)]
fn kani_lan_rule_phase_ordering_invariants() {
    // Part A: All production schedules satisfy NDP-above-invalid and drop-above-PMTU ordering.
    let allow_dns: bool = kani::any();
    let allow_mgmt_ssh_k3s: bool = kani::any();
    let allow_home_https: bool = kani::any();
    let allow_iot_guest_https: bool = kani::any();

    let (in_phases, in_len) = input_chain_schedule(allow_dns);
    assert!(verify_input_phase_order(&in_phases[..in_len]));

    let (fwd_phases, fwd_len) =
        forward_chain_schedule(allow_mgmt_ssh_k3s, allow_home_https, allow_iot_guest_https);
    assert!(verify_forward_phase_order(&fwd_phases[..fwd_len]));

    // Part B: Soundness of verify_input_phase_order on arbitrary symbolic phase arrays.
    let sym_in: [InputRulePhase; 6] = [
        any_input_phase(),
        any_input_phase(),
        any_input_phase(),
        any_input_phase(),
        any_input_phase(),
        any_input_phase(),
    ];
    if verify_input_phase_order(&sym_in) {
        let mut ndp_s = None;
        let mut ndp_ra = None;
        let mut ct_inv = None;
        let mut i = 0;
        while i < 6 {
            match sym_in[i] {
                InputRulePhase::AcceptIpv6NdpStateless => ndp_s = Some(i),
                InputRulePhase::AcceptIpv6NdpDmzRa => ndp_ra = Some(i),
                InputRulePhase::DropCtInvalid => ct_inv = Some(i),
                _ => {}
            }
            i += 1;
        }
        assert!(sym_in[5] == InputRulePhase::FinalCounterDrop);
        match (ndp_s, ndp_ra, ct_inv) {
            (Some(s), Some(ra), Some(inv)) => {
                assert!(s < inv);
                assert!(ra < inv);
            }
            _ => panic!("verified input schedule must contain NDP and ct invalid phases"),
        }
    }

    // Part C: Soundness of verify_forward_phase_order on arbitrary symbolic phase arrays.
    let sym_fwd: [ForwardRulePhase; 7] = [
        any_forward_phase(),
        any_forward_phase(),
        any_forward_phase(),
        any_forward_phase(),
        any_forward_phase(),
        any_forward_phase(),
        any_forward_phase(),
    ];
    if verify_forward_phase_order(&sym_fwd) {
        let mut untrusted_drop = None;
        let mut mgmt_drop = None;
        let mut lateral_drop = None;
        let mut pmtu = None;
        let mut j = 0;
        while j < 7 {
            match sym_fwd[j] {
                ForwardRulePhase::DropUntrustedToProtected => untrusted_drop = Some(j),
                ForwardRulePhase::DropNonMgmtToMgmt => mgmt_drop = Some(j),
                ForwardRulePhase::DropNonMgmtLateralMgmtPorts => lateral_drop = Some(j),
                ForwardRulePhase::AcceptProtectedPmtu => pmtu = Some(j),
                _ => {}
            }
            j += 1;
        }
        assert!(sym_fwd[6] == ForwardRulePhase::FinalCounterDrop);
        match (untrusted_drop, mgmt_drop, lateral_drop, pmtu) {
            (Some(u), Some(m), Some(l), Some(p)) => {
                assert!(u < p);
                assert!(m < p);
                assert!(l < p);
            }
            _ => panic!("verified forward schedule must place drops strictly before PMTU"),
        }
    }
}

#[kani::proof]
fn kani_lan_deadman_rollback_never_fail_open() {
    let backup_bytes: u64 = kani::any();
    let action = decide_deadman_rollback_action(backup_bytes);
    if backup_bytes > 0 {
        assert!(action == DeadmanRollbackAction::RestoreSnapshot);
    } else {
        assert!(action == DeadmanRollbackAction::DeleteTable);
    }
}

#[kani::proof]
fn kani_deadman_flap_notification_invariants() {
    let last_state = any_deadman_state();
    let new_state = any_deadman_state();
    let last_notified_unix: u64 = kani::any();
    let detected_at_unix: u64 = kani::any();
    let min_notify_interval_secs: u64 = kani::any();
    let dedup_window_secs: u64 = kani::any();

    let notify = decide_flap_notification(
        last_state,
        new_state,
        last_notified_unix,
        detected_at_unix,
        min_notify_interval_secs,
        dedup_window_secs,
    );

    let is_critical_escalation = last_state != new_state
        && matches!(new_state, DeadmanState::Tampered | DeadmanState::Rollback);

    // 1. Upward escalation to Tampered/Rollback is NEVER suppressed regardless of timestamps or windows.
    if is_critical_escalation {
        assert!(notify);
    }

    // 2. Clock step-back ALWAYS notifies (fail-open for alerting).
    if detected_at_unix < last_notified_unix {
        assert!(notify);
    }

    // 3. Duplicate state within dedup_window_secs under monotonic clock is ALWAYS suppressed.
    if detected_at_unix >= last_notified_unix
        && last_state == new_state
        && (detected_at_unix - last_notified_unix) < dedup_window_secs
    {
        assert!(!notify);
    }

    // 4. Non-critical transition within min_notify_interval_secs under monotonic clock is ALWAYS suppressed.
    if detected_at_unix >= last_notified_unix
        && !is_critical_escalation
        && (detected_at_unix - last_notified_unix) < min_notify_interval_secs
    {
        assert!(!notify);
    }

    // 5. Monotonic event at or beyond applicable rate/dedup windows notifies.
    if detected_at_unix >= last_notified_unix
        && (detected_at_unix - last_notified_unix) >= min_notify_interval_secs
        && (last_state != new_state || (detected_at_unix - last_notified_unix) >= dedup_window_secs)
    {
        assert!(notify);
    }
}

#[kani::proof]
fn kani_deadman_flap_capacity_bounds() {
    let max_queue_len: usize = kani::any();
    let max_subjects: usize = kani::any();
    let current_subjects: usize = kani::any();
    let current_queue: usize = kani::any();

    let bounds_ok = validate_flap_bounds(max_queue_len, max_subjects);
    let expected_bounds_ok = max_queue_len >= 1
        && max_queue_len <= MAX_FLAP_QUEUE_HARD_CAP
        && max_subjects >= 1
        && max_subjects <= MAX_FLAP_SUBJECTS_HARD_CAP;
    assert!(bounds_ok == expected_bounds_ok);

    let (subj_evict, subj_next_len) = plan_subject_insert(current_subjects, max_subjects);
    assert!(subj_evict <= current_subjects);
    assert!((current_subjects - subj_evict) + 1 == subj_next_len);
    assert!(subj_next_len >= 1);
    assert!(subj_next_len <= MAX_FLAP_SUBJECTS_HARD_CAP);
    if max_subjects >= 1 && max_subjects <= MAX_FLAP_SUBJECTS_HARD_CAP {
        assert!(subj_next_len <= max_subjects);
    }

    let (q_evict, q_next_len) = plan_outage_queue_insert(current_queue, max_queue_len);
    assert!(q_evict <= current_queue);
    assert!((current_queue - q_evict) + 1 == q_next_len);
    assert!(q_next_len >= 1);
    assert!(q_next_len <= MAX_FLAP_QUEUE_HARD_CAP);
    if max_queue_len >= 1 && max_queue_len <= MAX_FLAP_QUEUE_HARD_CAP {
        assert!(q_next_len <= max_queue_len);
    }
}

#[kani::proof]
#[kani::unwind(38)]
fn kani_systemd_dynamic_user_state_dir_no_symlink_conflict() {
    let dynamic_user: bool = kani::any();
    let state_dir_raw: [u8; 36] = kani::any();
    let state_dir_len: usize = kani::any();
    kani::assume(state_dir_len <= 36);

    let sd_name_raw: [u8; 16] = kani::any();
    let sd_name_len: usize = kani::any();
    kani::assume(sd_name_len <= 16);

    let svc_raw: [u8; 16] = kani::any();
    let svc_len: usize = kani::any();
    kani::assume(svc_len <= 16);

    let state_dir = &state_dir_raw[..state_dir_len];
    let sd_name = &sd_name_raw[..sd_name_len];
    let svc = &svc_raw[..svc_len];

    let res = validate_dynamic_user_state_dir_consistency(dynamic_user, state_dir, sd_name, svc);

    // 1. Any non-empty StateDirectory containing `/` or `..` MUST be rejected regardless of dynamic_user.
    let mut sd_has_slash_or_dotdot = false;
    let mut i = 0;
    while i < sd_name_len {
        if sd_name_raw[i] == b'/'
            || (sd_name_raw[i] == b'.' && i + 1 < sd_name_len && sd_name_raw[i + 1] == b'.')
        {
            sd_has_slash_or_dotdot = true;
        }
        i += 1;
    }
    if sd_has_slash_or_dotdot {
        assert!(res.is_err());
    }

    // 2. Under DynamicUser=true, `/var/lib/<...>` outside `/var/lib/private/<service>` MUST be rejected.
    let is_var_lib_prefix = state_dir_len >= 9
        && state_dir_raw[0] == b'/'
        && state_dir_raw[1] == b'v'
        && state_dir_raw[2] == b'a'
        && state_dir_raw[3] == b'r'
        && state_dir_raw[4] == b'/'
        && state_dir_raw[5] == b'l'
        && state_dir_raw[6] == b'i'
        && state_dir_raw[7] == b'b'
        && state_dir_raw[8] == b'/';
    let is_var_lib_private_prefix = is_var_lib_prefix
        && state_dir_len >= 17
        && state_dir_raw[9] == b'p'
        && state_dir_raw[10] == b'r'
        && state_dir_raw[11] == b'i'
        && state_dir_raw[12] == b'v'
        && state_dir_raw[13] == b'a'
        && state_dir_raw[14] == b't'
        && state_dir_raw[15] == b'e'
        && state_dir_raw[16] == b'/';

    if dynamic_user && is_var_lib_prefix && !is_var_lib_private_prefix {
        assert!(res.is_err());
    }

    // 3. Under DynamicUser=true with `/var/lib/private/...`, Ok implies StateDirectory is non-empty
    //    and matches the exact service slug.
    if dynamic_user && is_var_lib_private_prefix && res.is_ok() {
        assert!(sd_name_len >= 1);
        assert!(sd_name_len == svc_len);
        assert!(state_dir_len == 17 + svc_len);
        let mut k = 0;
        while k < svc_len {
            assert!(sd_name_raw[k] == svc_raw[k]);
            assert!(state_dir_raw[17 + k] == svc_raw[k]);
            k += 1;
        }
    }

    // 4. Whenever StateDirectory is non-empty and validation succeeds (under BOTH DynamicUser=true
    //    and DynamicUser=false, regardless of state_dir), StateDirectory MUST equal service name.
    if res.is_ok() && sd_name_len > 0 {
        assert!(sd_name_len == svc_len);
        let mut m = 0;
        while m < svc_len {
            assert!(sd_name_raw[m] == svc_raw[m]);
            m += 1;
        }
    }

    // Concrete boundary checks.
    assert!(
        validate_dynamic_user_state_dir_consistency(
            true,
            b"/var/lib/veil-proxy",
            b"veil-proxy",
            b"veil-proxy"
        )
        .is_err()
    );
    assert!(
        validate_dynamic_user_state_dir_consistency(
            true,
            b"/var/lib/private/veil-proxy",
            b"veil-proxy",
            b"veil-proxy"
        )
        .is_ok()
    );
    assert!(
        validate_dynamic_user_state_dir_consistency(
            true,
            b"/var/lib/private/veil-proxy",
            b"",
            b"veil-proxy"
        )
        .is_err()
    );
    assert!(
        validate_dynamic_user_state_dir_consistency(true, b"/run/veil-proxy", b"", b"veil-proxy")
            .is_ok()
    );
    assert!(
        validate_dynamic_user_state_dir_consistency(
            true,
            b"/run/veil-proxy",
            b"veil-warden",
            b"veil-proxy"
        )
        .is_err()
    );
    assert!(
        validate_dynamic_user_state_dir_consistency(
            false,
            b"/var/lib/veil-proxy",
            b"veil-warden",
            b"veil-proxy"
        )
        .is_err()
    );
    assert!(
        validate_dynamic_user_state_dir_consistency(
            false,
            b"/var/lib/veil-proxy",
            b"apt",
            b"veil-proxy"
        )
        .is_err()
    );
    assert!(
        validate_dynamic_user_state_dir_consistency(
            false,
            b"/var/lib/veil-proxy",
            b"veil-proxy",
            b"veil-proxy"
        )
        .is_ok()
    );
    assert!(
        validate_dynamic_user_state_dir_consistency(false, b"/var/lib/veil-proxy", b"", b"")
            .is_err()
    );
    assert!(
        validate_dynamic_user_state_dir_consistency(
            true,
            b"/var/lib/private/veil-blackhole",
            b"veil-blackhole",
            b"veil-blackhole"
        )
        .is_ok()
    );
    assert!(
        validate_dynamic_user_state_dir_consistency(
            true,
            b"/var/lib/veil-blackhole",
            b"veil-blackhole",
            b"veil-blackhole"
        )
        .is_err()
    );
    assert!(
        validate_dynamic_user_state_dir_consistency(
            false,
            b"/var/lib/veil-proxy",
            b"",
            b"veil-proxy"
        )
        .is_ok()
    );
}

#[kani::proof]
fn kani_systemd_resource_bounds_fail_closed() {
    let memory_max_mib: u32 = kani::any();
    let tasks_max: u32 = kani::any();
    let watchdog_secs: u64 = kani::any();

    let res = validate_systemd_resource_bounds(memory_max_mib, tasks_max, watchdog_secs);
    let expected = memory_max_mib >= MIN_MEMORY_MAX_MIB
        && memory_max_mib <= MAX_MEMORY_MAX_MIB
        && tasks_max >= MIN_TASKS_MAX
        && tasks_max <= MAX_TASKS_MAX
        && watchdog_secs >= MIN_WATCHDOG_SECS
        && watchdog_secs <= MAX_WATCHDOG_SECS;
    assert!(res.is_ok() == expected);
}
