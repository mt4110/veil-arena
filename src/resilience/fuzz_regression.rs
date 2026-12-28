//! Lv 19 M19-1 deterministic parser fuzz regression suite.
//!
//! Uses a seeded Xorshift64* PRNG (`VEIL_FUZZ_ITERS`, default 2000) combined
//! with an adversarial edge-case corpus to verify zero panics, zero hangs, and
//! fail-closed rejection across:
//! 1. `lv14_spec::parse_incident_toml`
//! 2. `proof_v1::VeilProofV1::from_json` + `verify_proof_signature`
//! 3. `audit_pack::validate_tar_listing`

use super::audit_pack::validate_tar_listing;
use super::lv14_spec::parse_incident_toml;
use super::proof_v1::{VeilProofV1, verify_proof_signature};
use serde_json::{Value, json};

struct Xorshift64Star {
    state: u64,
}

impl Xorshift64Star {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn gen_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.next_usize(max_len + 1);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xff) as u8);
        }
        out
    }

    fn mutate_string(&mut self, base: &str) -> String {
        let mut bytes = base.as_bytes().to_vec();
        let ops = 1 + self.next_usize(6);
        for _ in 0..ops {
            match self.next_usize(4) {
                0 if !bytes.is_empty() => {
                    let idx = self.next_usize(bytes.len());
                    bytes[idx] = (self.next_u64() & 0xff) as u8;
                }
                1 if !bytes.is_empty() => {
                    let idx = self.next_usize(bytes.len());
                    bytes.remove(idx);
                }
                2 => {
                    let idx = self.next_usize(bytes.len() + 1);
                    let ch = match self.next_usize(10) {
                        0 => b'\0',
                        1 => b'[',
                        2 => b']',
                        3 => b'"',
                        4 => b'\\',
                        5 => b'\n',
                        6 => b'=',
                        7 => b'#',
                        8 => b'/',
                        _ => (self.next_u64() & 0xff) as u8,
                    };
                    bytes.insert(idx, ch);
                }
                _ => {
                    let new_len = self.next_usize(bytes.len() + 1);
                    bytes.truncate(new_len);
                }
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

fn fuzz_iters() -> usize {
    std::env::var("VEIL_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(2000)
}

const VALID_INCIDENT_TOML: &str = r#"
schema_version = 1

[incident]
id = "R-01-FUZZ"
title = "Fuzz baseline"
category = "secret_leak"
article_pattern = "env_dump"
probe_kind = "r01_env_key_broker"

[layers]
attack = ["L2", "L7"]
defense = ["L2", "L5"]
primary_components = ["veil-tell"]

[oracle]
require_before_leak_gt_zero = true
max_after_real_secret_bytes = 0
max_false_positives = 0
require_benign_ok = true
min_live_layers = 1
"#;

#[test]
fn fuzz_lv14_incident_spec_toml_no_panic_and_fail_closed() {
    assert!(parse_incident_toml(VALID_INCIDENT_TOML, None).is_ok());

    let deep_brackets = "[".repeat(512) + &"]".repeat(512);
    let huge_int = format!("schema_version = {}\n", "9".repeat(128));
    let invalid_utf8_lossy =
        String::from_utf8_lossy(&[0xff, 0xfe, 0x00, b'[', b'a', b']']).into_owned();
    let edge_cases = [
        "",
        "\0\0\0",
        "schema_version = 1\nschema_version = 1\n",
        "[[nested]]\na = \"b\"",
        "a = \"unterminated",
        "a = \"dangling\\",
        "a = \"bad\\xescape\"",
        "a = [\"unterminated",
        "a = [123]",
        "a = -1",
        &deep_brackets,
        &huge_int,
        &invalid_utf8_lossy,
        "schema_version = 1\n[incident]\nid = \"../bad\"\n",
    ];
    for case in edge_cases {
        assert!(
            parse_incident_toml(case, None).is_err(),
            "malformed TOML edge case should fail closed: {case:?}"
        );
    }

    let mut rng = Xorshift64Star::new(0x51a7_1901_cafe_babe);
    let iters = fuzz_iters();
    for i in 0..iters {
        let candidate = if i % 2 == 0 {
            let raw = rng.gen_bytes(512);
            String::from_utf8_lossy(&raw).into_owned()
        } else {
            rng.mutate_string(VALID_INCIDENT_TOML)
        };
        let _ = parse_incident_toml(&candidate, None);
    }
}

#[test]
fn fuzz_proof_v1_json_and_tamper_no_panic_and_fail_closed() {
    let edge_values = [
        Value::Null,
        json!(true),
        json!(42),
        json!("not-an-object"),
        json!([]),
        json!({}),
        json!({
            "schema_version": "veil-proof.v1.1",
            "generated_at_ms": "not-a-number",
            "public_key_hex": "zzzz",
            "signature_hex": "00"
        }),
        json!({
            "schema_version": "veil-proof.v999",
            "generated_at_ms": 1,
            "host": {},
            "article": {},
            "summary": {},
            "steps": [],
            "out_of_scope_limits": [],
            "case_spec_sha256": "",
            "bundle_sha256": "",
            "public_key_hex": "",
            "signature_hex": ""
        }),
    ];
    for val in &edge_values {
        assert!(
            VeilProofV1::from_json(val).is_err(),
            "invalid VeilProofV1 JSON should fail closed"
        );
    }

    let base_proof_json = serde_json::to_string(&json!({
        "schema_version": "veil-proof.v1.1",
        "generated_at_ms": 1_700_000_000_000u64,
        "runner_version": "veil-arena 0.18.0",
        "runner_binary_sha256": "a".repeat(64),
        "release_tag_verified": false,
        "host": { "os": "macos", "arch": "aarch64", "kernel": "24.0" },
        "article": {
            "id": "ART-1",
            "title": "Test",
            "source_url": "https://example.invalid",
            "published": "2026-01-01",
            "category": "test",
            "cve_or_class": "CWE-200",
            "mitre_tactics": ["TA0006"],
            "summary": "summary"
        },
        "summary": {
            "all_passed": true,
            "steps_total": 0,
            "steps_passed": 0,
            "live_enforced_steps": 0,
            "isolated_lab_steps": 0,
            "policy_verified_steps": 0,
            "os_not_applicable_steps": 0,
            "before_total_leaked_bytes": 0,
            "after_total_leaked_bytes": 0,
            "min_ttd_ms": null,
            "total_false_positives": 0,
            "tools_exercised": [],
            "osi_layers_covered": []
        },
        "steps": [],
        "out_of_scope_limits": [],
        "case_spec_sha256": "b".repeat(64),
        "bundle_sha256": "c".repeat(64),
        "public_key_hex": "d".repeat(64),
        "signature_hex": "e".repeat(128)
    }))
    .unwrap();

    // Forged signature MUST fail verify_proof_signature even when schema parses
    let parsed_forged =
        VeilProofV1::from_json(&serde_json::from_str::<Value>(&base_proof_json).unwrap()).unwrap();
    assert!(verify_proof_signature(&parsed_forged).is_err());

    let mut rng = Xorshift64Star::new(0x51a7_1902_dead_beef);
    let iters = fuzz_iters();
    for i in 0..iters {
        let candidate = if i % 2 == 0 {
            let raw = rng.gen_bytes(512);
            String::from_utf8_lossy(&raw).into_owned()
        } else {
            rng.mutate_string(&base_proof_json)
        };
        if let Ok(val) = serde_json::from_str::<Value>(&candidate)
            && let Ok(proof) = VeilProofV1::from_json(&val)
        {
            // Any randomly mutated proof MUST NOT pass cryptographic verification
            assert!(verify_proof_signature(&proof).is_err());
        }
    }
}

#[test]
fn fuzz_audit_pack_tar_listing_validator_no_panic_and_fail_closed() {
    let adversarial_listings = [
        "",
        "   \n\t\n",
        "-rw-r--r-- root/root 10 2026-12-28 02:10 ../etc/passwd\n",
        "-rw-r--r-- root/root 10 2026-12-28 02:10 artifacts/../../etc/shadow\n",
        "-rw-r--r-- root/root 10 2026-12-28 02:10 /absolute/path.txt\n",
        "-rw-r--r-- root/root 10 2026-12-28 02:10 a\\..\\evil.txt\n",
        "-rw-r--r-- root/root 10 2026-12-28 02:10 bad\0null.txt\n",
        "-rw-r--r-- root/root 10 2026-12-28 02:10 bad\x1besc.txt\n",
        "lrwxrwxrwx root/root 0 2026-12-28 02:10 link -> /etc/passwd\n",
        "hrw-r--r-- root/root 0 2026-12-28 02:10 hard link to target\n",
        "brw-r--r-- root/root 8,0 2026-12-28 02:10 sda\n",
        "crw-r--r-- root/root 1,3 2026-12-28 02:10 null\n",
        "prw-r--r-- root/root 0 2026-12-28 02:10 fifo\n",
        "-rw-r--r-- root/root 10 2026-12-28 02:10 dup.txt\n-rw-r--r-- root/root 10 2026-12-28 02:10 ./dup.txt\n",
        "-rw-r--r--  0 user group 10 Dec 28 02:10 ../bsd_traversal\n",
        "lrwxr-xr-x  0 user group 0 Dec 28 02:10 bsd_link -> /tmp/x\n",
    ];
    for listing in adversarial_listings {
        assert!(
            validate_tar_listing(listing).is_err(),
            "adversarial tar listing should be rejected: {listing:?}"
        );
    }

    let valid_base = "-rw-r--r-- root/root 100 2026-12-28 02:10 AUDIT-MANIFEST.v1.json\n\
                      -rw-r--r-- root/root 200 2026-12-28 02:10 artifacts/a/file.txt\n";
    let mut rng = Xorshift64Star::new(0x51a7_1903_face_feed);
    let iters = fuzz_iters();
    for i in 0..iters {
        let candidate = if i % 2 == 0 {
            let raw = rng.gen_bytes(256);
            String::from_utf8_lossy(&raw).into_owned()
        } else {
            rng.mutate_string(valid_base)
        };
        if let Ok(files) = validate_tar_listing(&candidate) {
            for f in files.keys() {
                assert!(!f.starts_with('/'));
                assert!(!f.contains(".."));
                assert!(!f.contains('\\'));
                assert!(!f.bytes().any(|b| b < 0x20 || b == 0x7f));
            }
        }
    }
}
