# VeilProof v1 — Composable Article Defense Simulation & Proof Cards

`VeilProof v1` lets you turn **any published security incident article, CVE advisory, or breach postmortem** into a reproducible Before/After multi-layer defense simulation across the existing `veil-*` suite, producing:

1. **`veil-proof.v1.json`** — Machine-verifiable, Ed25519-signed quantitative primary evidence (`before_leaked_bytes` vs `after_leaked_bytes`, blast radius, TTD/TTC, overhead, false positives, explicit `enforcement_mode` honesty labels, and out-of-scope limits).
2. **`proof-card.md`** — A publication-ready **Veil Defense Proof Card** (Mermaid defense barrier flow diagram, quantitative Before/After table, honest boundaries, and 1-command local reproduction).

## Run All 5 Built-in Incident Archetypes

```sh
cargo run --locked --bin veil-arena-resilience -- proof-batch \
  --cases-dir cases/articles \
  --workspace-root .. \
  --out /tmp/veil-proof-catalog
```

## Add Any New Security Article

1. Copy [`cases/TEMPLATE.toml`](../cases/TEMPLATE.toml) to `cases/articles/A-XX-<slug>.toml`.
2. Fill in `[article]` metadata, `[limits]` honest boundaries, and compose any sequence of `[[step]]` barriers from the 12 built-in real Veil primitives:
   - `presign_exec_tamper_gate` (`veil-presign`)
   - `zero_dotenv_env_run` (`veil-tell env-run`)
   - `seatbelt_or_sandlock_isolation` (`veil-tell seatbelt` / `sandlock`)
   - `proxy_imds_ssrf_gate` (`veil-proxy serve`)
   - `ai_deception_lure_stall` (`veil-lure` + `veil-proxy` Kill-Switch)
   - `api_idor_quota_guard` (`leak-fence demo-http` / `http-guard`)
   - `honeytoken_exfil_trap` (`veil-decoy listen`)
   - `secret_pii_scan_gate` (`veil-rs` `veil filter`)
   - `db_privilege_rls_bench` (`veil-db-guard bench-rls --docker` or `guard plan`)
   - `vpn_lateral_pivot_lab` (`veil-pivot plan`)
   - `ai_speed_detection_pace` (`veil-pace dry-run`)
   - `amnesia_ephemeral_fuse` (`veil-amnesia` on Linux `/dev/fuse`)
3. Run `proof-run` and verify the signed proof card:

```sh
cargo run --locked --bin veil-arena-resilience -- proof-run \
  --case cases/articles/A-XX-<slug>.toml \
  --workspace-root .. \
  --out /tmp/veil-proof-custom

cargo run --locked --bin veil-arena-resilience -- proof-card \
  --proof /tmp/veil-proof-custom/veil-proof.v1.json \
  --verify
```
