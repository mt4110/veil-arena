# Reproduce Any Information-Leak Incident in 15 Minutes (`lv14-run` / `lv14-suite`)

This guide explains how to turn any real-world data-leak article, CVE, or attack write-up into a reproducible **Before / After** verification with an OSI L1–L7 trace and BFT-anchored audit report using `veil-arena-resilience`.

## Architecture

Every incident is declared in a single strict TOML specification (`schema_version = 1`):

1. **Before (Unprotected Baseline)**: Demonstrates real compromise or secret leakage (`leaked_bytes > 0`) against a loopback oracle.
2. **After (Veil L1–L7 Defense + Deception)**: Executes the same attack through real production Veil binaries (`veil-presign`, `veil-tell`, `veil-proxy`, `veil-warden`, `veil-db-guard`, `veil-lure`, `veil-amnesia`, `veil-pivot`) and asserts `real_secret_leaked_bytes == 0`, `false_positives == 0`, and `benign_ok == true`.
3. **L1–L7 Trace**: Records which OSI layer and component blocked or deceived the attack, its measured latency (`latency_ms`), and its honest enforcement mode (`live_enforced`, `policy_verified`, or `os_not_applicable`).
4. **BFT-Anchored Audit Report**: `lv14-suite` cross-checks all host evidence against each spec's SHA-256 digest, verifies 7/7 OSI layer coverage and zero Python files, and seals the manifest into a 4-node Ed25519 BFT `QuorumCertificate`.

## Standard 10-Incident Corpus (`incidents/lv14/R-01.toml` .. `R-10.toml`)

| ID | Incident Class | Attack Layers | Primary Defense Components |
| :---: | --- | :---: | --- |
| `R-01` | AI agent `.env` / SSH / cloud key theft | L2, L5, L7 | `veil-tell`, `veil-proxy`, `veil-lure` |
| `R-02` | Indirect prompt injection + multi-turn split/hex exfil | L6, L7 | `veil-proxy` |
| `R-03` | Malicious build/hook + `.git/hooks` + CI token theft | L2, L5 | `veil-presign`, `veil-tell`, `veil-warden` |
| `R-04` | Cloud IMDS SSRF (`169.254.169.254` / `fd00:ec2::254`) & direct-IP bypass | L3 | `veil-tell`, `veil-proxy`, `veil-keeper` |
| `R-05` | DNS TXT / QUIC (UDP:443) / Raw UDP / TLS SNI covert channel | L4, L6 | `veil-tell`, `veil-warden`, `veil-keeper` |
| `R-06` | Compromised MCP server, Tool Poisoning, Rug Pull & config tamper | L5, L7 | `veil-presign`, `veil-proxy` |
| `R-07` | DB over-privilege, SQLi / RLS bypass & cross-tenant dump | L5, L7 | `veil-db-guard`, `veil-presign`, `veil-proxy` |
| `R-08` | VPN lateral movement via internal relay & backup destruction | L3, L4, L7 | `veil-keeper`, `veil-pivot`, `veil-tell`, `veil-proxy` |
| `R-09` | Temp file / swap / core dump / memory secret extraction | L1, L2, L6 | `veil-amnesia`, `veil-tell`, `veil-warden` |
| `R-10` | Persistent recon active deception (zero-value honey + bounded stall + Kill-Switch) | L5, L7 | `veil-lure`, `veil-decoy`, `veil-proxy`, `veil-tell`, `veil-amnesia` |

## 15-Minute Workflow for a New Article / CVE

### Step 1: Copy the template (2 min)

```bash
cp incidents/TEMPLATE.toml incidents/custom/cve-2026-xxxx.toml
```

Edit `id`, `title`, `category`, `article_pattern`, `attack`/`defense` layers, and `probe_kind`:
- Reuse one of the 10 built-in probes (`r01_env_key_broker` .. `r10_active_deception_stall`) when the article maps directly to an existing OSI attack class, **or**
- Set `probe_kind = "custom_command"` and provide `[custom]` `before_cmd` and `after_cmd` pointing to Pure Rust / non-Python executables (Python commands are rejected fail-closed by the parser).

### Step 2: Run live Before/After on your host (5 min)

```bash
cargo build --bin veil-arena-resilience

./target/debug/veil-arena-resilience lv14-run \
  --incident incidents/custom/cve-2026-xxxx.toml \
  --out ./artifacts/lv14-custom \
  --workspace-root /path/to/veil-workspace
```

For the full 10-incident corpus:

```bash
./target/debug/veil-arena-resilience lv14-run \
  --incident-dir incidents/lv14 \
  --out ./artifacts/lv14-run \
  --workspace-root /path/to/veil-workspace
```

### Step 3: Aggregate multi-host evidence & seal with BFT quorum (5 min)

Place `lv14_run_macos_aarch64.json`, `lv14_run_linux_x86_64.json`, and ARM64 `pi-5` signed-binary JSON records in an evidence directory and run:

```bash
./target/debug/veil-arena-resilience lv14-suite \
  --out ./artifacts/lv14-audit \
  --incident-dir incidents/lv14 \
  --evidence-dir ./artifacts/lv14-evidence \
  --check-no-python-dir ../veil-presign \
  --check-no-python-dir ../veil-proxy \
  --check-no-python-dir ../veil-tell \
  --check-no-python-dir ../veil-warden \
  --check-no-python-dir ../veil-db-guard \
  --check-no-python-dir ../veil-lure
```

The command produces:
- `lv14-summary.json`: machine-verifiable JSON summary with SHA-256 manifest, L1–L7 coverage matrix, and BFT quorum verification.
- `lv14-audit-report.md`: publication-ready Markdown Before/After report.
- `lv14-bft-quorum-anchor/`: 4-node Ed25519 `QuorumCertificate` ledger proof.

### Step 4: Verify honest boundaries (3 min)

- Never promote `os_not_applicable` or `policy_verified` checks to `live_enforced`.
- Ensure `before.leaked_bytes > 0`, `after.real_secret_leaked_bytes == 0`, and `after.false_positives == 0`.
- Keep hardware-specific layers, private keys, and non-public repositories strictly out of the artifact bundle.
