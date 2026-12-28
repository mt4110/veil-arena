# Veil Suite Lv 20 Platform Guide (30-Second Quickstart, Agent Profiles & Capstone)

This guide covers the unified 30-second developer UX (`doctor`), copy-pasteable AI agent wrapper profiles, the static Live Proof Hub workflow, and the OSS / Team / Enterprise boundary.

## 1. 30-Second Quickstart

Verify host OS isolation capabilities, installed Veil binaries (with SHA-256 provenance), and optional zero-Python workspace hygiene:

```bash
# English human-readable readiness check
veil-arena-resilience doctor --lang en

# Japanese readiness check
veil-arena-resilience doctor --lang ja

# Machine-readable strict CI check (exits 1 if any core binary is missing or any .py file exists)
veil-arena-resilience doctor --json --strict --workspace-root /path/to/workspace
```

Run an isolated command, adversarial red-team check, air-gapped signed audit pack, and Lv 20 Capstone certification:

```bash
# 1. Isolate a CLI tool or AI agent command
veil-tell env-run -- <your-command>

# 2. Run adversarial red-team evasion suite (5 categories, FP = 0)
veil-arena-resilience redteam-suite --out ./out/redteam

# 3. Package & offline-verify a signed air-gapped audit pack
veil-arena-resilience pack \
  --out ./out/veil-audit-pack.tar.gz \
  --pinned-keys-out ./out/pinned-keys.v1.json \
  --include redteam=./out/redteam/redteam-report.json

veil-arena-resilience verify-pack \
  --pack ./out/veil-audit-pack.tar.gz \
  --pinned-keys ./out/pinned-keys.v1.json \
  --json

# 4. Issue a signed Lv 20 Capstone Certificate across Lv 16–Lv 20 pillars
veil-arena-resilience lv20-suite \
  --out ./out/lv20 \
  --lv16-batch ./evidence/batch-summary.json \
  --lv17-report ./evidence/lv17-report.json \
  --lv18-mesh-evidence ./evidence/lv18-3host-physical-mesh-evidence.json \
  --lv19-redteam-report ./out/redteam/redteam-report.json \
  --lv19-audit-pack ./out/veil-audit-pack.tar.gz \
  --lv19-pinned-keys ./out/pinned-keys.v1.json \
  --kani-verified-count 46 \
  --fuzz-repos-count 7 \
  --check-no-python-dir .
```

## 2. AI Agent Wrapper Profiles

All profiles wrap existing developer and CI agents with fail-closed secret isolation and output scanning without requiring Python runtimes.

### Claude Code
```bash
veil-tell env-run -- claude
```

### Codex CLI
```bash
veil-tell env-run -- codex
```

### Cursor (Integrated Terminal / Hook Wrapper)
```bash
veil-tell env-run -- "$SHELL" -lc '<project-build-or-agent-command>'
```

### GitHub Actions (CI / Verification Gate)
```yaml
- name: Veil Suite Readiness & Red-Team Gate
  run: |
    veil-arena-resilience doctor --json --strict --workspace-root "$GITHUB_WORKSPACE"
    veil-arena-resilience redteam-suite --out ./artifacts/redteam
    veil-arena-resilience pack \
      --out ./artifacts/audit-pack.tar.gz \
      --pinned-keys-out ./artifacts/pinned-keys.v1.json \
      --include redteam=./artifacts/redteam/redteam-report.json
    veil-arena-resilience verify-pack \
      --pack ./artifacts/audit-pack.tar.gz \
      --pinned-keys ./artifacts/pinned-keys.v1.json \
      --json
```

## 3. Static Live Proof Hub Workflow

Generate a reproducible static proof portal and package it into a verifiable offline audit archive:

```bash
# 1. Execute VeilProof v1.1 defense catalog batch
veil-arena-resilience proof-batch \
  --cases-dir ./cases \
  --out ./out/proof-batch \
  --workspace-root /path/to/workspace

# 2. Render static HTML/JSON Proof Hub portal
veil-arena-resilience proof-portal \
  --batch-dir ./out/proof-batch \
  --out ./out/proof-portal \
  --title "Veil Suite Live Proof Hub"

# 3. Bundle into an Ed25519-signed air-gapped audit pack
veil-arena-resilience pack \
  --out ./out/proof-hub-pack.tar.gz \
  --pinned-keys-out ./out/pinned-keys.v1.json \
  --proof-dir ./out/proof-batch

# 4. Offline air-gapped verification
veil-arena-resilience verify-pack \
  --pack ./out/proof-hub-pack.tar.gz \
  --pinned-keys ./out/pinned-keys.v1.json \
  --json
```

## 4. Edition & Distribution Boundary (OSS vs Team/Pro vs Enterprise)

Core security engines, isolation primitives, formal verification harnesses, red-team suites, and open schemas remain 100% open source and uncrippled.

| Capability | OSS (MIT / Apache-2.0) | Team / Pro | Enterprise |
| --- | :---: | :---: | :---: |
| Core isolation & scanning (`veil-tell`, `veil-warden`, `veil-presign`, `veil-rs`, `leak-fence`) | Full | Full | Full |
| Adversarial `redteam-suite`, `proof-batch`, `proof-portal`, `doctor`, `lv20-suite` | Full | Full | Full |
| Air-gapped signed audit packs (`pack` / `verify-pack`) & open schemas | Full | Full | Full |
| 3-Host BFT Kill-Switch Mesh (`veil-mesh-consensus`) & Kani/Fuzz harnesses | Full | Full | Full |
| Hardware-attested secret brokers & HSM/TPM/Keychain enterprise adapters (`veil-secrets`) | — | Managed templates | Dedicated / Private Repo |
| Multi-team compliance retention, SSO/SCIM policy sync & SLA support | — | Optional | Dedicated |
