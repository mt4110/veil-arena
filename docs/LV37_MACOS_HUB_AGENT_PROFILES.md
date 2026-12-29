# Veil Suite Lv 37 — Mac mini + MacBook Multi-Layer Agent & MCP Profiles (L1–L7)

This guide provides copy-pasteable, zero-Python operational profiles for running coding agents (Claude Code, Codex CLI, Cursor), MCP servers, and local LLMs across an **Apple Silicon Mac mini (always-on hub)**, an **Apple Silicon MacBook (mobile workstation)**, and an **independent Linux audit node**.

## 1. Architecture Boundaries (Honest OS Capabilities)

- **Native macOS Defense (always-on, ~17 ms startup)**:
  - **L1**: Apple Silicon Secure Enclave (`com.apple.setoken`, `extractable=false`) via `veil-presign-se-signer` (`AttestationTier::HwSecureEnclave`), physically bound per device (Mac mini keys cannot sign on MacBook).
  - **L2**: Read-only `/dev/bpf` outbound DNS anomaly observation via `veil-blackhole` (entropy, label length/depth, unauthorized resolver detection).
  - **L3**: Scoped PF self-defense anchor (`com.veil.self_defense`) defaulting to `audit_only` (0 PF mutations); live enforcement requires `/sbin/pfctl -nf -` pre-check and bounded 30 s auto-restore dead-man timer.
  - **L4**: `launchd` socket activation (`launch_activate_socket` with `com.veil.proxy.plist` `Sockets`) + `SCM_RIGHTS` (`getpeereid` UID auth) 0.000% RST reloads (measured on Apple Silicon Mac mini under 16-worker concurrent reload testing) + TLS 1.3 pinned-Ed25519 mesh channel.
  - **L5 (Native)**: `veil-presign` admission + `veil-tell` Strict Seatbelt `(deny default)` blocking credentials, APFS case-alias bypasses, workspace symlinks, Pasteboard (`pbcopy`/`pbpaste`), `open`/`osascript`, `DYLD_*`, and unauthorized TCP.
  - **L6**: Zero-`.env` pipeline (`veil-secrets` macOS Keychain via `security -i` stdin -> `veil-tell env-run` FD/in-memory injection + output masking -> `veil-proxy` placeholder substitution) + `veil-amnesia macos-hygiene` (SIP, Gatekeeper, FileVault, `.metadata_never_index`, Time Machine exclusion, iCloud Drive rejection).
  - **L7**: `veil-proxy` DLP + MCP JSON-RPC gate (`tools/list` SHA-256 pin, Tool Poisoning, ContextLeak) + 3-host heterogeneous BFT audit mesh with offline signed spool (`veil-tools`).
- **On-Demand MicroVM Strong Isolation (untrusted autonomous workloads)**:
  - Because macOS has no native Linux eBPF LSM / Landlock / cgroup v2, untrusted code execution escalates on-demand into an Apple Silicon `Lima vz` ARM64 Linux 6.12 LTS microVM (`mounts: null`, zero host `$HOME` mount) enforcing `veil-warden` eBPF LSM (`bprm_check_security`, `file_open`, `socket_connect`, `socket_sendmsg` including abstract `AF_UNIX`, `ptrace_access_check`), and automatically stops the VM on exit (0 standby power overhead).
- **Explicit Out-of-Scope Limits**:
  - Host OS kernel compromise or physical compromise of the hardware root of trust is outside scope.
  - Offline signed spools provide network-partition resilience and tamper detection, not non-repudiation under root compromise of the signing endpoint.

---

## 2. Mac mini Hub Setup (Always-On L7 Gateway + Keychain Broker + BFT Node #1)

### 2.1 Initialize & Verify Local Workspace Hygiene (L6)
```bash
mkdir -m 700 -p "$HOME/.local/state/veil-hub"
veil-amnesia macos-hygiene --dir "$HOME/.local/state/veil-hub" --protect-dir
veil-proxy init --dir "$HOME/.local/state/veil-hub/proxy"
veil-proxy doctor --config "$HOME/.local/state/veil-hub/proxy/veil-proxy.toml" --json
veil-arena-resilience doctor --strict --json
```

### 2.2 Start Zero-`.env` `veil-proxy` Backed by macOS Keychain
```bash
# One-time secret registration (stdin only; never passed in argv)
printf '%s\n' "$YOUR_API_KEY" | \
  veil-secrets keychain put --service com.veil.hub --account llm-api-key --value-stdin

# Run veil-proxy with in-memory secret injection, placeholder substitution, and MCP gate
# (Note: `--config` rejects conflicting CLI security flags fail-closed; pass either explicit
# CLI flags as below or configure all broker/MCP settings directly inside `veil-proxy.toml`.)
veil-tell env-run \
  --from-broker-cmd "$(command -v veil-secrets)" \
  --broker-arg broker \
  --broker-arg --policy --broker-arg "$HOME/.local/state/veil-hub/scopes.v1.json" \
  --scope hub.proxy \
  --require-hw-provider \
  -- veil-proxy serve \
       --listen 127.0.0.1:18080 \
       --upstream https://api.anthropic.com \
       --state-dir "$HOME/.local/state/veil-hub/proxy/state" \
       --handoff-socket "$HOME/.local/state/veil-hub/proxy/handoff.sock" \
       --enable-mcp-gate \
       --mcp-pin-store "$HOME/.local/state/veil-hub/proxy/mcp-pins.json" \
       --broker-handle veil_handle_llm_primary \
       --broker-secret-env UPSTREAM_API_KEY
```

---

## 3. MacBook Agent Wrapper Profiles (One-Command Launch)

### 3.1 Claude Code (Strict Seatbelt + Zero-`.env` + Output Redaction)
```bash
veil-tell env-run \
  --from-broker-cmd "$(command -v veil-secrets)" \
  --broker-arg broker --broker-arg --policy --broker-arg "$HOME/.local/state/veil/scopes.v1.json" \
  --scope agent.claude --require-hw-provider --mask-output \
  -- veil-tell agent --isolated --agent-profile claude \
       -- env ANTHROPIC_BASE_URL="http://127.0.0.1:18080" \
              ANTHROPIC_API_KEY="veil_handle_llm_primary" \
              claude
```

### 3.2 Codex CLI (Strict Seatbelt + Zero-`.env` + Output Redaction)
```bash
veil-tell env-run \
  --from-broker-cmd "$(command -v veil-secrets)" \
  --broker-arg broker --broker-arg --policy --broker-arg "$HOME/.local/state/veil/scopes.v1.json" \
  --scope agent.codex --require-hw-provider --mask-output \
  -- veil-tell agent --isolated --agent-profile codex \
       -- env OPENAI_BASE_URL="http://127.0.0.1:18080/v1" \
              OPENAI_API_KEY="veil_handle_llm_primary" \
              codex
```

### 3.3 Cursor / MCP Server Wrapper
```bash
# Route MCP tool calls through veil-proxy MCP gate (SHA-256 tools/list pinning + DLP)
veil-proxy serve \
  --listen 127.0.0.1:18080 \
  --upstream http://127.0.0.1:11434 \
  --allow-insecure-http-loopback \
  --enable-mcp-gate \
  --mcp-pin-store "$HOME/.local/state/veil/mcp-pins.json"
```

### 3.4 Untrusted Autonomous Code -> On-Demand MicroVM eBPF LSM Escalation
```bash
veil-arena-resilience microvm-bench --vm veil-tell-lab
```

### 3.5 Mobile Offline Audit Spool & Reconnect Sync (MacBook)
```bash
# While offline (flight / public Wi-Fi disconnect):
veil-tools mesh-client spool-append \
  --spool-file "$HOME/.local/state/veil/offline.spool.jsonl" \
  --node-id node-macbook --secret-key "$HOME/.local/state/veil/mb.sk" \
  --peers "$HOME/.local/state/veil/peers.json" \
  --epoch 1 --seq 1 --session "$SESSION_ID" --reason local_dlp_alert

# Upon reconnect to Mac mini hub + Linux audit node:
veil-tools mesh-client flush-spool \
  --spool-file "$HOME/.local/state/veil/offline.spool.jsonl" \
  --target "192.168.1.9:19351" \
  --node-id node-macbook --secret-key "$HOME/.local/state/veil/mb.sk" \
  --peers "$HOME/.local/state/veil/peers.json"
```
