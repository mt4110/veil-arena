# Veil Suite Lv 45 — Transparent Coding Agent, MCP & Database Protection Profiles (`L5` / `L7`)

Copy-pasteable, zero-Python operational profiles integrating **`veil-db-guard v0.1.0`** (`sql-guard` + `audit`), **`veil-proxy`** (MCP JSON-RPC gate + DLP + L2 UDS sink), **`veil-tell`** (Strict Seatbelt `(deny default)` + zero-`.env` Keychain injection), and **`veil-presign`** across Mac mini, MacBook, and local Ollama (`qwen3.8:27b` / `qwen2.5:7b`).

## 1. Agent SQL Guard Policy (`sql-guard-policy.json`)

```json
{
  "schema_version": 1,
  "max_select_rows": 50,
  "allowed_tables": ["orders", "products", "invoices_summary"],
  "denied_tables": [
    "pg_shadow", "pg_authid", "pg_roles", "pg_user",
    "secrets", "credentials", "api_keys", "tokens", "users_pii"
  ],
  "allow_scalar_count_without_limit": true
}
```

## 2. Guarded SQLite & PostgreSQL Access (`veil-db-guard sql-guard`)

- **Static SQL gate (before any MCP DB tool or PostgreSQL executor)**:
```bash
veil-db-guard sql-guard check \
  --policy "$HOME/.local/state/veil-hub/sql-guard-policy.json" \
  --sql "SELECT id, title FROM products LIMIT 20" \
  --json
```
- **Dual-layer guarded SQLite execution** (SQL lexer/policy gate + `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON` + SQLite `authorizer` table allowlist):
```bash
veil-db-guard sql-guard exec-sqlite \
  --db "$HOME/work/app/dev.sqlite" \
  --policy "$HOME/.local/state/veil-hub/sql-guard-policy.json" \
  --sql "SELECT id, title FROM products LIMIT 20" \
  --json
```
- **PostgreSQL read-only RLS / privilege audit** (connects with `default_transaction_read_only=on`, never reads customer rows):
```bash
veil-db-guard audit \
  --socket-dir /tmp \
  --database app_dev \
  --app-role app_agent \
  --format json
```

## 3. One-Command Transparent Agent Wrappers

### 3.1 Claude Code / Codex CLI / Cursor (MacBook -> Mac mini Hub Gateway)
```bash
# Claude Code (Strict Seatbelt + Zero-.env Keychain + MCP Gate + Output Masking)
veil-tell env-run \
  --from-broker-cmd "$(command -v veil-secrets)" \
  --broker-arg broker --broker-arg --policy --broker-arg "$HOME/.local/state/veil/scopes.v1.json" \
  --scope agent.claude --require-hw-provider --mask-output \
  -- veil-tell agent --isolated --agent-profile claude \
       -- env ANTHROPIC_BASE_URL="http://127.0.0.1:18080" \
              ANTHROPIC_API_KEY="veil_handle_llm_primary" \
              VEIL_SQL_GUARD_POLICY="$HOME/.local/state/veil/sql-guard-policy.json" \
              claude

# Codex CLI
veil-tell env-run \
  --from-broker-cmd "$(command -v veil-secrets)" \
  --broker-arg broker --broker-arg --policy --broker-arg "$HOME/.local/state/veil/scopes.v1.json" \
  --scope agent.codex --require-hw-provider --mask-output \
  -- veil-tell agent --isolated --agent-profile codex \
       -- env OPENAI_BASE_URL="http://127.0.0.1:18080/v1" \
              OPENAI_API_KEY="veil_handle_llm_primary" \
              VEIL_SQL_GUARD_POLICY="$HOME/.local/state/veil/sql-guard-policy.json" \
              codex
```

### 3.2 Local Ollama (`qwen3.8:27b` on Mac mini / `qwen2.5:7b` on `hp-ubuntu`) + MCP Gate
```bash
veil-proxy serve \
  --listen 127.0.0.1:18080 \
  --upstream http://127.0.0.1:11434 \
  --allow-insecure-http-loopback \
  --state-dir "$HOME/.local/state/veil-hub/proxy/state" \
  --handoff-socket "$HOME/.local/state/veil-hub/proxy/handoff.sock" \
  --l2-alert-uds "$HOME/.local/state/veil-hub/proxy/state/l2-alerts.sock" \
  --enable-mcp-gate \
  --mcp-pin-store "$HOME/.local/state/veil-hub/proxy/state/mcp-pins.json"
```
