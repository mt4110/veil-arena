# Veil Suite Lv 68 — 自宅・個人開発本番運用ワンコマンド Runbook、SLA 台帳および Evidence Tier 1–3 正直性マトリクス

本書は、Veil Suite 全7層（L1–L7）を自宅ハブ（Apple Silicon Mac mini）、モバイル開発端末（MacBook）、Linux 監査・検証ノード（`hp-ubuntu` / `pi-node`）で定常運用するための**再現可能なワンコマンド運用手順書（Runbook）**、**定量 SLA 台帳**、および**実測境界を偽らない Evidence Tier 1–3 正直性マトリクス**を定義する。

## 運用不変条件（Non-Negotiable Invariants）

1. **Pure Rust / Zero Python**: 製品コード、テスト、ビルド、CI、配備、日常運用・障害対応コマンドのすべてにおいて Python を一切使用しない（`0` Python 依存）。
2. **Zero Secret / Zero Host-Path Telemetry**: `veil-home-bridge.v1` / `v1.1`、Deadman アラート、Break-Glass 台帳、DR バンドル／レポートには平文シークレット（`0 B`）およびローカルファイルシステムパスを含めない（混入時は fail-closed で出力拒否）。
3. **Fail-Closed ファイル安全性**: 秘密鍵シード（`0600` 必須）・公開鍵・ポリシー・状態ファイルはすべて `symlink_metadata` 事前検査と `O_NOFOLLOW | O_NONBLOCK` で通常ファイルのみを開き、更新は同一ディレクトリ内の一時ファイル `fsync` ＋アトミック `rename` で完結させる。
4. **ホスト非破壊デフォルト**: `systemd` ユニット生成、`launchd` `SystemDaemon` パック生成、`nftables` レンダリング、`ab-deploy`、`dr execute-drill` はすべて明示指定された分離ディレクトリ上で動作し、承認ゲート通過前に `/Library/LaunchDaemons`、`/etc/systemd/system`、`/dev/tpmrm0`（書き込み）、物理ルータ設定を変更しない。
5. **検証階層の厳格分離**: 物理実機ライブ実測（Tier 1）、分離 VM／複数 `netns` 実測（Tier 2）、形式検証・エミュレータ・単体／Fuzz 検証（Tier 3）、および**未実証の物理境界**を明確に区別し、エミュレータや VM の結果を物理ハードウェア実証と混同しない。

---

## 1. 日常運用・ヘルスチェック ワンコマンド Runbook

### 1.1 L1–L7 統合ヘルスチェック（`< 50 ms` ローカル状態走査）

`veil-status check` はカーネルや外部ネットワークへ直接プローブを発行せず、`--state-dir`（パーミッション `0700` かつ `.metadata_never_index` 配置済み）配下の7層状態スナップショットを単一パスで検証する。

| レイヤー | コンポーネント | `--state-dir` 配下の参照ファイル | Healthy 判定条件 |
| --- | --- | --- | --- |
| L1 | `veil-presign` | `trust-bundle.json` | `bundle_epoch >= 1`、有効鍵 `>= 1`、期限切れ鍵 `0`、残余 TTL `>= 86400s` |
| L2 | `veil-blackhole` | `l2-alerts-status.json` | `received_count == 0`、`rejected_count == 0`、`io_error_count == 0` |
| L3 | `macos-pf` | `l3-pf-status.json` | `healthy == true`（未配置時は `missing` / 既定 `audit_only`） |
| L4 | `veil-proxy` | `ready.json` | `status == "ready"` かつ `listen` がループバックアドレス |
| L5 | `tell+db-guard` | `l5-runtime-status.json` | `seatbelt_enforced == true` かつ `sql_guard_enforced == true` |
| L6 | `veil-amnesia` | `.metadata_never_index` + `hygiene-status.json` | ディレクトリ権限 `0700`、非 symlink `.metadata_never_index`、`macos_hygiene_eligible == true`（または `all_passed == true`） |
| L7 | `bft-mesh` | `bft-quorum-status.json` (+ `exceptions.jsonl`) | `quorum_required >= 2`、`nodes_online >= quorum_required`、`wal_tip_consistent == true` |

```bash
export VEIL_STATE_DIR="$HOME/.local/state/veil-hub/status"

# 人間可読テーブル出力（全層 Healthy で exit 0、Warn/Missing/Degraded で exit 1）
veil-status check --state-dir "$VEIL_STATE_DIR"

# 機械判定・監視連携用 JSON 出力（veil-status.v1）
veil-status check --state-dir "$VEIL_STATE_DIR" --json
```

### 1.2 読み取り専用 `veil-home-bridge.v1` / `v1.1` エクスポートと署名検証

外部ダッシュボード（`Veil Home`）へ状態を渡す際は、ローカルパスや秘密情報を含まない署名付き JSON スナップショットをエクスポートし、受信側で Ed25519 署名と鮮度（`--max-age-secs`）を検証する。

> **鍵形式の区別**: `veil-status` および `veil-arena-resilience dr` は **64文字 ASCII hex の Ed25519 シード／公開鍵ファイル**（`veil-arena-resilience keygen` で生成、秘密鍵は `0600`）を使用する。一方、`veil-presign` は JSON 形式の鍵ファイル（`veil-presign keygen` で生成）を使用する。

```bash
export VEIL_OPS_DIR="$HOME/.local/state/veil-hub/ops"
mkdir -m 700 -p "$VEIL_OPS_DIR"

# Linux (sha256sum) / macOS (shasum -a 256) 両対応のポータブル POSIX ハッシュヘルパー
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# 初回のみ: ブリッジ署名用 Ed25519 鍵ペア生成（seed: 0600, pub: 0644）
veil-arena-resilience keygen \
  --seed-out "$VEIL_OPS_DIR/bridge.sk.hex" \
  --pub-out "$VEIL_OPS_DIR/bridge.pk.hex"

BIN_SHA256="$(sha256_file "$(command -v veil-status)")"

# 1) 基本スキーマ (veil-home-bridge.v1) の署名付きエクスポート
veil-status bridge export \
  --state-dir "$VEIL_STATE_DIR" \
  --host-id mac-mini-hub \
  --release-version 0.24.0 \
  --binary-sha256 "$BIN_SHA256" \
  --secret-hex-file "$VEIL_OPS_DIR/bridge.sk.hex" \
  --out "$VEIL_OPS_DIR/home-bridge.v1.json"

# 2) 拡張テレメトリ付きスキーマ (veil-home-bridge.v1.1: Break-Glass / A/B Deploy / DR / SLA 統合)
#    --breakglass-min-seq / --breakglass-expected-tip-sha256 を併用すると台帳切り詰めを fail-closed で検知可能
veil-status bridge export \
  --state-dir "$VEIL_STATE_DIR" \
  --host-id mac-mini-hub \
  --release-version 0.24.0 \
  --binary-sha256 "$BIN_SHA256" \
  --schema-v1-1 \
  --breakglass-ledger "$VEIL_OPS_DIR/breakglass-audit.jsonl" \
  --breakglass-public-hex-file "$VEIL_OPS_DIR/breakglass.pk.hex" \
  --breakglass-min-seq 1 \
  --ab-state "$VEIL_OPS_DIR/ab-veil-status/deploy-state.json" \
  --dr-report "$VEIL_OPS_DIR/dr-report.json" \
  --sla-json "$VEIL_OPS_DIR/sla-summary.json" \
  --secret-hex-file "$VEIL_OPS_DIR/bridge.sk.hex" \
  --out "$VEIL_OPS_DIR/home-bridge.v1.1.json"

# 3) スナップショットの署名・整合性・鮮度（300秒以内）検証（合格で exit 0、不正で exit 3）
veil-status bridge validate \
  --input "$VEIL_OPS_DIR/home-bridge.v1.1.json" \
  --public-hex-file "$VEIL_OPS_DIR/bridge.pk.hex" \
  --max-age-secs 300 \
  --json
```

### 1.3 独立 Deadman ハートビート・鮮度監視・フラップ抑止検証

監視対象プロセスとは独立した Deadman 経路で単調増加 `seq` 付きの署名ハートビートを発行・検査し、アラート嵐に対する有界 `O(1)` フラップ制御を確認する。

```bash
STATE_DIGEST="$(sha256_file "$VEIL_OPS_DIR/home-bridge.v1.json")"

# ハートビート発行（0600 アトミック書き込み）
veil-status deadman beat \
  --subject veil-proxy-hub \
  --host-id mac-mini-hub \
  --pid "$$" \
  --seq 1 \
  --max-interval-secs 60 \
  --state-sha256 "$STATE_DIGEST" \
  --secret-hex-file "$VEIL_OPS_DIR/bridge.sk.hex" \
  --out "$VEIL_OPS_DIR/deadman-proxy.json"

# ハートビート検証（署名・単調増加 seq・PID 生存検査；正常 Alive で exit 0、異常で exit 1）
veil-status deadman check \
  --subject veil-proxy-hub \
  --heartbeat "$VEIL_OPS_DIR/deadman-proxy.json" \
  --public-hex-file "$VEIL_OPS_DIR/bridge.pk.hex" \
  --last-seen-seq 0 \
  --check-pid \
  --json

# アラートフラップ抑止の有界メモリシミュレーション（queue <= 8, subjects <= 4）
veil-status deadman flap-sim \
  --events 500 \
  --max-queue 8 \
  --max-subjects 4 \
  --json
```

### 1.4 各防御レイヤーの読み取り専用・非破壊セルフチェック

```bash
# OS/カーネル互換性・状態・ブリッジ整合性の統合回帰ゲート
veil-arena-resilience upgrade-check \
  --state-dir "$VEIL_STATE_DIR" \
  --bridge-file "$VEIL_OPS_DIR/home-bridge.v1.1.json" \
  --bridge-public-hex-file "$VEIL_OPS_DIR/bridge.pk.hex" \
  --json

# L3 自宅 LAN 境界 28経路デュアルスタック到達性マトリクス検証（ホスト設定変更なし）
veil-arena-resilience lan-boundary verify-matrix --json

# L3/L5 Linux eBPF 事前適合性診断（読み取り専用・BPF ロードなし）
veil-warden diagnose --service veil-warden.service --lang ja

# L3 LAN 横展開ガード評価（SSH 22 / SMB 445 / NFS 2049 / K3s 6443）
veil-warden lan-guard eval \
  --mode enforce \
  --allow 10.0.0.1:6443/tcp \
  --probe 10.0.0.1:6443/tcp \
  --probe 10.0.0.2:22/tcp \
  --json

# L5 SQL 静的検査ゲート（exit 0=許可, exit 3=拒否）
veil-db-guard sql-guard check \
  --policy "$HOME/.local/state/veil-hub/sql-guard-policy.json" \
  --sql "SELECT id, status FROM orders LIMIT 20" \
  --json
```

---

## 2. インシデント対応・監査付き自動失効 Break-Glass Runbook

緊急メンテナンスや障害切り分けで一時的に単一防御スコープを緩和する場合は、設定ファイルの手動書き換えや恒久無効化を行わず、**ハード上限 TTL `<= 900s`（15分）・単一レイヤー・単一狭義スコープ・ハッシュ連鎖監査台帳付き**の `veil-status breakglass` を使用する。

### 入力制約（Fail-Closed 検証規則）
- `--layer`: `L1`〜`L7` の単一レイヤーのみ指定可能。
- `--scope`: `1..=64` 文字の小文字 ASCII `[a-z0-9._-]` のみ。ワイルドカード（`*`, `?`）、`"all"`、`..`、秘密トークン様文字列はすべて拒否される。
- `--ttl-secs`: `1..=900` 秒（`0` または `901` 以上は発行時・台帳評価時の双方で拒否）。
- `--reason`: `8..=200` 文字の印字可能文字（前後空白不可）。ローカルパス断片（`/`, `~/`, `./`, `../` 等）や認証情報パターンを含む理由は拒否される。

### 2.1 単一スコープ・短寿命 Break-Glass の開放（`open`）

```bash
# 初回のみ: Break-Glass 専用署名鍵ペアの分離生成
veil-arena-resilience keygen \
  --seed-out "$VEIL_OPS_DIR/breakglass.sk.hex" \
  --pub-out "$VEIL_OPS_DIR/breakglass.pk.hex"

# 300秒（5分）限定で L5 の単一スコープを開放し、ハッシュ連鎖台帳へ追記
veil-status breakglass open \
  --id bg-20261229-01 \
  --layer L5 \
  --scope sql.orders.readonly \
  --reason "emergency-order-count-reconciliation-window" \
  --ttl-secs 300 \
  --key-id hub-bg-key-v1 \
  --secret-hex-file "$VEIL_OPS_DIR/breakglass.sk.hex" \
  --ledger "$VEIL_OPS_DIR/breakglass-audit.jsonl" \
  --out "$VEIL_OPS_DIR/bg-20261229-01.grant.json" \
  --json
```

### 2.2 有効状態および TTL 満了後の自動再ロック確認（`status`）

`now_unix >= expires_at_unix` に到達した Grant は、ファイル削除や手動操作に依存せず評価時点で自動的に `expired_count` に遷移し、再ロックされる。

```bash
# 台帳全体のアクティブ／期限切れ／失効件数を確認（--min-seq / --expected-tip-sha256 で末尾切り詰めを fail-closed 検知）
veil-status breakglass status \
  --ledger "$VEIL_OPS_DIR/breakglass-audit.jsonl" \
  --public-hex-file "$VEIL_OPS_DIR/breakglass.pk.hex" \
  --min-seq 1 \
  --expected-tip-sha256 "$EXPECTED_BG_TIP_SHA256" \
  --json

# 特定 Grant ファイルが対象レイヤー・スコープで現在も有効かつ未失効かを厳密検証
veil-status breakglass status \
  --ledger "$VEIL_OPS_DIR/breakglass-audit.jsonl" \
  --public-hex-file "$VEIL_OPS_DIR/breakglass.pk.hex" \
  --grant "$VEIL_OPS_DIR/bg-20261229-01.grant.json" \
  --layer L5 \
  --scope sql.orders.readonly \
  --min-seq 1 \
  --json
```

### 2.3 作業完了時の即時失効（`revoke`）

TTL 満了前に緊急作業が完了した場合、または誤発行に気付いた場合は、過去の監査エントリを上書きせず署名付き `revoke` エントリを台帳末尾へ追記して即時失効させる。

```bash
veil-status breakglass revoke \
  --id bg-20261229-01 \
  --reason "reconciliation-completed-early-relock" \
  --key-id hub-bg-key-v1 \
  --secret-hex-file "$VEIL_OPS_DIR/breakglass.sk.hex" \
  --ledger "$VEIL_OPS_DIR/breakglass-audit.jsonl" \
  --json
```

### 2.4 ハッシュ連鎖台帳の改ざん監査（`audit`）

`GENESIS_PREV_HASH`（`00..00`）からの `prev_hash -> entry_hash` 連鎖、`seq` 連続性、全エントリの Ed25519 署名を検証する（1バイト改ざん・行削除・順序入替で `exit 3` 拒否）。末尾の `revoke` エントリごと台帳を切り詰めるロールバック攻撃を防ぐため、既知の最小連番 `--min-seq` および先端ハッシュ `--expected-tip-sha256` をピン留め指定できる。

```bash
veil-status breakglass audit \
  --ledger "$VEIL_OPS_DIR/breakglass-audit.jsonl" \
  --public-hex-file "$VEIL_OPS_DIR/breakglass.pk.hex" \
  --min-seq 2 \
  --expected-tip-sha256 "$EXPECTED_BG_TIP_SHA256" \
  --json
```

---

## 3. OS / カーネル更新・ゼロダウンタイム A/B デプロイ・10秒以内自動ロールバック Runbook

### 3.1 OS / カーネル更新前後の回帰ゲート（`upgrade-check`）

macOS マイナーアップデートや Linux カーネル更新（6.12 LTS 系・新系列カーネル移行）の前後で実行し、`pass` / `os_not_applicable` / `fail` を明確に分離して検証する。また `--inject-fault` により監視パイプライン自体が異常を確実に検知する（偽合格 `0%`）ことを事前確認できる。

```bash
# 実環境の更新前・更新後チェック（合格で exit 0）
veil-arena-resilience upgrade-check \
  --state-dir "$VEIL_STATE_DIR" \
  --bridge-file "$VEIL_OPS_DIR/home-bridge.v1.1.json" \
  --bridge-public-hex-file "$VEIL_OPS_DIR/bridge.pk.hex" \
  --json

# 異常注入セルフテスト（例: BTF 欠落や Seatbelt 異常で確実に exit 1 となることの確認）
# 指定可能値: none | btf_missing | seatbelt_broken | key_expired | signature_mismatch | openssl_too_old | bridge_tampered
veil-arena-resilience upgrade-check --inject-fault seatbelt_broken --json ; echo "exit=$?"
```

### 3.2 アトミック A/B デプロイと `<= 10s` 自動ロールバック（`ab-deploy`）

`ab-deploy` は保護対象のシステムパス（`/usr/local/bin`、`~/.local/bin`、`/etc/systemd/system`、`/Library/LaunchDaemons` 等）を決して直接書き換えず、明示指定された `--root` 配下の `slot_a` / `slot_b` とアトミック symlink `current` を切り替える。SHA-256 不一致、起動クラッシュ、タイムアウト（最大 `5000 ms`）発生時は **`10秒以内`（実測数ミリ秒〜数百ミリ秒）に直前の稼働スロットへ自動ロールバック**し、ステージング残骸を `0` に清掃する。

```bash
export AB_ROOT="$VEIL_OPS_DIR/ab-veil-status"
CANDIDATE_BIN="/path/to/verified/veil-status"
CANDIDATE_SHA="$(sha256_file "$CANDIDATE_BIN")"

# 1) 初回スロット初期化（slot_a 確定 + <AB_ROOT>/current アトミック作成）
veil-arena-resilience ab-deploy init \
  --root "$AB_ROOT" \
  --name veil-status \
  --binary "$CANDIDATE_BIN" \
  --version 0.24.0 \
  --expected-sha256 "$CANDIDATE_SHA" \
  --json

# 2) 新バージョン配備（事前 SHA-256 検証 -> 非アクティブスロット検証 -> アトミック切替 -> 切替後ヘルス検証）
NEXT_BIN="/path/to/verified/veil-status-next"
NEXT_SHA="$(sha256_file "$NEXT_BIN")"

veil-arena-resilience ab-deploy apply \
  --root "$AB_ROOT" \
  --name veil-status \
  --binary "$NEXT_BIN" \
  --version 0.24.1 \
  --expected-sha256 "$NEXT_SHA" \
  --health-arg --version \
  --timeout-ms 2000 \
  --json

# 3) 現在のアクティブスロット・ロールバック回数・サーキットブレーカー状態確認
veil-arena-resilience ab-deploy status --root "$AB_ROOT" --json
```

### 3.3 Boot-Loop サーキットブレーカー発動時の復旧手順

連続3回（`DEFAULT_MAX_CONSECUTIVE_ROLLBACKS = 3`）ロールバックが発生すると、`boot_loop_tripped = true` となり後続の自動デプロイを fail-closed で遮断する（`ab-deploy status` が `exit 1` を返す）。原因バイナリを修正・SHA-256 再検証した上で、`--clear-boot-loop` を明示指定して復旧する。

```bash
veil-arena-resilience ab-deploy apply \
  --root "$AB_ROOT" \
  --name veil-status \
  --binary "$FIXED_BIN" \
  --version 0.24.2 \
  --expected-sha256 "$FIXED_SHA" \
  --health-arg --version \
  --timeout-ms 2000 \
  --clear-boot-loop \
  --json
```

### 3.4 macOS `SystemDaemon` 移行パック生成・オフライン検証（ホスト無変更）

`/Library/LaunchDaemons` には一切触れず、専用非 root サービスアカウント（例: `_veilproxy`, UID/GID `397`）、早期ブートリトライ、およびユーザー `LaunchAgent` へのフォールバック手順を含む自己完結パックを生成・検証する。

```bash
export MACOS_PACK_DIR="$VEIL_OPS_DIR/macos-daemon-pack"

# 1) SystemDaemon 移行パック生成（<label>.plist, migration-manifest.json, SHA256SUMS）
veil-proxy launchd pack-daemon \
  --out-dir "$MACOS_PACK_DIR" \
  --label com.veil.proxy.daemon \
  --binary /usr/local/libexec/veil/veil-proxy \
  --config /etc/veil-proxy/veil-proxy.toml \
  --state-dir /var/lib/veil-proxy/state \
  --log-dir /var/log/veil-proxy \
  --listen 127.0.0.1:18080 \
  --handoff-socket /var/lib/veil-proxy/handoff.sock \
  --user _veilproxy \
  --group _veilproxy \
  --uid 397 \
  --gid 397 \
  --startup-retry-attempts 12 \
  --startup-retry-backoff-ms 1000 \
  --fallback-agent-label com.veil.proxy.hub \
  --json

# 2) パック全体のマニフェスト・SHA256・plist セキュリティ不変条件検証（plutil -lint 含む）
veil-proxy launchd validate-daemon-pack \
  --dir "$MACOS_PACK_DIR" \
  --json

# 3) install ドライラン確認（--apply を付けない限りホスト変更は一切行わない）
veil-proxy launchd install \
  --plist "$MACOS_PACK_DIR/com.veil.proxy.daemon.plist" \
  --domain system-daemon \
  --json
```

### 3.5 Linux ハードニング済み `systemd` ユニット生成・検証・一括パック（ホスト無変更）

`/etc/systemd/system` への直接出力はコードレベルで拒否される。4サービス（`veil-proxy`, `veil-warden`, `veil-blackhole`, `veil-arena`）の最小権限ユニットを分離ディレクトリへ出力し、静的セキュリティ不変条件（非 root / `NoNewPrivileges=yes` / `ProtectSystem=strict` / 最小 `CapabilityBoundingSet` / `MemoryMax` / `TasksMax` / `WatchdogSec`）を検証する。

```bash
export SYSTEMD_PACK_DIR="$VEIL_OPS_DIR/systemd-pack"

# 1) 単一ユニットのレンダリングと静的検証（Linux 上では --systemd-analyze も併用可能）
veil-arena-resilience systemd render \
  --service veil-proxy \
  --dynamic-user \
  --type notify \
  --memory-max-mib 256 \
  --tasks-max 64 \
  --watchdog-secs 30 \
  --out "$VEIL_OPS_DIR/veil-proxy.service" \
  --json

veil-arena-resilience systemd validate \
  --service veil-proxy \
  --unit-file "$VEIL_OPS_DIR/veil-proxy.service" \
  --json

# 2) 全4サービス（veil-proxy, veil-warden, veil-blackhole, veil-arena）の一括パック生成
veil-arena-resilience systemd pack \
  --out-dir "$SYSTEMD_PACK_DIR" \
  --bin-dir /usr/local/bin \
  --type notify \
  --dynamic-user \
  --json
```

---

## 4. 鍵ローテーション・ハードウェア RoT 検証・災害復旧（DR）Runbook

### 4.1 Grace Period 付き無停止鍵ローテーションと `KeyTrustBundleV2` `purpose_scope` 強制

`veil-presign trust` でルート Authority 署名付きの `KeyTrustBundle` を管理する。`--purpose-scope` を付与した v2 バンドルでは、署名検証時に要求スコープと鍵の `purpose_scopes` が一致しない限り fail-closed で拒否される。

```bash
export TRUST_DIR="$VEIL_OPS_DIR/presign-trust"
mkdir -m 700 -p "$TRUST_DIR"

# 1) Authority 鍵と初期・次期デバイス鍵の生成（0600 secret JSON + public JSON）
veil-presign keygen \
  --key-id hub-authority-v1 \
  --out-secret "$TRUST_DIR/authority.sk.json" \
  --out-public "$TRUST_DIR/authority.pk.json"

veil-presign keygen \
  --key-id macbook-dev-k1 \
  --out-secret "$TRUST_DIR/macbook-k1.sk.json" \
  --out-public "$TRUST_DIR/macbook-k1.pk.json"

veil-presign keygen \
  --key-id macbook-dev-k2 \
  --out-secret "$TRUST_DIR/macbook-k2.sk.json" \
  --out-public "$TRUST_DIR/macbook-k2.pk.json"

# 2) purpose_scope 付き KeyTrustBundleV2 の初期化（例: policy_release,backup）
veil-presign trust init \
  --authority-secret "$TRUST_DIR/authority.sk.json" \
  --device-key "macbook-pro=$TRUST_DIR/macbook-k1.pk.json" \
  --purpose-scope policy_release,backup \
  --ttl-secs 2592000 \
  --out "$TRUST_DIR/trust-bundle.json"

# 3) 3600秒の重複猶予期間（Grace Period）を持たせた無停止鍵ローテーション（epoch 1 -> 2）
veil-presign trust rotate \
  --bundle "$TRUST_DIR/trust-bundle.json" \
  --authority-secret "$TRUST_DIR/authority.sk.json" \
  --device-id macbook-pro \
  --new-public-key "$TRUST_DIR/macbook-k2.pk.json" \
  --purpose-scope policy_release,backup \
  --grace-secs 3600 \
  --ttl-secs 2592000 \
  --out "$TRUST_DIR/trust-bundle.json"

# 4) バンドル署名・単調増加 epoch の検証
veil-presign trust verify-bundle \
  --bundle "$TRUST_DIR/trust-bundle.json" \
  --authority-public-key "$TRUST_DIR/authority.pk.json" \
  --min-bundle-epoch 2 \
  --json

# 5) 対象ポリシーへの署名と purpose_scope 強制検証（未許可スコープ指定時は即時拒否）
veil-presign sign \
  --subject "$HOME/.local/state/veil-hub/sql-guard-policy.json" \
  --kind policy \
  --layers L5,L7 \
  --epoch 2 \
  --ttl-secs 86400 \
  --secret-key "$TRUST_DIR/macbook-k2.sk.json" \
  --out "$TRUST_DIR/sql-policy.envelope.json"

veil-presign trust verify-envelope \
  --bundle "$TRUST_DIR/trust-bundle.json" \
  --authority-public-key "$TRUST_DIR/authority.pk.json" \
  --min-bundle-epoch 2 \
  --envelope "$TRUST_DIR/sql-policy.envelope.json" \
  --subject "$HOME/.local/state/veil-hub/sql-guard-policy.json" \
  --min-epoch 2 \
  --kind policy \
  --require-layer L5 \
  --purpose-scope policy_release \
  --json
```

### 4.2 端末紛失・侵害時の即時横断 Kill-Switch 失効（Grace Period `0s`）

```bash
veil-presign trust revoke \
  --bundle "$TRUST_DIR/trust-bundle.json" \
  --authority-secret "$TRUST_DIR/authority.sk.json" \
  --device-id macbook-pro \
  --key-id macbook-dev-k1 \
  --reason "device_decommissioned_or_suspected_compromise" \
  --out "$TRUST_DIR/trust-bundle.json"
```

### 4.3 読み取り専用ハードウェア RoT プローブおよび TPM 2.0 Quote / FIDO2 検証

```bash
# ホスト上の TPM 2.0 (/dev/tpmrm0) および FIDO2 HID の非破壊・読み取り専用プローブ
# (--tpm2-cap 指定時も TPM2_CC_GetCapability の読み取りクエリのみ発行し、NV/鍵状態を変更しない)
veil-presign trust probe-hw --tpm2-cap --json

# TCG TPM 2.0 TPMS_ATTEST Quote + SHA-256 PCR 選択・ダイジェスト + P-256 low-S 署名のオフライン検証
veil-presign trust tpm2-quote-verify \
  --attestation "$TRUST_DIR/tpm2-quote.json" \
  --public-key "$TRUST_DIR/tpm2-ak.pk.json" \
  --expected-extra-data-hex "$EXPECTED_NONCE_SHA256_HEX" \
  --expected-pcr-digest-hex "$EXPECTED_PCR_SHA256_HEX" \
  --expected-pcrs 0,7 \
  --json

# CTAP2 / FIDO2 ハードウェアアサーション（authenticatorData || clientDataHash ES256）の検証
veil-presign trust fido2-verify \
  --assertion "$TRUST_DIR/fido2-assertion.json" \
  --public-key "$TRUST_DIR/fido2-cred.pk.json" \
  --rp-id veil.home.local \
  --expected-client-hash-hex "$EXPECTED_CLIENT_HASH_HEX" \
  --require-uv \
  --json
```

### 4.4 災害復旧（DR）バンドル作成と横断リストアドリル（`audit_entries_lost == 0` / `RTO < 30s`）

ハブや端末の喪失を想定し、平文秘密情報ゼロの署名付き `veil-dr-bundle.v1` から待機ノードへ信頼エポック（`trust_bundle_epoch + 1`）・監査チェーン先端・ポリシーハッシュを引き継ぎ、紛失鍵の `100%` 拒否と新鍵の `100%` 受理を実測証明する。`--audit-ledger` に実監査台帳 JSONL を渡すと全エントリの署名・ハッシュ連鎖・先端一致を検証して `audit_verification_mode: "ledger_verified"` かつ実測 `audit_entries_lost` を記録する（省略時はアンカー整合確認のみの `audit_verification_mode: "anchor_only"` として正直に区別される）。

```bash
export DR_DIR="$VEIL_OPS_DIR/dr-drill"
mkdir -m 700 -p "$DR_DIR"

# ドリル用 Ed25519 hex 鍵（authority / 紛失端末鍵 / 待機ノード新鍵）の準備
veil-arena-resilience keygen --seed-out "$DR_DIR/auth.sk.hex" --pub-out "$DR_DIR/auth.pk.hex"
veil-arena-resilience keygen --seed-out "$DR_DIR/lost.sk.hex" --pub-out "$DR_DIR/lost.pk.hex"
veil-arena-resilience keygen --seed-out "$DR_DIR/new.sk.hex"  --pub-out "$DR_DIR/new.pk.hex"

POLICY_SHA="$(sha256_file "$HOME/.local/state/veil-hub/sql-guard-policy.json")"
AUDIT_TIP_SHA="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

# 1) 署名付き DR リカバリバンドル作成（0600 アトミック出力、秘密漏洩 0 B）
veil-arena-resilience dr create-bundle \
  --bundle-id dr-20261229-01 \
  --source-host-id mac-mini-hub \
  --policy-sha256 "$POLICY_SHA" \
  --audit-tip-sha256 "$AUDIT_TIP_SHA" \
  --audit-seq 128 \
  --trust-epoch 4 \
  --lost-device-id lost-macbook-01 \
  --lost-key-id lost-key-k4 \
  --lost-public-hex-file "$DR_DIR/lost.pk.hex" \
  --authority-key-id hub-auth-v1 \
  --authority-secret-hex-file "$DR_DIR/auth.sk.hex" \
  --out "$DR_DIR/dr-bundle.json" \
  --json

# 2) 待機ノード状態ディレクトリへの DR リストアドリル実行と RPO/RTO 計測レポート出力
#    (--audit-ledger 指定で `audit_verification_mode: "ledger_verified"`、省略時は `"anchor_only"`)
veil-arena-resilience dr execute-drill \
  --bundle "$DR_DIR/dr-bundle.json" \
  --authority-public-hex-file "$DR_DIR/auth.pk.hex" \
  --target-host-id linux-standby-01 \
  --target-state-dir "$DR_DIR/restored-state" \
  --new-key-id standby-key-k5 \
  --new-secret-hex-file "$DR_DIR/new.sk.hex" \
  --lost-secret-hex-file "$DR_DIR/lost.sk.hex" \
  --audit-ledger "$VEIL_OPS_DIR/breakglass-audit.jsonl" \
  --out "$VEIL_OPS_DIR/dr-report.json" \
  --json
```

合格条件（`dr-report.json`）: `restored_ok == true`、`lost_key_rejected == true`、`new_key_accepted == true`、`audit_chain_intact == true`、`audit_entries_lost == 0`、`secret_leaked_bytes == 0`、`rto_ms < 30000`。なお、`audit_entries_lost == 0`（台帳エントリ欠損ゼロ）と `rpo_secs`（`verified_at_unix - bundle.created_at_unix` で算出されるバンドル経過秒数）は別指標として管理する。

---

## 5. SLA および定量検証目標台帳（SLA & Quantitative Verification Targets Ledger）

| 指標カテゴリ | 定量 SLA / 検証目標値 | 計測・判定手法 | 違反時の Fail-Closed 挙動 |
| --- | --- | --- | --- |
| 認可通信・正当操作通過率 (`Auth`) | **`100%`** | L1–L7 統合スイート・A/B ヘルスプローブ・DR 新鍵検証 | デプロイ中断・自動ロールバック |
| 非認可通信・特権逸脱通過率 (`Unauth`) | **`0%`** (`unauthorized_successes == 0`) | 独立シンクオラクル（HTTP/DNS/ファイルマーカー/紛失鍵偽装） | 即時遮断・`exit 1` |
| 実運用ワークロード誤検知率 (`FP`) | **`0.000%`** (`fp_rate_ppm == 0`) | 自宅・個人開発実コーパス（L2 DNS / L3 LAN 28経路 / L4 HTTPS・MCP / L5 Seatbelt・SQL / L7 DLP・BFT） | ルール昇格停止・回帰ゲート失敗 |
| 秘密情報漏洩量 (`Leaked`) | **`0 B`** (`secret_leaked_bytes == 0`) | DLP ゲート・出力マスキング・`home_bridge` / `breakglass` / `dr` トークン＆パス検査 | エクスポート・台帳追記を即時拒否 |
| 長時間稼働 RSS 線形傾き上限 | **`<= 8192 KiB/hr`** | 長時間ソーク時系列に対する独立最小二乗法（OLS）線形回帰 | ソーク不合格・メモリリーク調査ゲート |
| ファイルディスクリプタ増分 (`FD Δ`) | **定常 `Δ0`（ハード上限 `<= 4`）** | ソーク開始・定常区間・終了時のプロセス FD 数差分計測 | リソースリークとして不合格判定 |
| アトミック A/B ロールバック時間 | **`< 10 s`** (`AUTO_ROLLBACK_SLO_MS = 10000`) | `ab-deploy apply` 異常注入時の `rollback_duration_ms` 実測 | 3連続失敗で Boot-Loop ブレーカー遮断 |
| 災害復旧目標 (`DR 監査欠損 / RTO`) | **`audit_entries_lost == 0` / `RTO < 30 s`**（バンドル経過 `rpo_secs` は別途記録） | `dr execute-drill`（`--audit-ledger` 付き `ledger_verified`）における `audit_entries_lost == 0` かつ `rto_ms < 30000` | リストア拒否・旧状態汚染ゼロ維持 |
| `veil-status` 起動・走査時間 | **`< 50 ms`** | ローカル `--state-dir` 7層単一パス検査の wall-clock 計測 | 外部ブロッキング I/O 混入禁止 |
| 形式検証（Kani Model Checker） | **42 Tier A 本番関数直接証明 + 13 Tier B ポリシー仕様モデル = 計 `55 / 55 VERIFIED`** | `hp-ubuntu` 上の Kani `0.69.0` による 42 Tier A 本番関数直接証明＋13 Tier B ポリシー仕様モデル検証 | 1件でも未検証・反例があればマージ不可 |

---

## 6. Evidence Tier 1 / Tier 2 / Tier 3 正直性マトリクス（全7層＋未実証物理境界）

### 6.1 Evidence Tier の定義

- **Tier 1（物理実機ライブ実測）**: 物理ホスト（Apple Silicon Mac mini / MacBook、`hp-ubuntu` x86_64 Linux、`pi-node` ARM64 Linux）のネイティブ OS カーネル・実ファイルシステム・実デバイスノード上で計測された結果。
- **Tier 2（分離 VM / 複数 `netns` 実測）**: Lima Linux VM（`veil-tell-lab`）内の本物の Linux カーネル（`systemd`、`nftables`、eBPF LSM、5-`netns` 仮想トポロジ）またはループバック IPC トランスポート上で実測された結果。物理ルータやホスト本番 `/etc/systemd/system` への直接適用とは区別する。
- **Tier 3（形式検証 / エミュレータ / 単体・決定論的 Fuzz）**: Kani `0.69.0` 形式証明、SplitMix64 決定論的ファジング、ソフトウェア参照デバイス（`SoftwareTpm2ReferenceDevice` 等）、および独立 Negative Control 単体・統合試験による論理的保証。

### 6.2 全7層（L1–L7）＋運用基盤（Ops）の Tier 1 / Tier 2 / Tier 3 完全マッピング

| 層 / 領域 | 主要コンポーネント | Tier 1（物理実機ライブ実測） | Tier 2（分離 VM / 複数 `netns` 実測） | Tier 3（形式検証 / エミュレータ / Fuzz / NC） |
| --- | --- | --- | --- | --- |
| **L1** 暗号学的実行前認可・ハードウェア RoT | `veil-presign`, `veil-presign-se-signer` | Apple Silicon Secure Enclave 署名検証（Mac mini / MacBook）；Linux 実機 `/dev/tpmrm0` に対する**読み取り専用** `probe-hw --tpm2-cap`（`TPM2_CC_GetCapability`）；macOS/Linux 実機 `VeilProof v1.1` 署名検証 | ループバック `SocketTpm2Transport` を用いた外部署名プロセス通信・タイムアウト分離検証 | `SoftwareTpm2ReferenceDevice`（TPMS_ATTEST Quote / PCR SHA-256 / P-256 low-S）、`SoftwareFido2Authenticator`（CTAP2 UP/UV / `sign_count`）、`SoftwarePivReferenceCard`、`KeyTrustBundleV2` `purpose_scope` 境界テスト |
| **L2** 読み取り専用 DNS 異常検知 | `veil-blackhole` | macOS `/dev/bpf` および Linux ソケットでの読み取り専用キャプチャ／実トラフィック再生（誤検知 `0.000%`）、所有者 UID 検証付き `--alert-uds` 転送 | Lima VM 5-`netns` 複合キルチェーン内での DNS トンネリング・未許可リゾルバ・DoH/DoT 異常検知連携 | Kani 形式証明（IPv6 拡張ヘッダ上限・UDP ポート方向/`QR` 分離・TLS ClientHello SNI 境界）、決定論的 SplitMix64 パケット Fuzz（奇形フレーム・切り詰め耐性） |
| **L3** LAN 境界・横展開防止 | `veil-warden` (`lan-guard`), `lan_boundary`, macOS PF anchor | macOS PF スコープ付きアンカー `audit_only` 非破壊検査；実機上の `lan-boundary verify-matrix` / `lan-guard eval` 実行確認（物理ルータ／`pi-5` `ufw` は未変更） | Lima VM `veil-tell-lab` における **28経路デュアルスタック（IPv4/IPv6）`nftables`** 構文・強制検証、および **5-`netns` 複合キルチェーン 5 シナリオ**遮断実測 | `hp-ubuntu` Kani `0.69.0` による `lan_boundary` 位相順序・インターフェース名検証・IPv4-mapped IPv6 等価性の形式証明 |
| **L4** ゼロダウンタイム通信プロキシ | `veil-proxy` | Mac mini / MacBook 上の `LaunchAgent` 長時間ソーク、`SCM_RIGHTS` ソケットハンドオフによる `0.000%` RST 無停止リロード、ループバック強制バインド | Lima VM 内でのハードニング済み `veil-proxy.service`（`Type=notify`、非 root、`MemoryMax`、`WatchdogSec`）起動・`SIGKILL` 自動復旧検証 | HTTP/SSE フレーミング・設定フラグ競合拒否・トルネード WAL 末尾破損リカバリの単体試験および Fuzz |
| **L5** プロセス隔離・DB SQL 境界 | `veil-tell`, `veil-warden`, `veil-db-guard` | macOS ネイティブ Strict Seatbelt `(deny default)` 実プロセス隔離；`veil-db-guard sql-guard`（静的 SQL 字句解析＋`SQLITE_OPEN_READ_ONLY` + `query_only=ON` + SQLite `authorizer` 二重防御） | Lima VM（ARM64 Linux 6.12 LTS）における `veil-warden` eBPF LSM（`bprm_check_security`, `file_open`, `socket_connect`, `socket_sendmsg`, `ptrace_access_check`）カーネル強制実測 | SQL コメント分裂・ネストブロックコメント・PostgreSQL ドル引用符／エスケープ文字列デシンク・`LIMIT` 算術式回避を網羅する決定論的 Fuzz と Negative Controls |
| **L6** 秘密非落地・ローカル衛生管理 | `veil-secrets`, `veil-amnesia`, `veil-tell env-run` | macOS Keychain（`security -i` 標準入力経由）・FD／メモリ内注入・標準出力マスキング（`.env` 平文ファイル `0`）；実機 `macos-hygiene`（`0700` + Spotlight/Time Machine 除外） | Linux VM 内での `ProtectHome=yes` / `PrivateTmp=yes` / `ReadWritePaths` 最小化による秘密ファイル露出遮断検証 | `contains_secret_like_token` および `contains_host_path_fragment` によるシークレット／ローカルパス漏洩 `0 B` 境界テスト |
| **L7** DLP・MCP ゲート・BFT 監査台帳 | `veil-proxy` (`mcp`), `veil-mesh-consensus`, `veil-arena-resilience` | Mac mini + MacBook + Linux ノード間の署名付き監査スプール・`tools/list` SHA-256 ピン留め・Tool Poisoning / ContextLeak 遮断・実コーパス FP `0.000%` | 複数ノード障害・ネットワーク分断・ビザンチン不正署名ノード注入下での BFT クォーラム合意・再同期検証 | WORM + ハッシュ連鎖台帳の改ざん検知・リプレイ拒否・監査パック署名検証（`pack` / `verify-pack`） |
| **Ops** 統合監視・Break-Glass・A/B 配備・DR | `veil-status`, `veil-arena-resilience` | 実機（macOS / `hp-ubuntu` / `pi-node`）での `< 50 ms` `veil-status check`、`upgrade-check`、`<= 900s` Break-Glass 台帳、`< 10s` A/B 自動ロールバック、`audit_entries_lost == 0` / `RTO<30s` DR ドリル、長時間 `LaunchAgent` ソーク（OLS RSS 傾き・FD `Δ0`） | Lima VM `veil-tell-lab` における **ハードニング済み `systemd` 4ユニット本番相当稼働＋`SIGKILL` / `Watchdog` / `MemoryMax` 強制試験** | **`hp-ubuntu` Kani `0.69.0`（42 Tier A 本番関数直接証明 + 13 Tier B ポリシー仕様モデル = 計 `55 / 55 VERIFIED`）**、**`60,400` 決定論的 SplitMix64 Fuzz ケース**、**`77` 独立 Negative Controls**（偽陽性合格 `0`） |

### 6.3 未実証の物理境界テーブル（Explicit Unproven Physical Boundaries — 隠蔽禁止）

以下の5項目は現時点で**物理本番環境でのライブ変更または長期実証を意図的に未実施（または原理的境界外）**としている領域であり、Tier 2 / Tier 3 の検証結果をもって「物理実証済み」と主張してはならない。

| # | 未実証の物理境界 | 現在の到達点（実証済み範囲） | まだ実証されていない物理ギャップ | リスク緩和策と次段階ゲート |
| --- | --- | --- | --- | --- |
| **1** | **物理ホームルータ / F660P / 物理スイッチでのライブ `nftables` 強制** | Lima VM 5-`netns` 内で28経路デュアルスタック `nftables` と5種の複合キルチェーン遮断を実測済み（Tier 2）。`pi-5` の既存 `ufw` は一切変更せず保全。 | 物理ゲートウェイ実機（F660P 配下ルータ／物理 VLAN スイッチ）への `nftables` ライブ適用および実宅内トラフィックでの長期遮断運用。 | 第7節 Gate 4（物理コンソール直結＋30秒 Deadman 自動ロールバックタイマー確認）通過まで本番ゲートウェイへ適用しない。 |
| **2** | **物理 `/dev/tpmrm0` への非読み取り専用操作（署名・NV 書込）と物理 FIDO2 / YubiKey タッチ検証** | Linux 実機 `/dev/tpmrm0` への**読み取り専用** `TPM2_CC_GetCapability` プローブ（Tier 1）、および `SocketTpm2Transport` / `SoftwareTpm2ReferenceDevice` / `SoftwareFido2Authenticator` による完全な暗号プロトコル検証（Tier 2/3）。 | 物理 TPM 2.0 チップ内での永続鍵生成・実署名・NV カウンタ書き込み、および物理 FIDO2 / YubiKey 実機での人間タッチ（UP/UV）アサーション取得。 | 既存 TPM 状態を汚損しないよう読み取り専用プローブに限定中。第7節 Gate 1 の専用テスト NV インデックス承認後に実機署名試験を実施する。 |
| **3** | **実機 macOS `/Library/LaunchDaemons`（FileVault ログイン前再起動）および実機 Linux `/etc/systemd/system` 本番配置** | macOS 実機 `LaunchAgent` 長時間ソークおよび `SystemDaemon` 移行パックオフライン検証（Tier 1）、Lima VM 内での `systemd` 4ユニット本番相当起動・`SIGKILL`/`Watchdog`/`MemoryMax` 実証（Tier 2）。 | 実機 Mac mini の `/Library/LaunchDaemons` 配置後の FileVault プレログインコールドリブート検証、および物理 Linux ホスト（`hp-ubuntu` / `pi-node`）の `/etc/systemd/system` への恒久配置。 | 第7節 Gate 2 / Gate 3 のローカルコンソール復旧経路確認後に段階適用する。 |
| **4** | **7日間 / 30日間の連続物理自宅運用と `Veil Home` ライブ UI エンドツーエンド描画（`self-secutiry` 軸）** | 数時間規模の実機ソーク（OLS RSS 線形傾き・FD `Δ0`）および `veil-home-bridge.v1` / `v1.1` JSON 契約の出力・署名検証（Tier 1）。 | 7日間および30日間無停止での自宅実生活ワークロード連続稼働実績、ならびに `Veil Home` 実 UI 画面（`self-secutiry` 軸）でのライブポーリング・異常表示のエンドツーエンド確認。 | 第7節 Gate 5 に従い、2時間ソーク完走後に7日間→30日間段階ソークと UI 結合を実施する。 |
| **5** | **ホスト OS カーネル自体の完全侵害（Ring 0 / Rootkit）** | L1–L7 によるユーザー空間プロセス隔離、eBPF LSM / Seatbelt 強制、署名付き WORM 監査スプール。 | 単一ホストの OS カーネルが完全に侵害された場合、当該ホスト上のプロセス境界・ローカル `/dev/tpmrm0` 呼び出し経路の完全性は単一ノードでは保証できない（**単一ホスト防御の原理的スコープ外**）。 | 異種複数ノード（macOS + Linux）BFT クォーラム監査台帳による過去ログ改ざん検知と、下流 LAN 境界分離による横展開封じ込めで被害を局所化する。 |

---

## 7. 物理本番移行チェックリスト（承認ゲート付き段階移行手順）

ライブホストのシステム領域（`/Library/LaunchDaemons`、`/etc/systemd/system`、`/dev/tpmrm0` 書き込み、物理ゲートウェイ）に触れる前に、以下のゲートを順番に通過し、各段階で人間の明示承認を得ること。

### Gate 0: 非破壊ドライラン・ベースライン凍結（ホスト変更ゼロ）
- [ ] 本書付録 A の `/tmp` 非破壊ワンパス検証スクリプトが対象ホスト上で全項目 `exit 0` で完走すること。
- [ ] `veil-arena-resilience upgrade-check --json` が `overall_pass: true` であること。
- [ ] `veil-arena-resilience ab-deploy init` により現行稼働バイナリの SHA-256 ピン留めスロット（`slot_a`）と即座に戻せるロールバック先が確保されていること。
- [ ] `veil-arena-resilience dr execute-drill` が分離ディレクトリ上で `audit_entries_lost == 0` かつ `rto_ms < 30000`（`--audit-ledger` 検証時は `audit_verification_mode: "ledger_verified"`）で合格していること。

### Gate 1: 物理 `/dev/tpmrm0` 署名鍵生成 & 物理 FIDO2 / YubiKey 登録前の承認ゲート
- [ ] `veil-presign trust probe-hw --tpm2-cap --json` で `tpm2_rm_present: true` かつ `tpm2_capability_probe.accessible: true` を確認済みであること。
- [ ] ホスト OS のディスク暗号化（LUKS 等）や Secure Boot が使用中の既存 TPM NV インデックス／永続ハンドル一覧を退避し、衝突しない専用ハンドル範囲を人間が承認していること。
- [ ] 物理 FIDO2 キー紛失時に備え、独立したオフライン Authority 鍵による `veil-presign trust revoke` 手順（第4.2節）が手元で実行可能であること。

### Gate 2: 実機 macOS `/Library/LaunchDaemons` 移行前の承認ゲート
- [ ] `veil-proxy launchd validate-daemon-pack --dir "$MACOS_PACK_DIR" --json` が合格し、専用非 root ユーザー（`_veilproxy`）と `0700` ディレクトリ権限が準備されていること。
- [ ] FileVault 有効環境での再起動前に、物理キーボード／ディスプレイまたは画面共有に依存しないローカル復旧手段と、現行ユーザー `LaunchAgent`（`com.veil.proxy.hub`）への切り戻しコマンド（`veil-proxy launchd uninstall --label com.veil.proxy.daemon --domain system-daemon --apply`）を控えていること。
- [ ] 承認後にのみ `--apply` を付与して導入し、再起動直後に `veil-status check` で L1–L7 が `Healthy` になることを確認すること。

### Gate 3: 実機 Linux `/etc/systemd/system` 本番配置前の承認ゲート
- [ ] `veil-arena-resilience systemd pack` で出力した4ユニットに対し、Linux 実機上で `veil-arena-resilience systemd validate --service <SVC> --unit-file <PATH> --systemd-analyze --json` がすべて `passed: true` であること。
- [ ] SSH 管理セッションが遮断されないことを別端末セッションを保持した状態で確認し、`systemctl enable --now` 適用後に `veil-status deadman check` と `WatchdogSec` が正常稼働すること。

### Gate 4: 物理ホームゲートウェイ `nftables` 本番適用前の承認ゲート
- [ ] `veil-arena-resilience lan-boundary validate-nft --json`（`nft -c -f` ドライラン構文検証）および `lan-boundary verify-matrix --json`（28経路 `false_allows == 0`, `false_denies == 0`）が物理ゲートウェイ実機上で合格していること。
- [ ] `pi-5` 等の既存 `ufw` 稼働ノードと役割が重複・競合しない対象インターフェース構成であることを確認していること。
- [ ] `veil-arena-resilience lan-boundary deadman-plan --json` に基づき、管理疎通喪失時に **30秒で自動フラッシュ／旧ルールへ復帰する Deadman タイマー**を有効化した状態で適用すること。

### Gate 5: 7日間 / 30日間連続運用および `Veil Home` ライブ接続ゲート
- [ ] 2時間ソーク完了後、7日間連続稼働で RSS OLS 傾き `<= 8192 KiB/hr`、FD `Δ0`（上限 `<= 4`）、実トラフィック FP `0.000%` を確認してから 30日間定常運用へ移行すること。
- [ ] `Veil Home` 側からは読み取り専用の `veil-home-bridge.v1.1` ファイル検証（`veil-status bridge validate`）のみを介して接続し、UI プロセスにデーモン制御権限や秘密鍵読み取り権限を一切与えないこと。

---

## 付録 A. `/tmp` 完結・非破壊ワンパス再現コマンド集（Read-Only / Dry-Run Verification）

以下のコマンド群は `/tmp` 配下の一時ディレクトリのみを読み書きし、稼働中のデーモン、Lima VM、システム設定、既存ステートディレクトリに一切影響を与えずに本 Runbook の全主要 CLI フラグを検証できる。

```bash
set -eu
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}
TMP_BASE="$(cd "${TMPDIR:-/tmp}" && pwd -P)"
VERIFY_DIR="$TMP_BASE/veil-lv68-verify-$$"
mkdir -m 700 -p "$VERIFY_DIR/state" "$VERIFY_DIR/ops" "$VERIFY_DIR/trust" "$VERIFY_DIR/dr"
trap 'rm -rf "$VERIFY_DIR"' EXIT

# 0. L6 衛生マーカーと最小 7層 Healthy 状態フィクスチャ作成
: > "$VERIFY_DIR/state/.metadata_never_index"
chmod 600 "$VERIFY_DIR/state/.metadata_never_index"

cat > "$VERIFY_DIR/state/trust-bundle.json" <<'EOF'
{"bundle_epoch":2,"updated_at_unix":1800000000,"active_keys":[{"key_id":"k1","not_before_unix":1799000000,"not_after_unix":1802592000}],"revocations":[]}
EOF
cat > "$VERIFY_DIR/state/l2-alerts-status.json" <<'EOF'
{"received_count":0,"rejected_count":0,"io_error_count":0}
EOF
cat > "$VERIFY_DIR/state/l3-pf-status.json" <<'EOF'
{"mode":"audit_only","healthy":true}
EOF
cat > "$VERIFY_DIR/state/ready.json" <<'EOF'
{"status":"ready","listen":"127.0.0.1:18080","adoption_source":"cold_bind"}
EOF
cat > "$VERIFY_DIR/state/l5-runtime-status.json" <<'EOF'
{"seatbelt_enforced":true,"sql_guard_enforced":true,"blocked_events":0}
EOF
cat > "$VERIFY_DIR/state/hygiene-status.json" <<'EOF'
{"macos_hygiene_eligible":true}
EOF
cat > "$VERIFY_DIR/state/bft-quorum-status.json" <<'EOF'
{"nodes_online":3,"quorum_required":2,"wal_tip_consistent":true}
EOF
cat > "$VERIFY_DIR/ops/sla-summary.json" <<'EOF'
{"p50_latency_ms_x1000":850,"p99_latency_ms_x1000":4200,"fp_rate_ppm":0,"rss_slope_kib_per_hour_x100":1200,"disk_usage_pct_x100":1450}
EOF

# 1. 鍵生成 + L1-L7 status check
veil-arena-resilience keygen --seed-out "$VERIFY_DIR/ops/bridge.sk.hex" --pub-out "$VERIFY_DIR/ops/bridge.pk.hex"
veil-arena-resilience keygen --seed-out "$VERIFY_DIR/ops/bg.sk.hex"     --pub-out "$VERIFY_DIR/ops/bg.pk.hex"
veil-status check --state-dir "$VERIFY_DIR/state" --now-unix 1800000100 --json

# 2. Break-Glass open -> status -> revoke -> audit
veil-status breakglass open \
  --id bg-dryrun-01 --layer L5 --scope sql.orders.readonly \
  --reason "dryrun-reconciliation-verification" --ttl-secs 300 \
  --key-id bg-k1 --secret-hex-file "$VERIFY_DIR/ops/bg.sk.hex" \
  --ledger "$VERIFY_DIR/ops/bg-ledger.jsonl" --out "$VERIFY_DIR/ops/bg.grant.json" \
  --now-unix 1800000100 --json
veil-status breakglass status \
  --ledger "$VERIFY_DIR/ops/bg-ledger.jsonl" --public-hex-file "$VERIFY_DIR/ops/bg.pk.hex" \
  --grant "$VERIFY_DIR/ops/bg.grant.json" --layer L5 --scope sql.orders.readonly \
  --now-unix 1800000200 --json
veil-status breakglass revoke \
  --id bg-dryrun-01 --reason "dryrun-completed-relock-immediately" \
  --key-id bg-k1 --secret-hex-file "$VERIFY_DIR/ops/bg.sk.hex" \
  --ledger "$VERIFY_DIR/ops/bg-ledger.jsonl" --now-unix 1800000250 --json
veil-status breakglass audit \
  --ledger "$VERIFY_DIR/ops/bg-ledger.jsonl" --public-hex-file "$VERIFY_DIR/ops/bg.pk.hex" \
  --now-unix 1800000260 --json

# 3. A/B Deploy init -> apply -> status (ダミー実行バイナリで分離検証)
printf '#!/bin/sh\nexit 0\n' > "$VERIFY_DIR/ops/dummy-v1"
chmod 755 "$VERIFY_DIR/ops/dummy-v1"
DUMMY_V1_SHA="$(sha256_file "$VERIFY_DIR/ops/dummy-v1")"
veil-arena-resilience ab-deploy init \
  --root "$VERIFY_DIR/ops/ab-root" --name veil-dummy \
  --binary "$VERIFY_DIR/ops/dummy-v1" --version 0.24.0 --expected-sha256 "$DUMMY_V1_SHA" --json
veil-arena-resilience ab-deploy apply \
  --root "$VERIFY_DIR/ops/ab-root" --name veil-dummy \
  --binary "$VERIFY_DIR/ops/dummy-v1" --version 0.24.1 --expected-sha256 "$DUMMY_V1_SHA" \
  --health-arg --version --timeout-ms 1000 --json
veil-arena-resilience ab-deploy status --root "$VERIFY_DIR/ops/ab-root" --json

# 4. DR create-bundle -> execute-drill
veil-arena-resilience keygen --seed-out "$VERIFY_DIR/dr/auth.sk.hex" --pub-out "$VERIFY_DIR/dr/auth.pk.hex"
veil-arena-resilience keygen --seed-out "$VERIFY_DIR/dr/lost.sk.hex" --pub-out "$VERIFY_DIR/dr/lost.pk.hex"
veil-arena-resilience keygen --seed-out "$VERIFY_DIR/dr/new.sk.hex"  --pub-out "$VERIFY_DIR/dr/new.pk.hex"
veil-arena-resilience dr create-bundle \
  --bundle-id dr-dryrun-01 --source-host-id mac-mini-hub \
  --policy-sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  --audit-tip-sha256 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
  --audit-seq 42 --trust-epoch 2 --lost-device-id lost-dev-1 --lost-key-id lost-k2 \
  --lost-public-hex-file "$VERIFY_DIR/dr/lost.pk.hex" \
  --authority-key-id auth-k1 --authority-secret-hex-file "$VERIFY_DIR/dr/auth.sk.hex" \
  --out "$VERIFY_DIR/dr/bundle.json" --now-unix 1800000100 --json
veil-arena-resilience dr execute-drill \
  --bundle "$VERIFY_DIR/dr/bundle.json" --authority-public-hex-file "$VERIFY_DIR/dr/auth.pk.hex" \
  --target-host-id standby-node-1 --target-state-dir "$VERIFY_DIR/dr/restored" \
  --new-key-id standby-k3 --new-secret-hex-file "$VERIFY_DIR/dr/new.sk.hex" \
  --lost-secret-hex-file "$VERIFY_DIR/dr/lost.sk.hex" \
  --out "$VERIFY_DIR/ops/dr-report.json" --now-unix 1800000110 --json

# 5. veil-home-bridge v1 / v1.1 export -> validate -> upgrade-check -> deadman
veil-status bridge export \
  --state-dir "$VERIFY_DIR/state" --host-id mac-mini-hub --release-version 0.24.0 \
  --binary-sha256 "$DUMMY_V1_SHA" --secret-hex-file "$VERIFY_DIR/ops/bridge.sk.hex" \
  --out "$VERIFY_DIR/ops/bridge.v1.json" --now-unix 1800000260
veil-status bridge export \
  --state-dir "$VERIFY_DIR/state" --host-id mac-mini-hub --release-version 0.24.0 \
  --binary-sha256 "$DUMMY_V1_SHA" --schema-v1-1 \
  --breakglass-ledger "$VERIFY_DIR/ops/bg-ledger.jsonl" \
  --breakglass-public-hex-file "$VERIFY_DIR/ops/bg.pk.hex" \
  --ab-state "$VERIFY_DIR/ops/ab-root/deploy-state.json" \
  --dr-report "$VERIFY_DIR/ops/dr-report.json" \
  --sla-json "$VERIFY_DIR/ops/sla-summary.json" \
  --secret-hex-file "$VERIFY_DIR/ops/bridge.sk.hex" \
  --out "$VERIFY_DIR/ops/bridge.v1.1.json" --now-unix 1800000260
veil-status bridge validate \
  --input "$VERIFY_DIR/ops/bridge.v1.1.json" \
  --public-hex-file "$VERIFY_DIR/ops/bridge.pk.hex" \
  --max-age-secs 300 --now-unix 1800000270 --json
veil-arena-resilience upgrade-check \
  --state-dir "$VERIFY_DIR/state" \
  --bridge-file "$VERIFY_DIR/ops/bridge.v1.1.json" \
  --bridge-public-hex-file "$VERIFY_DIR/ops/bridge.pk.hex" \
  --now-unix 1800000270 --json
veil-status deadman beat \
  --subject veil-proxy-hub --host-id mac-mini-hub --pid "$$" --seq 1 --max-interval-secs 60 \
  --state-sha256 "$DUMMY_V1_SHA" --secret-hex-file "$VERIFY_DIR/ops/bridge.sk.hex" \
  --out "$VERIFY_DIR/ops/hb.json" --now-unix 1800000270
veil-status deadman check \
  --subject veil-proxy-hub --heartbeat "$VERIFY_DIR/ops/hb.json" \
  --public-hex-file "$VERIFY_DIR/ops/bridge.pk.hex" --last-seen-seq 0 --check-pid \
  --now-unix 1800000275 --json
veil-status deadman flap-sim --events 200 --max-queue 8 --max-subjects 4 --json

# 6. systemd pack + lan-boundary verify-matrix + macOS SystemDaemon pack + presign trust + sql-guard
veil-arena-resilience systemd pack --out-dir "$VERIFY_DIR/ops/systemd-pack" --dynamic-user --json
veil-arena-resilience lan-boundary verify-matrix --json
veil-proxy launchd pack-daemon \
  --out-dir "$VERIFY_DIR/ops/macos-daemon-pack" \
  --binary /usr/local/libexec/veil/veil-proxy \
  --config /etc/veil-proxy/veil-proxy.toml \
  --state-dir /var/lib/veil-proxy/state \
  --log-dir /var/log/veil-proxy \
  --handoff-socket /var/lib/veil-proxy/handoff.sock --json
veil-proxy launchd validate-daemon-pack --dir "$VERIFY_DIR/ops/macos-daemon-pack" --json
veil-presign trust probe-hw --tpm2-cap --json
veil-db-guard sql-guard check --sql "SELECT id FROM orders LIMIT 10" --json
```
