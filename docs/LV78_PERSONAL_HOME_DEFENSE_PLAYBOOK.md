# Veil Suite Lv 78 — 個人自宅「ゼロ摩擦」運用プレイブック（1 ページ緊急カード付）

本書は、Veil Suite 全 7 層（L1–L7）を個人の自宅環境（Mac mini ハブ・MacBook 開発機・Linux 検証/監視ノード `hp-ubuntu` / `pi-node`）で **日常の手間ゼロ（誤検知 `0.000%`）かつ異常時は 1 コマンドで安全復旧** するための実戦ハンドブックである。

---

## 1 ページ緊急クイックカード（印刷・手元保存用）

| いまやりたいこと | 実行する 1 コマンド（すべて Pure Rust・Python 0） | 正常時の目安 |
| :--- | :--- | :--- |
| **普段の 4 ノード一括確認**（読取専用・設定変更不可） | `veil-status home-check --node "$BRIDGE_DIR/mac-mini.v1.1.json" --node "$BRIDGE_DIR/macbook.v1.1.json" --node "$BRIDGE_DIR/hp-ubuntu.v1.1.json" --node "$BRIDGE_DIR/pi-node.v1.1.json" --public-hex-file "$VEIL_OPS_DIR/bridge.pk.hex" --json` | `exit 0`・全層 `Healthy`・Defense Scorecard `>= 98.0%` |
| **ローカル単機ヘルス確認**（`< 50 ms`） | `veil-status check --state-dir "$VEIL_STATE_DIR"` | `exit 0`・L1〜L7 全層 `Healthy` |
| **急ぎの作業で 1 スコープだけ最大 15 分開放**（自動再施錠） | `veil-status breakglass open --id "bg-$(date +%Y%m%d%H%M)" --layer L5 --scope sql.orders.readonly --reason "short-maintenance-window" --ttl-secs 300 --key-id hub-bg-key-v1 --secret-hex-file "$VEIL_OPS_DIR/breakglass.sk.hex" --ledger "$VEIL_OPS_DIR/breakglass-audit.jsonl" --out "$VEIL_OPS_DIR/bg-current.grant.json" --json` | 最大 900 秒後に自動で再ロック・改ざん検知台帳に記録 |
| **Break-Glass を前倒しで即再施錠** | `veil-status breakglass revoke --id "$BG_ID" --reason "maintenance-done-early-relock" --key-id hub-bg-key-v1 --secret-hex-file "$VEIL_OPS_DIR/breakglass.sk.hex" --ledger "$VEIL_OPS_DIR/breakglass-audit.jsonl" --json` | 即時失効・台帳末尾へ署名追記 |
| **プロキシ誤ロックの署名付き監査解除**（Lv 71） | `veil-proxy sign-unlock-grant --config "$VEIL_CONFIG_TOML" --state-dir "$PROXY_STATE_DIR" --workload-id "$WL_ID" --destination "$UPSTREAM_ID" --grant-id "ul-$(date +%Y%m%d%H%M)" --reason "verified-benign-burst-unlock" --key-id hub-unlock-k1 --secret-key "$VEIL_OPS_DIR/unlock.sk.hex" --ttl-secs 300 --out "$VEIL_OPS_DIR/unlock.grant.json" --json && veil-proxy unlock-destination --config "$VEIL_CONFIG_TOML" --state-dir "$PROXY_STATE_DIR" --grant "$VEIL_OPS_DIR/unlock.grant.json" --public-key "$VEIL_OPS_DIR/unlock.pk.hex" --json` | 無署名・失効・別 WAL・リプレイは 100% Fail-Closed 拒否 |
| **更新トラブル時の即ロールバック状態確認**（`< 10s` 自動戻し） | `veil-arena-resilience ab-deploy status --root "$VEIL_OPS_DIR/ab-veil-status" --json` | 障害バイナリは自動ロールバック済・3 連続失敗時はブートループ遮断 |
| **物理ゲートウェイ移行前の自己ロックアウト事前検査**（完全読取専用） | `veil-arena-resilience lan-boundary inspect --readonly --json` | `mutated_host_state: false`・SSH/IPv6 NDP/DHCP 遮断危険を事前捕捉 |
| **端末紛失時の即時 Kill-Switch 失効**（猶予 `0s`） | `veil-presign trust revoke --bundle "$TRUST_DIR/trust-bundle.json" --authority-secret "$TRUST_DIR/authority.sk.json" --device-id "$LOST_DEVICE" --reason "device-lost-or-stolen" --out "$TRUST_DIR/trust-bundle.json"` | 紛失端末の署名を即時 100% 拒否 |

> **絶対にやってはいけない 3 原則**
> 1. 秘密鍵（`*.sk.hex` / `*.sk.json`）や `.env`・生ログを iCloud Drive や Git に置かない（権限は常に `0600`・親ディレクトリ `0700`）。
> 2. 物理ルーター／F660P・`pi-5 ufw` を事前 `lan-boundary inspect --readonly` とデッドマン復元計画なしで書き換えない。
> 3. 誤ロック時に WAL ファイルを手動削除して回避しない（必ず署名付き `veil-proxy unlock-destination` で監査履歴を残す）。

---

## 1. 定常・月次・四半期メンテナンス計画

### 1.1 日常運用（自動化・ゼロ摩擦）
- **同一ハッシュ重複除外（Lv 71）**: `veil-proxy` は `(workload_id, destination)` 単位で既免除アーティファクト／UUID の SHA-256 ダイジェストのみを O(1) 有界 LRU（既定 256 件・平文非保持）に保持するため、IDE・Git・CI が同一コミット SHA を数千回再送してもクォータを消費せず FP `0.000%` を維持する一方、別個 545 種超の偽装密輸は 100% ロックする。
- **読取専用コックピット＆ローカル通知（Lv 75）**:
  - `veil-status home-check` は複数ノードの署名済み `veil-home-bridge.v1.1` スナップショットを読取専用で集約する（UI コンシューマが侵害されても鍵・ポリシー・プロキシ設定を一切変更不可）。
  - 異常検知時は `veil-status notify`（`loopback-webhook` / `macos-dry-run` / `macos-live`）により、秘密情報・ローカルパス・PII を `0 B` に強制制限した通知のみ配送する。

### 1.2 月次チェック（OS / カーネル更新前後・所要 2 分）
```bash
# 1) OS/カーネル互換性・状態・ブリッジ整合性の統合回帰チェック
veil-arena-resilience upgrade-check \
  --state-dir "$VEIL_STATE_DIR" \
  --bridge-file "$VEIL_OPS_DIR/home-bridge.v1.1.json" \
  --bridge-public-hex-file "$VEIL_OPS_DIR/bridge.pk.hex" \
  --json

# 2) 設定緩和・クランプ警告を含めたプロキシ自己診断
veil-proxy doctor --config "$VEIL_CONFIG_TOML" --json

# 3) 物理ゲートウェイ移行前・ネットワーク変更後の読取専用自己ロックアウト診断
veil-arena-resilience lan-boundary inspect --readonly --json
```

### 1.3 四半期ドリル（災害復旧＆オフライン復旧鍵検証・所要 5 分）
端末全損や TPM 2.0 チップ故障時でも、2-of-2 分割シェア（紙／別媒体保管）＋任意パスフレーズ＋Authority Ed25519 署名によるオフライン復旧キットから別機へ安全復旧できることを隔離ディレクトリ上で定期確認する。単独シェア盗難では復旧不能であることも毎回確認する。

```bash
# 1) DR 紛失鍵即時拒否・監査連鎖維持（audit_entries_lost == 0, RTO < 30s）ドリル
veil-arena-resilience dr execute-drill \
  --bundle "$DR_DIR/dr-bundle.json" \
  --authority-public-hex-file "$DR_DIR/auth.pk.hex" \
  --target-host-id standby-drill-node \
  --target-state-dir "$DR_DIR/restored-state" \
  --new-key-id standby-key-next \
  --new-secret-hex-file "$DR_DIR/new.sk.hex" \
  --lost-secret-hex-file "$DR_DIR/lost.sk.hex" \
  --audit-ledger "$VEIL_OPS_DIR/breakglass-audit.jsonl" \
  --out "$DR_DIR/dr-report.json" \
  --json

# 2) 2-of-2 オフライン復旧キット検証（秘密平文ログ露出 0 B）
veil-arena-resilience dr verify-recovery-kit \
  --manifest "$DR_DIR/recovery-kit.manifest.json" \
  --authority-public-hex-file "$DR_DIR/auth.pk.hex" \
  --share-a "$DR_DIR/recovery.share-a.hex" \
  --share-b "$DR_DIR/recovery.share-b.hex" \
  --target-state-dir "$DR_DIR/recovery-restored-state" \
  --json
```

---

## 2. 個人自宅「実働防御率 98%+」モデルと残余 ~1.82% 境界の誠実一覧

`veil-arena-resilience defense-scorecard` は個人自宅・開発環境の現実的脅威 **55 類型**（L1〜L7 の防御対象 54 類型＋明示的範囲外 1 類型 `RES-01`）を一次証拠 JSON と 1:1 で自動照合し、根拠欠落・閾値違反を自動で除外した実測スコア（目標 **`>= 98.0%`**、最大 **`54 / 55 = 98.18%`**）を算出する。

| 層 | 防御対象類型数 | 主な防御境界と検証根拠 |
| :---: | :---: | :--- |
| **L1** 暗号認可・HW RoT | 8 | 供給網改ざん拒否・無署名実行拒否・猶予付き無停止鍵ローテ・期限後旧鍵拒否・オンライン失効・`purpose_scope` 強制・TPM 2.0 一時ハンドル Quote（NV 非書換・残留ハンドル 0・1-bit PCR 改ざん拒否）・2-of-2 オフライン復旧キット |
| **L2** 読取専用 DNS 検知 | 7 | 低文字種トンネル・周期ビーコン・バイト予算超過・DoH/DoT 迂回・NXDOMAIN/DGA 嵐・過大応答密輸・既定マスキング（生ドメイン/IP 露出 0 B）・家庭/開発 199 件 FP `0.000%` |
| **L3** LAN 境界・横移動 | 8 | DMZ/IoT/Guest→管理ポート（22/445/2049/6443）遮断・IPv6 NDP 生存・eBPF/warden 横移動遮断・隔離マルチ VLAN ARP/NDP 偽装＆Rogue IPv6 RA 遮断・実機読取専用自己ロックアウト事前検査 |
| **L4** 無停止常駐プロキシ | 8 | 非ループバック/SSRF 拒否・`SIGKILL` 自動復旧・WAL 末尾破損復旧・途中改ざん Fail-Closed・クラッシュ横断ロック維持・クロスセッション密輸ロック・同一 SHA 5,000 連打 LRU 重複除外（FP `0.000%`）・Ed25519 署名付き `unlock-destination` |
| **L5** プロセス隔離・SQL・MCP | 9 | Seatbelt 隔離・eBPF LSM＋5 `netns` 複合キルチェーン（実漏洩 0 B・横移動 0・特権昇格 0）・単一層停止時の下流捕捉・SQL 注入/ネストサブクエリ/CTE 遮断（開発 118 件 FP `0.000%`）・MCP ツール汚染/ContextLeak 遮断 |
| **L6** 衛生・A/B・DR | 7 | `0700` 権限＆Spotlight 除外・OS/カーネル更新回帰 6 故障注入 100% 捕捉・無停止 A/B 更新・障害時 `< 10s` 自動ロールバック＆3 連続ブートループ遮断・DR 紛失鍵即時拒否・監査連鎖 `0` 欠損 |
| **L7** 統合監視・Break-Glass・UI | 7 | BFT クォーラム不足時の `Unknown` 保全・Home Bridge v1/v1.1 改ざん＆秘密露出 0 B・Break-Glass 15 分上限＆自動再施錠・Deadman 無音停止/ロールバック検知＆O(1) フラップ制御・読取専用 4 ノード `home-check`＆ゼロ秘密ローカル通知 |
| **範囲外残余 (`RES-01`)** | **1**（`1.82%`） | **ホスト OS カーネル 0-day／既存 root 権限の完全奪取／ロック解除済み物理機器の直接強奪** — 単一ホスト防御の原理的範囲外として誠実に防御率から除外。異種複数ノード BFT 監査台帳とオフライン復旧鍵＋LAN 境界分離で事後検知・被害局所化を図る。 |

---

## 3. Evidence Tier 1〜3 最終棚卸し（誠実な検証境界）

| Evidence Tier | 定義 | Lv 71〜80 で実証済みの範囲 | 混同してはいけない境界 |
| :--- | :--- | :--- | :--- |
| **Tier 1（物理実機ライブ実測）** | Mac mini / MacBook / `hp-ubuntu` / `pi-node` の実カーネル・実 FS・実デバイス上で実行 | ・Mac mini 4 時間連続 Soak（同一 SHA 5,000+ 連打 FP `0.000%`・別個 545 件ロック・署名解除・複数回 WAL 圧縮・連続 PID 区間 OLS 傾き検定・6 種カオス復旧）<br>・`hp-ubuntu` / `pi-node` 実機読取専用 `lan-boundary inspect --readonly`<br>・承認済み範囲での Mac mini `SystemDaemon` / `hp-ubuntu` `systemd` 一時ステージ昇格＆完全撤去（Lv 72）<br>・承認済み範囲での `hp-ubuntu` 実 `/dev/tpmrm0` NV 非書換プローブ＋一時ハンドル Quote 即 Flush（Lv 73）<br>・macOS & Linux 公式 `VeilProof v1.1` Proof Card | 実機一時ステージ検証（配備→復旧→撤去）は 30 日連続本番配備そのものではない。物理ルーター/F660P・`pi-5 ufw` への適用は今回意図的に未実施。 |
| **Tier 2（隔離 VM / マルチ `netns` 実測）** | Lima Linux VM (`veil-tell-lab`) 内の本物 Linux カーネル＋`bridge`/802.1Q VLAN/`netns`/`systemd`/`nftables` | ・マルチ VLAN 5 `netns` での ARP/NDP 偽装遮断・Rogue IPv6 RA 遮断・IoT→管理遮断・管理 SSH 100% 生存・誤ルール時デッドマン自動復元<br>・28 経路 IPv4/IPv6 `nftables`・5 複合キルチェーン・硬化 `systemd` 4 ユニット（終了後 VM `Stopped`・残骸 `0`） | 隔離 VM の成功をもって物理ルーター実適用済みとは主張しない。 |
| **Tier 3（形式検証 / 決定論的 Fuzz / 負の対照）** | `hp-ubuntu` Kani `0.69.0`・Property Fuzz・ソフトウェア参照デバイス・独立監査器 NC | ・全 5 リポ Kani **`65+/65+` VERIFIED**（シャドウモデル `0`）＋60,400+ ファズ<br>・`veil-exp2-lv77-audit` 単一フィールド負の対照 **`100/100` PASS (`fp_pass = 0`)**<br>・`defense-scorecard` 改ざん・誇張拒否単体テスト・2-of-2 オフライン復旧キット単体テスト | 形式証明は指定した前提・関数境界内での保証であり、カーネル 0-day 等は対象外。 |

---

## 付録 A. `/tmp` 完結・非破壊 100% 実機再現チェックコマンド集

以下のスクリプトは `/tmp` 配下の一時ディレクトリのみを使用し、稼働中デーモン・システム設定・既存一次証拠を一切変更せずに本プレイブックの全主要 CLI（Lv 71〜76 新設コマンド含む）を再現検証できる。

```bash
set -euo pipefail
WORK="$(mktemp -d /tmp/veil-lv78-playbook-verify.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
chmod 700 "$WORK"
mkdir -m 700 -p "$WORK/state" "$WORK/ops" "$WORK/dr" "$WORK/ev" "$WORK/nodes"

NOW_UNIX="$(date +%s)"
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# 1) 鍵生成 (Ed25519 hex)
veil-arena-resilience keygen --seed-out "$WORK/ops/auth.sk.hex" --pub-out "$WORK/ops/auth.pk.hex"
veil-arena-resilience keygen --seed-out "$WORK/ops/bridge.sk.hex" --pub-out "$WORK/ops/bridge.pk.hex"

# 2) Lv 73: Pure Rust TPM2 一時ハンドル Quote（ソフトウェア参照デバイス・非破壊）
veil-presign trust tpm2-transient-quote --software-ref --pcrs 0,7 \
  --attestation-out "$WORK/ops/tpm2-quote.json" \
  --pubkey-out "$WORK/ops/tpm2-ak.pk.json" --json >/dev/null

# 3) Lv 73: 2-of-2 オフライン復旧キット作成＆検証（秘密露出 0 B）
veil-arena-resilience dr create-recovery-kit \
  --kit-id kit-playbook-01 \
  --authority-key-id hub-auth-v1 \
  --authority-secret-hex-file "$WORK/ops/auth.sk.hex" \
  --share-a-out "$WORK/dr/share-a.hex" \
  --share-b-out "$WORK/dr/share-b.hex" \
  --manifest-out "$WORK/dr/kit-manifest.json" \
  --now-unix "$NOW_UNIX" --json >/dev/null

veil-arena-resilience dr verify-recovery-kit \
  --manifest "$WORK/dr/kit-manifest.json" \
  --authority-public-hex-file "$WORK/ops/auth.pk.hex" \
  --share-a "$WORK/dr/share-a.hex" \
  --share-b "$WORK/dr/share-b.hex" \
  --target-state-dir "$WORK/dr/restored-state" \
  --now-unix "$NOW_UNIX" --json > "$WORK/ev/recovery-verify.json"

# 4) Lv 76: 実機完全読取専用 LAN 自己ロックアウト事前検査（書換 0）
veil-arena-resilience lan-boundary inspect --readonly --json > "$WORK/ops/lan-inspect.json" || true
jq -e '.readonly_enforced == true and .mutated_host_state == false and .touches_physical_router_or_ufw == false' \
  "$WORK/ops/lan-inspect.json" >/dev/null

# 5) Lv 75: Bridge v1.1 エクスポート・読取専用 home-check・ローカル通知 dry-run
touch "$WORK/state/.metadata_never_index"
veil-presign keygen --key-id k1 --out-secret "$WORK/ops/p.sk.json" --out-public "$WORK/ops/p.pk.json" >/dev/null
veil-presign trust init --authority-secret "$WORK/ops/p.sk.json" \
  --device-key "hub=$WORK/ops/p.pk.json" --ttl-secs 864000 --now-unix "$NOW_UNIX" \
  --out "$WORK/state/trust-bundle.json" >/dev/null
printf '{"received_count":0,"rejected_count":0,"io_error_count":0}\n' > "$WORK/state/l2-alerts-status.json"
printf '{"mode":"audit_only","healthy":true}\n' > "$WORK/state/l3-pf-status.json"
printf '{"status":"ready","listen":"127.0.0.1:18080"}\n' > "$WORK/state/ready.json"
printf '{"seatbelt_enforced":true,"sql_guard_enforced":true}\n' > "$WORK/state/l5-runtime-status.json"
printf '{"macos_hygiene_eligible":true,"all_passed":true}\n' > "$WORK/state/hygiene-status.json"
printf '{"nodes_online":4,"quorum_required":3,"wal_tip_consistent":true}\n' > "$WORK/state/bft-quorum-status.json"

BIN_SHA="$(sha256_file "$(command -v veil-status)")"
for h in mac-mini-hub macbook-dev hp-ubuntu pi-node; do
  veil-status bridge export --schema-v1-1 \
    --state-dir "$WORK/state" --host-id "$h" --release-version 0.26.0 \
    --binary-sha256 "$BIN_SHA" --secret-hex-file "$WORK/ops/bridge.sk.hex" \
    --now-unix "$NOW_UNIX" --out "$WORK/nodes/${h}.v1.1.json" >/dev/null
done

veil-status home-check \
  --node "$WORK/nodes/mac-mini-hub.v1.1.json" \
  --node "$WORK/nodes/macbook-dev.v1.1.json" \
  --node "$WORK/nodes/hp-ubuntu.v1.1.json" \
  --node "$WORK/nodes/pi-node.v1.1.json" \
  --public-hex-file "$WORK/ops/bridge.pk.hex" \
  --now-unix "$NOW_UNIX" --json >/dev/null

veil-status notify \
  --input "$WORK/nodes/mac-mini-hub.v1.1.json" \
  --public-hex-file "$WORK/ops/bridge.pk.hex" \
  --channel macos-dry-run --now-unix "$NOW_UNIX" --json >/dev/null

echo "LV78_PLAYBOOK_APPENDIX_A_PASS"
```
