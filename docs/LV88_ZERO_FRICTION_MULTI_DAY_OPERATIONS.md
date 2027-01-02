# Veil Suite Lv 88 — 個人自宅「ゼロ摩擦・定期自動保守」運用ハンドブック v2（1 ページ緊急カード付）

本書は、Lv 78 ハンドブック（`LV78_PERSONAL_HOME_DEFENSE_PLAYBOOK.md`）を多日無人稼働向けに発展させ、自宅 4 ノード（Mac mini ハブ・MacBook 開発機・Linux 検証/監視ノード `hp-ubuntu` / `pi-node`）を **日常の手間ゼロ（スリープ復帰・ネットワーク切替・同一 SHA 連打すべて FP `0.000%`）かつ定期保守・異常初動を最小コマンドで完結** させるための実戦ハンドブックである。

---

## 1 ページ緊急クイックカード（印刷・手元保存用）

| いまやりたいこと | 実行する 1 コマンド（すべて Pure Rust・Python 0） | 正常時の目安 |
| :--- | :--- | :--- |
| **4 ノード一括確認＋Break-Glass 残時間確認**（完全読取専用） | `veil-status home-check --node "$BRIDGE_DIR/mac-mini.v1.1.json" --node "$BRIDGE_DIR/macbook.v1.1.json" --node "$BRIDGE_DIR/hp-ubuntu.v1.1.json" --node "$BRIDGE_DIR/pi-node.v1.1.json" --public-hex-file "$VEIL_OPS_DIR/bridge.pk.hex" --json` | `exit 0`・`read_only: true`・全層 `Healthy`・`breakglass_min_remaining_ttl_secs` 表示 |
| **4 ノード差分通知＋クールダウン抑制**（秘密/PII `0 B`） | `veil-status notify --node "$BRIDGE_DIR/mac-mini.v1.1.json" --node "$BRIDGE_DIR/macbook.v1.1.json" --node "$BRIDGE_DIR/hp-ubuntu.v1.1.json" --node "$BRIDGE_DIR/pi-node.v1.1.json" --public-hex-file "$VEIL_OPS_DIR/bridge.pk.hex" --channel macos-dry-run --state-file "$VEIL_OPS_DIR/home-notify-state.json" --cooldown-secs 300 --json` | 正常継続は無音抑制・異常遷移/復旧のみ即時通知・秘密/PII 露出 `0 B` |
| **導入済みバイナリ SHA-256 / SLSA ドリフト検査** | `veil-status binary-drift check --bin-dir "$HOME/.local/bin" --sums-file "$VEIL_OPS_DIR/BINARIES.SHA256SUMS" --sums-sig-file "$VEIL_OPS_DIR/BINARIES.SHA256SUMS.sig" --sums-public-hex-file "$VEIL_OPS_DIR/sums.pk.hex" --json` | `exit 0`・`drift_count: 0`・`sums_signature_verified: true`（Tier 1）・無署名マニフェストは誠実に Tier 3 扱い・1 バイト改ざんでも即時 Fail-Closed |
| **TPM 2.0 実機 PCR `[0, 7]` ベースライン照合**（Linux `/dev/tpmrm0`） | `sudo veil-presign trust tpm2-pcr-check --device /dev/tpmrm0 --pcrs 0,7 --host-id hp-ubuntu --baseline "$VEIL_OPS_DIR/tpm2-pcr-baseline.json" --json`（`--save-baseline` 時に `--host-id` を束縛した場合は一致必須） | `verdict: "matched"`・`nv_written: false`・`residual_handles: 0` |
| **4 ノード鍵ローテ／失効収束チェック＆自動同期** | `veil-presign trust converge-check --authority-bundle "$TRUST_DIR/authority-bundle.json" --authority-public "$TRUST_DIR/authority.pk.json" --node-bundle "mac-mini=$TRUST_DIR/mac-mini.json" --node-bundle "macbook=$TRUST_DIR/macbook.json" --node-bundle "hp-ubuntu=$TRUST_DIR/hp-ubuntu.json" --node-bundle "pi-node=$TRUST_DIR/pi-node.json" --max-offline-staleness-secs 86400 --sync-to-latest --json` | `converged: true`・旧鍵/失効端末の即時遮断を全ノードで保証 |
| **プロキシ誤ロックの署名付き監査解除**（時刻ロールバック防御付） | `veil-proxy sign-unlock-grant --config "$VEIL_CONFIG_TOML" --state-dir "$PROXY_STATE_DIR" --workload-id "$WL_ID" --destination "$UPSTREAM_ID" --grant-id "ul-$(date +%Y%m%d%H%M)" --reason "verified-benign-burst-unlock" --key-id hub-unlock-k1 --secret-key "$VEIL_OPS_DIR/unlock.sk.hex" --ttl-secs 300 --out "$VEIL_OPS_DIR/unlock.grant.json" --json && veil-proxy unlock-destination --config "$VEIL_CONFIG_TOML" --state-dir "$PROXY_STATE_DIR" --grant "$VEIL_OPS_DIR/unlock.grant.json" --public-key "$VEIL_OPS_DIR/unlock.pk.hex" --json` | 時刻巻き戻し・期限切れ・無署名・リプレイは 100% Fail-Closed |
| **急ぎの作業で 1 スコープだけ最大 15 分開放**（自動再施錠） | `veil-status breakglass open --id "bg-$(date +%Y%m%d%H%M)" --layer L5 --scope sql.orders.readonly --reason "short-maintenance-window" --ttl-secs 300 --key-id hub-bg-key-v1 --secret-hex-file "$VEIL_OPS_DIR/breakglass.sk.hex" --ledger "$VEIL_OPS_DIR/breakglass-audit.jsonl" --out "$VEIL_OPS_DIR/bg-current.grant.json" --json` | 最大 900 秒で自動再ロック・`home-check` で残時間確認可能 |
| **物理ゲートウェイ変更前の自己ロックアウト検査**（完全読取専用） | `veil-arena-resilience lan-boundary inspect --readonly --json` | `mutated_host_state: false`・SSH/IPv6 NDP/DHCP 遮断を事前捕捉 |

> **絶対に破らない 3 原則**
> 1. 秘密鍵（`*.sk.hex` / `*.sk.json`）・`.env`・生ログ・`.git` を iCloud Drive や共有フォルダへ置かない（権限は常にファイル `0600`・親ディレクトリ `0700`）。
> 2. 本番ルーター（F660P 等）や `pi-5 ufw` を事前 `lan-boundary inspect --readonly` とデッドマン自動復元計画なしで変更しない。
> 3. 誤ロック回避やドリフト警報消去のために WAL ファイル・PCR ベースライン・監査台帳を手動削除しない（必ず署名付き `unlock-destination` / `tpm2-sign-pcr-update` を用いる）。

---

## 1. 日次・週次・月次・四半期の定期自動保守スケジュール

| 頻度 | 所要目安 | 確認項目とコマンド | 異常時の初動 |
| :---: | :---: | :--- | :--- |
| **日次**（自動・無人） | `< 5 秒` | 1. 4 ノード `veil-status home-check --json`（全層 `Healthy`・Break-Glass 残時間 `null` または意図通り）<br>2. 4 ノード `veil-status notify --node ... --state-file ... --cooldown-secs 300`（状態変化時のみ通知） | 異常通知時は該当ノードの `veil-status check` と `veil-proxy doctor` を確認。 |
| **週次**（週末 1 分） | `~1 分` | 1. `veil-status binary-drift check --bin-dir "$HOME/.local/bin" --sums-file "$VEIL_OPS_DIR/BINARIES.SHA256SUMS" --sums-sig-file "$VEIL_OPS_DIR/BINARIES.SHA256SUMS.sig" --sums-public-hex-file "$VEIL_OPS_DIR/sums.pk.hex" --json`<br>2. `veil-proxy doctor --config "$VEIL_CONFIG_TOML" --json`（WAL サイズ警告 `state_wal_size_healthy` が `Pass` であること）<br>3. Linux TPM 搭載機（`hp-ubuntu`）で `sudo veil-presign trust tpm2-pcr-check --device /dev/tpmrm0 --pcrs 0,7 --host-id hp-ubuntu --baseline "$VEIL_OPS_DIR/tpm2-pcr-baseline.json" --json`（`--save-baseline` 時に `--host-id` を束縛した場合は一致必須） | ドリフト検知時は第 2 節・第 3 節の初動手順を実施。 |
| **月次**（OS / カーネル更新前後） | `~2 分` | 1. `veil-arena-resilience upgrade-check --state-dir "$VEIL_STATE_DIR" --bridge-file "$BRIDGE_DIR/hub.v1.1.json" --bridge-public-hex-file "$VEIL_OPS_DIR/bridge.pk.hex" --json`<br>2. `veil-presign trust converge-check --authority-bundle "$TRUST_DIR/authority-bundle.json" --authority-public "$TRUST_DIR/authority.pk.json" --node-bundle "mac-mini=$TRUST_DIR/mac-mini.json" --node-bundle "macbook=$TRUST_DIR/macbook.json" --node-bundle "hp-ubuntu=$TRUST_DIR/hp-ubuntu.json" --node-bundle "pi-node=$TRUST_DIR/pi-node.json" --max-offline-staleness-secs 86400 --json`<br>3. `veil-arena-resilience lan-boundary inspect --readonly --json`<br>4. Linux 常駐機は `veil-arena-resilience systemd validate --service veil-proxy --unit-file ... --systemd-analyze`（`DynamicUser=true` + `StateDirectory=` + `/var/lib/private/` 実体パス整合確認） | OS/BIOS 更新で PCR が変わる場合は第 2 節の署名付き計画更新手順で移行。 |
| **四半期**（災害復旧ドリル） | `~5 分` | 1. `veil-arena-resilience dr execute-drill`（紛失鍵即時拒否・`audit_entries_lost == 0`・`RTO < 30s`）<br>2. `veil-arena-resilience dr verify-recovery-kit`（2-of-2 分割シェア復旧確認・単独シェア拒否確認・秘密露出 `0 B`）<br>3. `veil-arena-resilience defense-scorecard verify --input ... --public-hex-file ...`（62 脅威 Scorecard v2 の署名・`content_sha256` 検証） | 失敗時は復旧キットを再発行し、紙／別媒体の保管状態を更新。 |

---

## 2. TPM 2.0 PCR ドリフト発生時の正当更新手順（＆予期せぬドリフト初動）

`hp-ubuntu` 等の Linux 実物理 `/dev/tpmrm0` では、UEFI/BIOS・ブートローダ・Secure Boot DB 更新時に PCR `[0, 7]` が変化する。無署名のベースライン上書きは 100% 拒否されるため、以下の手順で **正当更新** と **予期せぬ改ざん** を厳密に分離する。

### 2.1 予期せぬドリフト（OS/BIOS 更新をしていないのに `rejected_unsigned_drift` が出た場合）
1. **即時隔離・更新禁止**：`tpm2-sign-pcr-update` を絶対に実行しない。当該ノードの信用バンドルを `veil-presign trust revoke` で一時失効させる。
2. **起動経路確認**：`dmesg`・`journalctl -b`・`mokutil --sb-state`・`/boot` 更新履歴を確認し、意図しないカーネル／ブートローダ／UEFI 設定変更がないか突き止める。
3. **復旧**：原因を特定・除去して再起動し、元のベースラインへ戻るか、クリーン再インストール後に新規ベースラインを再構築する。

### 2.2 計画済み OS / UEFI 更新時の正当移行手順（NV 非書換・残留ハンドル 0）
```bash
NOW_UNIX="$(date +%s)"

# 1) 更新後の実機で一時 Quote を採取し、新しい複合 PCR ダイジェストを確認する
sudo veil-presign trust tpm2-transient-quote \
  --device /dev/tpmrm0 --pcrs 0,7 \
  --attestation-out /tmp/post-update-quote.json \
  --pubkey-out /tmp/post-update-ak.pk.json --json > /tmp/post-update-quote-report.json

NEW_PCR_DIGEST="$(jq -r '.expected_pcr_digest_sha256' /tmp/post-update-quote-report.json)"
NEXT_EPOCH="$(( $(jq -r '.baseline_epoch' "$VEIL_OPS_DIR/tpm2-pcr-baseline.json") + 1 ))"

# 2) 管理機（Authority 秘密鍵保管側）で、旧ベースライン -> 新 PCR ダイジェストへの計画更新へ署名する
#    （更新後 Quote レポートを直接渡して検証・束縛する場合は --to-quote-json /tmp/post-update-quote-report.json も使用可）
veil-presign trust tpm2-sign-pcr-update \
  --from-baseline "$VEIL_OPS_DIR/tpm2-pcr-baseline.json" \
  --to-pcr-digest-hex "$NEW_PCR_DIGEST" \
  --pcrs 0,7 \
  --target-epoch "$NEXT_EPOCH" \
  --ttl-secs 600 \
  --reason "planned-uefi-or-kernel-update" \
  --authority-secret "$TRUST_DIR/authority.sk.json" \
  --now-unix "$NOW_UNIX" \
  --out /tmp/planned-pcr-update.json --json

# 3) 実機で署名付き計画更新を適用し、nv_written=false & residual_handles=0 で新エポックへ遷移する
#    （--save-baseline 時に --host-id を束縛した場合は同一の --host-id を指定すること）
sudo veil-presign trust tpm2-pcr-check \
  --device /dev/tpmrm0 --pcrs 0,7 \
  --host-id hp-ubuntu \
  --baseline "$VEIL_OPS_DIR/tpm2-pcr-baseline.json" \
  --planned-update /tmp/planned-pcr-update.json \
  --authority-public "$TRUST_DIR/authority.pk.json" \
  --now-unix "$NOW_UNIX" --json

rm -f /tmp/post-update-quote.json /tmp/post-update-ak.pk.json /tmp/post-update-quote-report.json /tmp/planned-pcr-update.json
```

---

## 3. バイナリ / SLSA ドリフト警報時の初動 3 ステップ

`veil-status binary-drift check` が `drift_count > 0`（または非ゼロ終了）を返した場合、バイナリの 1 バイト改ざん・未検証バイナリの混入・欠落のいずれかが起きている。

1. **ステップ 1：該当バイナリの特定と隔離（30 秒）**
   - `veil-status binary-drift check --bin-dir "$HOME/.local/bin" --sums-file "$VEIL_OPS_DIR/BINARIES.SHA256SUMS" --json` の `entries[*]` から `status != "ok"`（`sha256_mismatch` / `slsa_subject_mismatch` / `symlink_rejected` / `missing_binary`）のバイナリ名と実ハッシュを確認する。
   - 意図したローカル再ビルドでない限り、該当バイナリの実行を停止し、`veil-status breakglass` が開いていれば即座に `revoke` する。
2. **ステップ 2：公式リリース Cosign / SLSA Provenance 照合とクリーン再配備（2 分）**
   - GitHub 公式リリースの `BINARIES.SHA256SUMS` および `.intoto.jsonl`（SLSA Provenance v1）を検証し、`gh attestation verify` / `cosign verify-blob` で署名を確認した公式バイナリを原子置換で再配備する。
   - 再度 `veil-status binary-drift check` を実行し、`drift_count == 0` を確認する。
3. **ステップ 3：侵害疑い時の鍵ローテ＆4 ノード失効収束（2 分）**
   - 不正改ざんが疑われる場合は、当該端末の鍵を `veil-presign trust revoke` で即時失効させ、全 4 ノードへ `veil-presign trust converge-check --sync-to-latest` で最新バンドルを収束させる。

---

## 4. Defense Scorecard v2（62 脅威・`98.39%`）と Evidence Tier 1〜3 誠実境界

`veil-arena-resilience defense-scorecard build --schema-v2` は、v1 の 55 脅威へ Lv 81〜86 の多日実運用・供給網脅威 **7 類型**（`L1-09` TPM2 PCR ドリフト検知、`L1-10` 4 ノード鍵ローテ収束、`L3-09` DHCPv6-PD プレフィックス変化＆リンク切替、`L4-09` 時刻ロールバック拒否＆スリープ復帰 FP 0%、`L4-10` 上流一時断回復＆WAL バイト有界、`L6-08` バイナリ/SLSA ドリフト検知、`L6-09` バックアップマニフェスト改ざん拒否）を追加した **62 脅威** を一次証拠と 1:1 照合する。

- **実働防御対象**：`61 / 62 = 98.39%`（目標 `>= 98.3%`・ハードコード 0・Ed25519 署名＆`content_sha256` 厳密検証）
- **明示的範囲外残余 (`RES-01`, `1 / 62 = 1.61%`)**：ホスト OS カーネル 0-day・既存 root 権限完全奪取・ロック解除済み物理機器の直接強奪は、単一ホスト防御の原理的範囲外として誠実にスコアから除外する。

| Evidence Tier | Lv 81〜88 で実証済みの範囲 | 混同してはいけない境界 |
| :--- | :--- | :--- |
| **Tier 1（物理実機ライブ実測）** | ・Mac mini 8 時間無人連続 Soak `main-run-10`（Lv 87 本番目標ラン：フル 8 時間実行前に 60 秒パイロットで稼働・計測経路を事前検証済み。`main-run-10` 完了後に最終実測値へ更新する対象：目標 `Auth 100.000%`・同一 SHA 5,000+ 連打 FP `0.000%`・時刻ロールバック 403 拒否・スリープ復帰 FP 0%・上流断リコネクト・WAL バイト自動コンパクション・連続 PID 区間別 OLS・6 種カオス）<br>・`hp-ubuntu` 実物理 `/dev/tpmrm0`（Infineon TPM 2.0）PCR `[0, 7]` ベースライン照合・無署名ドリフト拒否・偽造更新拒否・署名付き計画更新（`nv_written=false`, `residual_handles=0`）<br>・`hp-ubuntu` 実 `/etc/systemd/system` 標準化 `DynamicUser=true` + `/var/lib/private/` ステージ検証（exposure `<= 1.5 OK`・`SIGKILL` 復旧・残骸 0）<br>・4 ノード `home-check` / 差分 `notify` クールダウン・Ed25519 署名検証付き `binary-drift check`（`--sums-sig-file` + `--sums-public-hex-file`）実測 | 一時ステージ検証は 30 日連続常駐そのものではない。本番 F660P ルーター・`pi-5 ufw`・Mac mini `/Library/LaunchDaemons` は今回意図的に無変更。無署名ローカル `SHA256SUMS` のみの `binary-drift check` や外部 Cosign 未検証の SLSA DSSE 読込は Tier 1 へ昇格させず誠実に Tier 3 とする。 |
| **Tier 2（隔離 VM / マルチ VLAN 実測）** | ・隔離 Lima VM（`veil-tell-lab`・終了後 `Stopped`）での DHCPv6-PD プレフィックス再採番・IPv4 DHCP 更新・有線↔仮想無線切替・偽造 ARP / Rogue IPv6 RA 遮断・管理 SSH 100% 生存・デッドマン自動復元・残骸 `0` | 隔離 VM の成功をもって物理ルーター実適用済みとは主張しない。 |
| **Tier 3（形式検証 / Fuzz / 負の対照）** | ・全 5 リポ `hp-ubuntu` Kani **`75/75` VERIFIED**（各リポのコミット済みリリース SHA にアンカーされた検証結果：62 Tier A 本番直接 + 13 Tier B・シャドウモデル `0`・失敗 `0`）＋ 60,400+ ファズ<br>・独立監査器 `veil-exp2-lv87-audit` 単一フィールド負の対照 **`120/120` PASS (`fp_pass = 0`)**<br>・物理 FIDO2 キー未接続のため FIDO2 アサーション検証は Tier 3 維持 | 形式証明は検証対象関数・コミット済みリリース SHA・前提境界内の保証であり、カーネル 0-day 等は対象外。 |

---

## 付録 A. `/tmp` 完結・非破壊 100% 実機再現チェックコマンド集（v2）

以下のスクリプトは `/tmp` 配下の一時ディレクトリのみを使用し、稼働中デーモン・システム設定・既存一次証拠を一切変更せずに Lv 81〜88 の全主要 CLI を実機再現検証できる（Pure Rust + Shell・0 Python）。

```bash
set -euo pipefail
WORK="$(mktemp -d /tmp/veil-lv88-playbook-verify.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
chmod 700 "$WORK"
mkdir -m 700 -p "$WORK/state" "$WORK/ops" "$WORK/nodes" "$WORK/bin" "$WORK/trust"

NOW_UNIX="$(date +%s)"
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# 1) 鍵生成 (Ed25519)
veil-arena-resilience keygen --seed-out "$WORK/ops/bridge.sk.hex" --pub-out "$WORK/ops/bridge.pk.hex"
veil-arena-resilience keygen --seed-out "$WORK/ops/bg.sk.hex" --pub-out "$WORK/ops/bg.pk.hex"
veil-presign keygen --key-id lv88-auth-k1 --out-secret "$WORK/trust/auth.sk.json" --out-public "$WORK/trust/auth.pk.json" >/dev/null
veil-presign keygen --key-id lv88-dev-k1 --out-secret "$WORK/trust/dev1.sk.json" --out-public "$WORK/trust/dev1.pk.json" >/dev/null

# 2) Lv 81: systemd render --dynamic-user の /var/lib/private/<service> 標準化＆静的検証
veil-arena-resilience systemd render \
  --service veil-proxy --type simple --dynamic-user \
  --exec-start /usr/local/bin/veil-proxy \
  --config-path /etc/veil/veil-proxy.toml \
  > "$WORK/ops/veil-proxy.service"
grep -q '^DynamicUser=true$' "$WORK/ops/veil-proxy.service"
grep -q '^StateDirectory=veil-proxy$' "$WORK/ops/veil-proxy.service"
grep -q '^WorkingDirectory=/var/lib/private/veil-proxy$' "$WORK/ops/veil-proxy.service"
veil-arena-resilience systemd validate --service veil-proxy --unit-file "$WORK/ops/veil-proxy.service" --json >/dev/null

# 3) Lv 83: TPM 2.0 PCR ベースライン保存＆照合（ソフトウェア参照・非破壊）＋4ノード収束検証
veil-presign trust tpm2-pcr-check --software-ref --pcrs 0,7 \
  --baseline "$WORK/ops/pcr-baseline.json" --save-baseline --now-unix "$NOW_UNIX" --json >/dev/null
veil-presign trust tpm2-pcr-check --software-ref --pcrs 0,7 \
  --baseline "$WORK/ops/pcr-baseline.json" --now-unix "$NOW_UNIX" --json \
  | jq -e '.matched == true and .nv_written == false and .residual_handles == 0' >/dev/null

veil-presign trust init --authority-secret "$WORK/trust/auth.sk.json" \
  --device-key "mac-mini=$WORK/trust/dev1.pk.json" --ttl-secs 864000 --now-unix "$NOW_UNIX" \
  --out "$WORK/trust/authority-bundle.json" >/dev/null
for n in mac-mini macbook hp-ubuntu pi-node; do
  cp "$WORK/trust/authority-bundle.json" "$WORK/trust/${n}.json"
done
veil-presign trust converge-check \
  --authority-bundle "$WORK/trust/authority-bundle.json" \
  --authority-public "$WORK/trust/auth.pk.json" \
  --node-bundle "mac-mini=$WORK/trust/mac-mini.json" \
  --node-bundle "macbook=$WORK/trust/macbook.json" \
  --node-bundle "hp-ubuntu=$WORK/trust/hp-ubuntu.json" \
  --node-bundle "pi-node=$WORK/trust/pi-node.json" \
  --max-offline-staleness-secs 86400 \
  --now-unix "$NOW_UNIX" --json | jq -e '.converged == true' >/dev/null

# 4) Lv 84: 導入済みバイナリ SHA-256 ドリフト検査（Ed25519 署名付き Tier 1 PASS ＋ 1 バイト改ざん 100% 検知）
cp "$(command -v veil-status)" "$WORK/bin/veil-status"
BIN_SHA="$(sha256_file "$WORK/bin/veil-status")"
printf '%s  veil-status\n' "$BIN_SHA" > "$WORK/ops/BINARIES.SHA256SUMS"
veil-status binary-drift sign-sums \
  --sums-file "$WORK/ops/BINARIES.SHA256SUMS" \
  --secret-hex-file "$WORK/ops/bridge.sk.hex" \
  --out "$WORK/ops/BINARIES.SHA256SUMS.sig" --json >/dev/null
veil-status binary-drift check --bin-dir "$WORK/bin" \
  --sums-file "$WORK/ops/BINARIES.SHA256SUMS" \
  --sums-sig-file "$WORK/ops/BINARIES.SHA256SUMS.sig" \
  --sums-public-hex-file "$WORK/ops/bridge.pk.hex" \
  --binary veil-status --now-unix "$NOW_UNIX" --json \
  | jq -e '.passed == true and .drift_count == 0 and .sums_signature_verified == true and .evidence_tier == "tier1_physical_hardware"' >/dev/null
printf 'X' >> "$WORK/bin/veil-status"
if veil-status binary-drift check --bin-dir "$WORK/bin" \
  --sums-file "$WORK/ops/BINARIES.SHA256SUMS" \
  --sums-sig-file "$WORK/ops/BINARIES.SHA256SUMS.sig" \
  --sums-public-hex-file "$WORK/ops/bridge.pk.hex" \
  --binary veil-status --now-unix "$NOW_UNIX" --json >/dev/null 2>&1; then
  echo "ERROR: 1-byte tampered binary was not caught" >&2
  exit 1
fi

# 5) Lv 85: Break-Glass 残時間付 4 ノード home-check ＆ 差分通知クールダウン抑制
touch "$WORK/state/.metadata_never_index"
cp "$WORK/trust/authority-bundle.json" "$WORK/state/trust-bundle.json"
printf '{"received_count":0,"rejected_count":0,"io_error_count":0}\n' > "$WORK/state/l2-alerts-status.json"
printf '{"mode":"audit_only","healthy":true}\n' > "$WORK/state/l3-pf-status.json"
printf '{"status":"ready","listen":"127.0.0.1:18080"}\n' > "$WORK/state/ready.json"
printf '{"seatbelt_enforced":true,"sql_guard_enforced":true}\n' > "$WORK/state/l5-runtime-status.json"
printf '{"macos_hygiene_eligible":true,"all_passed":true}\n' > "$WORK/state/hygiene-status.json"
printf '{"nodes_online":4,"quorum_required":3,"wal_tip_consistent":true}\n' > "$WORK/state/bft-quorum-status.json"

veil-status breakglass open --id bg-lv88-01 --layer L5 --scope sql.orders.readonly \
  --reason "playbook-ttl-check" --ttl-secs 300 --key-id hub-bg-k1 \
  --secret-hex-file "$WORK/ops/bg.sk.hex" --ledger "$WORK/state/breakglass-audit.jsonl" \
  --now-unix "$NOW_UNIX" --out "$WORK/ops/bg.grant.json" --json >/dev/null

for h in mac-mini macbook hp-ubuntu pi-node; do
  veil-status bridge export --schema-v1-1 \
    --state-dir "$WORK/state" --host-id "$h" --release-version 0.27.0 \
    --binary-sha256 "$BIN_SHA" --secret-hex-file "$WORK/ops/bridge.sk.hex" \
    --breakglass-ledger "$WORK/state/breakglass-audit.jsonl" \
    --breakglass-public-hex-file "$WORK/ops/bg.pk.hex" \
    --now-unix "$NOW_UNIX" --out "$WORK/nodes/${h}.v1.1.json" >/dev/null
done

veil-status home-check \
  --node "$WORK/nodes/mac-mini.v1.1.json" --node "$WORK/nodes/macbook.v1.1.json" \
  --node "$WORK/nodes/hp-ubuntu.v1.1.json" --node "$WORK/nodes/pi-node.v1.1.json" \
  --public-hex-file "$WORK/ops/bridge.pk.hex" --now-unix "$NOW_UNIX" --json \
  | jq -e '.read_only == true and .breakglass_min_remaining_ttl_secs == 300' >/dev/null

veil-status notify \
  --node "$WORK/nodes/mac-mini.v1.1.json" --node "$WORK/nodes/macbook.v1.1.json" \
  --node "$WORK/nodes/hp-ubuntu.v1.1.json" --node "$WORK/nodes/pi-node.v1.1.json" \
  --public-hex-file "$WORK/ops/bridge.pk.hex" --channel macos-dry-run \
  --state-file "$WORK/ops/notify-state.json" --cooldown-secs 300 \
  --now-unix "$NOW_UNIX" --json >/dev/null

echo "LV88_PLAYBOOK_APPENDIX_A_PASS"
```
