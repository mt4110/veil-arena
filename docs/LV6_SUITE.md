# Lv 6 Integrated Verification & Independent Offline Audit (`lv6-suite`)

`veil-arena-resilience lv6-suite` は、Lv 6 の全 8 コアシナリオ（`C-01`〜`C-08`）を単一の純 Rust コマンドで独立オフライン監査・集計し、必要に応じて `veil-proxy m3-suite` のライブ実行および 4 ノード `3f+1` BFT クォーラムアンカー締結まで行うハーネスです。

## 監査対象（`C-01`〜`C-08`）

| シナリオ | 一次証跡 | 検証する不変量・突合項目 |
| --- | --- | --- |
| `C-01` | M1 4 台実測ディレクトリ（`run_m1_4host_full.log`, `phase2_bsisa_*.json`, `phase2_*_before/after.txt`, `pi5_arm64_bsisa.txt`, `phase4c/5/6`） | 生ログ埋め込み JSON と独立 JSON ファイルの 1:1 一致（0 乖離）、`bsisa_handshakes_rejected` `+20`・`bsisa_retry_challenges_sent` 発火、`aarch64` 互換、`f=2` 少数派 fail-closed、改ざん・リプレイ拒否 |
| `C-02` | `kind` k8s 実測生ログ | 単一 CA 対照群での Split-View 成立（`10/10`, `640 B`）→ BFT 登録合意での全拒否（`0/10`, `0 B`, `MAZU_SPLIT_VIEW_REJECTED`）、サーバ Pod 独立オラクル受信バイト保存則 |
| `C-03` | KVM VM TLSLatch 実測生ログ（Cert Pin ＆ Stolen-Cert EKM） | 偽証明書 ESR（`MAZU_CERT_PIN_MISMATCH`）および盗難正規証明書 ESR（`TLSLATCH_ESR_DETECTED`）の双方で `0 B` 遮断、ESR プロキシ／KVM ゲスト独立オラクル受信バイト保存則 |
| `C-04` | `kind` Pod 隔離生ログ ＋ `veil-warden` UDP eBPF 生ログ | 同一ノード別 Pod なりすまし `0 B`（`DSTACK_DYNAMIC_ATTESTATION_MISMATCH`）、UDP/443・UDP/53 の Control 素通り → Enforce `0 B` → `remove-udp` 復帰、JSONL `attempt` 件数と最終 `stats` の 1:1 一致 |
| `C-05` | M3 JSON ＋ 実 `veil-warden` UDP/53 eBPF 生ログ ＋ 実 AppArmor 生ログ | Control `4 queries / 40 B (100%)` に対する Credential Brokering・UDP/53 eBPF（`attempted=4/denied=4`）・AppArmor（`EACCES`）3 層すべての `0 B (0%)` 突合 |
| `C-06` | M3 JSON ＋ 実 AppArmor ホワイトリスト生ログ | Control `70 B` 流出 → 永続 WAL 来歴 `403 / 0 B`・`veil-amnesia` 鍵破棄（`revoked_confirmed`）・AppArmor `allowed_src` のみ許可 / 保護 7 パス全 `EACCES` ＋ カーネル `DENIED` 監査行一致 ＋ ホスト AppArmor プロファイル数前後 diff `0` |
| `C-07` | M3 JSON（ステルス分割マトリクス） | 全 8 条件・3 ペース（`burst` / `medium` / `ultra_slow`）での完全再構成阻止、再構成率の算術検算一致、限界線プローブ（`3 B × 2 = 6 B`）の記録確認 |
| `C-08` | M3 JSON（常駐性能・FP・Anti-ESR） | `FullDefault` → `NoUnlabeledPii` → `GatewayStrict`（`0.0%` FP / `100.0%` TPR）の検算、常駐 HTTP E2E レイテンシ（`p50 < 2 ms`、µs/ms 変換 0 誤差）、Anti-ESR 3/4 BFT の `PASS` / `FAIL`（改ざん・不正中継） / `UNKNOWN`（アンカー欠落） |

## 横断ゲート

1. **生ログ vs JSON 数値 0 乖離**: 1 項目でも不一致があれば `all_passed: false`・終了コード `1` を返します。
2. **ホスト前後 diff 0**: M1 プロセス回収、M2/M3 `veil-warden` eBPF `detached`、M3 AppArmor プロファイル数 `before == after` を機械検証します。
3. **Python 0 ファイル確認**: `--check-no-python-dir` で指定されたディレクトリ配下（`.git`, `target`, `artifacts` 除外）を再帰走査し、`.py` / `.pyi` / `.pyw` / `.pyc` が 1 件でもあれば `fail` とします。
4. **BFT クォーラムアンカー**: 既定で全入力証跡の SHA-256 マニフェストとシナリオ監査結果ダイジェストを 4 ノード `3f+1` BFT クォーラムへアンカー締結します（`--skip-bft-anchor` で省略可）。

## 実行例

```sh
cargo run --bin veil-arena-resilience -- lv6-suite \
  --out /tmp/lv6-audit-run \
  --m1-dir /path/to/m1-4host-evidence \
  --m2-kind-log /path/to/m2_kind_mazu_pi_node.txt \
  --m2-kvm-log /path/to/m2_kvm_tlslatch_hp_ubuntu.txt \
  --m2-kvm-ekm-log /path/to/m2_kvm_tlslatch_ekm_hp_ubuntu.txt \
  --m2-udp-ebpf-log /path/to/m2_udp_ebpf_hp_ubuntu.txt \
  --m3-json /path/to/m3_suite_hp_ubuntu.json \
  --m3-json-compare /path/to/m3_suite_mac.json \
  --m3-apparmor-log /path/to/m3_apparmor_live.txt \
  --m3-warden-dns-log /path/to/m3_warden_dns_live.txt \
  --check-no-python-dir /path/to/veil-arena \
  --check-no-python-dir /path/to/veil-proxy
```
