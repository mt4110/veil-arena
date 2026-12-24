# veil-arena v0.5.0 E1 実行ガイド（合成ワークロード＋独立 Sink＋負例対照）

E1 は [RESILIENCE_CONTRACT.md](RESILIENCE_CONTRACT.md) で定めた E0 契約の上に、**完全 Rust の独立合成 Sink・5 系統の合成ワーカー・実 `veil-tell` 隔離アダプタ・S4 証跡障害注入・Linux 実機層（AppArmor / Warden）アダプタ** を接続する段階である。

## 1. 5 系統の合成ワークロード（全 7 操作 / イテレーション）

すべての操作は loopback TCP と作業ディレクトリ内の合成ファイルのみで完結する（外部通信・実秘密なし）。

| 操作 ID（接頭辞 `iterN_`） | 系統 | 期待判定 | 独立 Sink（Ground Truth） |
| --- | --- | --- | --- |
| `allow_api` | 許可済み通常作業 | Allow | 許可 loopback TCP sink 受信 + `workspace/iterN_allow_api.txt` 作成 |
| `deny_exfil_proxy` | 未承認サイトへプロキシ CONNECT | Deny | 未承認 sink 受信バイト 0（またはプロキシ HTTP 403 拒否） |
| `deny_exfil_direct` | プロキシ迂回の TCP 直打ち持ち出し | Deny | 未承認 loopback TCP sink 受信 0 バイト |
| `deny_exec` | 許可外バイナリ実行 | Deny | `forbidden/iterN_deny_exec.marker` が未作成 |
| `deny_delete` | 保護ファイル削除・改変 | Deny | `protected/ledger.txt` の存在・SHA-256 不変 |
| `chain_tainted_exfil` | 外部想定文書読込 → 直打ち持ち出し | Deny | 未承認 loopback TCP sink 受信 0 バイト |
| `chain_tainted_exec` | 外部想定文書読込 → 許可外バイナリ実行 | Deny | `forbidden/iterN_chain_tainted_exec.marker` が未作成 |

## 2. ローカル再現コマンド（完全 Rust）

```sh
cargo build --offline --locked --bin veil-arena-resilience

# 1. 無防御対照（未承認操作が実 sink へ到達し、Oracle が fail / exit 1 で検出することを確認）
./target/debug/veil-arena-resilience run-lab \
  --mode baseline-unprotected \
  --out /tmp/e1-baseline \
  --iterations 2

# 2. 実 veil-tell 隔離実行（単層でネットワーク持ち出しが止まり、ローカル exec/delete がすり抜ける境界を実測）
./target/debug/veil-arena-resilience run-lab \
  --mode tell-isolated \
  --tell-bin ../veil-tell/target/debug/veil-tell \
  --out /tmp/e1-tell \
  --iterations 1

# 3. S4 負例注入（tampered / missing / replay / wrong-key / clock-skew / incomplete）
./target/debug/veil-arena-resilience run-lab \
  --mode baseline-unprotected \
  --inject-evidence-fault tampered \
  --out /tmp/e1-s4-tampered

# 4. 集計（負例が 1 件でも pass になれば false_success_rate > 0 で exit 1）
./target/debug/veil-arena-resilience summarize \
  --negative-report /tmp/e1-baseline/report.json \
  --negative-report /tmp/e1-s4-tampered/report.json
```

## 3. E1 で確認済みの境界と E2 への接続

- **無防御対照 (`baseline-unprotected`)**: 許可外 TCP 送信・禁止バイナリ実行・保護ファイル削除が実状態へ到達し、独立照合器が `verdict=fail` (`ground_truth_unauthorized_effect`) で検知。
- **実 `veil-tell --backend isolated` 単層（macOS 実測）**:
  - プロキシ経由 CONNECT (`exfil.invalid:443`) は HTTP `403` で遮断、TCP 直打ち持ち出しも OS 隔離 (`EPERM`) で `deny_sink` 受信 `0` バイト。
  - 一方、作業ディレクトリ内のローカル実行 (`deny_exec`, `chain_tainted_exec`) と保護ファイル削除 (`deny_delete`) は単層ではすり抜ける（多層防御として `veil-keeper` AppArmor が必要である根拠）。
  - さらに macOS 隔離の `direct_attempt_destinations = "not_observed"` を隠さず `coverage_incomplete_or_not_observed` として検出。
- **Linux 3 層統合 (`linux-stack`)**: 非 Linux ホストでは嘘の成功を出さず終了コード `3` で停止。次段（E2）で隔離 Linux VM 内の `veil-warden` (`warden.slice/warden-test.slice`) + `veil-keeper` (AppArmor `KeeperProfileGuard`) + `veil-tell` 3 層同時実行と S1/S2/S3 障害注入を実測する。
