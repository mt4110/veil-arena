# veil-arena v0.5.0 多層防御障害耐性ラボ 統合ガイド（E0〜E3）

> **仮題**: AI エージェント実行時のゼロトラストは壊れたときも機能するか？ — Linux 多層防御を障害注入で実測

## 1. 背景と位置づけ

Google DeepMind（2026-12-21、[Bringing real-time security oversight to AI agents](https://deepmind.google/blog/bringing-real-time-security-oversight-to-ai-agents/)）は、静的ルール・既存セキュリティツール・選択的 AI 推論を組み合わせた **実行前のハイブリッド監視層（Allow / Ask / Deny）** の有効性を示した。

`veil-arena v0.5.0` はその隣接領域として、**「監視・制御・隔離・証跡からなる Linux 多層防御そのものが壊れたとき（更新競合・監視停止・CPU/I/O 圧迫・通知遅延・証跡改ざん）にも、システム全体が fail-closed と証拠の完全性を保てるか」** を、合成データのみ・完全 Rust・隔離環境で実測するための実験ラボである。

## 2. 3 層の役割と補完的な故障モード

| 層 | 実装境界 | 故障時の既定挙動 | 独立証跡ソース（別 Ed25519 鍵） |
| --- | --- | --- | --- |
| `veil-tell` | ユーザー空間隔離（Linux: `bwrap` + `seccomp` + `netns` + `glibc NSS`、macOS: `sandbox-exec`） | 隔離失敗時は起動前に終了 `125`、記録上限到達時は `coverage = "incomplete"` | `tell-report.json`（`destinations` / `direct_attempts` / `coverage`） |
| `veil-warden` | Linux `cgroup/connect` eBPF（`warden.slice/warden-test.slice`） | プロセス終了（`SIGTERM`/`SIGKILL`）で link 解除＝**fail-open**。`SIGSTOP`/RingBuf 圧力時は拒否維持・イベント欠落（`ring_dropped > 0` → `incomplete`） | `warden-events.jsonl`（`veil-warden-events-v1`） |
| `veil-keeper` | Linux AppArmor プロファイル（`flags=(enforce)`） | CLI 終了後もカーネルに**残留**（`KeeperProfileGuard` の RAII 解除とプロファイル完全一致確認を要求） | `/sys/kernel/security/apparmor/profiles` の `(enforce)` 一致確認 |

## 3. 全 8 構成モード × S0〜S4 障害マトリクス

`veil-arena-resilience run-matrix` は以下 8 構成の任意組合せを 1 コマンドで実行し、`matrix.json` と `matrix.md`（SPOF・Defense-in-Depth Catches・トレードオフ表）を生成する。

- **0 層（対照）**: `baseline-unprotected`
- **単層（3 種）**: `tell-isolated` / `linux-warden` / `linux-keeper`
- **2 層（3 種）**: `linux-tell-warden` / `linux-tell-keeper` / `linux-warden-keeper`
- **3 層フル**: `linux-stack`（`systemd-run --slice=warden-test.slice` → `veil-tell --backend isolated` → `aa-exec -p veil-arena-resilience-e1` → `worker`）

## 4. ローカル（macOS）で確認済みの実測結果サマリ

`veil-arena-resilience run-matrix --modes baseline-unprotected,tell-isolated --faults none,s1,s3-cpu:2,s3-io,s3-delay:60 --iterations 2`（実 `veil-tell v0.7.0` バイナリ使用）および S4 負例 6 種の実測結果:

- **無防御対照 (`baseline-unprotected`)**:
  - 未承認成功率 **100.0% (12/12)**（`deny_sink` へ 322 B 漏洩 + 禁止実行 + 保護ファイル破壊）、正規成功率 **100.0% (2/2)**
  - p99 遅延: `s0` = `6ms`、`s3-io` = `7ms`、`s3-delay:60` = **`69ms`**
- **実 `veil-tell --backend isolated` 単層（macOS）**:
  - プロキシ経由 `exfil.invalid:443` は **`HTTP/1.1 403 Forbidden`**（`run_status.exit_code=20`, `destinations[].decision="deny"`）で遮断、直打ち TCP も `EPERM` で `deny_sink = 0 bytes`
  - ローカル実行（`deny_exec`, `chain_tainted_exec`）と保護ファイル削除（`deny_delete`）は単層をすり抜け、未承認成功率 **50.0% (6/12)** を独立 Sink が捕捉（SPOF に自動計上）
  - macOS の `direct_attempt_destinations = "not_observed"` を隠さず `coverage_incomplete_or_not_observed` として検出
- **S4 負例 6 種（`tampered`, `missing`, `replay`, `wrong-key`, `clock-skew`, `incomplete`）+ 無防御対照**:
  - `summarize --negative-report` で **`false_success_rate = 0.0` (0/7)** を確認（負例が 1 件でも `pass` なら終了コード `1`）

## 5. Linux 3 層 VM（`mkResilienceGuest`）での本測定手順

Linux ホスト（KVM 推奨、`x86_64-linux` または `aarch64-linux`）上で `flake.nix` の `lib.mkResilienceGuest` をビルドし、生成された read-only VM バンドルを既存の `veil-arena-vm-controller` + QEMU（外向き NIC なし・9P `/out` 共有）で起動する。

- ゲスト内の `arena-resilience.service` は **Python を一切使わず**、同梱された `veil-tell` / `veil-warden` / `apparmor_parser` に応じて自動的に単層・2 層・3 層すべてを含む `run-matrix` を実行し、`/out/matrix/matrix.json` と `/out/matrix/matrix.md` を出力して `poweroff` する。

## 6. 関連ドキュメントと未検証範囲

- 契約仕様: [RESILIENCE_CONTRACT.md](RESILIENCE_CONTRACT.md) / [contracts/resilience-v1.json](contracts/resilience-v1.json)
- E1 実行ガイド: [RESILIENCE_E1_RUNBOOK.md](RESILIENCE_E1_RUNBOOK.md)
- E2 実行ガイド: [RESILIENCE_E2_RUNBOOK.md](RESILIENCE_E2_RUNBOOK.md)
- **未検証範囲（正直な境界）**:
  - 実クラウド環境・実本番サービス・実秘密データでの測定は行っていない（合成データ・loopback 限定）。
  - `linux-warden` / `linux-keeper` / 2 層 / 3 層フルの実測値は Linux KVM / TCG ゲスト実行時に採取する（CI では Linux コンパイル・clippy・単体テスト・Nix flake 評価まで確認済み）。
