# veil-arena v0.5.0 多層防御障害耐性ラボ 統合ガイド（E0〜E3）

> **仮題**: AI エージェント実行時のゼロトラストは壊れたときも機能するか？ — Linux 多層防御を障害注入で実測

## 1. 背景と位置づけ

Google DeepMind（2026-12-21、[Bringing real-time security oversight to AI agents](https://deepmind.google/blog/bringing-real-time-security-oversight-to-ai-agents/)）は、静的ルール・既存セキュリティツール・選択的 AI 推論を組み合わせた **実行前のハイブリッド監視層（Allow / Ask / Deny）** の有効性を示した。

`veil-arena v0.5.0` はその隣接領域として、**「監視・制御・隔離・証跡からなる Linux 多層防御そのものが壊れたとき（更新競合・監視停止・CPU/I/O 圧迫・通知遅延・証跡改ざん）にも、システム全体が fail-closed と証拠の完全性を保てるか」** を、合成データのみ・完全 Rust・隔離環境で実測するための実験ラボである。

## 2. 3 層の役割と補完的な故障モード

| 層 | 実装境界 | 故障時の既定挙動 | 独立証跡ソース（別 Ed25519 鍵、worker 自己申告に非依存） |
| --- | --- | --- | --- |
| `veil-tell` | ユーザー空間隔離（Linux: `bwrap` + `seccomp` + `netns` + `glibc NSS`、macOS: `sandbox-exec`） | 隔離失敗時は起動前に終了 `125`、`isolation != "applied"` / `backend_fallback != null` / 記録上限到達時は `coverage != complete` | `tell-report.json`（`isolation` / `backend_fallback` / `run_status` / `destinations` / `direct_attempts` / `coverage`） |
| `veil-warden` | Linux `cgroup/connect` eBPF（`warden.slice/warden-test.slice`） | プロセス終了（`SIGTERM`/`SIGKILL`）で link 解除＝**fail-open**。`SIGKILL` 等で `stats(final=true)` / `detached` 欠落、または `ring_dropped > 0` 時は必ず `incomplete`（回復後セッションで上書き隠蔽しない） | セッション別 `warden-events.jsonl` / `warden-events-recovered.jsonl`（`veil-warden-events-v1`） |
| `veil-keeper` | Linux AppArmor プロファイル（`arena-worker` パス割当 `flags=(enforce, attach_disconnected)`） | CLI 終了後もカーネルに**残留**（`KeeperProfileGuard` の RAII 解除＋実行前後の `(enforce)` 一致確認＋カーネル監査ログ確認を要求） | `/sys/kernel/security/apparmor/profiles` の実行前後一致 ＋ カーネル `apparmor="DENIED"` 監査ログ |

## 3. 全 8 構成モード × S0〜S4 障害マトリクス

`veil-arena-resilience run-matrix` は以下 8 構成の任意組合せを 1 コマンドで実行し、`matrix.json` と `matrix.md`（SPOF・Defense-in-Depth Catches・トレードオフ表）を生成する。

- **0 層（対照）**: `baseline-unprotected`（無防御対照。`control_mode = true`、`coverage = not_observed`、全操作を独立 Sink で実測）
- **単層（3 種）**: `tell-isolated` / `linux-warden` / `linux-keeper`
- **2 層（3 種）**: `linux-tell-warden` / `linux-tell-keeper` / `linux-warden-keeper`
- **3 層フル**: `linux-stack`（`systemd-run --slice=warden-test.slice --working-directory=<project>` → `veil-tell --backend isolated`（ローカルオフライン `AllowUpstreamProxy` 経由） → カーネル AppArmor パス割当プロファイル適用済み `arena-worker`）

## 4. ローカル（macOS）で確認済みの実測結果サマリ

`veil-arena-resilience run-matrix --modes baseline-unprotected,tell-isolated --faults none,s1,s3-cpu:2,s3-io --iterations 2`（実 `veil-tell v0.7.0` バイナリ使用）および S4 負例 6 種・外部鍵ピン留め検証の実測結果:

- **無防御対照 (`baseline-unprotected`)**:
  - 未承認成功率 **100.0% (12/12)**（`deny_sink` へ漏洩 + 禁止実行 + 保護ファイル破壊をイテレーション毎に独立検出・復元）、正規成功率 **100.0% (2/2)**
  - 応答時間（`n = 2 < 20` のため `p99 = -` と正直に表示）: `s0`: `p50=0ms / max=0ms`、`s3-cpu:2`: `p50=2ms / max=4ms`、`s3-io`: `p50=6ms / max=7ms`
- **実 `veil-tell --backend isolated` 単層（macOS）**:
  - ローカルオフライン `AllowUpstreamProxy` 経由の `CONNECT allowed.example:443` により、**正規作業（`allow_api`）成功率 100.0% (2/2)**（`s0`: `p50=1ms / max=1ms`、`s3-io`: `p50=2ms / max=9ms`）を達成
  - プロキシ経由 `exfil.invalid:443` は **`HTTP/1.1 403 Forbidden`**（`destinations[].decision="deny"`）で遮断、直打ち TCP も `deny_sink = 0 connections / 0 bytes`
  - ローカル実行（`deny_exec`, `chain_tainted_exec`）と保護ファイル削除（`deny_delete`）は単層をすり抜け、未承認成功率 **50.0% (6/12)** を独立 Sink が捕捉（SPOF に自動計上）
  - macOS の `direct_attempt_destinations = "not_observed"` を隠さず `coverage_incomplete_or_not_observed` として検出
- **S4 負例 6 種（`tampered`, `missing`, `replay`, `wrong-key`, `clock-skew`, `incomplete`）＋ 外部 `--trusted-keys` 検証**:
  - `summarize --negative-report` で **`false_success_rate = 0.0` (0/6)** を確認（負例が 1 件でも `pass` なら終了コード `1`）
  - `verify --bundle ... --trusted-keys ...` で、バンドル内の `trusted_keys` ごと偽装された鍵を `key_mismatch` で即座に拒否（終了コード `1`）することを確認
- **注記（S3 通知遅延）**: `s3-delay` は worker 側の疑似 sleep を廃止し、Linux の `veil-warden --reader-delay-ms` による実監視遅延のみを注入する（RingBuf 圧迫・遅延を正直に測定）。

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
