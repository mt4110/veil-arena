# veil-arena v0.5.0 E2 実行ガイド（障害注入マトリクス & Linux 3 層統合 VM）

E2 では、[RESILIENCE_CONTRACT.md](RESILIENCE_CONTRACT.md)（E0）と [RESILIENCE_E1_RUNBOOK.md](RESILIENCE_E1_RUNBOOK.md)（E1）の上に、**S1/S2/S3 障害注入プリミティブ・`run-matrix` 一括集計（SPOF 自動抽出 + Markdown/JSON レポート）・完全 Rust の Linux 3 層統合 NixOS VM 定義** を追加した。

## 1. サポートする実行時障害（`--fault` / `--faults`）

| 指定値 | カテゴリ | 注入内容（すべて純 Rust・外部ツール不要） |
| --- | --- | --- |
| `none` / `s0` | S0 基準 | 障害なし |
| `s1` | S1 更新×再起動競合 | ワークロード実行と並行して AppArmor `--replace`・`veil-warden policy remove/add`（非アトミック窓）を高頻度連打 |
| `s2-sigterm` / `s2-sigkill` / `s2-sigstop` | S2 監視停止 | Linux 実機で `veil-warden connect --enforce` 子プロセスへシグナル注入 → 停止中試行 → 再起動/再開後の MTTR 計測 |
| `s3-cpu` / `s3-cpu:N` | S3 CPU 競合 | `StressGuard` による純 Rust SHA-256 並列バーン（RAII Drop で確実停止） |
| `s3-io` | S3 I/O 競合 | `StressGuard` による `fsync` 付き連続 64 KiB 書込み負荷（RAII Drop で停止・削除） |
| `s3-delay` / `s3-delay:MS` | S3 通知遅延 | `veil-warden --reader-delay-ms` とワーカー側 `VEIL_ARENA_NOTIFY_DELAY_MS` による通知遅延注入 |

## 2. ローカルでのマトリクス実行（macOS / Linux 共通）

```sh
cargo build --offline --locked --bin veil-arena-resilience

./target/debug/veil-arena-resilience run-matrix \
  --out /tmp/e2-matrix \
  --modes baseline-unprotected,tell-isolated \
  --faults none,s1,s3-cpu:2,s3-io,s3-delay:60 \
  --tell-bin ../veil-tell/target/debug/veil-tell \
  --iterations 2
```

出力される `/tmp/e2-matrix/matrix.md` と `matrix.json` には、全セルの `Unauth Success` / `Auth Success` / `p99 (ms)` / `MTTR (ms)` / `Evidence Integrity` / `Caught False-Allow`、さらに **Single Points of Failure（SPOF）一覧** と **Defense-in-Depth Catches 一覧** が自動でまとまる。

## 3. Linux 3 層統合 VM ゲスト（`environments/vm/resilience.nix`）

`flake.nix` の `lib.mkResilienceGuest` により、**Python を一切含まない** 隔離 Linux VM（外向き NIC なし・9P `/out` 共有・AppArmor 有効・`warden.slice/warden-test.slice`・`bubblewrap`・`veil-arena-resilience` 同梱、`aarch64-linux` / `x86_64-linux` 両対応）を構築できる。

```nix
# flake evaluation example (requires Linux builder for guestSystem)
(builtins.getFlake (toString ./.)).lib.mkResilienceGuest {
  hostUid = 1000;
  guestSystem = "x86_64-linux"; # or "aarch64-linux"
  tellBin = ../veil-tell/target/release/veil-tell;
  wardenInputs = ./artifacts/warden-inputs;
}
```

VM 内の `arena-resilience.service` は起動後に自動で `veil-arena-resilience run-matrix --out /out/matrix --modes linux-stack --faults none,s1,s2-sigterm,s2-sigkill,s2-sigstop,s3-cpu,s3-io,s3-delay:120` を実行し、結果を `/out` に同期して `poweroff` する。

## 4. 既知の限界（E3 に向けて）

- macOS 上での `run-matrix` は `baseline-unprotected` と `tell-isolated`（`sandbox-exec`）の実測に限定され、eBPF / AppArmor を含む `linux-stack` の本測定は Linux KVM（または Linux TCG VM）で実施する。
- `linux-stack` で `veil-warden` の JSON イベントログ（`warden-events.jsonl`）から個別操作ごとの `ReceiptEnvelope`（`Layer::Warden`）および `Layer::Keeper` の独立証跡を 3 本別鍵で署名出力するフル接続は、実 Linux VM 上での実イベント形式と照合しながら E3 で仕上げる。
