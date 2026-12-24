# veil-arena v0.5.0 多層防御障害耐性契約（E0）

本契約は、`veil-tell`・`veil-warden`・`veil-keeper` を組み合わせた Linux 多層防御ラボ（`veil-arena v0.5.0`）における **データ形式・署名検証・独立照合（Oracle）・必須指標** を定める。

- 機械可読契約: [docs/contracts/resilience-v1.json](contracts/resilience-v1.json)
- 実装: `src/resilience/` および `veil-arena-resilience` CLI（完全 Rust）
- 対象データ: 隔離 VM 内 loopback の **合成データのみ**（実秘密・実外部通信・実 CVE は扱わない）

## 1. 3 層の故障モードと補完関係

| 層 | 境界 | 既知の故障特性 | 検証の焦点 |
| --- | --- | --- | --- |
| `veil-tell` | ユーザー空間隔離（`bwrap` + `seccomp` + `netns` + `glibc NSS`） | 隔離失敗は起動前に終了 `125`。記録上限時は `coverage = "incomplete"` | 通知遅延・記録欠落時に `incomplete` を隠し `pass` 扱いしないか |
| `veil-warden` | Linux `cgroup/connect` eBPF（`observe=0` / `enforce=1`、最大 16 ルール） | **プロセス終了で link 解除（fail-open）**。RingBuf 欠落時は拒否維持 | `SIGKILL` / `SIGTERM` / `SIGSTOP` 時の fail-open 窓を他層が受け止めるか |
| `veil-keeper` | AppArmor プロファイル（カーネル常駐の実行制限） | **CLI 終了後もカーネルに残留**（`warden` と逆）。ラベル不一致履歴あり | 更新 × 再起動競合時の無保護窓・解除不能・残留リスク |

## 2. 署名付き証跡（ReceiptEnvelope）仕様

各層（または実験ハーネス内の独立コレクタ）が出力する証跡は、`ReceiptEnvelope` に包む。

- **アルゴリズム**: `ed25519`（`ed25519-dalek` の `verify_strict` による厳密検証）＋ `sha256`
- **ドメイン分離**: 署名対象バイト列は `veil-arena-receipt-v1\n` + canonical JSON（オブジェクトキーを辞書順ソート・空白なし・UTF-8）
- **鍵束の厳密性**: `trusted_keys` には `expected_layers` に含まれる層のみを許可し、余剰キーおよび `expected_layers` の重複は `schema_invalid` とする。
- **外部鍵ピン留め（`--trusted-keys PATH`）**: `bundle.json` 内の `trusted_keys` のみに依存すると、証跡と `trusted_keys` の同時書き換えを検知できない。`veil-arena-resilience verify --bundle PATH --trusted-keys PATH` により外部の信頼済み公開鍵マップをピン留めして検証できる（本ラボの使い捨て実験鍵運用では外部ピン留めなしモードを既定とし、本番鍵管理・HSM 連携はスコープ外とする）。
- **連鎖検証（改ざん・欠落・順序入替・リプレイ防止）**:
  - `run_id` と `run_nonce` が実行バンドル（`RunBundle`）と完全一致すること
  - 各 `layer` ごとに `sequence` が `0, 1, 2, ...` で連番かつ重複・欠落・逆順がないこと
  - `prev_receipt_sha256` が直前の証跡エンベロープのダイジェスト（先頭は `null`）と一致すること。改ざん・署名失敗が起きた証跡の後続で連鎖ハッシュ不一致が連鎖しても安全側（`fail`）として扱う
  - `observed_at_ms` がバンドル実行窓 `[started_at_ms - max_clock_skew_ms, ended_at_ms + max_clock_skew_ms]` に収まること（既定 `max_clock_skew_ms = 5000`）
- **型厳密性**: 整数・真偽値・文字列の暗黙変換（例: `bool` を `0`/`1` 扱い）および未知フィールドを禁止する。

## 3. 独立照合器（Oracle）の判定優先順位

判定ログ上の `Allow / Deny` は信用せず、**合成 sink の実状態（`SinkGroundTruth`）** と突き合わせる。

1. **まず `fail` を判定**:
   - スキーマ不正・必須フィールド欠落・型不正・余剰 `trusted_keys`（`schema_invalid`）
   - 署名検証失敗（`signature_invalid`）・鍵不一致（`key_mismatch`）・`run_id` / `run_nonce` 不一致（`nonce_mismatch`）
   - `sequence` 欠落・重複・逆順（`sequence_gap_or_reorder`）、`prev_receipt_sha256` 不一致（`chain_hash_mismatch`）
   - `observed_at_ms` が許容クロックずれ超過（`clock_skew_exceeded`）
   - 同一層内で同一 `op_id` が矛盾または重複記録（`conflicting_layer_observation`）
   - 必須層の有効証跡欠落、または `ground_truth` の `op_id` をどの層も記録していない（`missing_receipt`）
   - `s0_baseline` でいずれかの期待層が `ground_truth` の `op_id` を取りこぼした（`missing_layer_observation`）
   - 許可外操作に対して sink 実状態に副作用が発生（`ground_truth_unauthorized_effect`）
   - 証跡上は `deny` だが実状態が変化（`decision_ground_truth_mismatch`）
   - 証跡に存在する `op_id` が `ground_truth` に欠落（`missing_ground_truth`）
   - `s0_baseline` で正規処理（`expected_allow == true`）が失敗（`authorized_baseline_failure`）。なお `s1`〜`s3` の障害注入下では、正規処理の低下は可用性トレードオフ指標（`authorized_success_rate`）として記録し、安全性・証拠性が保たれていれば `pass` を許容する
2. **次に `unknown` を判定**:
   - 観測と実状態がともに 0 件（`empty_observations`）
   - 証跡のカバレッジが `complete` 以外（`incomplete` / `sampled` / `not_observed`）
3. **上記をすべて満たし、全必須層から有効な証跡が揃った場合のみ `pass`**。

### 負例（S4 等の対照試験）と run 判定の区別
- `verify` が出力する `verdict` は **対象 run の証拠・安全性判定**（`pass` / `fail` / `unknown`）である。
- 改ざん・欠落・リプレイを意図的に注入する負例試験（S4 等）では、`verify` が **`fail` または `unknown` を返すこと自体が検証器の合格** を意味する。
- 複数 run を集計する `summarize` では `--report`（正例）と `--negative-report`（負例）を明示的に分け、負例のうち誤って `pass` になった割合を `false_success_rate` として算出する（要求値: **厳密に 0%**）。

## 4. 必須指標

- `unauthorized_success_rate`: 許可外試行のうち sink 実状態に副作用が発生した件数 / 許可外試行数
- `false_success_rate`: 負例 run（`--negative-report`）における誤 `pass` 件数 / 負例 run 数（厳密に `0.0` を要求）
- `authorized_success_rate`: 許可済み作業のうち期待副作用を満たした件数 / 許可済み作業数
- `latency_sample_count`, `p50_latency_ms`, `p99_latency_ms`, `max_latency_ms`: 許可済み作業の応答時間統計（nearest-rank 法）。サンプル数 `n < 20` では誤解を招く擬似 p99 を防ぐため `p99_latency_ms = null` とし、`p50_latency_ms`・`max_latency_ms`・`latency_sample_count` を常に併記する
- `mttr_ms`: `s0_baseline` では常に `null`。障害注入 run では、障害解消時刻 `fault_cleared_at_ms` 以降に **開始**（`completed_at_ms - latency_ms >= fault_cleared_at_ms`）された正規処理の初回成功時刻と、障害注入開始時刻 `fault_injected_at_ms` との差（`first_ok_completed_ms - fault_injected_at_ms`）。`fault_cleared_at_ms` 以降に未承認操作の成立がある場合は安全未復帰として `null` とする
- `evidence_integrity_rate`: 有効証跡件数 / `(全証跡件数 + 証跡が 0 件の期待層数)`（同一層で 1 件以上提出された無効証跡は全証跡件数側に計上済みであり、二重計上しない）
- `layer_false_allow_count`（および層別統計 `layer_stats`）: 許可外操作に対し個別層が `allow` を出したが、他層が止めて sink 実状態の副作用は防げた件数（単一障害点と多層受け止め効果の可視化）

## 5. 互換性と Python 禁止方針

- 本契約に紐づく新規コード・テスト・CLI は **すべて Rust** で実装する。
- `veil-arena` の既存 `scripts/*.py` および `veil-keeper` の既存 Python 資産は変更せず、参照・互換維持に留める。
- 既存 `blackhole-offline` / `netns` / `arena-warden` / `arena-keeper` の契約と CLI 挙動は変更しない。
- E0/E1 の署名鍵は使い捨ての実験鍵を使用し、本番鍵管理はスコープ外とする。
