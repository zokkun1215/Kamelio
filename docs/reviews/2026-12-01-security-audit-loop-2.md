# セキュリティ監査ループ報告書 その 2(2026-12-01)

構造化監査ループ(Phase 1-5、最大 3 イテレーション)の 2 回目の実行記録。
対象: HEAD f6f8749 時点のワークスペース全体。各イテレーションの Phase 4 は
新規の読み取り専用サブエージェントによる独立監査。

## 結果の要約

| イテレーション | 独立監査 | 内訳(C/H/M/L) |
|---|---|---|
| 1 | FAIL | 0 / 1 / 3 / 7 |
| 2 | FAIL | 0 / 2 / 2 / 3 |
| 3 | FAIL | 0 / 0 / 2 / 2 |
| 4 | FAIL | 0 / 0 / 2 / 3 |
| 5 | **PASS** | 0 / 0 / 0 / 4 |

イテレーション 3 で上限に達して一度中断したが、目標(Critical/High/Medium
0 件)が未達のため、ローカル修正のみ(プロトコル変更なし)で 4・5 回目を継続し、
5 回目の独立監査で PASS となった。

## ユーザー承認済みのプロトコル変更

- **KIKA v2**: 送信端末鍵 sender_vk をトランスクリプト(SK の HKDF context・
  ラチェット context)に束縛。v1 では経路上の攻撃者が sender_vk/sender_sig を
  自分のものに差し替えられた(UKS、§14.2 違反)。v1 初期メッセージは拒否
  (docs/spec/session.md)
- **メールボックス証明 v2**: 要求パラメータ(ack/delete の id 列、上書き登録の
  新ケイパビリティ)を証明に束縛。v1 では平文経路上の攻撃者がメールボックスを
  乗っ取れた(docs/spec/mailbox.md)
- **受容した設計判断**: 無認証の登録・預け入れによるノード全体上限のシビル
  充填 DoS(AGENTS.md に記載)

## 実施した主な修正(すべて回帰テストつき)

- 配送ノード: 取得応答のフレーム超過による恒久 DoS(ページング)、
  保管期限キャップ、件数あたりオーバーヘッド込みの容量計上、
  メールボックス数・ID 長・チャレンジ数の上限、ack/delete の id 数上限
- オブジェクトストア: 全体バイト上限、キー長上限、期限切れの版の床の除去
- TCP サーバー: 同時接続数ガード、ヘッダー・フレームの総時間期限、
  宣言長の一括確保の廃止、接続寿命
- 添付: 未信頼の manifest 長による容量オーバーフロー/アボートの除去
- ゼロ化: X25519 共有秘密、CBOR 値ツリー(`Zeroize for Value`)と
  事前確保エンコード(`encode_secret`)、セッション・グループ・
  スナップショットのエクスポート/インポート、リカバリーフレーズ
- グループ: 受信チェーンが初期シードを保持していた問題(エポック内 FS の欠如)
  → シードのコミットメントのみ保持
- KIKA: 正規エンコード一致の要求(再エンコード変種によるリプレイ検査回避)、
  失敗時の OPK 返却(プレキー焼失)、ピアごとの初期メッセージ履歴
  (リキー後の古い初期メッセージ再送によるセッション巻き戻し)
- 整数切詰の拒否: ラチェットヘッダー、エンベロープの suite、Vault の KDF
  パラメータ、スナップショットの各 id
- Tor: arti エラーを ErrorKind のみに縮約(宛先・.onion の漏えい防止)
- クライアント/CLI: 保留バッファの永続化と上限、永続化→全件 ack、
  Vault の原子的書き込み、スナップショットのサイズ上限と同上限での読込、
  未関連付けセッション数の上限

## イテレーション 4・5 で修正した指摘

- 応答側セッションの関連付け: 返信(検証済み PeerDevice での送信)で関連付け、
  別アカウントに関連付け済みなら ConversationMismatch。未関連付けの追い出しは
  最終使用時刻順(LRU)。関連付け済みは追い出さない
- 相手由来状態の上限: 招待による参加グループ 16、名簿 32 人・vk 長検査
  (`add_member` でも検証)、同一エポックの名簿差し替えで名簿外チェーンを破棄、
  グループ取り込み時の peers 件数検査、会話ごとの既読記録 4096 件 FIFO
- スナップショットの段階的縮退: 保留 → 既読記録・先行 seq の順に古い側を
  削って 16 MiB に収める(鍵・セッション・グループは削らない)
- 保留の再試行は対象セッション 1 本に限定(新規確立時は全件、通常受信後は
  新しい順に 16 件)。追放されたグループの破棄と `leave_group`
- `MessageContent` のゼロ化つきエンコード、送信後の制御ペイロード消去

## 残る Low(イテレーション 5 の指摘、いずれもローカルで修正可能)

| 内容 | 最小修正 |
|---|---|
| 追放・退出したグループの状態を破棄したため、悪意あるノードが保留した追放前の招待を後から届けると再参加になる | 追放・退出済みグループの {ID → エポック, 作成者} を上限つきで記録・永続化し、それ以下の招待を拒否 |
| 保留の再試行は 1 周・新しい順 16 件のみ。重複配送やごみが枠を埋めると、古い先行メッセージが再試行されない | 進展がある間は繰り返す。ヘッダーの dh がセッションの既知鍵と一致する blob だけを候補にする |
| 縮退段階にスキップ鍵が含まれない。関連付け済みセッション約 80〜100 本のスキップ鍵が飽和すると 16 MiB を超えうる | スキップ鍵の古いものを切り詰める縮退段階、または関連付け済みセッション数の上限 |
| HEAD 版で保存した Vault に、悪意ある作成者由来の不正な名簿(33 人以上・不正 vk 長)が含まれていると、新しい厳格な取り込み検査で Vault 全体が開けなくなる | 取り込み時は不正なグループだけを捨て、Vault 全体を失敗させない |

## 検証

```
cargo check --workspace                                  PASS
cargo check --workspace --all-features                   PASS
cargo clippy --workspace --all-targets -- -D warnings    PASS(--all-features も警告ゼロ)
cargo test --workspace                                   347 passed / 0 failed / 1 ignored
cargo audit                                              既知 3 件のみ(arti 0.48 の推移的依存)
```

## 追加の敵対的コードレビュー(全 11 クレート網羅・4 領域独立監査)

全 11 クレートの全プロダクションソースファイルを 4 領域(Crypto/CBOR/Core、Session/Group、Client/CLI、Delivery/Net/Node/Tor)に分割し、独立した敵対的コードレビューを Critical / High / Medium が 0 件になるまで複数ラウンド実施・修正・再監査した。

- 最終判定: **PASS**(全 4 領域すべて Critical 0 / High 0 / Medium 0)
- 修正した主な指摘(High 5 件・Medium 24 件および主要 Low 件、すべて回帰テストつき):
  - **Crypto / Core**:
    - `SignedObject` エンベロープ・全 6 種の `SignedPayload`・`PrekeyBundle`・`QrPayload`・`LinkTransfer` の厳格な CBOR マップ長一致検査と `u32::try_from` 切詰拒否(ワイヤ可鍛性による偽 `VersionConflict` DoS 対策)
    - `PrekeyBundle::verify` で `self.device_id == device_id_of(device_vk)` を検証、`DeviceList`/`DeviceLink` で検証鍵と `device_id_of`・`EK_LEN` を検証
    - `kamelio-crypto/Cargo.toml` の全暗号依存クレートで `features = ["zeroize"]` を有効化、Ed25519 を `verify_strict` + `!is_weak()` へ強化、`eddsa::generate`・`hkdf`・`mldsa`・`mlkem`・`keys`・`prekey`・`vault`・`attachment` のエラー経路・スタック一時領域のゼロ化徹底
    - `Vault::open` で Argon2id KDF 実行前に暗号文長の上下限を検査、`verify::verification_code` の同一アカウント異端末対称性を修正、`attachment::decrypt_attachment` でチャンク数整合性を検証
    - `link.rs`: `LinkJoiner::complete` から既存端末の秘密鍵 `&DeviceKeys` 要求を排除(`&HybridVerifyingKey` のみ)、`QrPayload::validate` / `LinkTransfer` 検証強化、`LinkChannel` に方向別鍵(`a2j`/`j2a`)・トランスクリプト束縛 AAD・単調増加カウンタノンスを導入(リフレクション・リプレイ・ノンス再利用対策)
  - **Session / Group**:
    - `DistributionMessage::peek_sender` の `Zeroizing` 化と `decode_signed` の `roster_only` 厳格判定、`validate_roster` の重複排除・`HybridVerifyingKey` 検証
    - `GroupSession::apply_distribution` の状態変更前アトミック検証・現行名簿在籍検査・同一エポック名簿差し替え拒否・同一エポック別シード上書き拒否・`bump_epoch` の `checked_add(1)`、`GroupSession::decrypt` の投機的実行
    - `InitialMessage::unwrap` の `v == 1`・正規エンコード検証、`Ratchet` の `header.n < self.nr` 重複拒否・`checked_add(1)`・`import` ゼロ化
  - **Client / CLI**:
    - `handle_group_control` で既知グループと新規招待の経路を分離し、既知グループでは現行名簿鍵とチャネル鍵の一致を必須化(`sender_vk` フォールバック廃止)
    - `FeedVerifier::verify` で `author_id`・`device_id`・`device_key`・`DeviceList` 期限を束縛し、分岐投稿のデッドロックを解消・`seen` を 4096 件有界化
    - `group_tombstones` を明示的退出枠(`left_group_tombstones`)と相手起点追放枠に分離し、追放枠に作成者上限(64)と FIFO を導入
    - 開始側セッション含む KIKA リキー時に検証済み鍵一致以外では必ず `session_accounts` を解除、`fetch_post_objects` の試行回数・キー長(56B)・プレフィックス・重複・総バイト数上限、`VersionGate` の件数(4096)・キー長(128)・`HashMap` O(1) 化、`social::kinds` を `objkind` に統一、`MessageContent` の `Drop` ゼロ化
    - CLI: `send` のカード検証(`v`/`device_id`/`vk`/`bundle`)、`profile` のローカル版永続化先規律、`read-posts` の `DeviceList` + `FeedVerifier` 検証、引数長検査・厳格な ASCII `unhex`・`Zeroizing` `caps`
  - **Delivery / Net / Tor**:
    - `kamelio-net/src/server.rs`: 応答送信にも総時間期限を課す `write_frame_all_tcp` と `conn_deadline` クランプ(Slow-Read DoS 対策)、IPv4-mapped IPv6 正規化と IPv6 `/64` プレフィックス単位の `SourceGuard`、`Zeroizing` ワイヤバッファ
    - `kamelio-delivery`: `deposit` の期限切れ拒否と先回り短期限の延長、`Mailbox::envelopes` と `Mailbox::consumed` の容量縮小、`MAX_TOTAL_CONSUMED` 全体上限と 1 秒スロットル掃除、`Caps` / `Request::Register` の `Drop` ゼロ化
    - `ObjectStore`: `BTreeMap` 範囲走査と 1 秒スロットル付き `sweep_expired`(期限切れスキップ時の自動掃除)
    - `NodeClient` / `TorRuntime` / `TorStream`: 接続・I/O タイムアウト、フレーム期限、チャンク読み込み、`register` の厳格な `Response::Ok` 検査、`NodeAddr::parse` のポート 0/`+` 拒否、`TorStream::write` の `Zeroizing` バッファ
- 残る Low(全 4 領域合計 7 件、いずれも実害は限定的):
  - `crates/kamelio-core/src/prekey.rs:486,504`: `PrekeyBundle::decode` の `pqspk`/`pqopks[].ek` に対する `EK_LEN` 事前検査
  - `crates/kamelio-core/src/objects.rs:491-492`: `KeyRotation::decode_body` の `old_root`/`new_root` の `HybridVerifyingKey` 事前検査
  - `crates/kamelio-core/src/objects.rs:264,743`, `crates/kamelio-core/src/link.rs:350`: ML-KEM 公開鍵の `EK_LEN` 長さ検査から FIPS 203 係数検査(`MlKemEncapsulationKey::from_bytes`)への厳格化
  - `crates/kamelio-session/src/ratchet.rs:90-103`, `crates/kamelio-group/src/session.rs:226-233,307-332`: 外側 CBOR マップの未知キー拒否
  - `crates/kamelio-cli/src/main.rs:161-166`: `KAMELIO_MODE` の未知値に対する fail-closed 拒否
  - `crates/kamelio-delivery/src/node.rs:177,305-318`: 壁時計後退時の単調下限 `max_now` 強制
  - `crates/kamelio-tor/src/tor.rs:91-93`: `TorRuntime::bootstrap_with_config` への外側タイムアウト追加
