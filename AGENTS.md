# kamelio — エージェント向けプロジェクト情報

分散 P2P E2EE SNS(Camellia-256/GCM + X25519/ML-KEM-1024 + Ed25519/ML-DSA-65
ハイブリッド)の Rust ワークスペース(11 クレート)。概要書: `docs/overview.md`、
ADR: `docs/adr/`、セキュリティレビュー: `docs/reviews/`。

## 検証コマンド(すべて警告ゼロが基準)

```
cargo check --workspace
cargo check --workspace --all-features   # Tor(arti) 含む
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                    # ベースライン 250+ 件
cargo audit                               # 依存変更時(install: cargo install cargo-audit --locked)
```

## セキュリティ不変条件(変更時に必ず守る)

- 未信頼入力(ネットワーク・CBOR デコード)経路で panic/unwrap/expect/範囲外アクセス禁止
- 秘密鍵・チェーン鍵・共有秘密は `Zeroizing` で保持。平文配列で残さない
- AEAD ノンスはメッセージ鍵から導出(鍵の一意性に由来)。ラチェット巻き戻しは
  ノンス再使用に直結するため、あらゆる状態巻き戻しを拒否する
- ハイブリッド署名は AND モード(Ed25519 と ML-DSA の両方が必須)

## 永続化規律(§15.7)

送信は「暗号化 → export_state → Vault 永続化 → ネットワーク送信」の順序を守る。
永続化前に送信すると、クラッシュ時にラチェット位置が巻き戻りメッセージ鍵が
再利用される。CLI(`crates/kamelio-cli`)が参照実装。

## 既知の設計判断事項(docs/reviews/2026-12-01-security-audit-loop.md)

- put_object は無認証(version-floor DoS は expiry キャップ 90 日で時間限定緩和)
- メールボックスの新規登録・預け入れは無認証。ノード資源は有界化済み
  (登録数 10 万・保管 1 GiB・メールボックス 32 MiB・件数あたりオーバーヘッド計上・
  期限 30 日・取得はフレーム予算内のページング)だが、シビル攻撃で上限を埋める
  ノード全体の DoS は残る。登録済み ID は回収しない(回収すると公開 ID が第三者の
  新規登録に開放され乗っ取られるため)。完全な対策(認証付き登録/PoW)は
  将来のプロトコル課題として受容済み(2026-12-01 監査ループ 2 回目)
- クライアントの相手由来状態は有界: 未関連付けセッション 16 件(LRU で追い出し、
  返信で関連付け)、参加グループ 16・名簿 32 人(鍵長検査)、既読記録 4096 件/会話、
  保留バッファ 1 MiB。スナップショットは Vault 上限(16 MiB)以内に収めて書き、
  同じ上限で読む。応答側セッションは端末リスト検証後に関連付けること
- KIKA は v2(sender_vk をトランスクリプトに束縛、v1 初期メッセージは拒否)。
  メールボックス証明は v2(要求パラメータを束縛)。いずれも v1 とは非互換
  (docs/spec/session.md, docs/spec/mailbox.md)
- 初回コンタクトの発見: ルート検証鍵を専用種別 `objkind::ROOT_KEY` で公開
  (`publish_root_key`)。アカウント ID(= key_id(root_vk))だけで
  `fetch_profile_by_account` / `fetch_device_list_by_account` が key_id 照合で
  検証を閉じる。ノードは ROOT_KEY の put を自己証明(正しい形の検証鍵かつ key = SHA-256)で
  検査し、同一内容の再公開は版に関係なく期限を延ばす(`put_immutable`)。既存エンベロープ形式は不変(旧クライアント互換)。アカウント ID は
  信頼できる経路(QR・カード)で得ること。ルート鍵ローテーション後のアカウントは対象外
- プレキー補充: `PrekeySecrets::replenish`(next_id は永続化済み)と
  `Client::ensure_prekey_stock` を使う。補充後は publish 前に永続化すること
- cargo audit の既知 3 件(rsa/crypto-bigint/libsqlite3-sys)はすべて
  arti-client 0.48(最新)の推移的依存。上流修正を追跡。詳細と露出評価は
  docs/reviews/2026-12-01-security-audit-loop.md の追記参照
- グループ制御メッセージは `handle_group_control_for_session` を使うこと
  (ヒントの手動受け渡しは取り違えリスク)

## オニオンサービスによるノード公開(2026-12 実装)

- `kamelio-node --onion <nick>`(feature `onion`)で Tor オニオンサービスとして
  公開。NAT 内・ポート開放なしで運用でき、概要書 §5/§10 の要件に適合
- arti-client 0.48 の `launch_onion_service` を使用。**必要な feature は
  `onion-service-service`(ホスト側)と `onion-service-client`(接続側)の両方**
  — 後者がないとクライアントが .onion に接続できない(アプリ側も依存)
- **RunningOnionService はドロップするとサービス停止する契約**(tor-hsservice の
  #[must_use])。受付ループのタスク内で保持し続けること。ドロップ漏れは
  「publish は成功するが接続時に Onion Service not found」という症状になる
- accept は 2 段階: RendRequest::accept() → StreamRequest の stream →
  StreamRequest::accept(Connected::new_empty()) → DataStream
- サービス鍵は arti キーストア(プラットフォームのデータディレクトリ)に
  ニックネーム単位で永続化され、再起動後もアドレスが維持される
- ディスクリプタ浸透には数十秒〜数分かかりうる。検証は
  `cargo run -p kamelio-tor --features arti --example onion_echo`
  (実 Tor 網でのホスト→接続→エコー往復。リトライあり)
- kamelio-net の `handle_conn` は `S: Read+Write+IoTimeout` にジェネリック化
  済み。Tor ストリームは `NoTimeout` ラッパーで渡す(Tor 側が独自タイムアウトを持つ)

### アプリ埋め込みノード(GUI ホスティング)

設定の「このアプリをノードにする」で、GUI アプリ自体がオニオンサービス
ノードになる(一般利用者の NAT 内ノード化)。設計判断:

- ホスティングはアカウントではなくマシン/インストールの属性。サブアカウント間で共有
- **告知は必ず Tor 分離回路で行う**(固定トークン `HOSTING_ISOLATION`)。
  clearnet で告知するとホスト IP と onion アドレスが結びつき匿名性が崩れる
- 起動は discover_nodes サイクル内で冪等に行い、受付は共有 TorRuntime 内の
  タスクが自律駆動。v1 では実行中の停止機構を持たない — トグル off は
  次回起動から反映(UI に明記済み)
- ニックネームは固定 `kamelio-app-node`(arti キーストアに鍵が残りアドレスは安定)

## Windows/git-bash 注意

- ヒアドキュメントはファイルを途中で切ることがある。パッチは write ツールで
  スクリプトを書いて python で実行する
- バッククォートはシェルに解釈される。パッチ文字列に含めないかシングルクォートで囲む

## UI(ui/)

Tauri v2 + React + TypeScript。`ui/` で `npm run dev`(ブラウザ開発はモック駆動)、
`ui/src-tauri` は独立ワークスペース(`cargo check` はそこで)。Tauri コマンド側が
永続化規律を内包し、秘密情報はフロントの状態に残さない設計。デザインは
DESIGN.md(X 準拠のダークモードトークン)に従う。

複数アカウント: 切り替え方式(同時並行なし)。Vault は
`kamelio-vault-<hex16>.bin` でアカウントごとに分離、accounts.json が
レジストリ、active-account が最後のアクティブを記憶。切り替えは対象を
開けてから現行を手放す(パスワード誤りで現行を失わない)。作成/復元は
そのアカウントへの切り替えを兼ねる。追加後の再エクスポートは不可。

ノード自動発見(PEX)は BitTorrent 方式: プロトコルに
`AnnounceNodes`/`ListNodes` があり、ノードは有界テーブル(2048 件、
古い順に追い出し)を持ち、`--seed`/`--advertise`/`--gossip-interval` で
相互にゴシップする。クライアント(エンジン)はポーリング時に
告知+収集+プローブを行い、到達確認できたものだけを Vault の
discovered_nodes に保存する。実効ノードは手動優先で最大 16。
シードはアプリデータディレクトリの seeds.txt。偽アドレスの影響は
可用性のみ(真正性はクライアント側暗号検証で閉じる)。

メッセージングエンジンは `ui/src-tauri/src/engine.rs`。ノード設定・メールボックス
登録・識別情報公開・連絡先発見・DM 送受信・公開投稿・相互検証コードを実装済み。
受信の永続化規律は「取得 → 復号 → Vault 永続化 → ack」の順序を厳守すること
(先に ack するとクラッシュでメッセージが失われる)。アプリデータ(ノード/連絡先/
履歴/通信モード/端末リスト版)は Vault エンベロープ `[1, client_snapshot, app_data]`
内に暗号化保存(旧形式=裸スナップショットも読める)。
公開の版管理: ノードは同版の再公開を拒否するため、プロフィールは
advance_profile_version、端末リストは Vault 内で単調増加管理する。
通信モード(§5)は CommPolicy で判定し、Tor 失敗時の clearnet
フォールバックはしない(フェイルクローズ)。
実機(Tauri)ではモックデータを一切表示しない方針。ブラウザ開発のみモック駆動。
未実装の機能(グループ・添付・端末リンク)は空状態または「準備中」表示で
正直に示す。
