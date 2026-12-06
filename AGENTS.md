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
- オニオン経路の同時ストリーム数は `kamelio_tor::tor::MAX_ONION_STREAMS`(256)で
  制限し、超過分は accept せず RESOURCELIMIT で拒否する。公開アドレスは PEX で
  誰にでも伝わるため、上限がないとスレッド・メモリ枯渇でホストのプロセス
  (アプリ埋め込みノードでは利用者のアプリ)を落とせる。ストリーム処理スレッドは
  `thread::Builder::spawn` で作る(`thread::spawn` は生成失敗で panic し、
  panic=abort のリリースビルドではプロセスごと落ちる)

### アプリ埋め込みノード(GUI ホスティング)

設定の「このアプリをノードにする」で、GUI アプリ自体がオニオンサービス
ノードになる(一般利用者の NAT 内ノード化)。設計判断:

- ホスティングはアカウントではなくマシン/インストールの属性。サブアカウント間で共有
- **告知は必ず Tor 分離回路で行う**(固定トークン `HOSTING_ISOLATION`)。
  clearnet で告知するとホスト IP と onion アドレスが結びつき匿名性が崩れる。
  CLI ノードも `--onion` 時はゴシップ全体を Tor 分離回路(`GOSSIP_ISOLATION`)で行い、
  自分の .onion は自分のピア表に入れない(clearnet の ListNodes で返ると IP と結びつく)
- ピア交換で得たアドレスは `kamelio_delivery::routable_discovered_addr` で検査し、
  ループバック・プライベート・リンクローカル・`localhost` には接続しない(悪意ある
  ノードに利用者の手元のネットワークを探らせない)。手動設定・シードは対象外
- 起動は discover_nodes サイクル内(および有効化時に別スレッド)で冪等に行い、
  受付は共有 TorRuntime 内のタスクが駆動。起動状況は `HostingStatus`
  (Tor 接続の進捗 %・公開中・失敗の分類)で UI に出す
- 停止は `launch_onion_service_stoppable` が返す `OnionService::stop()`。
  受付ループを抜けて RunningOnionService を破棄し、受付済みの接続も次の
  読み書きで終える。**ハンドルのドロップでは止まらない**(保持漏れで
  「公開されたのに繋がらない」事故を防ぐため、停止は明示呼び出しのみ)。
  トグル off で即停止、起動途中の off は起動完了時に検出して止める
- ニックネームは固定 `kamelio-app-node`(arti キーストアに鍵が残りアドレスは安定)
- **自分のノードは自分の実効ノード・配送先に入れない**(`own_node_addrs` /
  `effective_nodes(d, own)`)。入ると公開プロフィールの配送先にアカウントと
  onion が並び、ノードの稼働時間=利用者のオンライン時間が誰でも観測できる。
  自ノードのアドレスは `own-node.txt`(Vault と同じディレクトリ)に記録し、
  サービス起動前でも除外する。PEX で戻ってきた自アドレスはプローブしない

## ノード状態の永続化(journal)

- `kamelio_delivery::journal::open_node(path, now)` が追記型ジャーナルから
  `MailboxNode` を復元する。変更(登録・預け入れ・ack/delete・オブジェクト put)は
  メモリ適用後に 1 件ずつ追記し、同期は専用スレッドが 100 ms ごとにまとめて行う
  (グループコミット。リクエストごとの fsync は単一ロック下で無認証の連打に弱いため。
  代わりに応答後〜次の同期までのクラッシュで直近の変更は失われうる)。ただし
  メールボックス登録だけは同期を確かめてから応答する(失うと公開 ID が再起動後に
  空き、第三者に乗っ取られる)。待つのはノードのロックを手放した後
  (`MailboxNode::take_sync_ticket` → `SyncTicket::wait`、サーバの `handle` が行う)。
  記録に失敗した登録はメモリ上でも取り消して `PersistFailed` を返し、同期を確認
  できなければ成功と答えない。
  再生は実行時の受け入れを再現する: 上限に当たったら「そのレコードを書いた時点」で
  期限切れだったものを捨てる(期限切れのごみで生きたレコードを押し出さない)。同一内容の
  再預け入れ・再公開は期限などのメタ情報だけを記録する。起動時と肥大時
  (生存データ×2+64 MiB 超、最短 10 分間隔)に生存状態だけで書き直す。追記に失敗
  したら断片を切り詰め、次の機会に全体を書き直す。先頭マジックの無いファイルは
  上書きせず拒否し、途中で壊れたジャーナルは `*.corrupt-*` に退避してから書き直す。CLI ノードは `--state <path>`、アプリ埋め込みノードは
  Vault と同じディレクトリの `node-journal.bin`(停止・再開をまたいでノードを使い回す)
- **チャレンジ MAC 鍵と使用済みチャレンジ記録は保存しない**。鍵は起動ごとに新規生成
  なので再起動前の証明はすべて無効(リプレイ不可)。鍵を保存して記録を周期保存すると
  最後の保存以降の消費記録がクラッシュで失われ、かえってリプレイ窓ができる
- ジャーナルはケイパビリティ(HMAC 鍵)を生値で含む(Unix は 0600)。漏えい時の影響は
  暗号文の取得・削除まで(内容は E2EE)。根本対策は将来の署名方式の証明
- 再生は壊れた・途中で切れたレコードで止まり panic しない。上限(件数・容量・期限)は
  再生時にも適用する
- 公開操作は `MailboxNode::{register, deposit, ack, delete, put_object}` を使うこと
  (`node.objects.put*` を直接呼ぶとジャーナルに残らない)

## グループメッセージングの UI 統合(2026-12-03)

- エンジンコマンド: create_group/list_groups/invite_to_group/send_group_message/
  get_group_messages。グループの暗号状態はクライアントスナップショット(Vault)に
  入るため永続化規律は DM と同じ「組み立て → persist_vault → 配送」
- **招待は新メンバーにシードつき配布(roster_only=false)、既存メンバーに名簿更新
  (roster_only=true)を送る**。名簿更新を怠ると既存メンバーが新メンバーの署名を
  検証できない
- **招待された側は自分のシードを配布しないと他メンバーに検証してもらえない**。
  Invited イベントで `pending_seed_groups`(Vault 永続)にフラグを立て、
  poll 末尾の `process_pending_seed_distributions` で配布する
- 発見は `discover_peer_devices`(send_dm と共用。PeerJob に vk_bytes を持つ)
- **開始側セッションの鍵束縛**: KIKA の開始側は相手の検証鍵をトランスクリプト
  から得られないため、束縛がないと相手からのグループ制御を処理できない。
  暗号化時に `bind_job_session_vks` で端末リスト検証済みの鍵を束縛する(冪等。
  send_dm でも行う — DM 開始済みの相手から招待が来る経路)
- **シード配布の再送**: 招待された側は `pending_seed_groups`(構造体、Vault
  永続)で管理。名簿更新との順序逆転で受信側が捨てることがあるため、全員への
  配布成功を 8 ラウンド重ねてから完了とする(重複配布は受信側で no-op と
  kamelio-group が保証)。間隔は未成功時 15 分・成功後 1 時間、7 日で打ち切り
  (それまでにオンラインに戻らないメンバーは v1 では回復できず再招待が必要)
- v1 の限界(ライブラリ由来): 配布の順序逆転は処理できない(再送で緩和するのみ)。
  作成者のみがメンバー管理できる。UI からの除去・退出は未配線
- 既存メンバーへの名簿更新は招待時の一度きり(相手の発見に失敗すると届かない)。
  メールボックスは store-and-forward なので相手がオフラインなだけなら問題ないが、
  発見自体に失敗した場合は**同じ相手を再招待**すると再送される(既メンバーの
  追加はスキップされるが配布は送られる設計)
- 既知の残課題: 暗号化ループが途中で失敗した場合、成功分のセッション状態は
  進んだまま永続化されずに次の操作を待つ(send_dm 由来の既存パターン。
  クラッシュが挟まるとラチェット巻き戻りの窓がある。将来的には部分失敗でも
  即座に永続化する)

## タイムライン同期・ブロック・招待(2026-12-05)

- タイムラインは著者・端末ごとの同期位置 `FeedCursor`(Vault 永続)から新着だけを取る。
  キーの存在は `ListObjects` の `start`(任意フィールド。古いノードは無視して先頭から
  返すので、クライアントが start 未満を捨てる)で一覧し、**署名・著者・端末の検査に
  通った投稿だけ**が起点や位置を動かす(第三者がキーに置いたごみは無視)。投稿は
  キーと連番の対応(キー = seq または seq+1)も確かめる(別のキーへの再掲は無視)。
  初めての端末は検証できる新しい方から 30 件目を起点にし、探索は `search_below` で
  再開できる(ごみで上限を使い切らされても次回続きから)。連鎖判定は `chain_step`:
  連番が進んでいれば欠落として起点をやり直し、受理済みより前の連番は読み飛ばし、
  同じ連番での直前ハッシュ不一致(端末自身の二重署名)だけを分岐として停止。
  キャッシュ(400 件・本文 1 MiB)は、期限内の端末リストから外れた端末の投稿と
  同期位置を消す(期限切れのリストでは消さない — 相手が不在なだけのことが多い)。
  投稿時刻は「現在 + 5 分」で頭打ちにする。
  **以前の実装は投稿ごとに新しい FeedVerifier を作っていたため、連番 0 以外の投稿が
  一切表示されなかった**(連鎖検証を使う箇所では検証器の状態を必ず持ち越すこと)
- ブロック(`block_account` 等)はローカルのみ: DM・グループ発言は記録せず、投稿は
  表示しない(受信箱からは通常どおり受領確認して消す)
- 招待リンク `kamelio://add?a=<ID>&n=<ノード>`(ノードは最大 2、手元のネットワークを
  指すものは捨てる)。リンクのノードはその回の探索にだけ使い、実際にそこで相手を
  見つけたときだけ **探索専用ノード `lookup_nodes`** として覚える(相手探し `search_nodes`・
  タイムライン・`discover_peer_devices` だけで使い、自分の接続先・登録先・配送先には使わない)
- ブロックは端末検証鍵も(アカウント単位で)記録する。ブロックした相手からは DM・
  グループ招待・発言のどれも処理しない。会話一覧にも出さない。既知の限界: ブロック後に
  相手が追加した新しい端末は、受信時にアカウントを特定できないため止められない
  (受信イベントが送信者のアカウントを持たない)
- タイムライン同期・連絡先追加は `session_gen` を照合し、途中でアカウントが切り替わったら
  結果を捨てる(別アカウントの Vault に混ぜない)。取得の失敗(通信)は欠落と区別し、
  欠落扱いで飛ばさない(次回に再試行)

## ノード運用機能(2026-12-05)

- `--register-pow <bits>`: 新規登録に計算証明(`kamelio_delivery::pow`)を要求。
  ノード発行チャレンジとメールボックス ID に束縛。Register の任意フィールド
  (`pchallenge`/`pexpiry`/`pnonce`)なので旧ノードは無視する。クライアントは
  `PowRequired(n)` を受けて自動で解き直す(20 ビット超の要求には応じない。1 回の探索は 15 秒で打ち切り、新しいチャレンジで最大 4 回)
- `--deny-list <file>`: 運用者の配信拒否(§23.4)。アカウント ID(全公開物)か投稿キー。
  保管物を消し(ジャーナルにも期限 0 として記録 — 外しても戻らない)、put を `Denied`
  で拒否、Get/List にも出さない。1 分ごとに再読込
- PoW の上限はノード・クライアントとも 20 ビット(チャレンジ 60 秒・無通信切断 30 秒の内に
  遅い端末でも解ける範囲。両者は必ず同じ値にする — ノードが上回ると誰も登録できない)
- 公式ノードの更新は手元の `ui` で `npm run deploy:node` / `deploy:web` / `deploy` / `deploy:check`
  (`ui/scripts/deploy.mjs`。SSH でサーバーの `deploy/update-node.sh` を呼ぶ。接続先は環境変数
  `KAMELIO_SSH`・`KAMELIO_SSH_KEY`・`KAMELIO_NODE`、既定は公式ノードと `~/.ssh/kamelio.key`)。
  サーバー側の本体は `deploy/update-node.sh`(手順は `docs/update-node.md`)。**サーバーのソースは
  `git pull` だけで更新する**(2026-12-07、アーカイブで上書きしたソースが pull とぶつかった)。
  サーバーは読み取り専用の Deploy key で GitHub から取り込む。更新後は手元から
  `cargo run -p kamelio-net --example checknode -- <ノード>`(読み取りだけ)で対応機能を確かめる
- Oracle Cloud での公式ノード: `docs/deploy-oracle.md`・`deploy/`。**アプリのシードは
  IP リテラルか .onion のみ**(`NodeAddr::parse` が DNS 名を受け付けない)
- **稼働中の公式ノード(2026-12-06 起動)**: `168.138.222.165:9393` /
  `htglwukw33liftvyseuypeaseutwacxpucgru27n2slxu3z27bu2hrad.onion:9393`
  — Oracle Always Free、`BUILTIN_SEEDS` 焼き込み済み、PoW 20 有効(PoW 非対応の
  古いアプリは登録不可)。台帳は docs/official-node.md「稼働中の公式ノード」

## フェーズ 0/1(タイムライン同期・ブロック・招待リンク・PoW・deny-list)の設計

- タイムライン: 著者・端末ごとの同期位置(FeedCursor)を Vault に保存し新着だけを
  取得する。キーは 著者(32)‖端末(16)‖連番BE(8) の 56 バイトで、ノードは POST の
  キー長を 56 に限定する(ごみキーで一覧を汚せない)。連鎖判定: Accept/Rebase(欠落
  越え)/Skip(再掲)/Fork(二重署名、同期停止)。Err(確かめられない)は飛ばさず止める
  — 欠落と決めつけると後続で起点が書き換わり永久に取りこぼす
- ListObjects の start は inclusive。ページングは最後のキーに 0x00 を足して進める。
  古いノードは start を無視するので、クライアントは範囲外を捨て、進めないと分かったら止める
- **アプリデータの CBOR は Vault ペイロード上限(16 MiB)で読む**。既定 4 MiB だと
  履歴が増えた Vault が読めず空で上書きされる(損失)。書き込み側は persist 時に
  enforce_cbor_budget(8 MiB)でタイムライン→グループ→DM の順に古いものを間引く
- ブロック: セッションの検証鍵指紋(blocked_vks)に加えて session_peer_account の
  アカウント関連付けでも判定する(開始側セッションは鍵束縛が無いことがあるため)。
  相手の新規端末は止められない(受信時にアカウントを特定できない。既知の限界)
- 招待リンク: kamelio://add?a=<id>&n=<node>。リンクのノードは探索専用(lookup_nodes)
  — 自分の接続先・配送先にはしない。実際に相手を見つけられた場合だけ保存する
- PoW 登録: SHA-256 先頭ビット、チャレンジはノード発行(事前計算防止)・ID 束縛
  (流用防止)。クライアントは 15 秒×4 回まで。ノード側エラー文字列のパースに依存
  している(PowRequired(n) — 型つきエラーは将来のプロトコル課題)
- deny-list: 削除はジャーナルに期限 0 の更新として残し、追記に失敗したら肥大条件を
  待たずコンパクション(消したものが再起動で戻らないように)

## SNS 機能の拡張(2026-12-06: 返信・反応・通知・添付・端末リンク)

エンジンは `ui/src-tauri/src/engine/` のサブモジュールに分けた(`social.rs` 投稿の拡張・
通知・ユーザーページ・検索、`media.rs` 添付、`devices.rs` 複数端末とリンク、
`groups.rs` メンバー管理)。子モジュールは `use super::*` で engine.rs の非公開項目を使う。

- **返信・リポスト・いいねは投稿の参照欄(PublicPost.attachment_refs)に載せる**。
  `re:`/`rp:`/`ur:`/`lk:`/`ul:` + 投稿キー(`著者.端末.キー連番.投稿ID`)、`att:` + 添付参照。
  投稿形式もノードも変えない(旧クライアントは参照を無視)。いいね・リポストも自分の
  ハッシュ連鎖に入る 1 件の投稿で、取り消しは取り消し投稿を足す。相手由来の参照は
  `social::sanitize_refs` で検査してからキャッシュに入れる。数が見えるのはフォロー中の
  アカウントの反応だけ(中央の索引が無い)。自分の反応の正本は `my_likes`/`my_reposts`
- 通知は手元で導出する(新着投稿の参照・グループの招待/除去・端末のリンク/解除)。
  `Notif.at` は届いた時刻(投稿時刻だと遅れて届いた反応が既読扱いになる)
- **DM の拡張は `MessageContent.app`**(任意フィールド。None ならエンコードに現れず旧形式と
  同一)。中身は `social::AppMeta` の CBOR: `att`(添付参照)、`sync`(自分の別端末への写し。
  送信者の鍵が `own_devices` にあるときだけ自分の発言として記録)、`gl`(グループ退出の通知)
- **添付**: `objkind::ATTACHMENT`(6)。暗号文を 200 KiB の断片にし、キー = SHA-256(断片)の
  内容アドレスで置く。断片の並び(目録)も同じく置く。参照は
  `km1|mime|平文長|チャンク数|目録ハッシュ|鍵|平文ハッシュ`(鍵を含むので DM では E2EE の
  中だけで渡す。公開投稿・アバターでは公開情報)。MIME は中身の先頭バイトで判定し
  ラスター画像 4 種だけを扱う。put の版は時刻にする(内容アドレス検査の無い古いノードでも
  同内容の再 put が期限延長になる)。ノードの検査(key = SHA-256(内容)、put_immutable)は
  kamelio-net に入れたが、**公式ノードへの反映には再デプロイが要る**(未反映でも取得側の
  ハッシュ照合で安全)。自分の投稿画像・アバターは `own_attachments` を 7 日ごとに置き直す。
  DM の画像は延長しない(30 日で消える)
- **複数端末**: このアプリでは全端末がルート鍵を持つ(フレーズ復元と同じ)。公開の前に
  ノード上の自分の端末リスト・プロフィールを読み、他端末の項目と配送先を引き継ぐ
  (`devices::merge_devices`/`merge_destinations`)。自分の最後の公開より新しいリストに自分が
  載っていなければ解除されたとみなし `device_revoked` を立て、以後は公開・送信しない。
  解除した端末もルート鍵を持ち続ける(紛失時はアカウントの作り直しを案内する)
- **端末リンク**: リンクコード `kamelio://link?n=<ノード>&k=<16 バイト>` から 2 つの一時
  メールボックスを導き、挨拶(a→j)・端末情報(j→a)を交換して `kamelio_core::link` の
  検証コードを両画面で照合し、一致を確かめた既存端末だけが承認・フレーズのエントロピー・
  アプリデータ(1 MiB 未満)を送る。**ランデブーの鍵は (k, 方向, 番号) で決まりノンスは 0
  固定なので、同じ番号で別の内容を封じないこと**(再送は保存した同じバイト列。転送も
  `transfer_blob` を使い回す)
- グループ: 招待・除去のとき既存メンバーにも作成者の新しいシードつき配布を送る(名簿だけ
  送ると以後の作成者の発言を復号できない — 以前の実装の不具合)。`RosterUpdated` を
  受けたメンバーは自分の新しいシードを配り直す(`groups::mark_seed_pending`)。退出は作成者への
  通知 + 手元の破棄、作成者の退出は解散(全員を外す)
- リカバリーフレーズは Vault のエントロピーから再構成できる(`RecoveryPhrase::from_entropy`)。
  表示・保存はパスワードの再入力が必要(`reveal_recovery_phrase`)
- **使い捨てプレキーは開始側が束から無作為に選ぶ**(kamelio-session)。以前は先頭固定で、
  受信側が束を出し直すまで(最大 3 日)2 人目以降の初回メッセージが `UnknownPrekey` で
  永久に読めなかった。受信側は消費を検知したら `refresh_bundle_if_consumed`(poll の末尾)で
  補充してバンドルだけを出し直す。在庫は `PREKEY_STOCK`(20)
- **投稿の配布**(`social::publish_post_with`)は直通のノードへ並行して置き、1 つでも置けたら
  返す。Tor 経由のノードは裏で続ける(以前は全ノードを順に待ち、.onion の公式シードのせいで
  投稿に数十秒〜数分かかった)。Tor ランタイムは `engine::tor_runtime` で `Arc` を得て、
  **接続中に `state.tor` のロックを持たない**(持つと受信処理の Tor 接続が他の処理を待たせる)
- **フォローの通知**: 新しくフォロー(連絡先追加)したら、相手の全端末へ本文の無い E2EE メッセージ
  (`AppMeta.follow` = 自分のアカウント)を裏で送る(`social::follow_and_notify`)。受信側は名乗りを
  信用せず、送信端末がそのアカウントの期限内の端末リストに載っているかを確かめてから
  (`process_follow_claims`、1 回の受信で 8 件まで)`kind = "follow"` の通知にする。フォロー解除は伝えない
- コマンドの本体は `*_core(&AppState, …)` に分けてある。`engine/e2e_tests.rs` が手元のノード
  で 3 端末(投稿・添付・反応・通知・DM・グループ・端末リンク・解除)を通しで確かめる。
  テストでは公式シードを使わず、Vault の Argon2id は軽いパラメータ(`seal_vault`)
- **検証用の分離モード**: 環境変数 `KAMELIO_DATA_DIR` で保存先を差し替えると公式シードを
  使わない(公式ノードを汚さない)。WebView2 も `WEBVIEW2_USER_DATA_FOLDER` で分ければ、
  ローカルの `kamelio-node 127.0.0.1:<port>` に対して複数インスタンスを同時に CDP で操作できる。
  利用者の既存 Vault には触れずに実機検証できる。ルーターは **HashRouter**(画面遷移は
  `location.hash = '#/…'`。git-bash から `/…` を渡すときは `MSYS_NO_PATHCONV=1`)
- フロントは `backend.ts` だけを経由し、ブラウザ開発のモックは `mock/data.ts` に閉じ込めた
  (画面に実機とモックの二重経路を持たない)。`format.ts` の時刻関数は**秒**を受け取る
  (以前 `*1000` して渡していた箇所があり日付が壊れていた)

## みんなの投稿(2026-12-07)

- 投稿者が掲載を選んだ投稿は `PublicPost.visibility = "listed"`(署名の内側。第三者は他人の投稿を
  載せられない)。アプリの設定 `list_publicly`(Vault の `lpub`、**既定でオン**)で決まり、
  いいね・リポストとその取り消しは常に `"public"`(`social::listed_visibility`)。既存の投稿は遡らない
- ノード: `kamelio_delivery::recent`。POST の put が成功した後、`NodeServer::handle` が**ロックの外で**
  同じノードに保管中のルート鍵 → 端末リスト(期限内)→ 投稿の署名を確かめてから索引に入れる。
  索引はメモリのみ(全体 1000・著者あたり 10)で、`NodeServer::new` が保管中の投稿から作り直す
  (ジャーナル形式は不変。作り直しでは未来の時刻を除き、著者あたりの上限を候補の段階で当てて
  から検証する)。一覧時に消えた・deny-list の投稿は除く。**載っている投稿の再 put では検証し直さない**
  (無認証で重い検証を繰り返させない)。載せる直前に保管中の中身が検証したものと同じか確かめる。
  **身元(ルート鍵・端末リスト)が投稿より後に届いた場合**は、その put の後に
  `MailboxNode::listed_backlog` でその著者のまだ載っていない投稿(新しい順に著者上限ぶん)を確かめ
  直して載せる(同じ端末リストの中身では 10 分に 1 回。2026-12-07 に公式ノードで、クラッシュで身元の
  公開が遅れた利用者の投稿が載らないままになった)。調査用に
  `cargo run -p kamelio-net --example inspectposts -- <ノード> <アカウント>`(読み取りのみ)
- プロトコル: `Request::ListRecent { before: Option<(投稿時刻, キー)> }`(op `list_recent`)。応答は
  `Keys` で**新しい順・`ver` は投稿時刻**(他の Keys とは意味が違う)。古いノードは
  `malformed-request` を返すので、アプリは `supported: false`(タブは出し、「対応したノードに
  つながっていません」と表示)。つながらないだけのときは `supported: false` にせずエラーを返す。
  **公式ノードで使うには再デプロイが要る**
- アプリ: `social::public_timeline_core`(最初に答えたノードの一覧を使う。続きの位置
  `<時刻>.<キー>@<ノード>` は同じノードにだけ問い合わせる)。ノードの応答は信用せず、
  端末リストで署名を確かめ、`visibility == "listed"` のものだけを表示。ブロック中は除き、
  詳細画面用に `foreign_posts` に入れる。Vault には書かない。取得した中に自分の投稿への返信があれば
  通知にする(フォローしていない相手の返信を知る唯一の経路)。`get_replies` も「みんなの投稿」の
  先頭ページを取り直してから返信を集める
- 既知の限界: アカウントは無料で作れるので、多数アカウントの連投は著者あたりの上限と deny-list で
  抑えるだけ。一覧はノードごと(別ノードの投稿は混ざらない)

## ブラウザ版・Android 版(2026-12-06)

1 つのエンジン(`ui/src-tauri/src` の `app.rs` と `engine/`)を 3 つの形で配る。

- **デスクトップ**: Tauri。`lib.rs` が `mod engine; mod platform; include!("app.rs")` と
  `run()`(Builder)を持ち、`main.rs` は `kamelio_app_host_lib::run()` を呼ぶだけ
- **Android**: 同じ `lib.rs`(`#[cfg_attr(mobile, tauri::mobile_entry_point)]`)。
  `ui/src-tauri/gen/android` は `npx tauri android init` の生成物。ビルドは
  `npx tauri android build --apk --target aarch64 --target x86_64`(環境変数 ANDROID_HOME・
  NDK_HOME・JAVA_HOME が必要)。Tor の保存先は Android に既定が無いので
  `kamelio_tor::tor::set_storage_root(<データ>/tor)` を `cfg(mobile)` で設定する
  (デスクトップで呼ぶと既存のオニオンサービスの鍵の場所が変わりアドレスが変わる)
- **ブラウザ版**: `ui/src-web`(独立ワークスペース、wasm32)が `#[path]` で engine.rs を、
  `include!` で app.rs を取り込み、WebAssembly にして Web Worker で動かす
  (`npm run build:web` → `ui/dist-web`)。共有コードの `tauri::{State, AppHandle, Manager,
  command}` は `tauri = { package = "kamelio-tauri-shim" }` の代替が解決する
  (`#[command]` は JSON 引数の包み `__web_cmd_<名前>` を生成、`generate_handler!` が振り分け)

共有コードの約束:

- **ファイル・時刻・スレッド・ノード接続は必ず `crate::platform` を通す**(`std::fs`・
  `SystemTime::now`・`thread::spawn`・`NodeClient::connect` を直接使わない)。ネイティブは
  `ui/src-tauri/src/platform.rs`、ブラウザ版は `ui/src-web/src/platform.rs`(同じ名前・型)。
  `std::time::Instant` は wasm32 で panic するので、コアクレートは `web_time::Instant`
- ブラウザ版だけの分岐は `#[cfg(kamelio_web)]`(src-web の build.rs が立てる。wasm32 か
  どうかではない)。ノードホスティング(`engine/hosting.rs`)はネイティブのみで、ブラウザ版は
  engine.rs の代替(`supported: false`)。engine のテストは `cfg(all(test, not(kamelio_web)))`
- engine の子モジュールは `#[path = "engine/x.rs"]` で明示する(`#[path]` で取り込まれた
  ファイルは子モジュールの探索位置が変わる)
- `spawn` はブラウザ版では後回しのキュー(コマンドの応答後に `kamelio_run_deferred` が実行)。
  `thread::scope` の並行処理は `cfg(kamelio_web)` で逐次にする

ブラウザ版の設計:

- **保存**: OPFS のファイル 2 つ(`store-a.bin`/`store-b.bin`)を Worker が同期アクセス
  ハンドルで開き、Rust 側が追記型の仮想ファイルシステムにする(記録ごとに SHA-256 の
  検査値、壊れた末尾は切り詰め、肥大したら反対側に書き直して見出しで切り替え)。
  **書き込みは flush の成功を確かめてから返す**(永続化規律)。同期ハンドルは同時に 1 つしか
  開けないので 2 つ目のタブは起動しない(単一インスタンスの保証)。OPFS は安全な
  コンテキスト(HTTPS か localhost)でしか使えない
- **通信**: ノードは同じポートで HTTP/1.1 も受ける(`kamelio_net::http`。先頭バイトが英大文字
  なら HTTP、フレームは長さ 2 MiB 以下なので先頭 0x00)。`POST /rpc` の本文と応答は TCP と
  同じフレーム 1 つ。Worker は同期 XHR(Content-Type なしの単純リクエスト)で呼ぶ。
  HTTPS のページから http:// のノードは呼べないので、配信元ノードが `--gateway` で中継する
  (`/rpc?to=IP:ポート`。中継先は公開 IP のみ、本文は Request として検査してから送る)。
  `GET /kamelio-node.json` で中継の可否・分離モード・`--advertise` のアドレスを知らせ、
  ブラウザ版は配信元ノードをシードにする
- **Tor は使えない**(onion/strict は選べない。.onion のノードには接続しない)。ノードにもなれない
- 配信: `kamelio-node <addr> --web-root ui/dist-web [--gateway]`。本番は HTTPS の
  リバースプロキシの後ろに置く(OPFS と混在コンテンツの制約)。プロキシは同じホストに置く
  (送信元ごとの同時接続上限 16 はループバックだけ対象外。別ホストのプロキシだと全利用者が
  1 つの送信元として数えられる)。**ブラウザ版は配信元が
  JS を差し替えられる**(Web で E2EE を配る一般的な限界)。信頼できるノードから開くこと
- **検証**: `kamelio-node 127.0.0.1:9494 --web-root ui/dist-web --gateway-private --web-isolated`
  (`--web-isolated` で公式シードを使わない — 付け忘れると検証が公式ノードに届く)。
  Chrome を `--headless=new --remote-debugging-port=… --user-data-dir=<一時>` で開いて CDP で
  操作する(Edge は新しいプロファイルでも Windows のアカウントで自動サインインするので避ける)。
  localStorage の `kamelio-debug` を `"1"` にすると `__kamelioDebug.invoke(cmd, args)` で
  コマンドを直接呼べる
- 必要なツール: rustup の `wasm32-unknown-unknown` と `wasm-bindgen-cli 0.2.130`
  (Cargo.toml の wasm-bindgen と同じ版)。PATH 先頭の別の Rust に wasm32 が無いことがある。
  `rustup run stable cargo` でも cargo は PATH の rustc を呼ぶので、`scripts/build-wasm.mjs` は
  `rustup which` で stable の cargo と rustc を求め、`RUSTC` で rustc を明示する。別の rustc で
  途中まで作った `ui/src-web/target` が残ると E0514(incompatible version of rustc)になるので消す

既知の限界: 連絡先でない相手からの DM は、相手を連絡先に足すまで会話一覧に出ない
(送信者のアカウントを受信時に特定できないため。仮の印 `unknown:<端末鍵>` で保存し、
連絡先に足したときに会話へ移す。以前は再起動で消えていた)。

## Windows/git-bash 注意

- ヒアドキュメントはファイルを途中で切ることがある。パッチは write ツールで
  スクリプトを書いて python で実行する
- バッククォートはシェルに解釈される。パッチ文字列に含めないかシングルクォートで囲む

## UI(ui/)

Tauri v2 + React + TypeScript。`ui/` で `npm run dev`(ブラウザ開発はモック駆動)、
`ui/src-tauri` は独立ワークスペース(`cargo check` はそこで)。Tauri コマンド側が
永続化規律を内包し、秘密情報はフロントの状態に残さない設計。デザインは
DESIGN.md(X 準拠のダークモードトークン)に従う。

**フックの順序(2026-12-06 にクラッシュで実証)**: 早期 return(loading/error 分岐)の
後ろに `useUiStore` 等のフックを置くと、レンダー間でフック数が変わり React が
ルートごとアンマウントして真っ黒な画面になる。zustand のフックも React の
フック計数に含まれる。**コンポーネントのフックは必ず早期 return より前に全部書くこと**。
eslint 未導入のため react-hooks/rules-of-hooks は機械検査されない。

**`cargo build` 直打ちのバイナリは開発モードになる**: Tauri は `custom-protocol`
feature の有無で本番/開発を決める(`is_dev() = !cfg!(feature = "custom-protocol")`)。
feature は `npm run tauri build`(tauri-cli)が付けるため、plain cargo で作った exe は
devUrl(`http://localhost:1420`)を読みに行き、vite が無ければ WebView2 が
ERR_CONNECTION_REFUSED を表示する。検証用の exe も必ず `npm run tauri build` で作ること。

**プラグインには capabilities が必須**: Tauri v2 ではプラグインのコマンド
(dialog 等)は `src-tauri/capabilities/` での許可がないと常に拒否される
(カスタムコマンドは対象外)。新しいプラグインを足すときは default.json に
権限を追加すること。フロントで catch を丸めない(原因が見えなくなる)。

**WebView2 の CDP で実機検証できる**: 環境変数
`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222` を付けて
exe を起動すると、`http://127.0.0.1:9222/json/list` から WebSocket でページ内 JS
を評価できる(リリースでも有効)。UI のクリック・表示確認・IPC の動作検証が
GUI 自動化なしで行える。ネイティブダイアログだけは CDP から見えない
(フォアグラウンド確認と SendKeys で操作)。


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
自動再公開: 端末リストの署名期限とノード保管はともに 30 日。`republish_maybe`
(ポーリングから、別スレッドで)が識別情報を 3 日ごと、自分の投稿を 7 日ごとに
出し直す。公開は `publish_lock` で直列化し、アカウント差し替えのたびに増える
`session_gen` を照合して、途中で切り替わったら中断する(別アカウントの鍵で署名・
保存しない)。差し替え箇所では persist_lock 下で `bump_session` を client 書き換え
より前に呼ぶこと。投稿は連番 0 からのハッシュ連鎖で検証されるため、古い投稿が
1 件でも消えると以降が表示されなくなる — 期限延長は全件が対象(1 回 4096 件ずつ、
続きの位置 `post_refresh_cursor` を Vault に保存して再試行間隔ごとに続ける)。
アプリの投稿キーは確定後の連番(device_sequence + 1)で、CLI は device_sequence
(既存投稿と衝突するので変えない)。最終公開時刻は Vault に保存され、長く閉じていても起動後に追いつく。
投稿の再 put はノード側 `put_immutable`(POST も同一内容なら期限延長)に依存し、
ノードから集めた投稿は自端末鍵で検証してから置き直す。DM 経路(連絡先追加・
送信)は期限切れの端末リストを拒否する(削除済み端末への暗号化の防止)。
通信モード(§5)は CommPolicy で判定し、Tor 失敗時の clearnet
フォールバックはしない(フェイルクローズ)。
実機(Tauri)ではモックデータを一切表示しない方針。ブラウザ開発のみモック駆動。
未実装の機能があれば、空状態または「準備中」表示で正直に示す
(2026-12-06 時点で「準備中」表示は無い)。
