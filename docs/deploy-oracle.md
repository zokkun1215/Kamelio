# Oracle Cloud(Always Free)で公式ノードを運用する

Oracle Cloud Infrastructure(OCI)の Always Free 枠で、kamelio の公式ノードを
1 台立てる手順です。ノードの役割と注意点は [official-node.md](official-node.md) を参照。

## 0. 先に知っておくこと

- **アプリのシードは IP アドレスか .onion アドレスでしか指定できません**
  (アプリは DNS 名のノードに接続しない設計 — Tor モードで手元の DNS を使わないため)。
  インスタンスには **予約済みパブリック IP** を付けて、IP が変わらないようにします。
  IP が変わるとシードを焼き込んだアプリから到達できなくなり、メールボックス ID
  (ノードのアドレスから導出)も変わります
- **アイドル状態のインスタンスは回収されることがあります。** Oracle の規定では、
  Always Free の計算インスタンスは 7 日間の CPU 使用率などが低いと「アイドル」と
  みなされ、停止されることがあります。利用者が少ないうちのノードは該当しやすいので、
  アカウントを **従量課金(Pay As You Go)にアップグレード**しておくのが確実です
  (Always Free の範囲内なら課金されません。念のため予算アラートを 1 ドル程度で
  設定)。負荷をかけ続ける回避策は規約上も資源上も勧めません
- Always Free の Ampere A1(Arm)の割り当ては 2026 年に変更があったと報じられて
  います(4 OCPU / 24 GB → 2 OCPU / 12 GB)。**ノードは 1 OCPU / 6 GB で十分**です
  (保管上限は約 1.3 GB、メモリ上限はユニットで 3 GB に制限済み)。作成時に
  現在の上限をコンソールで確認してください
- 予約済み IP・ブロックボリューム・転送量の無料枠も変わることがあります。
  作成前に Oracle の「Always Free Resources」ページで最新の条件を確認してください

## 1. インスタンスを作る

1. OCI コンソール → コンピュート → インスタンス → 作成
2. イメージ: **Canonical Ubuntu 24.04**(aarch64)
3. シェイプ: **VM.Standard.A1.Flex**、1 OCPU / 6 GB
4. ネットワーク: 新規 VCN(パブリックサブネット)、パブリック IPv4 を割り当て
5. SSH 公開鍵を登録して作成
6. 作成後、ネットワーキング → IP 管理 → **予約済みパブリック IP** を作成し、
   インスタンスの VNIC に付け替える(エフェメラル IP は再作成で変わる)

## 2. ポートを開ける(2 か所)

OCI では **クラウド側とOS 側の両方**で許可が必要です。

1. **VCN のセキュリティ・リスト**(コンソール): ネットワーキング → VCN →
   セキュリティ・リスト → イングレス・ルールを追加
   - ソース CIDR: `0.0.0.0/0`、IP プロトコル: TCP、宛先ポート: `9393`
2. **OS の iptables**: Oracle の Ubuntu イメージは既定で SSH 以外を REJECT します。
   次の手順のセットアップスクリプトが、REJECT より前に許可規則を入れて保存します

## 3. ノードをセットアップする

SSH でログインして:

```sh
git clone <このリポジトリ> kamelio && cd kamelio
# 1 台目(予約済み IP を指定)
sudo bash deploy/setup-ubuntu.sh 203.0.113.10
# 2 台目以降は既存の公式ノードを seed に
# sudo bash deploy/setup-ubuntu.sh 198.51.100.20 203.0.113.10:9393
```

スクリプトがやること:

- Rust を入れて `kamelio-node` をその場でビルド(Arm 向けのネイティブビルド)
- 専用ユーザー `kamelio`、状態ディレクトリ `/var/lib/kamelio`(権限 0700)
- systemd ユニット([deploy/kamelio-node.service](../deploy/kamelio-node.service))
  - clearnet(`0.0.0.0:9393`)とオニオンサービスの両方で公開
  - 保管内容の永続化(`--state`、再起動しても期限内のものは残る)
  - 配信拒否リスト(`--deny-list /etc/kamelio/deny-list.txt`)
  - 新規登録の計算証明(`--register-pow 20`。偽登録で上限を埋める攻撃のコストを
    上げる。この機能より古いアプリは登録できないので、旧版の利用者がいる場合は外す)
  - 権限の最小化(書き込みは `/var/lib/kamelio` のみ)
- iptables の許可と保存

## 4. 動作確認

```sh
# サーバー上
systemctl status kamelio-node
journalctl -u kamelio-node -f      # "onion service at xxxx.onion:9393" が出る(初回は数分)

# 手元のマシンから(リポジトリ内で)
cargo run -p kamelio-net --example listnodes -- 203.0.113.10:9393
```

## 5. アプリに組み込む

`ui/src-tauri/src/engine.rs` の `BUILTIN_SEEDS` に、IP とオニオンの両方を足します
(オニオン/ストリクトモードの利用者は .onion にしか接続しないため)。

```rust
const BUILTIN_SEEDS: &[&str] = &[
    "203.0.113.10:9393",
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.onion:9393",
];
```

公式ノードなので、IP とオニオンアドレスが結びつくこと自体は問題ありません
(運用者の匿名性は求めない)。インストーラを作り直すと、利用者は設定なしで
公式ノードにつながります。

## 6. 運用

| 作業 | 方法 |
|---|---|
| 更新 | `git pull && cargo build --release -p kamelio-node && sudo install -m755 target/release/kamelio-node /usr/local/bin/ && sudo systemctl restart kamelio-node` |
| ログ | `journalctl -u kamelio-node` |
| 公開物の削除要請への対応 | `/etc/kamelio/deny-list.txt` にアカウント ID(64 桁)か投稿キー(112 桁)を追記。1 分以内に反映、再起動不要 |
| バックアップ | `/var/lib/kamelio` を停止中にコピー。**中身は秘密として扱う**(メールボックスの鍵と、オニオンアドレスの鍵を含む)。失うと預かり物とオニオンアドレスが失われる |
| 容量 | 預かり物は最大約 1.3 GB。ジャーナルは自動で書き直される |

### セキュリティ上の注意

- `/var/lib/kamelio/node-journal.bin` にはメールボックスのケイパビリティ(暗号文の
  取得・削除に使う鍵)が含まれます。メッセージの内容は E2EE で守られますが、
  ファイルが漏れると預かり物の削除・取得ができてしまいます。SSH 鍵の管理と
  OS の更新(`unattended-upgrades`)を必ず有効にしてください
- 登録と預け入れは無認証です(既知の設計判断)。登録には計算証明を課して
  いますが、預け入れのスパム対策(連絡先用の札と知らない相手用の枠)は今後の
  プロトコル更新で入れます。悪用が見られたら難易度(`--register-pow`)を上げる
  ことができます(1 増やすごとに登録の計算量は 2 倍)
- 運用方針は [node-operator-policy.md](node-operator-policy.md) を雛形に公開してください
