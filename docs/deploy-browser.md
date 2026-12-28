# 公式ノードの再デプロイとブラウザ版の公開

公式ノード(`168.138.222.165:9393`、Oracle Cloud)を最新版に更新し、ブラウザ版を
HTTPS で公開する手順です。初回の構築は [deploy-oracle.md](deploy-oracle.md) を参照。

- **A. 公式ノードの再デプロイ**: 最新のコードを取り込んでビルドし直す
  (ブラウザ版の受け口・中継と、添付ファイルの検査が有効になる)
- **B. ブラウザ版の公開**: A に加えて、ドメインと HTTPS(Caddy)を用意する

以下のコマンドは、特に「手元」と書かれていない限りサーバー上(SSH)で実行します。

---

## A. 公式ノードの再デプロイ

### A-1. バックアップを取る(推奨)

```sh
sudo systemctl stop kamelio-node
sudo tar czf ~/kamelio-backup-$(date +%F).tgz -C /var/lib kamelio
sudo chmod 600 ~/kamelio-backup-*.tgz
sudo systemctl start kamelio-node
```

> バックアップにはメールボックスの認証鍵（ジャーナル）が入っています。秘密として
> 扱ってください。

### A-2. 更新してビルドし直す

```sh
cd ~/kamelio
git pull --ff-only
bash deploy/update-node.sh                 # 1 OCPU だと十数分かかる
```

`git pull` で `Permission denied (publickey)` と出る、作業ツリーの変更で止まる、などの
対処は [update-node.md](update-node.md) を参照してください。

### A-3. 確かめる

手元のマシン(リポジトリのルート)から応答と対応機能を確かめます。

```sh
cargo run -p kamelio-net --example checknode -- 168.138.222.165:9393
```

---

## B. ブラウザ版の公開

ブラウザ版は保存領域(OPFS)の都合で **HTTPS が必須** です。HTTPS の証明書には
ふつうドメインが必要です(無料のサブドメインサービスでも可)。以下では仮に
`kamelio.example.com` とします。

### B-1. DNS を設定する

`kamelio.example.com` の A レコードを `168.138.222.165` に向けます。

### B-2. ポート 80・443 を開ける

Oracle Cloud ではクラウド側と OS 側の 2 か所で許可が要ります。

1. **OCI コンソール**: ネットワーキング → VCN → セキュリティ・リスト → イングレス・
   ルールを追加。ソース CIDR `0.0.0.0/0`、TCP、宛先ポート `80` と `443`
2. **サーバーの iptables**(Oracle の Ubuntu イメージは既定で REJECT が入っている):

```sh
for p in 80 443; do
  POS=$(sudo iptables -L INPUT --line-numbers -n | awk '$2=="REJECT"{print $1; exit}')
  sudo iptables -I INPUT "${POS:-1}" -p tcp --dport $p -m state --state NEW -j ACCEPT
done
sudo netfilter-persistent save
```

### B-3. ブラウザ版を手元でビルドして送る

**手元(Windows)** の `ui` フォルダーで実行します。ビルド・送信・配置・確認までまとめて行います
(詳しくは [update-node.md](update-node.md) の「手元のスクリプトで更新する」)。

```
cd ui
npm run deploy:web
```

手で行う場合は次のとおりです(`-i` には SSH の秘密鍵を指定)。

```sh
cd ui && npm run build:web
scp -i ~/.ssh/kamelio.key -r dist-web ubuntu@168.138.222.165:/tmp/
```

サーバーで、ノードが読める場所に置きます。

```sh
sudo rm -rf /opt/kamelio/web
sudo mkdir -p /opt/kamelio
sudo cp -r /tmp/dist-web /opt/kamelio/web
```

> サーバーでビルドしないのは、wasm のツール一式(rustup の wasm32 ターゲット・
> wasm-bindgen-cli 0.2.130)と Node.js が要るためです。出力は静的ファイルなので、
> 手元で作ったものがそのまま動きます。

### B-4. ノードの起動オプションを足す

```sh
sudo systemctl edit --full kamelio-node
```

`ExecStart` の最後に次の 2 行を足します。直前の `--deny-list ...` の行末に ` \` を
付けるのを忘れないでください。

```
    --web-root /opt/kamelio/web \
    --gateway
```

足した後の `ExecStart` は次のようになります。

```
ExecStart=/usr/local/bin/kamelio-node 0.0.0.0:9393 \
    --advertise 168.138.222.165:9393 \
    --state /var/lib/kamelio/node-journal.bin \
    --register-pow 20 \
    --deny-list /etc/kamelio/deny-list.txt \
    --web-root /opt/kamelio/web \
    --gateway
```

保存したら再起動します。

```sh
sudo systemctl restart kamelio-node
```

### B-5. Caddy で HTTPS を付ける

Caddy は証明書の取得と更新を自動で行います。

```sh
sudo apt install -y caddy
sudo tee /etc/caddy/Caddyfile >/dev/null <<'EOF'
kamelio.example.com {
    redir /updates /updates/ 308
    handle_path /updates/* {
        root * /opt/kamelio/updates
        file_server
        header Access-Control-Allow-Origin "*"
        header /latest.json Cache-Control "no-store"
    }

    reverse_proxy 127.0.0.1:9393 {
        # ノードは HTTP の待機接続を 30 秒で閉じる。Caddy の既定 (2 分) のまま
        # 接続をプールすると、待機後の POST /rpc が古い接続への書き込みで 502 に
        # なることがある。ノードより短く切って古い接続を使わない。
        transport http {
            keepalive 20s
        }
    }
}
EOF
sudo systemctl reload caddy
```

`/updates/` はデスクトップ版の自動更新マニフェスト(`latest.json`)とインストーラを配る
ための設定で、公式ノードの `npm run release` が `/opt/kamelio/updates` を更新します
(配らないノードではブロックを消しても構いません)。音声スペースを有効にする場合は、
[spaces.md](spaces.md) の手順で `/lk` のリバースプロキシ設定も追加してください。

> **Caddy はノードと同じマシンに置くこと。** 送信元ごとの同時接続の上限(16)は、
> 同じマシン(ループバック)からの接続には適用されません。別のマシンに置くと、
> ブラウザ版の全利用者が 1 つの送信元として数えられます。

### B-6. 確かめる

```sh
curl https://kamelio.example.com/kamelio-node.json
```

次のように返れば正しく設定できています。

```json
{"kamelio":1,"gateway":true,"isolated":false,"objget":true,"advertise":"168.138.222.165:9393","registerPow":20}
```

`objget` は添付ファイルの GET 配信、`registerPow` は登録 PoW のビット数です。
`operator`(運営者アカウント ID)と `operatorInfo`(ノード個別情報)は設定されている
ノードだけに付きます。

最後に、ブラウザで `https://kamelio.example.com/` を開き、アカウントを作れることを
確かめます。

---

## 更新のしかた

| 更新するもの | 手順 |
|---|---|
| ブラウザ版だけ | 手元の `ui` で `npm run deploy:web`(ノードの再起動は不要) |
| ノード本体 | 手元の `ui` で `npm run deploy:node`(詳しくは [update-node.md](update-node.md)) |
| 両方 | 手元の `ui` で `npm run deploy` |

## 注意点

- **中継の負荷**: `--gateway` を付けると、ブラウザ版の利用者は他のノードへの通信を
  このノード経由で行います。転送量と同時接続(全体で 256)を消費するので、
  Always Free の転送量の枠に注意してください。中継先は公開 IP のノードだけで、
  本文は kamelio のリクエストとして検査してから送ります。
- **`http://168.138.222.165:9393/` を開いても使えません**: このアドレスでもブラウザ版の
  ページは返りますが、HTTPS でないので保存領域が使えず起動しません。案内は HTTPS の
  ドメインだけにしてください。
- **配信元への信頼**: ブラウザ版は配信元のサーバーが JS を差し替えられます(Web で
  E2EE を配る一般的な限界)。サーバーの管理(SSH 鍵・OS の自動更新
  `unattended-upgrades`)が、ブラウザ版の利用者の安全にも直結します。
- **Tor/onion は 2026-12 に廃止しました**: ブラウザ版・デスクトップ版とも .onion の
  ノードには接続せず、通信モードは Standard / Relay のみです。通信ノードは clearnet で
  運用し、IP アドレスを隠したい利用者は Tor Browser や VPN などの利用者側の対策を
  案内してください。
