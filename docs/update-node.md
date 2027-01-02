# 公式ノードの更新手順

稼働中の公式ノード(`168.138.222.165:9393`、Oracle Cloud)を、GitHub の最新のコードに
更新する手順です。初回の構築は [deploy-oracle.md](deploy-oracle.md)、ブラウザ版の公開は
[deploy-browser.md](deploy-browser.md) を参照してください。

**サーバーのソースは `git pull` だけで更新します。** 手元のファイルをアーカイブで送って
上書きすると、git から見て「ローカルの変更」になり、以後の `git pull` が止まります
(2026-12-07 に実際に起きました)。

---

## 署名済みビルド済みバイナリで更新する（コミュニティノード・高速更新向け）

`v*` タグのリリース時に GitHub Actions（`.github/workflows/release-node.yml`）が
Linux `x86_64` / `aarch64` のビルド済みバイナリと `minisign` 署名付きチェックサムを
GitHub Releases へ公開します。サーバー側で Rust をビルドする必要がなく、数秒で安全に更新できます。

### 1 コマンドで手動更新
```sh
sudo bash deploy/update-node-bin.sh          # 最新リリースを検証して更新（最新なら何もしない）
sudo bash deploy/update-node-bin.sh --check  # 更新があるか確認するだけ
```

- `kamelio-node --verify-minisig` がビルド時に埋め込まれた公開鍵(未設定なら従来の公式公開鍵。下の「リリース担当者向け」参照)で `kamelio-node-SHA256SUMS.txt.minisig` を検証し、さらに `sha256sum` でバイナリの改ざんが無いことを確かめます。
- 署名が無い・不正な場合は即座に中止し、入れ替え後にサービスが起動しなかった場合は自動で `.prev` へロールバックします。

### 定期自動更新（systemd timer・既定で有効）
署名済みリリースを 6 時間ごと（最大 30 分のランダム遅延付き）に自動確認・更新するタイマーは、
`deploy/setup-ubuntu.sh` および `deploy/update-node.sh` が**既定でオン**にします。
更新できるのは GitHub Releases の署名済みビルド済みバイナリで、バージョンが現在より新しい場合だけです
（ソースビルドの版や開発版を古いリリースでダウングレードしません）。

無効にするには次のコマンドを実行します。以降の `deploy/update-node.sh` でも無効のまま維持されます。

```sh
sudo systemctl disable --now kamelio-node-update.timer
```

再有効化するには:

```sh
sudo systemctl enable --now kamelio-node-update.timer
```

初期セットアップ時から無効にしたい場合は、環境変数 `KAMELIO_NODE_AUTO_UPDATE=0` を付けて実行します。

```sh
sudo KAMELIO_NODE_AUTO_UPDATE=0 bash deploy/setup-ubuntu.sh 203.0.113.10
```

既存のサーバーに手動でユニットを導入する場合:

```sh
sudo install -m755 deploy/update-node-bin.sh /usr/local/bin/kamelio-node-update
sudo cp deploy/kamelio-node-update.service deploy/kamelio-node-update.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now kamelio-node-update.timer
```

> **リリース担当者向け**: ノードの署名鍵はデスクトップ自動更新の鍵(`TAURI_SIGNING_PRIVATE_KEY`)とは
> **別の鍵**にし、GitHub の Environment `node-release` の Secrets に
> `KAMELIO_NODE_SIGNING_KEY`(独立に生成した minisign 秘密鍵。平文または base64)と
> `KAMELIO_NODE_SIGNING_KEY_PASSWORD` を登録してください。Environment には Required reviewers と、
> 保護された `v*` タグ/ブランチだけを許可する保護を設定し、リポジトリ全体の Secrets には置かないでください。
> `release-node.yml` はビルドジョブに秘密情報を渡さず、ビルド成果物を保護環境の署名ジョブだけで署名します。
> 署名が無いリリースでは自動更新は検証で止まり、バイナリは入れ替わりません。
>
> ノードの**公開鍵**はビルド時に埋め込みます。リポジトリの
> **Settings → Secrets and variables → Actions → Variables** に `KAMELIO_NODE_MINISIGN_PUBKEY` を
> 登録すると、`release-node.yml` のビルドジョブがそれを `cargo build` へ渡し、
> `crates/kamelio-node/src/minisig.rs` の `OFFICIAL_MINISIGN_PUBKEY` がその値になります
> (単一行の base64 公開鍵。公開情報なので Secret ではなく Variable に置く)。
> 未設定なら従来のデスクトップ updater 公開鍵(`DEFAULT_MINISIGN_PUBKEY`)のままで、既存リリースと
> 後方互換です。`--verify-minisig` は常にバイナリに埋め込まれたこの鍵を使います。
>
> **既存ノードを新しい鍵へ切り替える(ローテーション)**:
> 1. 新しいノード署名鍵を生成し、公開鍵(1 行)をリポジトリ変数 `KAMELIO_NODE_MINISIGN_PUBKEY` に登録、
>    秘密鍵とパスワードを Environment `node-release` の Secrets に登録する。
> 2. 新しい鍵で `v*` リリースを公開する(ビルドされたバイナリに新しい公開鍵が埋め込まれる)。
> 3. 既存ノード(旧公開鍵入りのバイナリ)はそのままでは新リリースを検証できないため、
>    一度だけ明示的に公開鍵を渡して更新する:
>    `sudo KAMELIO_NODE_MINISIGN_PUBKEY='<新しい公開鍵>' bash deploy/update-node-bin.sh`
>    (または `--pubkey '<新しい公開鍵>'`)。
>    自動更新(timer)でも切り替える場合は、**root 所有で group/world 書き込み不可**の
>    `/etc/kamelio/update-node.pub` に公開鍵を 1 行で置く(`KAMELIO_NODE_PUBKEY_FILE` で場所を変更可)。
>    `update-node-bin.sh` はリリースに同梱された鍵を信用せず、環境変数・引数・この root 所有ファイルの
>    明示的な指定だけを使う(未指定なら旧公開鍵へフォールバックし、既存の自動更新はそのまま動く)。
>    新しいバイナリを入れた後は、新しい公開鍵が内蔵されているので追加設定なしで検証できる。
>
> 秘密鍵は必ず `node-release` 環境にだけ置き、`TAURI_SIGNING_*` を流用しないでください。
> タグを保護し、ビルドジョブで外部コードが動いても秘密情報に届かないよう、保護ブランチと
> タグ保護ルール(Tag protection rules / Environment の deployment branches and tags)を有効にしてください。

---

## 手元のスクリプトで更新する(おすすめ)

手元のマシンの `ui` フォルダーで、次のどれか 1 つを実行します。SSH でサーバーに入る必要は
ありません。

| コマンド | すること |
|---|---|
| `npm run deploy:node` | ノードを更新する(サーバーで git pull → ビルド → 入れ替え → 再起動) |
| `npm run deploy:web` | ブラウザ版をビルドしてサーバーに配置する(ノードの再起動なし) |
| `npm run deploy` | 両方(ノード → ブラウザ版の順) |
| `npm run deploy:check` | 反映されているかを確かめるだけ(読み取りのみ。SSH は使わない) |

```sh
cd ui
npm run deploy:node
```

最後に次のように出れば完了です。

```
== 確認: 168.138.222.165:9393
応答: OK
みんなの投稿: 対応
ブラウザ版の配信: {"kamelio":1,"gateway":true,...}

完了しました
```

スクリプト(`ui/scripts/deploy.mjs`)は、まず事前確認として SSH で入れるかどうかと、
手元にコミットしていない変更や push していないコミットが無いかを調べる
(サーバーは GitHub から取り込むので、push していないものは届かない)。
問題があれば何もせずに止まる。

ノードの更新では、サーバーで `git pull --ff-only` のあと `deploy/update-node.sh` を実行する
(下の「サーバーで更新する」と同じ内容で、起動しなければ古いバイナリに戻る)。
ブラウザ版の更新では、`npm run build:web` の出力をサーバーの一時フォルダーに送り、
今の版を `/opt/kamelio/web.prev` に残してから入れ替える。
最後に、ノードに読み取りだけの要求を送って、応答・「みんなの投稿」への対応・
ブラウザ版の配信を表示する。

### 接続先と鍵

既定では `ubuntu@168.138.222.165` に、鍵 `~/.ssh/kamelio.key`(あれば)で接続します。
別の鍵・接続先を使うときは、`ui/scripts/deploy.local.json` に書いておきます(手元専用の
ファイルで、git には入りません。パスの区切りは `/` で書く)。

```json
{
  "key": "C:/Users/you/.ssh/kamelio.key",
  "ssh": "ubuntu@168.138.222.165",
  "node": "168.138.222.165:9393"
}
```

書いた項目だけが既定を上書きします。一時的に変えるときは環境変数 `KAMELIO_SSH_KEY`・
`KAMELIO_SSH`・`KAMELIO_NODE` でも指定できます(ファイルより優先)。

### 鍵が使えないとき

まず鍵だけで入れるかを確かめます。

```powershell
ssh -i "<鍵のパス>" ubuntu@168.138.222.165 echo OK
```

| 表示 | 原因と対処 |
|---|---|
| `WARNING: UNPROTECTED PRIVATE KEY FILE!` | 鍵が他のユーザーからも読める。下のコマンドで自分だけが読めるようにする |
| `Load key "…": Permission denied` | 自分も鍵を読めない(権限を外しすぎた)。下の 2 行目だけを実行する |
| `Permission denied (publickey)` だけ | 鍵は読めたが、サーバーに登録されていない別の鍵 |

自分だけが読めるようにするコマンドは、**PowerShell と cmd で書き方が違います**
(PowerShell で `%USERNAME%` と書くと名前に置き換わらず失敗します)。

```powershell
# PowerShell
icacls "<鍵のパス>" /inheritance:r
icacls "<鍵のパス>" /grant:r "$($env:USERNAME):R"
```

```
:: cmd
icacls "<鍵のパス>" /inheritance:r
icacls "<鍵のパス>" /grant:r "%USERNAME%:R"
```

`icacls` が「アクセスが拒否されました」で失敗するときは、先に
`takeown /f "<鍵のパス>"` で自分を持ち主にしてから実行します。

---

## サーバーで更新する(スクリプトを使わない場合)

### 1. 手元で変更を push する

サーバーは GitHub から取り込むので、先に push しておきます。

```sh
git push
```

### 2. サーバーで更新スクリプトを実行する

SSH でサーバーに入り、`ubuntu` ユーザーで実行します(root では実行しない)。

```sh
cd ~/kamelio
git pull --ff-only          # スクリプト自体を最新にする(1 回目の取り込み)
bash deploy/update-node.sh
```

スクリプトは次を順に行います。

1. 作業ツリーにコミットされていない変更があれば、何もせずに止まる
2. `git pull --ff-only` で取り込む
3. `cargo build --release -p kamelio-node`(1 OCPU だと十数分かかることがある)
4. 今のバイナリを `/usr/local/bin/kamelio-node.prev` に残してから入れ替え、再起動する
5. 10 秒後もノードが動いているか確かめる。**落ちていたらログを表示し、古いバイナリに戻して
   再起動する**

最後に `更新しました(<コミット>)` と出れば成功です。

### 3. 手元から確かめる

手元のマシンで、リポジトリのルートから実行します(読み取りだけで、ノードには何も書き込みません)。

```sh
cargo run -p kamelio-net --example checknode -- 168.138.222.165:9393
```

次のように出れば、新しい版が動いています。

```
応答: OK(ピア 1 件)
みんなの投稿: 対応(0 件)
みんなの投稿の検索: 対応(0 件)
反応の数: 対応(0 件)
GET 配信(/obj/): 対応
```

どれかが `未対応(古い版です)` と出たら、古い版のままです(下の「うまくいかないとき」へ)。
`checknode` は未対応の項目があると終了コード 1 で終わります。

ブラウザ版を公開している場合は、配信の設定も確かめます。

```sh
curl http://168.138.222.165:9393/kamelio-node.json
# {"kamelio":1,"gateway":true,"isolated":false,"objget":true,"advertise":"168.138.222.165:9393","registerPow":20}
```

`objget` は添付ファイルの GET 配信、`registerPow` は登録 PoW のビット数です。
`operator`(運営者アカウント ID)と `operatorInfo`(ノード個別情報)は設定されている
ノードだけに付きます。

---

## 何を更新したら何が要るか

| 変えたもの | サーバーでの作業 |
|---|---|
| ノード・プロトコル(`crates/` 以下) | この文書の手順(ビルドと再起動) |
| ブラウザ版の画面・エンジン(`ui/` 以下) | [deploy-browser.md](deploy-browser.md) の B-3(手元でビルドして送る。再起動は不要) |
| 両方 | 両方 |
| アプリ(デスクトップ・Android)だけ | ノードの再デプロイ・再起動は不要。デスクトップ版の配布物は `npm run release` がサーバーの `/opt/kamelio/updates` へアップロードする(配信設定は [deploy-browser.md](deploy-browser.md) の B-5 を参照) |

ノードの再起動で、預かっているメッセージや公開物は消えません(`--state` のジャーナルから
復元されます)。「みんなの投稿」の一覧も、起動時に保管中の投稿から作り直されます。
再起動の数秒間だけ接続できなくなりますが、アプリは次の周期で自動的に再試行します。

---

## 初回だけ: サーバーが GitHub から取り込めるようにする

リポジトリが非公開の場合、サーバーに読み取り専用の鍵(Deploy key)を登録します。
`git pull` で `Permission denied (publickey)` と出るときもこの手順です。

1. サーバーで鍵を作り、公開鍵を表示する

   ```sh
   ssh-keygen -t ed25519 -f ~/.ssh/kamelio_deploy -N "" -C "kamelio-server"
   cat ~/.ssh/kamelio_deploy.pub
   cat >> ~/.ssh/config <<'EOF'
   Host github.com
       IdentityFile ~/.ssh/kamelio_deploy
       IdentitiesOnly yes
   EOF
   chmod 600 ~/.ssh/config
   ```

2. GitHub のリポジトリの **Settings → Deploy keys → Add deploy key** で、表示された
   `ssh-ed25519 …` の 1 行を登録する。**Allow write access はチェックしない**
   (サーバーが乗っ取られても、リポジトリを書き換えられないようにする)

3. 確かめる

   ```sh
   cd ~/kamelio && git fetch && git status -sb
   ```

---

## うまくいかないとき

### 作業ツリーに変更があるとき

`update-node.sh` が「サーバー上にコミットされていない変更があります」で止まったときです。
サーバー上でファイルを直接書き換えた・アーカイブで上書きした場合に起きます。

変更が手元のリポジトリに(コミットとして)すでにあるなら、サーバー側は捨てて構いません。
念のため退避してから GitHub の最新に合わせます。

```sh
cd ~
tar czf ~/kamelio-worktree-backup-$(date +%F).tgz --exclude=kamelio/target kamelio
cd ~/kamelio
git reset --hard origin/main   # 変更したファイルを最新に戻す
git clean -fd                  # 追跡していないファイルを消す(target などの無視対象は残る)
git status --short             # 何も出ないこと
bash deploy/update-node.sh
```

サーバー上でしか持っていない変更(運用上の設定など)がある場合は、捨てる前に手元の
リポジトリに取り込んでコミットしてください。ノードの設定(起動オプション)は
`/etc/systemd/system/kamelio-node.service`、拒否リストは `/etc/kamelio/deny-list.txt` で、
どちらもリポジトリの外にあるので、この操作では消えません。

### `cargo build` が失敗するとき

エラーの最後の数行を確かめます。よくある原因:

- **Rust が古い**: `rustup update stable` で更新してから、もう一度実行する
- **メモリ不足で強制終了(`signal: 9, SIGKILL`)**: スワップを足すか、`cargo build --release -p kamelio-node -j 1` で並列数を減らす

ビルドに失敗した場合、スクリプトは入れ替え前に止まるので、動いているノードはそのままです。

### 再起動後に起動しないとき

スクリプトは古いバイナリに戻して再起動します。原因はログで確かめます。

```sh
journalctl -u kamelio-node -n 50 --no-pager
```

起動オプション(`ExecStart`)に、新しい版で名前が変わった・無くなったオプションが無いかを、
`crates/kamelio-node/src/main.rs` 冒頭の「使い方」と見比べます(未知のオプションや値の欠けたフラグがあると、
ノードは終了コード 2 で起動を拒否します)。手で戻すときは次のとおりです。

```sh
sudo install -m755 /usr/local/bin/kamelio-node.prev /usr/local/bin/kamelio-node
sudo systemctl restart kamelio-node
```

### 更新したのに checknode が「未対応」と出るとき

- サーバーで `git log --oneline -1` が手元の最新のコミットと同じか(push 忘れ・pull の失敗)
- `cargo build` が `Finished … in 0.3s` のように一瞬で終わっていないか(ソースが変わって
  いない = 取り込めていない)
- `systemctl status kamelio-node` の起動時刻が、入れ替えた後になっているか
