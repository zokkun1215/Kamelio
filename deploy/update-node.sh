#!/usr/bin/env bash
# 稼働中のノードを GitHub の最新に更新する。docs/update-node.md を参照。
#
# 使い方(サーバー上で、リポジトリのルートから。root ではなく ubuntu ユーザーで):
#   bash deploy/update-node.sh
#
# やること: 作業ツリーが綺麗か確かめる → git pull → ビルド → 古いバイナリを退避して
# 入れ替え → 再起動 → 起動し続けているか確かめる(落ちたら古いバイナリに戻す)。
set -euo pipefail

BIN=/usr/local/bin/kamelio-node
SERVICE=kamelio-node
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_DIR"

if [[ $EUID -eq 0 ]]; then
  echo "root ではなく、リポジトリの持ち主(ubuntu)で実行してください(sudo は必要な所だけ使います)" >&2
  exit 1
fi

echo "== 1. 作業ツリーの確認"
# サーバー上でファイルを直接書き換えると git pull がぶつかる。変更があれば止める。
if [[ -n "$(git status --porcelain)" ]]; then
  echo "サーバー上にコミットされていない変更があります。更新を中止しました:" >&2
  git status --short | head -20 >&2
  echo "docs/update-node.md の「作業ツリーに変更があるとき」を参照してください" >&2
  exit 1
fi

echo "== 2. 取り込み"
before="$(git rev-parse --short HEAD)"
git pull --ff-only
after="$(git rev-parse --short HEAD)"
echo "$before -> $after"
git log --oneline -1

echo "== 3. ビルド(1 OCPU だと十数分かかることがあります)"
# rustup の cargo は ~/.profile/~/.bashrc 経由で PATH に乗るが、ssh の非対話実行では
# 読まれないか途中で抜ける(Ubuntu 既定の .bashrc は非対話だと先頭で return する)。
# 見つからないときだけ rustup の環境を読む。
if ! command -v cargo >/dev/null 2>&1 && [[ -f "$HOME/.cargo/env" ]]; then
  . "$HOME/.cargo/env"
fi
cargo build --release -p kamelio-node

echo "== 4. 入れ替えと再起動"
# 古いバイナリを残しておき、起動しなければ戻す。
if [[ -f "$BIN" ]]; then
  sudo cp -p "$BIN" "$BIN.prev"
fi
sudo install -m755 target/release/kamelio-node "$BIN"
sudo systemctl restart "$SERVICE"

echo "== 5. 起動の確認(10 秒待つ)"
sleep 10
if systemctl is-active --quiet "$SERVICE"; then
  systemctl status "$SERVICE" --no-pager | head -5
  echo "更新しました($after)。手元から docs/update-node.md の「確かめる」を実行してください"
else
  echo "起動しませんでした。直近のログ:" >&2
  journalctl -u "$SERVICE" -n 30 --no-pager >&2 || true
  if [[ -f "$BIN.prev" ]]; then
    echo "古いバイナリに戻して再起動します" >&2
    sudo install -m755 "$BIN.prev" "$BIN"
    sudo systemctl restart "$SERVICE"
  fi
  exit 1
fi
