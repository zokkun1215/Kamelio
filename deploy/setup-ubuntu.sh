#!/usr/bin/env bash
# kamelio 公式ノードのセットアップ(Ubuntu 22.04/24.04、x86_64 / aarch64)。
# Oracle Cloud の Ampere A1(aarch64)で動作を想定。docs/deploy-oracle.md を参照。
#
# 使い方(インスタンス上で、リポジトリのルートから):
#   sudo bash deploy/setup-ubuntu.sh <予約済みパブリックIP> [既存ノードの host:port ...]
set -euo pipefail

PUBLIC_IP="${1:?usage: setup-ubuntu.sh <public-ip> [seed ...]}"
shift || true
SEEDS=("$@")
PORT=9393

if [[ $EUID -ne 0 ]]; then
  echo "root で実行してください (sudo)" >&2
  exit 1
fi
# アプリのシードは clearnet の IP リテラルのみ受け付ける(DNS 名・.onion は不可)。
if ! [[ "$PUBLIC_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "パブリック IP は IPv4 リテラルで指定してください: $PUBLIC_IP" >&2
  exit 1
fi

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SUDO_USER_NAME="${SUDO_USER:-ubuntu}"

echo "== 1. 依存パッケージ"
apt-get update -y
apt-get install -y build-essential pkg-config libssl-dev curl git iptables-persistent

echo "== 2. ビルド(初回は 10〜20 分程度)"
if ! sudo -u "$SUDO_USER_NAME" bash -lc 'command -v cargo' >/dev/null; then
  sudo -u "$SUDO_USER_NAME" bash -lc 'curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal'
fi
sudo -u "$SUDO_USER_NAME" bash -lc "cd '$REPO_DIR' && cargo build --release -p kamelio-node"
install -m 0755 "$REPO_DIR/target/release/kamelio-node" /usr/local/bin/kamelio-node

echo "== 3. 専用ユーザーとディレクトリ"
id kamelio >/dev/null 2>&1 || useradd --system --home-dir /var/lib/kamelio --shell /usr/sbin/nologin kamelio
install -d -m 0700 -o kamelio -g kamelio /var/lib/kamelio
install -d -m 0755 /etc/kamelio
[[ -f /etc/kamelio/deny-list.txt ]] || cat > /etc/kamelio/deny-list.txt <<'EOF'
# 配信を拒否する公開物(運用方針に基づく削除要請への対応)。
# 1 行に アカウント ID(64 桁 16 進)= そのアカウントの公開物すべて、
#        または 投稿キー(112 桁 16 進)= 投稿 1 件。'#' 以降はコメント。
# 保存すると 1 分以内にノードへ反映される(再起動は不要)。
EOF

echo "== 4. systemd ユニット"
SEED_ARGS=""
for s in "${SEEDS[@]}"; do SEED_ARGS+=" --seed $s"; done
sed -e "s/203\.0\.113\.10/$PUBLIC_IP/" \
    -e "s#--advertise $PUBLIC_IP:9393#--advertise $PUBLIC_IP:9393${SEED_ARGS}#" \
    "$REPO_DIR/deploy/kamelio-node.service" > /etc/systemd/system/kamelio-node.service
systemctl daemon-reload
systemctl enable --now kamelio-node

echo "== 5. 署名済みノードの自動更新(systemd timer・既定で有効)"
install -m 0755 "$REPO_DIR/deploy/update-node-bin.sh" /usr/local/bin/kamelio-node-update
install -m 0644 "$REPO_DIR/deploy/kamelio-node-update.service" /etc/systemd/system/kamelio-node-update.service
install -m 0644 "$REPO_DIR/deploy/kamelio-node-update.timer" /etc/systemd/system/kamelio-node-update.timer
systemctl daemon-reload
AUTO_UPDATE="${KAMELIO_NODE_AUTO_UPDATE:-1}"
case "${AUTO_UPDATE,,}" in
  0|false|no|off)
    systemctl disable --now kamelio-node-update.timer >/dev/null 2>&1 || true
    echo "自動更新は無効にしました(KAMELIO_NODE_AUTO_UPDATE=0)"
    ;;
  *)
    systemctl enable --now kamelio-node-update.timer
    echo "自動更新を有効にしました(6 時間ごと。無効にするには sudo systemctl disable --now kamelio-node-update.timer)"
    ;;
esac

echo "== 6. OS のファイアウォール(Oracle の Ubuntu イメージは既定で REJECT が入っている)"
if ! iptables -C INPUT -p tcp --dport "$PORT" -m state --state NEW -j ACCEPT 2>/dev/null; then
  # 最初の REJECT 規則より前に入れる(無ければ先頭)。
  POS=$(iptables -L INPUT --line-numbers -n | awk '$2=="REJECT"{print $1; exit}')
  iptables -I INPUT "${POS:-1}" -p tcp --dport "$PORT" -m state --state NEW -j ACCEPT
fi
netfilter-persistent save

echo
echo "完了しました。次を確認してください:"
echo "  - OCI コンソールの VCN セキュリティ・リストで TCP $PORT のイングレスを許可したか"
echo "  - journalctl -u kamelio-node -f にオニオンアドレスが表示されるか(初回は数分)"
echo "  - 手元から: cargo run -p kamelio-net --example listnodes -- $PUBLIC_IP:$PORT"
