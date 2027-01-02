#!/usr/bin/env bash
# kamelio-node を GitHub Releases の署名済みビルド済みバイナリで素早く更新する。
# Rust ビルド不要・数秒で完了し、minisign 署名＋SHA-256 検証＋起動失敗時の自動ロールバック付き。
#
# 使い方:
#   sudo bash deploy/update-node-bin.sh                  # 最新版を確認し、新しければ更新
#   sudo bash deploy/update-node-bin.sh --check          # 更新があるか確認するだけ
#   sudo bash deploy/update-node-bin.sh --version v0.2.10 # 指定バージョンへ更新
#
# 自動更新(systemd timer)は setup-ubuntu.sh / update-node.sh が既定で有効にする。
# 手動で有効にする場合:
#   sudo install -m755 deploy/update-node-bin.sh /usr/local/bin/kamelio-node-update
#   sudo cp deploy/kamelio-node-update.service deploy/kamelio-node-update.timer /etc/systemd/system/
#   sudo systemctl daemon-reload
#   sudo systemctl enable --now kamelio-node-update.timer
set -euo pipefail

BIN="${KAMELIO_NODE_BIN:-/usr/local/bin/kamelio-node}"
SERVICE="${KAMELIO_NODE_SERVICE:-kamelio-node}"
REPO="${KAMELIO_NODE_REPO:-zokkun1215/Kamelio}"
# ノード用の minisign 公開鍵(秘密ではない)。新しいノード署名鍵へ切り替えたノードでは
# KAMELIO_NODE_MINISIGN_PUBKEY / KAMELIO_NODE_PUBKEY / --pubkey のいずれかで明示する。
# 未設定なら root 所有の設定ファイルがあればそれを使い、無ければ旧デスクトップ updater 鍵。
PUBKEY="${KAMELIO_NODE_PUBKEY:-${KAMELIO_NODE_MINISIGN_PUBKEY:-}}"
PUBKEY_FILE="${KAMELIO_NODE_PUBKEY_FILE:-/etc/kamelio/update-node.pub}"
DEFAULT_PUBKEY="RWQ/ciu+PVjooVPy1WwApKXwIlDm9wX2cZ+2h8aJ78LCWkhTjWcmuPHm"
CHECK_ONLY=0
TARGET_TAG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) CHECK_ONLY=1; shift ;;
    --version) TARGET_TAG="${2:?--version requires a tag (e.g. v0.2.10)}"; shift 2 ;;
    --pubkey) PUBKEY="${2:?--pubkey requires a minisign public key}"; shift 2 ;;
    --repo) REPO="${2:?--repo requires owner/repo}"; shift 2 ;;
    -h|--help)
      sed -n '2,15p' "$0"
      exit 0
      ;;
    *)
      echo "update-node-bin: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

# リリースに同梱された鍵やダウンロードしただけの値を信用しない。公開鍵は
# 環境変数・引数・root 所有のローカル設定ファイル(改ざん不可)の明示的な指定だけを使う。
if [[ -z "$PUBKEY" && -e "$PUBKEY_FILE" ]]; then
  if [[ -L "$PUBKEY_FILE" || ! -f "$PUBKEY_FILE" ]]; then
    echo "update-node-bin: refusing $PUBKEY_FILE: must be a regular root-owned file" >&2
    exit 1
  fi
  if [[ "$(stat -c '%u' "$PUBKEY_FILE" 2>/dev/null || echo unknown)" != "0" ]]; then
    echo "update-node-bin: refusing $PUBKEY_FILE: not owned by root" >&2
    exit 1
  fi
  if [[ -n "$(find "$PUBKEY_FILE" -maxdepth 0 -perm /022 -print 2>/dev/null || true)" ]]; then
    echo "update-node-bin: refusing $PUBKEY_FILE: group/world writable" >&2
    exit 1
  fi
  PUBKEY="$(awk 'tolower($0) !~ /^[[:space:]]*untrusted comment:/ && $0 !~ /^[[:space:]]*$/ { gsub(/[[:space:]]/, ""); print; exit }' "$PUBKEY_FILE")"
  if [[ -z "$PUBKEY" ]]; then
    echo "update-node-bin: $PUBKEY_FILE has no minisign public key" >&2
    exit 1
  fi
fi
if [[ -n "$PUBKEY" ]]; then
  if ! [[ "$PUBKEY" =~ ^[A-Za-z0-9+/=]{40,}$ ]]; then
    echo "update-node-bin: invalid minisign public key (expected single-line base64 key)" >&2
    exit 1
  fi
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="aarch64" ;;
  *)
    echo "update-node-bin: unsupported architecture: $(uname -m)" >&2
    exit 1
    ;;
esac

if [[ -z "$TARGET_TAG" ]]; then
  API_URL="https://api.github.com/repos/${REPO}/releases/latest"
  TARGET_TAG="$(curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 10 --max-time 30 "$API_URL" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)"
  if [[ -z "$TARGET_TAG" ]]; then
    echo "update-node-bin: could not determine latest release tag from $API_URL" >&2
    exit 1
  fi
fi

if ! [[ "$TARGET_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$ ]]; then
  echo "update-node-bin: invalid release tag: $TARGET_TAG" >&2
  exit 1
fi

# $1 が $2 より新しい semver か(v なし、core は X.Y.Z、-pre 形式)。
semver_gt() {
  local a="$1" b="$2"
  local a_core="${a%%-*}" b_core="${b%%-*}"
  local a_pre="" b_pre=""
  [[ "$a" == *-* ]] && a_pre="${a#*-}"
  [[ "$b" == *-* ]] && b_pre="${b#*-}"
  local -a ac bc
  IFS=. read -r -a ac <<< "$a_core"
  IFS=. read -r -a bc <<< "$b_core"
  local i
  for ((i = 0; i < 3; i++)); do
    if ((10#${ac[i]:-0} != 10#${bc[i]:-0})); then
      ((10#${ac[i]:-0} > 10#${bc[i]:-0}))
      return
    fi
  done
  if [[ -z "$a_pre" && -z "$b_pre" ]]; then return 1; fi
  if [[ -z "$a_pre" ]]; then return 0; fi
  if [[ -z "$b_pre" ]]; then return 1; fi
  local -a ap bp
  IFS=. read -r -a ap <<< "$a_pre"
  IFS=. read -r -a bp <<< "$b_pre"
  local len=${#ap[@]}
  (( ${#bp[@]} > len )) && len=${#bp[@]}
  for ((i = 0; i < len; i++)); do
    local x="${ap[i]:-}" y="${bp[i]:-}"
    [[ -z "$x" ]] && return 1
    [[ -z "$y" ]] && return 0
    if [[ "$x" =~ ^[0-9]+$ && "$y" =~ ^[0-9]+$ ]]; then
      if ((10#$x != 10#$y)); then
        ((10#$x > 10#$y))
        return
      fi
    elif [[ "$x" =~ ^[0-9]+$ ]]; then
      return 1
    elif [[ "$y" =~ ^[0-9]+$ ]]; then
      return 0
    elif [[ "$x" != "$y" ]]; then
      [[ "$x" > "$y" ]]
      return
    fi
  done
  return 1
}

CURRENT_VER="none"
if [[ -x "$BIN" ]]; then
  CURRENT_VER="$("$BIN" --version 2>/dev/null | awk '{print $2}' || echo "unknown")"
fi

# リリースビルドは "v0.2.14"、ソースビルドは "0.2.14" のように v の有無が異なる。
# 同じ版を別表記とみなして更新扱いせず、ソースビルドや開発版を古いリリースで
# 上書き(ダウングレード)しないよう、正規化して比較する。
CURRENT_NORM="${CURRENT_VER#v}"
TARGET_NORM="${TARGET_TAG#v}"
if [[ "$CURRENT_NORM" == "$TARGET_NORM" ]]; then
  echo "kamelio-node is already up to date ($CURRENT_VER)"
  exit 0
fi
if [[ "$CURRENT_NORM" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ \
      && "$TARGET_NORM" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  if ! semver_gt "$TARGET_NORM" "$CURRENT_NORM"; then
    echo "kamelio-node is already up to date ($CURRENT_VER >= $TARGET_TAG)"
    exit 0
  fi
fi

echo "kamelio-node update available: ${CURRENT_VER} -> ${TARGET_TAG} (${ARCH})"
if [[ "$CHECK_ONLY" -eq 1 ]]; then
  exit 0
fi

if [[ $EUID -ne 0 ]]; then
  echo "update-node-bin: please run with sudo (needed to install $BIN and restart $SERVICE)" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

BASE_URL="https://github.com/${REPO}/releases/download/${TARGET_TAG}"
TARBALL="kamelio-node-${TARGET_TAG}-linux-${ARCH}.tar.gz"
SUMS="kamelio-node-SHA256SUMS.txt"
SIG="${SUMS}.minisig"

echo "== 1. ダウンロード (${TARGET_TAG}, ${ARCH})"
curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 15 --max-time 120 -o "$TMP/$TARBALL" "${BASE_URL}/${TARBALL}"
curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 15 --max-time 30  -o "$TMP/$SUMS"    "${BASE_URL}/${SUMS}"
curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 15 --max-time 30  -o "$TMP/$SIG"     "${BASE_URL}/${SIG}"

echo "== 2. minisign 署名の検証"
# 既存の kamelio-node に内蔵された検証器(ビルド時に設定した公開鍵または既定鍵)を優先使用し、
# 旧バイナリで未対応の場合のみシステムの minisign コマンドにフォールバックする。
# PUBKEY が明示されていれば旧バイナリにも --pubkey で渡す(鍵の切り替えブートストラップ)。
VERIFY_ARGS=(--verify-minisig "$TMP/$SUMS" "$TMP/$SIG")
if [[ -n "$PUBKEY" ]]; then
  VERIFY_ARGS+=(--pubkey "$PUBKEY")
fi
if [[ -x "$BIN" ]] && "$BIN" "${VERIFY_ARGS[@]}"; then
  :
elif command -v minisign >/dev/null 2>&1; then
  PUB="${PUBKEY:-$DEFAULT_PUBKEY}"
  minisign -V -P "$PUB" -m "$TMP/$SUMS" -x "$TMP/$SIG"
else
  echo "update-node-bin: cannot verify minisign signature (upgrade once from source or install minisign)" >&2
  exit 1
fi

echo "== 3. SHA-256 チェックサムの検証"
(cd "$TMP" && grep -F "  ${TARBALL}" "$SUMS" | sha256sum -c -)

echo "== 4. 展開と入れ替え"
tar -xzf "$TMP/$TARBALL" -C "$TMP" kamelio-node
chmod 755 "$TMP/kamelio-node"
# 新バイナリ自身のバージョンと署名検証が通ることも念のため確認
"$TMP/kamelio-node" --version
"$TMP/kamelio-node" "${VERIFY_ARGS[@]}"

if [[ -f "$BIN" ]]; then
  cp -p "$BIN" "${BIN}.prev"
fi
install -m755 "$TMP/kamelio-node" "$BIN"

if systemctl list-unit-files "${SERVICE}.service" >/dev/null 2>&1; then
  echo "== 5. サービス再起動と稼働確認(10 秒)"
  # set -e 下でも、restart 自体が失敗したときにロールバックへ到達させる。
  restart_ok=0
  if systemctl restart "$SERVICE"; then
    restart_ok=1
  fi
  if [[ "$restart_ok" -eq 1 ]]; then
    sleep 10
  fi
  if [[ "$restart_ok" -eq 1 ]] && systemctl is-active --quiet "$SERVICE"; then
    echo "kamelio-node updated successfully: ${CURRENT_VER} -> ${TARGET_TAG}"
  else
    echo "update-node-bin: $SERVICE failed to start; rolling back" >&2
    journalctl -u "$SERVICE" -n 30 --no-pager >&2 || true
    if [[ -f "${BIN}.prev" ]]; then
      install -m755 "${BIN}.prev" "$BIN"
      systemctl restart "$SERVICE" || true
    fi
    exit 1
  fi
else
  echo "kamelio-node binary updated: ${CURRENT_VER} -> ${TARGET_TAG} (no systemd service found)"
fi
