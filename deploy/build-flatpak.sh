#!/bin/bash
# build-flatpak.sh — kamelio の flatpak を .deb から組み立てる
# (kamelio-flatpak-build コンテナの中で実行)
#
# 使い方: build-flatpak.sh <deb> <version> <outdir>
# 事前に flathub の org.gnome.Platform/Sdk x86_64/47 が入っていること。
set -euo pipefail

DEB="$1"
VERSION="$2"
OUTDIR="$3"

WORK=/tmp/flatpak-work
rm -rf "$WORK"
mkdir -p "$WORK"

echo "== deb を展開"
mkdir -p "$WORK/stage"
dpkg-deb -x "$DEB" "$WORK/stage"
test -f "$WORK/stage/usr/bin/kamelio-app-host" || { echo "deb に usr/bin/kamelio-app-host がありません"; exit 1; }
test -f "$WORK/stage/usr/lib/kamelio/gstreamer-1.0/libgsttauriasset.so" || { echo "deb に libgsttauriasset.so がありません"; exit 1; }

echo "== バンドル種別マーカーを Flatpak 用(未対応)に付け替える"
# Flatpak は .deb の中身から組み立てるため、そのままだと実行ファイルが deb を名乗り、
# Tauri updater が .deb 用の自動更新(dpkg)を試みてしまう。Flatpak は手動更新のままにするため、
# 同じ長さのマーカー文字列を UNK に置き換える。
sed -i 's/__TAURI_BUNDLE_TYPE_VAR_DEB/__TAURI_BUNDLE_TYPE_VAR_UNK/g' "$WORK/stage/usr/bin/kamelio-app-host"

echo "== extra-libs を集める(GNOME ランタイムに無いトレイ用ライブラリ)"
mkdir -p "$WORK/stage/extra-libs"
for pat in \
  'libayatana-appindicator3.so*' \
  'libayatana-ido3-0.4.so*' \
  'libayatana-indicator3.so*' \
  'libdbusmenu-glib.so*' \
  'libdbusmenu-gtk3.so*' \
  'libxdo.so*'; do
  for lib in /usr/lib/x86_64-linux-gnu/$pat; do
    [ -e "$lib" ] || continue
    case "$lib" in *.a) continue;; esac
    cp -L "$lib" "$WORK/stage/extra-libs/$(basename "$lib")"
  done
done
ls "$WORK/stage/extra-libs/" | head -20
count=$(ls "$WORK/stage/extra-libs/" | wc -l)
if [ "$count" -lt 10 ]; then echo "extra-libs が足りません($count)"; exit 1; fi

echo "== マニフェストを配置"
cp /src/deploy/flatpak/com.kamelio.app.yml /src/deploy/flatpak/com.kamelio.app.desktop /src/deploy/flatpak/com.kamelio.app.metainfo.xml "$WORK/"

echo "== flatpak-builder"
rm -rf /tmp/flatpak-build-dir /tmp/flatpak-repo
flatpak-builder --force-clean --disable-rofiles-fuse --repo=/tmp/flatpak-repo /tmp/flatpak-build-dir "$WORK/com.kamelio.app.yml" 2>&1 | tail -5

echo "== bundle を作る"
mkdir -p "$OUTDIR"
flatpak build-bundle /tmp/flatpak-repo "$OUTDIR/kamelio_${VERSION}_x86_64.flatpak" com.kamelio.app 2>&1 | tail -2
ls -la "$OUTDIR/kamelio_${VERSION}_x86_64.flatpak"
echo FLATPAK-DONE
