// アプリ内で自動ダウンロード・自動インストールしてよい Tauri のバンドル種別か。
//
// Tauri updater プラグイン自体は .deb / .rpm の自動更新にも対応しているが、
// kamelio の latest.json が自動更新用に載せている Linux 成果物は AppImage
// (`linux-x86_64`) だけ。.deb などでプラグインの check を呼ぶと、プラグインが
// `linux-x86_64` にフォールバックして AppImage を見つけ、それを .deb として
// インストールしようとして失敗する(場合によっては実行ファイルを壊す)。
// 自動更新を許可するのは、latest.json に専用エントリがある Windows NSIS と
// Linux AppImage だけにする。それ以外は手動ダウンロード案内にフォールバックする。
export function canAutoInstallBundle(bundleType: string | null | undefined): boolean {
  return bundleType === "nsis" || bundleType === "appimage";
}
