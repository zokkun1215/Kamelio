// アプリ内で自動ダウンロード・自動インストールしてよい Tauri のバンドル種別か。
//
// Tauri updater は `{os}-{arch}-{installer}` の専用エントリを探し、無ければ
// `{os}-{arch}` にフォールバックする。latest.json には Windows NSIS
// (`windows-x86_64`)、Linux AppImage (`linux-x86_64`)、Linux .deb
// (`linux-x86_64-deb`)、Linux .rpm (`linux-x86_64-rpm`) の専用エントリを載せる。
// Flatpak / pacman / MSI / app など専用エントリの無い形式は、別の成果物を拾って
// 失敗しないよう手動ダウンロード案内にフォールバックする。
export function canAutoInstallBundle(bundleType: string | null | undefined): boolean {
  return bundleType === "nsis" || bundleType === "appimage" || bundleType === "deb" || bundleType === "rpm";
}
