// 初回描画前に保存済みの外観設定を <html data-theme> へ適用する(インライン script は CSP で禁止のため外部ファイル)。
// CSP の script-src 'self' で読み込むため、ui/src/theme.ts と同じキー "kamelio.theme" を参照すること。
(function () {
  try {
    var storage = window.localStorage;
    var stored = storage ? storage.getItem("kamelio.theme") : null;
    var mode = stored === "light" || stored === "system" ? stored : "dark";
    var prefersLight =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-color-scheme: light)").matches;
    var resolved = mode === "system" ? (prefersLight ? "light" : "dark") : mode;
    var root = document.documentElement;
    root.dataset.theme = resolved;
    root.style.colorScheme = resolved;
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", resolved === "light" ? "#ffffff" : "#000000");
    var status = document.querySelector('meta[name="apple-mobile-web-app-status-bar-style"]');
    if (status) {
      status.setAttribute("content", resolved === "light" ? "default" : "black-translucent");
    }
  } catch (e) {
    // ストレージや matchMedia が使えない環境でも、CSS 既定のダークで描画を続ける
  }
})();
