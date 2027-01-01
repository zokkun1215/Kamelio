import React from "react";
import ReactDOM from "react-dom/client";
import { HashRouter } from "react-router-dom";
import App from "./App";
import { runtime } from "./backend";
import { WebUpdateBanner } from "./components/WebUpdateBanner";
import { startSwUpdateWatch } from "./web/swUpdate";
import { initTheme } from "./theme";
import "./styles/global.css";

initTheme();

// 日本語フォント未導入の最小 Linux 環境でのみ同梱フォールバックを有効にする。
if (
  typeof navigator !== "undefined" &&
  /linux/i.test(navigator.platform || navigator.userAgent) &&
  !/android/i.test(navigator.userAgent)
) {
  document.documentElement.dataset.os = "linux";
}

// Web 版では PWA 用の Service Worker を登録し、更新の検知を始める
// (Tauri デスクトップ版では不要 — あちらは updater が担う)。
if (runtime() === "web") {
  window.addEventListener("load", startSwUpdateWatch);
}

// HashRouter: Tauri のカスタムプロトコル配信でも確実に動くため
ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <HashRouter>
      <WebUpdateBanner />
      <App />
    </HashRouter>
  </React.StrictMode>
);
