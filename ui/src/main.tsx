import React from "react";
import ReactDOM from "react-dom/client";
import { HashRouter } from "react-router-dom";
import App from "./App";
import { runtime } from "./backend";
import "./styles/global.css";

// 日本語フォント未導入の最小 Linux 環境でのみ同梱フォールバックを有効にする。
if (
  typeof navigator !== "undefined" &&
  /linux/i.test(navigator.platform || navigator.userAgent) &&
  !/android/i.test(navigator.userAgent)
) {
  document.documentElement.dataset.os = "linux";
}

// Web 版では PWA 用の Service Worker を登録する(Tauri デスクトップ版では不要)。
if (runtime() === "web" && typeof navigator !== "undefined" && "serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("./sw.js").catch(() => {});
  });
}

// HashRouter: Tauri のカスタムプロトコル配信でも確実に動くため
ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <HashRouter>
      <App />
    </HashRouter>
  </React.StrictMode>
);
