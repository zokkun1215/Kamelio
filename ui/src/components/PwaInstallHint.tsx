import React from "react";
import { runtime } from "../transport";

// web 版をアプリのように使うための PWA インストール案内。
// ブラウザの保存領域は掃除で消えうるが、インストール済み PWA の領域は保持されやすい。
// Chrome/Edge は beforeinstallprompt 経由でワンクリック、それ以外(iOS Safari など)は手順を案内する。

interface BeforeInstallPromptEvent extends Event {
  prompt(): Promise<void>;
  userChoice: Promise<{ outcome: "accepted" | "dismissed" }>;
}

let capturedPrompt: BeforeInstallPromptEvent | null = null;
const listeners = new Set<() => void>();

if (typeof window !== "undefined") {
  window.addEventListener("beforeinstallprompt", (e) => {
    // ブラウザ既定のミニバーを出さず、こちらのタイミングで案内する。
    e.preventDefault();
    capturedPrompt = e as BeforeInstallPromptEvent;
    for (const l of listeners) l();
  });
  window.addEventListener("appinstalled", () => {
    capturedPrompt = null;
    for (const l of listeners) l();
  });
}

function isInstalled(): boolean {
  if (typeof window === "undefined") return false;
  if (window.matchMedia("(display-mode: standalone)").matches) return true;
  // iOS Safari は display-mode が効かないことがあるため navigator.standalone も見る。
  const nav = window.navigator as { standalone?: boolean };
  return nav.standalone === true;
}

function isIos(): boolean {
  if (typeof navigator === "undefined") return false;
  return /iP(hone|ad|od)/.test(navigator.userAgent);
}

/** web 版の入り口画面に出す PWA インストール案内。インストール済み・web 以外では何も描画しない。 */
export function PwaInstallHint() {
  const [installable, setInstallable] = React.useState(capturedPrompt !== null);
  React.useEffect(() => {
    const update = () => setInstallable(capturedPrompt !== null);
    listeners.add(update);
    return () => {
      listeners.delete(update);
    };
  }, []);

  if (runtime() !== "web" || isInstalled()) return null;

  const body = isIos()
    ? "共有ボタンから「ホーム画面に追加」を選ぶと、アプリのように使えます。ブラウザのデータ削除でアカウント情報が消える心配も減ります。"
    : "ホーム画面やアプリ一覧に追加すると、アプリのように使えます。ブラウザのデータ削除でアカウント情報が消える心配も減ります。";

  return (
    <div
      style={{
        marginTop: 24,
        padding: "14px 16px",
        border: "1px solid var(--text-secondary)",
        borderRadius: 12,
        maxWidth: 340,
        textAlign: "left",
      }}
    >
      <div style={{ fontSize: 14, fontWeight: 700 }}>ホーム画面に追加できます</div>
      <p style={{ fontSize: 12, color: "var(--text-secondary)", margin: "4px 0 10px", lineHeight: "17px" }}>{body}</p>
      {installable && (
        <button
          type="button"
          onClick={() => {
            const ev = capturedPrompt;
            if (!ev) return;
            capturedPrompt = null;
            setInstallable(false);
            void ev.prompt();
          }}
          style={{
            display: "inline-block",
            background: "var(--blue)",
            color: "#fff",
            border: "none",
            borderRadius: 9999,
            padding: "8px 18px",
            fontSize: 14,
            fontWeight: 700,
            cursor: "pointer",
          }}
        >
          インストール
        </button>
      )}
    </div>
  );
}
