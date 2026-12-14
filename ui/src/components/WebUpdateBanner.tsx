import React from "react";
import { Button } from "./Button";
import { Icon } from "./Icon";
import { runtime } from "../backend";
import { subscribeSwUpdate, swUpdateAvailable } from "../web/swUpdate";

const DISMISS_KEY = "kamelio-sw-update-dismissed";

// Web 版の更新バナー。開いたままのタブや PWA は実行中の JS が旧版のままなので、
// Service Worker が新版を検出したらリロードを促す。デスクトップ/Android は
// UpdateNotice(updater)側が担う。ロック画面やオンボーディング中でも出るよう
// AppLayout ではなく main.tsx で App と並べて描画する。
export function WebUpdateBanner() {
  const [available, setAvailable] = React.useState(swUpdateAvailable());
  const [dismissed, setDismissed] = React.useState(() => {
    try {
      return sessionStorage.getItem(DISMISS_KEY) === "1";
    } catch {
      return false;
    }
  });

  React.useEffect(
    () =>
      subscribeSwUpdate(() => {
        setAvailable(true);
        // 別の更新が来たら閉じた案内を出し直す(セッション内で一度だけ閉じられる)
      }),
    [],
  );

  if (runtime() !== "web" || !available || dismissed) return null;

  const dismiss = () => {
    try {
      sessionStorage.setItem(DISMISS_KEY, "1");
    } catch {
      // 記憶できなくてもその場で消えるだけにする
    }
    setDismissed(true);
  };

  return (
    <div
      role="region"
      aria-label="アプリの更新"
      style={{
        position: "fixed",
        top: 12,
        left: "50%",
        transform: "translateX(-50%)",
        width: "min(560px, calc(100vw - 32px))",
        zIndex: 500,
        backgroundColor: "var(--elevated)",
        border: "1px solid var(--border)",
        borderRadius: "var(--radius-card)",
        boxShadow: "0 8px 28px rgba(0,0,0,0.45)",
        padding: 12,
        display: "flex",
        alignItems: "center",
        gap: 10,
      }}
    >
      <span style={{ color: "var(--blue)", display: "inline-flex", flexShrink: 0 }}>
        <Icon name="refresh" size={20} />
      </span>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontWeight: 700, fontSize: 14 }}>新しい版が配信されています</div>
        <div style={{ color: "var(--text-secondary)", fontSize: 13 }}>
          再読み込みすると最新の版に切り替わります(ロック画面に戻ります)
        </div>
      </div>
      <Button
        style={{ height: 32, fontSize: 13, flexShrink: 0 }}
        onClick={() => window.location.reload()}
      >
        更新する
      </Button>
      <button
        type="button"
        aria-label="更新の案内を閉じる"
        onClick={dismiss}
        style={{
          background: "none",
          border: "none",
          color: "var(--text-secondary)",
          cursor: "pointer",
          display: "flex",
          padding: 4,
          flexShrink: 0,
        }}
      >
        <Icon name="close" size={16} />
      </button>
    </div>
  );
}
