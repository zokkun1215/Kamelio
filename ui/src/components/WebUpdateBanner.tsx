import React from "react";
import { Button } from "./Button";
import { Icon } from "./Icon";
import { runtime } from "../backend";
import {
  markAutoReloadNow,
  readLastAutoReloadAt,
  shouldAutoReloadForUpdate,
  subscribeSwUpdate,
  swUpdateAvailable,
} from "../web/swUpdate";
import { useUiStore } from "../store";

const DISMISS_KEY = "kamelio-sw-update-dismissed";

// Web 版の更新バナー。開いたままのタブや PWA は実行中の JS が旧版のままなので、
// Service Worker が新版を検出したらリロードを促す。デスクトップ/Android は
// UpdateNotice(updater)側が担う。ロック画面やオンボーディング中でも出るよう
// AppLayout ではなく main.tsx で App と並べて描画する。
//
// ロック画面にいるときはバナーではなく自動でリロードする(PWA には手動で
// 再読み込みする手段が無く、ロック中ならセッション喪失のコストも無い)。
export function WebUpdateBanner() {
  const [available, setAvailable] = React.useState(swUpdateAvailable());
  const [dismissed, setDismissed] = React.useState(() => {
    try {
      return sessionStorage.getItem(DISMISS_KEY) === "1";
    } catch {
      return false;
    }
  });
  const onboarded = useUiStore((s) => s.onboarded);
  const unlocked = useUiStore((s) => s.unlocked);

  React.useEffect(
    () =>
      subscribeSwUpdate(() => {
        setAvailable(true);
        // 別の更新が来たら閉じた案内を出し直す(セッション内で一度だけ閉じられる)。
        try {
          sessionStorage.removeItem(DISMISS_KEY);
        } catch {
          // 記憶できない環境ではメモリ上の状態だけ戻す
        }
        setDismissed(false);
      }),
    [],
  );

  // ロック画面中の自動リロード。更新の検出・鍵の状態のどちらが先でも条件が
  // 揃った時点で発火する。暴走防止の間隔が空いていないときはバナーに留まる。
  React.useEffect(() => {
    if (!available || runtime() !== "web") return;
    const now = Date.now();
    if (
      !shouldAutoReloadForUpdate({
        onboarded,
        unlocked,
        now,
        lastReloadAt: readLastAutoReloadAt(),
      })
    ) {
      return;
    }
    // 記録できない環境では暴走防止が効かないので自動リロードしない(バナーに留める)
    if (!markAutoReloadNow(now)) return;
    window.location.reload();
  }, [available, onboarded, unlocked]);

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
        boxShadow: "var(--shadow-menu)",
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
        <div style={{ fontWeight: 700, fontSize: 14 }}>新しいバージョンが配信されています</div>
        <div style={{ color: "var(--text-secondary)", fontSize: 13 }}>
          再読み込みすると最新バージョンに切り替わります（ロック画面に戻ります）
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
