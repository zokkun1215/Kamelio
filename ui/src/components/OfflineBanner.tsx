import React from "react";

/** navigator.onLine を購読する(オンライン復帰時の表示切替用)。 */
export function useOnlineStatus(): boolean {
  const [online, setOnline] = React.useState(() =>
    typeof navigator === "undefined" ? true : navigator.onLine !== false,
  );
  React.useEffect(() => {
    const on = () => setOnline(true);
    const off = () => setOnline(false);
    window.addEventListener("online", on);
    window.addEventListener("offline", off);
    setOnline(navigator.onLine !== false);
    return () => {
      window.removeEventListener("online", on);
      window.removeEventListener("offline", off);
    };
  }, []);
  return online;
}

/** オフライン中に画面下部へ出す控えめなバナー。live region を常時マウントして読み上げを確実にする。 */
export function OfflineBanner() {
  const online = useOnlineStatus();
  return (
    <div
      role="status"
      aria-live="polite"
      aria-atomic="true"
      style={{
        position: "fixed",
        bottom: "calc(16px + env(safe-area-inset-bottom, 0px))",
        left: "50%",
        transform: "translateX(-50%)",
        width: "min(480px, calc(100vw - 24px))",
        zIndex: 450,
        pointerEvents: "none",
      }}
    >
      {!online && (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 8,
            padding: "8px 12px",
            borderRadius: "var(--radius-card)",
            border: "1px solid var(--border)",
            backgroundColor: "var(--elevated)",
            boxShadow: "var(--shadow-menu)",
            color: "var(--text-primary)",
            fontSize: 13,
            lineHeight: 1.5,
          }}
        >
          <span
            aria-hidden
            style={{ width: 8, height: 8, borderRadius: "var(--radius-pill)", backgroundColor: "var(--yellow)", flexShrink: 0 }}
          />
          <span>オフラインです。接続が回復すると自動で同期します。</span>
        </div>
      )}
    </div>
  );
}
