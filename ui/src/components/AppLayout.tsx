import React from "react";
import { NavLink, Outlet, useMatch } from "react-router-dom";
import { Badge, NAV_ITEMS, Sidebar } from "./Sidebar";
import { RightSidebar } from "./RightSidebar";
import { ComposeModal } from "./ComposeModal";
import { Icon } from "./Icon";
import { useUiStore } from "../store";
import { pollMessages } from "../backend";
import { reportQuiet } from "../format";

// DESIGN.md §5/§8: 3カラムレイアウトとレスポンシブ分岐
// Desktop XL(>=1400): 全表示 / Desktop(1005-1399): 縮小ナビ + 右カラム
// Tablet(688-1004): 縮小ナビのみ / Mobile(<688): ボトムナビ + 投稿ボタン
export function useViewportWidth() {
  const [w, setW] = React.useState(window.innerWidth);
  React.useEffect(() => {
    const onResize = () => setW(window.innerWidth);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);
  return w;
}

// モバイルのボトムナビは 6 項目(プロフィールはホーム見出しのアバターから)。
const MOBILE_NAV = NAV_ITEMS.filter((n) => n.to !== "/profile" && n.to !== "/lists");

export function AppLayout() {
  const width = useViewportWidth();
  const mobile = width < 688;
  // 会話画面では入力欄が画面下端に来るため、モバイルのボトムナビと投稿ボタンを出さない。
  const inConversation = useMatch("/messages/:id") !== null;
  const showMobileChrome = mobile && !inConversation;
  const collapsed = width < 1400;
  const showRight = width >= 1005;
  const composeOpen = useUiStore((s) => s.composeOpen);
  const setComposeOpen = useUiStore((s) => s.setComposeOpen);
  const toast = useUiStore((s) => s.toast);
  const showToast = useUiStore((s) => s.showToast);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const refreshBadges = useUiStore((s) => s.refreshBadges);
  const unread = useUiStore((s) => s.unreadNotifications);

  // 自分のプロフィール(サイドバー・投稿欄に出す)。
  React.useEffect(() => {
    void refreshMe();
  }, [refreshMe]);

  // DM のバックグラウンド受信。画面に関係なく 15 秒間隔で巡回し、
  // 新着があれば知らせる(会話画面ではさらに高速なポーリングが走る)。
  // 通知(いいね・返信・招待など)の未読数も同じ周期で取り直す。
  React.useEffect(() => {
    let alive = true;
    const poll = async () => {
      try {
        const r = await pollMessages();
        if (alive && r.received > 0) {
          showToast(`新しいメッセージが ${r.received} 件届きました`);
        }
      } catch (e) {
        // ノード未設定・オフライン等。画面には出さず、15 秒ごとなので debug で残す。
        reportQuiet("pollMessages", e, "debug");
      }
      if (alive) void refreshBadges();
    };
    void poll();
    const t = setInterval(() => void poll(), 15000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [showToast, refreshBadges]);

  return (
    <div style={{ display: "flex", justifyContent: "center", minHeight: "100vh" }}>
      {!mobile && <Sidebar collapsed={collapsed} />}
      <main
        style={{
          width: "100%",
          maxWidth: "var(--content-width)",
          minWidth: 0,
          borderLeft: mobile ? "none" : "1px solid var(--border)",
          borderRight: mobile ? "none" : "1px solid var(--border)",
          minHeight: "100vh",
          paddingBottom: showMobileChrome ? 56 : 0,
        }}
      >
        <Outlet />
      </main>
      {showRight && <RightSidebar />}

      {showMobileChrome && (
        <>
          <button
            aria-label="投稿する"
            className="fab"
            onClick={() => setComposeOpen(true)}
            style={{ position: "fixed", right: 16, bottom: 72, width: 56, height: 56, zIndex: 300 }}
          >
            <Icon name="compose" size={24} />
          </button>
          <nav
            aria-label="メインメニュー"
            style={{
              position: "fixed",
              left: 0,
              right: 0,
              bottom: 0,
              height: 56,
              display: "flex",
              justifyContent: "space-around",
              alignItems: "center",
              backgroundColor: "rgba(0,0,0,0.85)",
              backdropFilter: "blur(12px)",
              borderTop: "1px solid var(--border)",
              zIndex: 300,
            }}
          >
            {MOBILE_NAV.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                aria-label={item.label}
                style={{ color: "var(--text-primary)", padding: 12, display: "flex" }}
              >
                {({ isActive }) => (
                  <span style={{ position: "relative", display: "flex" }}>
                    <Icon name={item.icon} size={24} strokeWidth={isActive ? 2.4 : 1.8} />
                    {item.to === "/notifications" && unread > 0 && <Badge count={unread} />}
                  </span>
                )}
              </NavLink>
            ))}
          </nav>
        </>
      )}

      {composeOpen && <ComposeModal />}
      {toast && (
        <div role="status" aria-live="polite" className="toast" style={{ bottom: showMobileChrome ? 80 : 24 }}>
          {toast}
        </div>
      )}
    </div>
  );
}
