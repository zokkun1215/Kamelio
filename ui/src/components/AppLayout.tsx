import React from "react";
import { NavLink, Outlet, useMatch } from "react-router-dom";
import { Badge, NAV_ITEMS, Sidebar } from "./Sidebar";
import { RightSidebar } from "./RightSidebar";
import { ComposeModal } from "./ComposeModal";
import { UpdateNotice } from "./UpdateNotice";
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
  // 会話画面・グループ会話画面では入力欄が画面下端に来るため、モバイルのボトムナビと投稿ボタンを出さない。
  const inConversation = useMatch("/messages/:id") !== null;
  const groupChatOpen = useUiStore((s) => s.groupChatOpen);
  const showMobileChrome = mobile && !inConversation && !groupChatOpen;
  const collapsed = width < 1400;
  const showRight = width >= 1005;
  const composeOpen = useUiStore((s) => s.composeOpen);
  const setComposeOpen = useUiStore((s) => s.setComposeOpen);
  const toast = useUiStore((s) => s.toast);
  const showToast = useUiStore((s) => s.showToast);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const refreshBadges = useUiStore((s) => s.refreshBadges);
  const bumpDm = useUiStore((s) => s.bumpDm);
  const unread = useUiStore((s) => s.unreadNotifications);
  const unreadDm = useUiStore((s) => s.unreadDm);
  const unreadGroups = useUiStore((s) => s.unreadGroups);

  // 自分のプロフィール(サイドバー・投稿欄に出す)。
  React.useEffect(() => {
    void refreshMe();
  }, [refreshMe]);

  // DM・グループの単一直列ポーラー。重複実行を防ぎつつ、会話中は 8 秒・それ以外は 15 秒間隔で巡回する。
  // 新着があれば dmVersion を進めて開いている会話画面に再読込を促す。
  const activeChat = inConversation || groupChatOpen;
  const activeChatRef = React.useRef(activeChat);
  activeChatRef.current = activeChat;
  React.useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const poll = async () => {
      try {
        const r = await pollMessages();
        if (alive && (r.received > 0 || r.read_receipts_advanced)) {
          // 既読水位だけの制御メッセージでも既読表示が変わるので版は進める。
          // ただし新着本文ではないので、件数のトーストは received だけを見る。
          bumpDm();
          if (r.received > 0 && !activeChatRef.current) {
            showToast(`新しいメッセージが ${r.received} 件届きました`);
          }
        }
      } catch (e) {
        // ノード未設定・オフライン等。画面には出さず debug で残す。
        reportQuiet("pollMessages", e, "debug");
      }
      if (!alive) return;
      void refreshBadges();
      timer = setTimeout(() => void poll(), activeChatRef.current ? 8000 : 15000);
    };
    void poll();
    return () => {
      alive = false;
      if (timer !== undefined) clearTimeout(timer);
    };
  }, [showToast, refreshBadges, bumpDm]);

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
                    {item.to === "/messages" && unreadDm > 0 && <Badge count={unreadDm} />}
                    {item.to === "/groups" && unreadGroups > 0 && <Badge count={unreadGroups} />}
                  </span>
                )}
              </NavLink>
            ))}
          </nav>
        </>
      )}

      {composeOpen && <ComposeModal />}
      <UpdateNotice />
      {toast && (
        <div role="status" aria-live="polite" className="toast" style={{ bottom: showMobileChrome ? 80 : 24 }}>
          {toast}
        </div>
      )}
    </div>
  );
}
