import React from "react";
import { NavLink, Outlet, useMatch } from "react-router-dom";
import { Badge, Sidebar, navItems } from "./Sidebar";
import { RightSidebar } from "./RightSidebar";
import { ComposeModal } from "./ComposeModal";
import { UpdateNotice } from "./UpdateNotice";
import { OfflineBanner } from "./OfflineBanner";
import { Icon } from "./Icon";
import { useUiStore } from "../store";
import { notifyNetworkRestored, pollMessages, runtime } from "../backend";
import { reportQuiet } from "../format";
import { isEditableEventTarget, shouldOpenCompose } from "../composeShortcut";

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
const MOBILE_NAV = navItems().filter((n) => n.to !== "/profile" && n.to !== "/lists");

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
  const openCompose = useUiStore((s) => s.openCompose);
  const toast = useUiStore((s) => s.toast);
  const showToast = useUiStore((s) => s.showToast);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const refreshBadges = useUiStore((s) => s.refreshBadges);
  const bumpDm = useUiStore((s) => s.bumpDm);
  const unread = useUiStore((s) => s.unreadNotifications);
  const unreadDm = useUiStore((s) => s.unreadDm);
  const unreadGroups = useUiStore((s) => s.unreadGroups);
  const unreadTotal = useUiStore((s) => s.unreadTotal);

  // PWA アイコンの未読バッジ(Badging API。未対応ブラウザでは何もしない)。
  React.useEffect(() => {
    if (runtime() !== "web") return;
    const nav = navigator as Navigator & {
      setAppBadge?: (n?: number) => Promise<void>;
      clearAppBadge?: () => Promise<void>;
    };
    try {
      const p = unreadTotal > 0 ? nav.setAppBadge?.(unreadTotal) : nav.clearAppBadge?.();
      if (p && typeof p.catch === "function") void p.catch(() => {});
    } catch {
      // Badging API 非対応
    }
  }, [unreadTotal]);

  // 自分のプロフィール(サイドバー・投稿欄に出す)。
  React.useEffect(() => {
    void refreshMe();
  }, [refreshMe]);

  // X と同じく、入力欄の外で n キーを押すと新規投稿を開く(返信・引用は開かない)。
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const targetEditable =
        isEditableEventTarget(e.target) || isEditableEventTarget(document.activeElement);
      const modalOpen =
        document.querySelector(
          '[role="dialog"], [role="alertdialog"], [role="menu"], [role="listbox"]',
        ) !== null;
      if (!shouldOpenCompose(e, { targetEditable, composeOpen, modalOpen })) return;
      e.preventDefault();
      openCompose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [composeOpen, openCompose]);

  // DM・グループの単一直列ポーラー。重複実行を防ぎつつ、会話中は 8 秒・それ以外は 15 秒間隔で巡回する。
  // 新着があれば dmVersion を進めて開いている画面に再読込を促す。通知の変化はエンジンからの
  // notifications_changed イベント(App.tsx)で通知タブ・バッジへ反映する。
  // タブへ戻ったとき・オンライン復帰時は次のタイマーを待たずに即巡回し、未検証の通知クレームも
  // 試し直す(forceClaims)。通知タブからの依頼(kamelio:request-poll)も同じ単一ポーラーで処理する。
  const activeChat = inConversation || groupChatOpen;
  const activeChatRef = React.useRef(activeChat);
  activeChatRef.current = activeChat;
  React.useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let running = false;
    let rerun = false;
    let queuedForce = false;
    let morePending = false;
    let fastPolls = 0;
    const FAST_POLL_DELAY_MS = 400;
    const MAX_FAST_POLLS = 8;
    const runPoll = async (forceClaims = false): Promise<void> => {
      if (!alive) return;
      if (running) {
        rerun = true;
        queuedForce = queuedForce || forceClaims;
        return;
      }
      running = true;
      const force = forceClaims || queuedForce;
      queuedForce = false;
      morePending = false;
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      // 非表示のタブでは定期 poll を回さない。ブラウザが裏のタイマーを間引いた直後に
      // 短時間で失敗が積み上がってノードをバックオフさせるのを防ぎ、復帰時に wake で取り直す。
      if (document.visibilityState === "hidden") {
        running = false;
        fastPolls = 0;
        queuedForce = false;
        timer = setTimeout(() => void runPoll(), 15_000);
        return;
      }
      try {
        const r = await pollMessages({ forceClaims: force });
        if (!alive) return;
        morePending = r.deferred_by_cap === true;
        if (r.received > 0 || r.read_receipts_advanced || r.history_purged) {
          // 既読水位だけの制御メッセージや期限切れの消えるメッセージでも表示は変わるので版は進める。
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
      running = false;
      if (rerun) {
        rerun = false;
        const nextForce = queuedForce;
        queuedForce = false;
        void runPoll(nextForce);
      } else if (morePending && fastPolls < MAX_FAST_POLLS) {
        // 1 poll の復号上限で残りがある。バックログは短い間隔で続けて消化するが、
        // 連続回数と最低間隔を有界にして未認証の預け入れで fast loop を固定させない。
        fastPolls += 1;
        timer = setTimeout(() => void runPoll(), FAST_POLL_DELAY_MS);
      } else {
        fastPolls = 0;
        timer = setTimeout(() => void runPoll(), activeChatRef.current ? 8000 : 15000);
      }
    };
    let lastWakeAt = 0;
    const wake = (forceClaims = false) => {
      if (!alive) return;
      const now = Date.now();
      if (now - lastWakeAt < 2_000) {
        // 直前に巡回を始めたばかりなら重ねて走らせない。強制再試行の依頼だけは
        // 実行中の巡回の後に回す(試行の取りこぼしを防ぐ)。
        if (forceClaims && running) {
          queuedForce = true;
          rerun = true;
        }
        return;
      }
      lastWakeAt = now;
      void runPoll(forceClaims);
    };
    // 回線復帰(online)のときだけ、ノードの失敗バックオフを解除してから即巡回する。
    // タブの表示復帰では解除しない(停止ノードが残っているのに何度も再試行し、
    // そのたびにブラウザ版の単一 Worker が詰まるのを防ぐ)。
    const wakeFreshNetwork = () => {
      if (!alive) return;
      void notifyNetworkRestored().finally(() => {
        if (!alive) return;
        lastWakeAt = 0;
        wake(true);
      });
    };
    const onVisibility = () => {
      if (document.visibilityState === "hidden") return;
      wake(true);
    };
    const onFocus = () => wake();
    const onOnline = () => wakeFreshNetwork();
    // ゲートウェイ準備完了ではバックオフを解除しない(回線復帰の online だけ解除する)。
    // ゲートウェイ未確定の間に通信経路が無い失敗は記録しないため、ここでの解除は不要。
    // ただし online と同時に届くと直前の wake に 2 秒スロットルで握られるため、時刻を戻す。
    const onGatewayReady = () => {
      lastWakeAt = 0;
      wake();
    };
    // 通知タブなどから「今すぐ巡回して」と依頼されたら、スロットルを無視して 1 回回す。
    const onRequestPoll = (ev: Event) => {
      if (!alive) return;
      const detail = (ev as CustomEvent<{ forceClaims?: boolean }>).detail;
      lastWakeAt = Date.now();
      void runPoll(detail?.forceClaims === true);
    };
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("focus", onFocus);
    window.addEventListener("online", onOnline);
    window.addEventListener("kamelio:gateway-ready", onGatewayReady);
    window.addEventListener("kamelio:request-poll", onRequestPoll);
    // 起動直後の巡回では、保留中の通知クレームも待ち時間を置かずに確かめ直す
    // (再起動ですぐ見えるのと同じ挙動を、再起動なしで得る)。
    void runPoll(true);
    return () => {
      alive = false;
      if (timer !== undefined) clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("focus", onFocus);
      window.removeEventListener("online", onOnline);
      window.removeEventListener("kamelio:gateway-ready", onGatewayReady);
      window.removeEventListener("kamelio:request-poll", onRequestPoll);
    };
  }, [showToast, refreshBadges, bumpDm]);

  return (
    <div style={{ display: "flex", justifyContent: "center", minHeight: "100dvh" }}>
      <OfflineBanner />
      {!mobile && <Sidebar collapsed={collapsed} />}
      <main
        style={{
          width: "100%",
          maxWidth: "var(--content-width)",
          minWidth: 0,
          borderLeft: mobile ? "none" : "1px solid var(--border)",
          borderRight: mobile ? "none" : "1px solid var(--border)",
          minHeight: "100dvh",
          paddingBottom: showMobileChrome ? "calc(56px + env(safe-area-inset-bottom, 0px))" : 0,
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
            style={{ position: "fixed", right: 16, bottom: "calc(72px + env(safe-area-inset-bottom, 0px))", width: 56, height: 56, zIndex: 300 }}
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
              height: "calc(56px + env(safe-area-inset-bottom, 0px))",
              paddingBottom: "env(safe-area-inset-bottom, 0px)",
              boxSizing: "border-box",
              display: "flex",
              justifyContent: "space-around",
              alignItems: "center",
              backgroundColor: "var(--black)",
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
                style={{ color: "var(--text-primary)", padding: "12px clamp(4px, 3vw, 12px)", display: "flex" }}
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
        <div
          role="status"
          aria-live="polite"
          className="toast"
          style={{ bottom: showMobileChrome ? "calc(80px + env(safe-area-inset-bottom, 0px))" : 24 }}
        >
          {toast}
        </div>
      )}
    </div>
  );
}
