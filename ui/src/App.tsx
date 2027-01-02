import React from "react";
import { Routes, Route, Navigate, useNavigate } from "react-router-dom";
import { AppLayout } from "./components/AppLayout";
import { onSessionReset, useUiStore } from "./store";
import { getAutoUnlockStatus, getLockMins, getNotifyOs, getStatus, initAutoUnlockLifecycle, isInviteLink, lockApp, runtime, supportsAutoUnlock, takePendingDeepLink, unlockWithSavedAutoUnlock } from "./backend";
import { listenEngineEvent, resetWebAppStorage } from "./transport";
import { friendlyError, logFailure, reportQuiet } from "./format";
import { stopAndroidSpaceService } from "./spaceAndroidBridge";
import { clearMediaCache } from "./components/Media";
import { clearPostCache } from "./components/PostCard";
import { checkForUpdates, UPDATE_CHECK_INTERVAL_MS, useUpdateStore } from "./updates";
import { Button } from "./components/Button";
import { OnboardingScreen } from "./screens/Onboarding";
import { UnlockScreen } from "./screens/Unlock";
import { HomeScreen } from "./screens/Home";
import { ExploreScreen } from "./screens/Explore";
import { NotificationsScreen } from "./screens/Notifications";
import { MessagesScreen } from "./screens/Messages";
import { ConversationScreen } from "./screens/Conversation";
import { GroupsScreen } from "./screens/Groups";
const SpacesScreen = React.lazy(() =>
  import("./screens/Spaces").then((m) => ({ default: m.SpacesScreen })),
);
const SpaceRoomScreen = React.lazy(() =>
  import("./screens/SpaceRoom").then((m) => ({ default: m.SpaceRoomScreen })),
);

/** 遅延ルートチャンクの読み込み失敗などでアプリ全体が空白にならないようにする。 */
class RouteErrorBoundary extends React.Component<
  { children: React.ReactNode },
  { failed: boolean }
> {
  state = { failed: false };
  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }
  componentDidCatch(error: Error): void {
    logFailure("route render")(error);
  }
  render(): React.ReactNode {
    if (!this.state.failed) return this.props.children;
    return (
      <div
        role="alert"
        className="empty-state"
        style={{ minHeight: "60dvh", display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center" }}
      >
        <strong>画面を読み込めませんでした</strong>
        <p style={{ margin: "0 0 16px" }}>通信状況を確認してから、もう一度お試しください。</p>
        <Button variant="primary" onClick={() => window.location.reload()}>
          再読み込み
        </Button>
      </div>
    );
  }
}
import { ProfileScreen } from "./screens/Profile";
import { SettingsScreen } from "./screens/Settings";
import { PostDetailScreen } from "./screens/PostDetail";
import { UserScreen } from "./screens/User";
import { ListScreen, ListsScreen } from "./screens/Lists";
import { FollowsScreen } from "./screens/Follows";
import { AddScreen } from "./screens/Add";
import { ComposeEntry } from "./screens/ComposeEntry";

interface OsNotification {
  id: string;
  kind: string;
  title: string;
  body: string;
  at: number;
  /** 通知クリック時に開くアプリ内パス(例: `/post/<key>`)。 */
  path?: string;
}

function isSafeInternalPath(path: unknown): path is string {
  return typeof path === "string" && path.startsWith("/") && !path.startsWith("//");
}

async function showWebNotification(
  n: OsNotification,
  isCurrent: () => boolean,
): Promise<void> {
  const path = isSafeInternalPath(n.path) ? n.path : "/notifications";
  const options: NotificationOptions = { body: n.body, tag: n.id, data: { path } };
  const sw = typeof navigator !== "undefined" ? navigator.serviceWorker : undefined;
  if (sw) {
    try {
      // iOS Safari は Service Worker 経由でしか通知を出せないため、registration の
      // 準備を少し待つ。登録されていない環境ではタイムアウトして従来経路へ落とす。
      const reg = await Promise.race([
        sw.ready,
        new Promise<undefined>((resolve) => {
          setTimeout(() => resolve(undefined), 2500);
        }),
      ]);
      if (!isCurrent()) return;
      if (reg && typeof reg.showNotification === "function") {
        await reg.showNotification(n.title, options);
        return;
      }
    } catch {
      // SW 経由が使えなければ Notification 直呼びへフォールバック
    }
  }
  if (!isCurrent()) return;
  if (!("Notification" in window)) return;
  const notification = new Notification(n.title, options);
  notification.onclick = () => {
    window.focus();
    if (path) window.location.hash = `#${path}`;
  };
}

// 同一会話の連投で OS 通知が連発しないよう、同じ通知 id は数秒おさえる。
const osNotificationShownAt = new Map<string, number>();
let desktopNotifyPermission: Promise<boolean> | null = null;
let osNotifChain: Promise<void> = Promise.resolve();
/** セッション(ロック・アカウント切り替え)ごとに進む世代。古い通知を新しいセッションへ出さない。 */
let osNotifEpoch = 0;
/** プロフィール(me)が届く前に届いた OS 通知イベントの保留。アカウント確定後に照合して流す。 */
const pendingOsNotificationPayloads: {
  account: string;
  items: OsNotification[];
  isCancelled: () => boolean;
}[] = [];
const MAX_PENDING_OS_NOTIFICATION_PAYLOADS = 64;
onSessionReset(() => {
  osNotifEpoch += 1;
  pendingOsNotificationPayloads.length = 0;
  osNotificationShownAt.clear();
  osNotifSentTimes.length = 0;
  desktopNotifyPermission = null;
  // リセット前に積まれた処理は世代差で破棄されるので、新しいセッションの通知は待たせない。
  osNotifChain = Promise.resolve();
});

async function desktopNotifyAllowed(): Promise<boolean> {
  let pending = desktopNotifyPermission;
  if (!pending) {
    pending = import("@tauri-apps/plugin-notification")
      .then(async (n) => {
        if (await n.isPermissionGranted()) return true;
        return (await n.requestPermission()) === "granted";
      })
      .catch((e) => {
        // 一時的な IPC/プラグイン失敗を恒久キャッシュしない。
        if (desktopNotifyPermission === pending) desktopNotifyPermission = null;
        throw e;
      });
    desktopNotifyPermission = pending;
  }
  const ok = await pending;
  if (!ok && desktopNotifyPermission === pending) {
    // 拒否を恒久キャッシュせず、後から許可された場合に再確認する。
    desktopNotifyPermission = null;
  }
  return ok;
}

const OS_NOTIF_BURST_WINDOW_MS = 15_000;
const OS_NOTIF_BURST_MAX = 2;
const osNotifSentTimes: number[] = [];

function enqueueOsNotifications(items: OsNotification[]): void {
  // 積んだ時点のセッションを覚えておき、ロック・切り替えをまたいだ通知は出さない。
  const epoch = osNotifEpoch;
  // 同時に呼ばれてもバースト枠の判定と送信が競合しないよう直列化する。
  osNotifChain = osNotifChain
    .then(() => showOsNotifications(items, epoch))
    .catch(logFailure("os notifications"));
}

async function showOsNotifications(items: OsNotification[], epoch: number): Promise<void> {
  if (epoch !== osNotifEpoch) return;
  // アプリのウィンドウが手前でアクティブなときは OS 通知を出さない
  // (起動直後や閲覧中に画面上で通知が連発するのを防ぐ)。
  if (document.visibilityState === "visible" && document.hasFocus()) {
    return;
  }
  const nowMs = Date.now();
  while (osNotifSentTimes.length > 0 && nowMs - osNotifSentTimes[0] > OS_NOTIF_BURST_WINDOW_MS) {
    osNotifSentTimes.shift();
  }
  const candidates: OsNotification[] = [];
  const batchSeen = new Set<string>();
  for (const n of items) {
    if (batchSeen.has(n.id)) continue;
    batchSeen.add(n.id);
    const last = osNotificationShownAt.get(n.id) ?? 0;
    if (nowMs - last < 5000) continue;
    candidates.push(n);
  }
  if (candidates.length === 0) return;

  // 短時間にまとまって届いた場合は最大 2 件までに抑え、それ以上は 1 件の要約へ集約する。
  const remaining = Math.max(0, OS_NOTIF_BURST_MAX - osNotifSentTimes.length);
  let toShow: OsNotification[];
  if (remaining === 0) {
    return;
  } else if (candidates.length > remaining) {
    toShow = [
      {
        id: "digest",
        kind: "digest",
        title: "新しい通知",
        body: `${candidates.length} 件届いています`,
        at: Math.floor(nowMs / 1000),
        path: "/notifications",
      },
    ];
  } else {
    toShow = candidates;
  }

  for (const n of toShow) {
    if (epoch !== osNotifEpoch) return;
    let sent = false;
    try {
      if (runtime() === "web") {
        if (!("Notification" in window) || Notification.permission !== "granted") continue;
        await showWebNotification(n, () => epoch === osNotifEpoch);
        if (epoch !== osNotifEpoch) return;
      } else {
        const allowed = await desktopNotifyAllowed();
        if (epoch !== osNotifEpoch) return;
        if (!allowed) continue;
        const nmod = await import("@tauri-apps/plugin-notification");
        if (epoch !== osNotifEpoch) return;
        nmod.sendNotification({ title: n.title, body: n.body });
        if (epoch !== osNotifEpoch) return;
      }
      sent = true;
    } catch (e) {
      logFailure("os notification")(e);
    }
    if (!sent) continue;
    if (epoch !== osNotifEpoch) return;
    osNotifSentTimes.push(Date.now());
    if (n.id === "digest") {
      for (const item of candidates) osNotificationShownAt.set(item.id, nowMs);
    } else {
      osNotificationShownAt.set(n.id, nowMs);
    }
  }
  if (epoch !== osNotifEpoch) return;
  while (osNotificationShownAt.size > 256) {
    const first = osNotificationShownAt.keys().next().value;
    if (first === undefined) break;
    osNotificationShownAt.delete(first);
  }
}

interface OsNotificationsPayload {
  /** 通知を集めたエンジンのアカウント ID(hex)。別アカウントの通知は出さない。 */
  account: string;
  items: OsNotification[];
}

function isOsNotification(value: unknown): value is OsNotification {
  if (!value || typeof value !== "object") return false;
  const n = value as Record<string, unknown>;
  return (
    typeof n.id === "string" &&
    typeof n.kind === "string" &&
    typeof n.title === "string" &&
    typeof n.body === "string" &&
    typeof n.at === "number" &&
    Number.isFinite(n.at) &&
    (n.path === undefined || typeof n.path === "string")
  );
}

/** アカウント確定後に、保留中の OS 通知のうち現行アカウントのものだけを 1 回流す。
 *  別アカウント向けの古い payload・キャンセル済みリスナーの payload はここで捨てる。 */
function flushPendingOsNotifications(): void {
  if (pendingOsNotificationPayloads.length === 0) return;
  const me = useUiStore.getState().me;
  if (!me || !me.account) return;
  const pending = pendingOsNotificationPayloads.splice(0, pendingOsNotificationPayloads.length);
  for (const p of pending) {
    if (p.isCancelled()) continue;
    if (p.account !== me.account) continue;
    enqueueOsNotifications(p.items);
  }
}

/** エンジンからの OS 通知イベントを受け付け、現行アカウントのものだけをキューへ積む。 */
function handleOsNotificationsEvent(payload: unknown, isCancelled: () => boolean): void {
  if (isCancelled()) return;
  if (!payload || typeof payload !== "object") return;
  const p = payload as Partial<OsNotificationsPayload>;
  if (typeof p.account !== "string" || p.account.length === 0) return;
  if (!Array.isArray(p.items)) return;
  const items: OsNotification[] = [];
  for (const item of p.items) {
    if (!isOsNotification(item)) return;
    items.push(item);
  }
  if (items.length === 0) return;
  const me = useUiStore.getState().me;
  if (!me || !me.account) {
    // プロフィールの読み込みは非同期なので、起動直後に一度だけ届くイベントを捨てない。
    // アカウントが確定したら照合して積む(上限を超えたら古い保留から捨てる)。
    if (pendingOsNotificationPayloads.length >= MAX_PENDING_OS_NOTIFICATION_PAYLOADS) {
      pendingOsNotificationPayloads.shift();
    }
    pendingOsNotificationPayloads.push({ account: p.account, items, isCancelled });
    return;
  }
  flushPendingOsNotifications();
  if (p.account !== me.account) return;
  enqueueOsNotifications(items);
}

// `me` は refreshMe で非同期に届く。保留中のイベントをアカウント確定時に流し込む。
useUiStore.subscribe((state, prev) => {
  if (state.me === prev.me) return;
  flushPendingOsNotifications();
});

/** テスト用: OS 通知キューへ直接積む(セッション破棄で古い通知が出ないことの検証に使う)。 */
export const osNotificationQueueForTest = {
  enqueue: enqueueOsNotifications,
  receive: (payload: unknown, isCancelled?: () => boolean) =>
    handleOsNotificationsEvent(payload, isCancelled ?? (() => false)),
};

export default function App() {
  const pendingNavigateRef = React.useRef<string | null>(null);
  const onboarded = useUiStore((s) => s.onboarded);
  const unlocked = useUiStore((s) => s.unlocked);
  const setOnboarded = useUiStore((s) => s.setOnboarded);
  const setUnlocked = useUiStore((s) => s.setUnlocked);
  const addingAccount = useUiStore((s) => s.addingAccount);
  const sessionEpoch = useUiStore((s) => s.sessionEpoch);
  const resetSession = useUiStore((s) => s.resetSession);
  const setLockMinsState = useUiStore((s) => s.setLockMinsState);
  const spaceActive = useUiStore((s) => s.spaceActive);
  const unreadTotal = useUiStore((s) => s.unreadTotal);
  const navigate = useNavigate();
  const [phase, setPhase] = React.useState<"loading" | "ready" | "error">("loading");
  const [loadError, setLoadError] = React.useState("");
  const [confirmReset, setConfirmReset] = React.useState(false);
  const [resetting, setResetting] = React.useState(false);

  // 起動時に Tauri 側の実状態(Vault の存在・ロック状態)と同期する。
  // Web 版でアクティブな Vault に保存済みの自動解除ラップがある場合は、
  // パスワード画面の前に一度だけ試す(他アカウントへ勝手に切り替えない)。
  // 取得できなかったときは状態を推測せず、再試行の画面を出す。
  const autoUnlockTriedRef = React.useRef(false);
  const loadGenRef = React.useRef(0);
  const load = React.useCallback(() => {
    const gen = ++loadGenRef.current;
    setPhase("loading");
    initAutoUnlockLifecycle();
    getStatus()
      .then(async (st) => {
        if (loadGenRef.current !== gen) return;
        let unlockedNow = st.unlocked;
        if (
          !unlockedNow &&
          st.onboarded &&
          supportsAutoUnlock() &&
          !autoUnlockTriedRef.current
        ) {
          autoUnlockTriedRef.current = true;
          try {
            const saved = await getAutoUnlockStatus("");
            if (loadGenRef.current !== gen) return;
            if (saved.enabled && saved.vaultFile) {
              const res = await unlockWithSavedAutoUnlock(saved.vaultFile);
              unlockedNow = res.ok;
              if (!res.ok) {
                // 自動ロック時間切れ・要因不明でパスワード画面へ進む場合に備え理由を残す。
                reportQuiet("autoUnlock", new Error(res.reason || "unlock failed"), "debug");
              }
            }
          } catch (e) {
            // 自動解除に失敗しても通常のパスワード画面へ進む。
            reportQuiet("autoUnlock", e);
            unlockedNow = false;
          }
        }
        if (loadGenRef.current !== gen) return;
        setOnboarded(st.onboarded);
        setUnlocked(unlockedNow);
        setPhase("ready");
      })
      .catch((e) => {
        if (loadGenRef.current !== gen) return;
        const msg = String(e);
        // ブラウザ版の起動失敗(別タブで使用中・保存領域に非対応など)は理由をそのまま出す。
        setLoadError(
          runtime() === "web"
            ? msg
            : msg.includes("already running") || msg.includes("lock unavailable")
              ? friendlyError(e)
              : "",
        );
        setPhase("error");
      });
  }, [setOnboarded, setUnlocked]);
  React.useEffect(load, [load]);

  // Service Worker の通知クリックから同一ウィンドウへ遷移依頼が届く。
  // ロック中・オンボーディング中は保留し、解除後に移動する。
  React.useEffect(() => {
    if (runtime() !== "web") return;
    const sw = typeof navigator !== "undefined" ? navigator.serviceWorker : undefined;
    if (!sw) return;
    const onMessage = (e: MessageEvent) => {
      const m = e.data;
      if (!m || m.type !== "kamelio-navigate" || typeof m.path !== "string") return;
      const path = isSafeInternalPath(m.path) ? m.path : "/notifications";
      if (!onboarded || !unlocked) {
        pendingNavigateRef.current = path;
        return;
      }
      navigate(path);
    };
    sw.addEventListener("message", onMessage);
    return () => sw.removeEventListener("message", onMessage);
  }, [navigate, onboarded, unlocked, sessionEpoch]);

  React.useEffect(() => {
    if (!onboarded || !unlocked) {
      pendingNavigateRef.current = null;
    }
  }, [sessionEpoch, onboarded, unlocked]);

  React.useEffect(() => {
    if (!onboarded || !unlocked) return;
    const path = pendingNavigateRef.current;
    if (!path) return;
    pendingNavigateRef.current = null;
    navigate(path);
  }, [onboarded, unlocked, sessionEpoch, navigate]);

  // ロック中・オンボーディング中は PWA アイコンの未読バッジを消す。
  React.useEffect(() => {
    if (runtime() !== "web" || (onboarded && unlocked)) return;
    const nav = navigator as Navigator & { clearAppBadge?: () => Promise<void> };
    try {
      const p = nav.clearAppBadge?.();
      if (p && typeof p.catch === "function") void p.catch(() => {});
    } catch {
      // Badging API 非対応
    }
  }, [onboarded, unlocked]);

  // 自動ロック(デスクトップで窓を閉じて設定時間がたったとき)でロック画面に戻す。
  React.useEffect(() => {
    if (runtime() !== "desktop") return;
    let cancelled = false;
    let unlisten: (() => void) | undefined;
    import("@tauri-apps/api/event")
      .then(({ listen }) =>
        listen("session_locked", () => {
          clearMediaCache();
          clearPostCache();
          resetSession();
          setUnlocked(false);
        }),
      )
      .then((u) => {
        if (cancelled) u();
        else unlisten = u;
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [setUnlocked, resetSession]);

  // ロック・アカウント切替時に Android の常駐サービスを確実に止める。
  const prevSessionEpochRef = React.useRef(sessionEpoch);
  React.useEffect(() => {
    if (!unlocked || prevSessionEpochRef.current !== sessionEpoch) {
      stopAndroidSpaceService();
    }
    prevSessionEpochRef.current = sessionEpoch;
  }, [unlocked, sessionEpoch]);

  // 自動ロック(全プラットフォーム): ロック解除中かつ操作しない時間が設定時間続いたら鍵を消す。
  // マウス・キー・タッチの入力を活動とみなし、一定時間なければロックする。
  // オンボーディング中・ロック中は動かさない(作成中の pending を消さないため)。
  // 音声スペース参加中はバックグラウンド再生を続けるため自動ロックを止め、退出後に計時をやり直す。
  React.useEffect(() => {
    if (phase !== "ready" || runtime() === "mock" || !onboarded || !unlocked || spaceActive || addingAccount) return;
    let alive = true;
    let lastActivity = Date.now();
    let firing = false;
    const fire = () => {
      if (firing || !alive) return;
      firing = true;
      // ロックする時点を新しい活動の起点にする。さもないと、ロック解除後の
      // 最初の入力が「期限切れ後の操作」と判定されて即座に再ロックされる。
      lastActivity = Date.now();
      lockApp()
        .then(() => {
          clearMediaCache();
          clearPostCache();
          resetSession();
          setUnlocked(false);
        })
        .catch(logFailure("auto-lock"))
        .finally(() => {
          firing = false;
        });
    };
    const expired = () => {
      const mins = useUiStore.getState().lockMins;
      return mins > 0 && Date.now() - lastActivity >= mins * 60000;
    };
    const onActivity = () => {
      if (expired()) {
        fire();
        return;
      }
      lastActivity = Date.now();
    };
    // 入力を活動とみなす。passive でスクロールの邪魔をしない。
    const events = ["pointerdown", "pointermove", "keydown", "wheel", "touchstart"] as const;
    events.forEach((e) => document.addEventListener(e, onActivity, { passive: true }));
    // 非表示中にタイマーが停止していた場合でも、タブへ戻った瞬間に期限切れを検知してロックする。
    const onVisibility = () => {
      if (document.visibilityState === "visible" && alive && expired()) {
        fire();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    // ロック解除時に 1 回だけ設定を読み、以降は store の lockMins を参照して 15 秒ごとに期限を確認する。
    getLockMins()
      .then((m) => {
        if (alive) setLockMinsState(m);
      })
      .catch(logFailure("getLockMins"));
    const tick = window.setInterval(() => {
      if (alive && expired()) fire();
    }, 15000);
    return () => {
      alive = false;
      events.forEach((e) => document.removeEventListener(e, onActivity));
      document.removeEventListener("visibilitychange", onVisibility);
      window.clearInterval(tick);
    };
  }, [phase, onboarded, unlocked, sessionEpoch, spaceActive, addingAccount, setUnlocked, resetSession, setLockMinsState]);

  React.useEffect(() => {
    if (runtime() !== "desktop" && runtime() !== "android") return;
    // ロック中は Tor 設定を読めないため、更新確認はロック解除後に始める
    // (Tor 接続中のアカウントで起動直後に直接通信して IP が漏れるのを防ぐ)。
    if (phase !== "ready" || !unlocked) return;
    // アカウント切り替え(sessionEpoch 更新)でも更新状態がリセットされるため、
    // effect を張り直して即座に確認する。
    const last = useUpdateStore.getState().lastCheckedAt ?? 0;
    if (last === 0 || Date.now() - last >= UPDATE_CHECK_INTERVAL_MS) {
      void checkForUpdates();
    }
    const timer = window.setInterval(() => void checkForUpdates(), UPDATE_CHECK_INTERVAL_MS);
    const onWake = () => {
      if (document.visibilityState === "hidden") return;
      const last = useUpdateStore.getState().lastCheckedAt ?? 0;
      if (Date.now() - last >= UPDATE_CHECK_INTERVAL_MS) {
        void checkForUpdates();
      }
    };
    document.addEventListener("visibilitychange", onWake);
    window.addEventListener("online", onWake);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onWake);
      window.removeEventListener("online", onWake);
    };
  }, [phase, unlocked, sessionEpoch]);

  // ウィンドウタイトル(ブラウザタブ・OS タスクバー)に未読件数を反映する。
  React.useEffect(() => {
    const total = unlocked && onboarded ? unreadTotal : 0;
    const title = total > 0 ? `(${total}) kamelio` : "kamelio";
    document.title = title;
    if (runtime() === "desktop") {
      void import("@tauri-apps/api/window")
        .then(({ getCurrentWindow }) => getCurrentWindow().setTitle(title))
        .catch(() => {});
    }
  }, [onboarded, unlocked, unreadTotal]);

  // 外部から開かれた `kamelio://` ディープリンクを適切な画面へルーティングする。
  React.useEffect(() => {
    if (phase !== "ready" || runtime() !== "desktop" || !onboarded || !unlocked) return;
    const handleDeepLink = (raw: string) => {
      const trimmed = raw.trim();
      if (!trimmed) return;
      if (isInviteLink(trimmed)) {
        navigate(`/u/${encodeURIComponent(trimmed)}`);
        return;
      }
      const ml = trimmed.match(/^kamelio:\/\/modlist\/?\?(?:.*&)?a=([0-9a-f]{64})(?:&|$)/i);
      if (ml) {
        navigate(`/settings?tab=moderation&modlist=${ml[1].toLowerCase()}`);
      }
    };
    let cancelled = false;
    let unlisten: (() => void) | undefined;
    const consumePending = () => {
      void takePendingDeepLink()
        .then((url) => {
          if (!cancelled && url) handleDeepLink(url);
        })
        .catch(() => {});
    };
    // 必ずリスナーを登録してから保留分を取り出す(登録前に届いたイベントを取りこぼさない)。
    // イベント受信時は payload を直接使わず pending を取り出して消す(同じリンクが
    // ロック解除やアカウント切り替え後に再実行されるのを防ぐ)。
    listenEngineEvent<string>("deep_link", () => {
      if (!cancelled) consumePending();
    })
      .then((u) => {
        if (cancelled) {
          u();
          return;
        }
        unlisten = u;
        consumePending();
      })
      .catch((e) => {
        logFailure("listen deep_link")(e);
        if (!cancelled) consumePending();
      });
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [phase, onboarded, unlocked, sessionEpoch, navigate]);

  // エンジンが集めた新着通知を OS 通知にする(App で 1 箇所)。
  React.useEffect(() => {
    if (phase !== "ready" || runtime() === "mock" || !onboarded || !unlocked) return;
    let cancelled = false;
    let unlisten: (() => void) | undefined;
    const listenerEpoch = osNotifEpoch;
    listenEngineEvent<unknown>("os_notifications", (payload) => {
      if (cancelled || listenerEpoch !== osNotifEpoch) return;
      handleOsNotificationsEvent(payload, () => cancelled || listenerEpoch !== osNotifEpoch);
    })
      .then((u) => {
        if (cancelled) u();
        else unlisten = u;
      })
      .catch(logFailure("listen os_notifications"));
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [phase, onboarded, unlocked, sessionEpoch]);

  // 通知一覧・バッジの即時更新。エンジンが通知の変化(新着・更新・削除)を検知したら
  // 知らせる(poll の結果を待たずに通知タブとバッジを更新する)。
  React.useEffect(() => {
    if (phase !== "ready" || runtime() === "mock" || !onboarded || !unlocked) return;
    let cancelled = false;
    let unlisten: (() => void) | undefined;
    const bumpNotifications = useUiStore.getState().bumpNotifications;
    const refreshBadges = useUiStore.getState().refreshBadges;
    listenEngineEvent<number>("notifications_changed", () => {
      bumpNotifications();
      void refreshBadges();
    })
      .then((u) => {
        if (cancelled) u();
        else unlisten = u;
      })
      .catch(logFailure("listen notifications_changed"));
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [phase, onboarded, unlocked, sessionEpoch]);

  // ブラウザの通知許可は利用者の操作の中でしか求められないため、
  // 通知が有効なら最初の入力のタイミングで 1 回だけ求める。
  React.useEffect(() => {
    if (phase !== "ready" || runtime() !== "web" || !onboarded || !unlocked || !("Notification" in window)) return;
    let enabled = false;
    const ask = () => {
      if (!enabled || Notification.permission !== "default") return;
      void Notification.requestPermission().catch(() => {});
    };
    const sync = (ev: Event) => {
      enabled = (ev as CustomEvent<boolean>).detail;
    };
    getNotifyOs()
      .then((on) => {
        enabled = on;
      })
      .catch(logFailure("getNotifyOs"));
    window.addEventListener("kamelio:notify-os-changed", sync);
    window.addEventListener("pointerdown", ask);
    window.addEventListener("keydown", ask);
    return () => {
      window.removeEventListener("kamelio:notify-os-changed", sync);
      window.removeEventListener("pointerdown", ask);
      window.removeEventListener("keydown", ask);
    };
  }, [phase, onboarded, unlocked, sessionEpoch]);

  if (phase === "loading") {
    return (
      <div
        style={{
          minHeight: "100dvh",
          background: "var(--black)",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          color: "var(--text-secondary)",
          fontSize: 15,
        }}
      >
        読み込み中…
      </div>
    );
  }
  if (phase === "error") {
    return (
      <div
        role="alert"
        style={{
          minHeight: "100dvh",
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          gap: 16,
          padding: 24,
          textAlign: "center",
          background: "var(--black)",
        }}
      >
        <strong style={{ fontSize: 20 }}>アプリの状態を読み込めませんでした</strong>
        <span style={{ color: "var(--text-secondary)", fontSize: 15 }}>
          {loadError || "もう一度試しても直らない場合は、アプリを再起動してください。"}
        </span>
        <Button
          variant="primary"
          onClick={() => (runtime() === "web" ? window.location.reload() : load())}
        >
          再試行
        </Button>
        {runtime() === "web" &&
          (confirmReset ? (
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 12, maxWidth: 420 }}>
              <span style={{ color: "var(--text-secondary)", fontSize: 14, lineHeight: 1.5 }}>
                保存領域を初期化すると、このブラウザに保存されたアカウントのデータはすべて消えます。
                元のアカウントを使い続けるにはリカバリーフレーズが必要です。よろしいですか？
              </span>
              <div style={{ display: "flex", gap: 8 }}>
                <Button variant="secondary" onClick={() => setConfirmReset(false)} disabled={resetting}>
                  やめる
                </Button>
                <Button
                  variant="primary"
                  disabled={resetting}
                  onClick={() => {
                    setResetting(true);
                    resetWebAppStorage().catch(() => setResetting(false));
                  }}
                >
                  {resetting ? "初期化しています…" : "初期化してやり直す"}
                </Button>
              </div>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setConfirmReset(true)}
              style={{ background: "none", border: "none", color: "var(--text-secondary)", fontSize: 13, cursor: "pointer", textDecoration: "underline" }}
            >
              直らない場合: 保存領域を初期化してやり直す
            </button>
          ))}
      </div>
    );
  }

  if (addingAccount) {
    return <OnboardingScreen />;
  }

  if (!onboarded) {
    return (
      <Routes>
        <Route path="*" element={<OnboardingScreen />} />
      </Routes>
    );
  }
  if (!unlocked) {
    return (
      <Routes>
        <Route path="*" element={<UnlockScreen />} />
      </Routes>
    );
  }

  return (
    <RouteErrorBoundary key={sessionEpoch}>
      <Routes>
        <Route element={<AppLayout />}>
        <Route path="/" element={<HomeScreen />} />
        <Route path="/explore" element={<ExploreScreen />} />
        <Route path="/notifications" element={<NotificationsScreen />} />
        <Route path="/messages" element={<MessagesScreen />} />
        <Route path="/messages/:id" element={<ConversationScreen />} />
        <Route path="/groups" element={<GroupsScreen />} />
        <Route
          path="/spaces"
          element={
            <React.Suspense fallback={null}>
              <SpacesScreen />
            </React.Suspense>
          }
        />
        <Route
          path="/spaces/:id"
          element={
            <React.Suspense fallback={null}>
              <SpaceRoomScreen />
            </React.Suspense>
          }
        />
        <Route path="/profile" element={<ProfileScreen />} />
        <Route path="/settings" element={<SettingsScreen />} />
        <Route path="/post/:key" element={<PostDetailScreen />} />
        <Route path="/u/:id" element={<UserScreen />} />
        <Route path="/lists" element={<ListsScreen />} />
        <Route path="/lists/:id" element={<ListScreen />} />
        <Route path="/follows" element={<FollowsScreen />} />
        <Route path="/add" element={<AddScreen />} />
        <Route path="/compose" element={<ComposeEntry />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
      </Routes>
    </RouteErrorBoundary>
  );
}
