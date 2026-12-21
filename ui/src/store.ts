import { create } from "zustand";
import {
  clearMediaNodesCache,
  clearNodeCountsCache,
  clearOwnToggles,
  getBadges,
  getMyProfile,
  type ConversationSummary,
  type MyProfile,
  type NotifInfo,
  type PostInfo,
  type PublicPage,
} from "./backend";
import { reportQuiet } from "./format";

// モジュール単位のセッションキャッシュ(循環参照を避けて resetSession で一括破棄する)。
const sessionResetHooks = new Set<() => void>();
export function onSessionReset(fn: () => void): () => void {
  sessionResetHooks.add(fn);
  return () => {
    sessionResetHooks.delete(fn);
  };
}

// UI 全体の状態。投稿・メッセージなどの内容はホスト(Tauri)が正本で、
// 画面は都度 backend.ts から読み直す。ここに置くのは画面をまたぐ状態と、
// 画面遷移を即座に見せるための短期キャッシュ(ロック・アカウント切り替え時に全破棄)。

interface UiState {
  composeOpen: boolean;
  /** 返信として書くときの返信先。 */
  composeReplyTo: PostInfo | null;
  /** 引用として書くときの引用元。 */
  composeQuote: PostInfo | null;
  /** Web Share Target 等から渡された投稿画面の初期本文。 */
  composeDraft: string | null;
  /** Web Share Target 等から渡された投稿画面の添付ファイル。 */
  composeDraftFiles: File[];
  openCompose: (replyTo?: PostInfo | null) => void;
  openQuote: (quote: PostInfo) => void;
  openComposeWithDraft: (text: string, files?: File[]) => void;
  clearComposeDraftFiles: () => void;
  setComposeOpen: (open: boolean) => void;

  onboarded: boolean;
  unlocked: boolean;
  // サブアカウント追加のためオンボーディングを表示中かどうか。
  addingAccount: boolean;
  setOnboarded: (v: boolean) => void;
  setUnlocked: (v: boolean) => void;
  setAddingAccount: (v: boolean) => void;

  /** アカウント切り替えのたびに増える世代番号(Web でリロードなしに画面を再初期化するため)。 */
  sessionEpoch: number;
  bumpSessionEpoch: () => void;

  /** 自動ロックまでの分数(Settings から更新、App のタイマーが参照)。 */
  lockMins: number;
  setLockMinsState: (mins: number) => void;
  /** 音声スペース参加中(バックグラウンド再生を続けるため自動ロックを抑止する)。 */
  spaceActive: boolean;
  setSpaceActive: (active: boolean) => void;

  /** グループ会話が開いているか(モバイルで FAB と送信欄の重なりを防ぐ)。 */
  groupChatOpen: boolean;
  setGroupChatOpen: (open: boolean) => void;

  /** 自分のプロフィール(ロック解除中だけ)。 */
  me: MyProfile | null;
  refreshMe: () => Promise<void>;

  /** 未読の通知数。 */
  unreadNotifications: number;
  refreshBadges: () => Promise<void>;

  /** 通知一覧の中身が変わったときに増える(通知画面の読み直しの合図)。 */
  notificationsVersion: number;
  bumpNotifications: () => void;

  /** 投稿・反応のたびに増える(タイムラインなどの読み直しの合図)。 */
  feedVersion: number;
  bumpFeed: () => void;

  /** 新着 DM/グループメッセージ受信のたびに増える(会話画面の再読込の合図)。 */
  dmVersion: number;
  bumpDm: () => void;

  /** ホームで選んでいるタブ(詳細画面から戻っても保持する。ロック・切り替えで初期化)。 */
  homeTab: "following" | "public";
  setHomeTab: (tab: "following" | "public") => void;

  /** 未読のある DM・グループ会話の数。 */
  unreadDm: number;
  unreadGroups: number;
  /** ウィンドウタイトル用の重複を除いた未読合計。 */
  unreadTotal: number;

  /** 画面遷移の初回表示を即座に出すためのメモリ内キャッシュ(ロック時に破棄)。 */
  cachedTimeline: PostInfo[] | null;
  setCachedTimeline: (posts: PostInfo[] | null) => void;
  cachedPublic: PublicPage | null;
  setCachedPublic: (page: PublicPage | null) => void;
  cachedConversations: ConversationSummary[] | null;
  setCachedConversations: (items: ConversationSummary[] | null) => void;
  cachedNotifications: NotifInfo[] | null;
  setCachedNotifications: (items: NotifInfo[] | null) => void;

  toast: string | null;
  showToast: (message: string) => void;

  /** ロック・切り替え時に、画面状態を初期化する。 */
  resetSession: () => void;
}

let toastTimer: ReturnType<typeof setTimeout> | undefined;
let sessionGen = 0;

export const useUiStore = create<UiState>((set) => ({
  composeOpen: false,
  composeReplyTo: null,
  composeQuote: null,
  composeDraft: null,
  composeDraftFiles: [],
  openCompose: (replyTo) =>
    set({
      composeOpen: true,
      composeReplyTo: replyTo ?? null,
      composeQuote: null,
      composeDraft: null,
      composeDraftFiles: [],
    }),
  openQuote: (quote) =>
    set({
      composeOpen: true,
      composeReplyTo: null,
      composeQuote: quote,
      composeDraft: null,
      composeDraftFiles: [],
    }),
  openComposeWithDraft: (text, files) =>
    set({
      composeOpen: true,
      composeReplyTo: null,
      composeQuote: null,
      composeDraft: text,
      composeDraftFiles: files ?? [],
    }),
  clearComposeDraftFiles: () => set({ composeDraftFiles: [] }),
  setComposeOpen: (open) =>
    set(
      open
        ? { composeOpen: true }
        : {
            composeOpen: false,
            composeReplyTo: null,
            composeQuote: null,
            composeDraft: null,
            composeDraftFiles: [],
          },
    ),

  // ブラウザ開発ではメイン画面から確認できるよう true 開始。
  onboarded: true,
  unlocked: true,
  addingAccount: false,
  setOnboarded: (v) => set({ onboarded: v }),
  setUnlocked: (v) => set({ unlocked: v }),
  setAddingAccount: (v) => set({ addingAccount: v }),

  sessionEpoch: 0,
  bumpSessionEpoch: () => set((s) => ({ sessionEpoch: s.sessionEpoch + 1 })),

  lockMins: 15,
  setLockMinsState: (mins) => set({ lockMins: mins }),
  spaceActive: false,
  setSpaceActive: (active) => set({ spaceActive: active }),

  groupChatOpen: false,
  setGroupChatOpen: (open) => set({ groupChatOpen: open }),

  me: null,
  refreshMe: async () => {
    const gen = sessionGen;
    try {
      const me = await getMyProfile();
      if (gen === sessionGen) set({ me });
    } catch (e) {
      // ロック中など。表示は前の値のまま(ロック時は resetSession で消す)。
      reportQuiet("getMyProfile", e, "debug");
    }
  },

  unreadNotifications: 0,
  refreshBadges: async () => {
    const gen = sessionGen;
    try {
      const b = await getBadges();
      if (gen === sessionGen) {
        set({
          unreadNotifications: b.notifications,
          unreadDm: b.dm,
          unreadGroups: b.groups,
          unreadTotal: b.total,
        });
      }
    } catch (e) {
      // 取得できなければ前の値のまま。
      reportQuiet("getBadges", e, "debug");
    }
  },

  notificationsVersion: 0,
  bumpNotifications: () => set((s) => ({ notificationsVersion: s.notificationsVersion + 1 })),

  feedVersion: 0,
  bumpFeed: () => set((s) => ({ feedVersion: s.feedVersion + 1 })),

  dmVersion: 0,
  bumpDm: () => set((s) => ({ dmVersion: s.dmVersion + 1 })),

  homeTab: "following",
  setHomeTab: (tab) => set({ homeTab: tab }),
  unreadDm: 0,
  unreadGroups: 0,
  unreadTotal: 0,

  cachedTimeline: null,
  setCachedTimeline: (posts) => set({ cachedTimeline: posts }),
  cachedPublic: null,
  setCachedPublic: (page) => set({ cachedPublic: page }),
  cachedConversations: null,
  setCachedConversations: (items) => set({ cachedConversations: items }),
  cachedNotifications: null,
  setCachedNotifications: (items) => set({ cachedNotifications: items }),

  toast: null,
  showToast: (message) => {
    if (toastTimer) clearTimeout(toastTimer);
    set({ toast: message });
    toastTimer = setTimeout(() => set({ toast: null }), 2600);
  },

  resetSession: () => {
    sessionGen += 1;
    if (toastTimer) {
      clearTimeout(toastTimer);
      toastTimer = undefined;
    }
    clearOwnToggles();
    clearNodeCountsCache();
    clearMediaNodesCache();
    for (const fn of sessionResetHooks) {
      try {
        fn();
      } catch {
        // 1 つの破棄失敗で他を止めない
      }
    }
    set({
      composeOpen: false,
      composeReplyTo: null,
      composeQuote: null,
      composeDraft: null,
      composeDraftFiles: [],
      addingAccount: false,
      groupChatOpen: false,
      lockMins: 15,
      spaceActive: false,
      homeTab: "following",
      unreadDm: 0,
      unreadGroups: 0,
      unreadTotal: 0,
      me: null,
      unreadNotifications: 0,
      cachedTimeline: null,
      cachedPublic: null,
      cachedConversations: null,
      cachedNotifications: null,
      toast: null,
    });
  },
}));

/** 表示用の短い ID(先頭 4 バイト … 末尾 2 バイト)。 */
export function shortId(hex: string): string {
  return hex.length > 16 ? `${hex.slice(0, 8)}…${hex.slice(-4)}` : hex;
}
