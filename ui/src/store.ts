import { create } from "zustand";
import { getBadges, getMyProfile, type MyProfile, type PostInfo } from "./backend";
import { reportQuiet } from "./format";

// UI 全体の状態。投稿・メッセージなどの内容はホスト(Tauri)が正本で、
// 画面は都度 backend.ts から読み直す。ここに置くのは画面をまたぐ状態だけ。

interface UiState {
  composeOpen: boolean;
  /** 返信として書くときの返信先。 */
  composeReplyTo: PostInfo | null;
  /** 引用として書くときの引用元。 */
  composeQuote: PostInfo | null;
  openCompose: (replyTo?: PostInfo | null) => void;
  openQuote: (quote: PostInfo) => void;
  setComposeOpen: (open: boolean) => void;

  onboarded: boolean;
  unlocked: boolean;
  // サブアカウント追加のためオンボーディングを表示中かどうか。
  addingAccount: boolean;
  setOnboarded: (v: boolean) => void;
  setUnlocked: (v: boolean) => void;
  setAddingAccount: (v: boolean) => void;

  /** 自分のプロフィール(ロック解除中だけ)。 */
  me: MyProfile | null;
  refreshMe: () => Promise<void>;

  /** 未読の通知数。 */
  unreadNotifications: number;
  refreshBadges: () => Promise<void>;

  /** 投稿・反応のたびに増える(タイムラインなどの読み直しの合図)。 */
  feedVersion: number;
  bumpFeed: () => void;

  toast: string | null;
  showToast: (message: string) => void;

  /** ロック・切り替え時に、画面状態を初期化する。 */
  resetSession: () => void;
}

let toastTimer: ReturnType<typeof setTimeout> | undefined;

export const useUiStore = create<UiState>((set) => ({
  composeOpen: false,
  composeReplyTo: null,
  composeQuote: null,
  openCompose: (replyTo) => set({ composeOpen: true, composeReplyTo: replyTo ?? null, composeQuote: null }),
  openQuote: (quote) => set({ composeOpen: true, composeReplyTo: null, composeQuote: quote }),
  setComposeOpen: (open) =>
    set(open ? { composeOpen: true } : { composeOpen: false, composeReplyTo: null, composeQuote: null }),

  // ブラウザ開発ではメイン画面から確認できるよう true 開始。
  onboarded: true,
  unlocked: true,
  addingAccount: false,
  setOnboarded: (v) => set({ onboarded: v }),
  setUnlocked: (v) => set({ unlocked: v }),
  setAddingAccount: (v) => set({ addingAccount: v }),

  me: null,
  refreshMe: async () => {
    try {
      set({ me: await getMyProfile() });
    } catch (e) {
      // ロック中など。表示は前の値のまま(ロック時は resetSession で消す)。
      reportQuiet("getMyProfile", e, "debug");
    }
  },

  unreadNotifications: 0,
  refreshBadges: async () => {
    try {
      const b = await getBadges();
      set({ unreadNotifications: b.notifications });
    } catch (e) {
      // 取得できなければ前の値のまま。
      reportQuiet("getBadges", e, "debug");
    }
  },

  feedVersion: 0,
  bumpFeed: () => set((s) => ({ feedVersion: s.feedVersion + 1 })),

  toast: null,
  showToast: (message) => {
    if (toastTimer) clearTimeout(toastTimer);
    set({ toast: message });
    toastTimer = setTimeout(() => set({ toast: null }), 2600);
  },

  resetSession: () =>
    set({
      composeOpen: false,
      composeReplyTo: null,
      composeQuote: null,
      me: null,
      unreadNotifications: 0,
      toast: null,
    }),
}));

/** 表示用の短い ID(先頭 4 バイト … 末尾 2 バイト)。 */
export function shortId(hex: string): string {
  return hex.length > 16 ? `${hex.slice(0, 8)}…${hex.slice(-4)}` : hex;
}
