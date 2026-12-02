import { create } from "zustand";
import type { DirectMessage, Post } from "./types";
import { directMessages as mockDms, me, posts as mockPosts } from "./mock/data";
import { inTauri } from "./backend";

// 実機(Tauri)ではモックデータを一切シードしない。モックはブラウザ開発用で、
// 実在しない投稿やメッセージが本物に見えると利用者を危険にさらす。
const seedPosts = inTauri() ? [] : mockPosts;
const seedDms = inTauri() ? [] : mockDms;

// UI 全体の状態。スキャフォールド段階ではモック駆動。
// onboarded/unlocked は起動時に Tauri コマンドの実状態と同期する。
// 投稿・DM・フォロー・反応は現状ローカル状態のみ(実配線で Tauri 経由に置き換える)。

interface UiState {
  composeOpen: boolean;
  setComposeOpen: (open: boolean) => void;
  onboarded: boolean;
  unlocked: boolean;
  // サブアカウント追加のためオンボーディングを表示中かどうか。
  addingAccount: boolean;
  setOnboarded: (v: boolean) => void;
  setUnlocked: (v: boolean) => void;
  setAddingAccount: (v: boolean) => void;

  posts: Post[];
  addPost: (body: string) => void;
  toggleReaction: (postId: string, kind: "liked" | "reposted" | "bookmarked") => void;

  following: Record<string, boolean>;
  toggleFollow: (accountId: string) => void;

  dms: DirectMessage[];
  sendDm: (conversationId: string, body: string) => void;

  /** 会話を最後に開いた時刻(秒)。これより前の未読は表示しない。 */
  dmReadAt: Record<string, number>;
  markConversationRead: (conversationId: string) => void;

  toast: string | null;
  showToast: (message: string) => void;

  /** ロック時に、復号済みの内容・反応・下書きなどの画面状態を初期化する。 */
  resetSession: () => void;
}

let toastTimer: ReturnType<typeof setTimeout> | undefined;
let localSeq = 0;
/** ローカルで作った投稿・DM の一意な ID(同一ミリ秒でも衝突しない)。 */
function localId(): string {
  localSeq += 1;
  return `local-${Date.now()}-${localSeq}`;
}

export const useUiStore = create<UiState>((set) => ({
  composeOpen: false,
  setComposeOpen: (open) => set({ composeOpen: open }),
  // ブラウザ開発ではメイン画面から確認できるよう true 開始。
  onboarded: true,
  unlocked: true,
  addingAccount: false,
  setOnboarded: (v) => set({ onboarded: v }),
  setUnlocked: (v) => set({ unlocked: v }),
  setAddingAccount: (v) => set({ addingAccount: v }),

  posts: seedPosts,
  addPost: (body) =>
    set((s) => ({
      posts: [
        {
          id: localId(),
          author: me,
          body,
          createdAt: Math.floor(Date.now() / 1000),
          replyCount: 0,
          repostCount: 0,
          likeCount: 0,
        },
        ...s.posts,
      ],
    })),
  toggleReaction: (postId, kind) =>
    set((s) => ({
      posts: s.posts.map((p) => {
        if (p.id !== postId) return p;
        const on = !p[kind];
        const next: Post = { ...p, [kind]: on };
        if (kind === "liked") next.likeCount = Math.max(0, p.likeCount + (on ? 1 : -1));
        if (kind === "reposted") next.repostCount = Math.max(0, p.repostCount + (on ? 1 : -1));
        return next;
      }),
    })),

  following: {},
  toggleFollow: (accountId) =>
    set((s) => ({ following: { ...s.following, [accountId]: !s.following[accountId] } })),

  dms: seedDms,
  sendDm: (conversationId, body) =>
    set((s) => ({
      dms: [
        ...s.dms,
        {
          id: localId(),
          conversationId,
          fromMe: true,
          body,
          sentAt: Math.floor(Date.now() / 1000),
        },
      ],
    })),

  dmReadAt: {},
  markConversationRead: (conversationId) =>
    set((s) => ({
      dmReadAt: { ...s.dmReadAt, [conversationId]: Math.floor(Date.now() / 1000) },
    })),

  toast: null,
  showToast: (message) => {
    if (toastTimer) clearTimeout(toastTimer);
    set({ toast: message });
    toastTimer = setTimeout(() => set({ toast: null }), 2600);
  },

  resetSession: () =>
    set({
      composeOpen: false,
      posts: seedPosts,
      following: {},
      dms: seedDms,
      dmReadAt: {},
      toast: null,
    }),
}));
