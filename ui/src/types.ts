// kamelio UI のドメインモデル(スキャフォールド段階)
// Rust コアの型に対応: AccountId/Post/DM など。配線時に Tauri コマンド経由で
// 実データに置き換わる。

export interface User {
  accountId: string; // hex の AccountId(32B)
  displayName: string;
  handle: string; // @なしの短縮表示用
  bio?: string;
  followingCount: number;
  followerCount: number;
  verified: boolean; // 検証コード(§14)で相互検証済みか
}

export interface Post {
  id: string;
  author: User;
  body: string;
  createdAt: number; // epoch secs
  replyCount: number;
  repostCount: number;
  likeCount: number;
  liked?: boolean;
  reposted?: boolean;
  bookmarked?: boolean;
  replyTo?: string; // 返信先 post id
}

export interface Conversation {
  id: string; // peer の accountId
  peer: User;
  lastMessage: string;
  lastMessageAt: number;
  unreadCount: number;
  e2ee: boolean; // 常に true(DM はすべて E2EE)が UI 上の確認用
}

export interface DirectMessage {
  id: string;
  conversationId: string;
  fromMe: boolean;
  body: string;
  sentAt: number;
  expireAfterSecs?: number; // 自動削除(§22)
  viewOnce?: boolean;
}

export interface Group {
  id: string;
  name: string;
  memberCount: number;
  lastMessage: string;
  lastMessageAt: number;
}

export interface Notification {
  id: string;
  kind: "follow" | "like" | "reply" | "mention" | "verify";
  actor: User;
  text: string;
  createdAt: number;
}
