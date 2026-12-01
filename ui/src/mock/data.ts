// スキャフォールド用モックデータ。
// 実配線時に Tauri コマンドの実データへ置き換わる。
import type {
  Conversation,
  DirectMessage,
  Group,
  Notification,
  Post,
  User,
} from "../types";

export const me: User = {
  accountId: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
  displayName: "自分のアカウント",
  handle: "a1b2…f890",
  bio: "kamelio を試している。E2EE で守られた分散 SNS。",
  followingCount: 42,
  followerCount: 128,
  verified: false,
};

export const users: User[] = [
  {
    accountId: "b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9001",
    displayName: "佐藤 葵",
    handle: "b2c3…0001",
    bio: "分散技術とプライバシー。写真を撮ります。",
    followingCount: 210,
    followerCount: 1800,
    verified: true,
  },
  {
    accountId: "c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f900102",
    displayName: "Kenji Mori",
    handle: "c3d4…0102",
    bio: "cryptography / rust / running",
    followingCount: 98,
    followerCount: 432,
    verified: true,
  },
  {
    accountId: "d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90010203",
    displayName: "まゆ",
    handle: "d4e5…0203",
    bio: "猫とコーヒーとセキュリティ",
    followingCount: 150,
    followerCount: 210,
    verified: false,
  },
];

export const posts: Post[] = [
  {
    id: "p1",
    author: users[0],
    body: "kamelio のノードを自宅のラズパイに立ててみた。メールボックス方式だから offline でもちゃんと届く。Tor 経由だとメタデータも守られるのが良い。",
    createdAt: Math.floor(Date.now() / 1000) - 7200,
    replyCount: 4,
    repostCount: 12,
    likeCount: 38,
  },
  {
    id: "p2",
    author: users[1],
    body: "ML-KEM-1024 + X25519 のハイブリッド鍵合意、実装が思ったより素直に行った。考慮点は transcript へのバインドくらい。",
    createdAt: Math.floor(Date.now() / 1000) - 18000,
    replyCount: 2,
    repostCount: 8,
    likeCount: 25,
  },
  {
    id: "p3",
    author: users[2],
    body: "検証コードを読み合わせて友達と相互認証した!SAS 6 桁、ちゃんと一致したときの安心感がすごい。",
    createdAt: Math.floor(Date.now() / 1000) - 86400,
    replyCount: 1,
    repostCount: 3,
    likeCount: 17,
  },
];

export const conversations: Conversation[] = [
  {
    id: users[0].accountId,
    peer: users[0],
    lastMessage: "週末のBBQ、鍵交換もやりましょう",
    lastMessageAt: Math.floor(Date.now() / 1000) - 3600,
    unreadCount: 2,
    e2ee: true,
  },
  {
    id: users[1].accountId,
    peer: users[1],
    lastMessage: "ラチェットの実装メモを共有します",
    lastMessageAt: Math.floor(Date.now() / 1000) - 20000,
    unreadCount: 0,
    e2ee: true,
  },
];

export const directMessages: DirectMessage[] = [
  {
    id: "m1",
    conversationId: users[0].accountId,
    fromMe: false,
    body: "こんにちは!kamelio つながった?",
    sentAt: Math.floor(Date.now() / 1000) - 4000,
  },
  {
    id: "m2",
    conversationId: users[0].accountId,
    fromMe: true,
    body: "つながったよ。E2EE できてる",
    sentAt: Math.floor(Date.now() / 1000) - 3900,
  },
  {
    id: "m3",
    conversationId: users[0].accountId,
    fromMe: false,
    body: "週末のBBQ、鍵交換もやりましょう",
    sentAt: Math.floor(Date.now() / 1000) - 3600,
  },
];

export const groups: Group[] = [
  {
    id: "g1",
    name: "暗号技術読書会",
    memberCount: 8,
    lastMessage: "来週の章は Triple Ratchet です",
    lastMessageAt: Math.floor(Date.now() / 1000) - 5000,
  },
  {
    id: "g2",
    name: "週末ランニング部",
    memberCount: 5,
    lastMessage: "日曜 7 時に集合で",
    lastMessageAt: Math.floor(Date.now() / 1000) - 30000,
  },
];

export const notifications: Notification[] = [
  {
    id: "n1",
    kind: "verify",
    actor: users[0],
    text: "佐藤 葵 さんと相互検証が完了しました",
    createdAt: Math.floor(Date.now() / 1000) - 1000,
  },
  {
    id: "n2",
    kind: "like",
    actor: users[1],
    text: "あなたの投稿がいいねされました",
    createdAt: Math.floor(Date.now() / 1000) - 5000,
  },
  {
    id: "n3",
    kind: "follow",
    actor: users[2],
    text: "まゆ さんにフォローされました",
    createdAt: Math.floor(Date.now() / 1000) - 40000,
  },
];
