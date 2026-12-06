// Tauri コマンドのブリッジ。Tauri 環境では実コマンドを呼び、
// ブラウザのみの開発(vite dev)ではモック(mock/data.ts)で代替する。
// 画面はこのモジュールだけを使い、実機とモックで別の経路を持たない。
// 秘密情報(パスワード・フレーズ)はすべてここを通り、UI 側の状態には残さない設計。

import { hasEngine, invoke, runtime } from "./transport";
import * as mock from "./mock/data";

export { runtime };
export type { Runtime } from "./transport";

export interface Status {
  onboarded: boolean;
  unlocked: boolean;
}

/** 本物のエンジン(デスクトップ・Android の Tauri、またはブラウザ版の WebAssembly)があるか。
 *  false はモックで動くブラウザ開発(`npm run dev`)。 */
export const inTauri = hasEngine;

// ---------------------------------------------------------------------------
// アカウント・オンボーディング
// ---------------------------------------------------------------------------

export async function getStatus(): Promise<Status> {
  if (inTauri()) return invoke<Status>("get_status");
  return { onboarded: true, unlocked: true };
}

/// パスワードを忘れたときのやり直し。ロック中に限り、この端末の保存データを消去する。
export async function resetDevice(): Promise<void> {
  if (inTauri()) await invoke("reset_device");
}

/// 新規アカウント作成。返り値はリカバリーフレーズ(表示専用・保持しない)。
export async function createAccount(): Promise<string> {
  if (inTauri()) return invoke<string>("create_account");
  return mock.phrase;
}

/// パスワード確定で Vault をシールして永続化。
export async function finalizeAccount(password: string): Promise<void> {
  if (inTauri()) await invoke("finalize_account", { password });
}

export async function restoreAccount(phrase: string, password: string): Promise<void> {
  if (inTauri()) await invoke("restore_account", { phrase, password });
}

export async function unlock(password: string): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("unlock", { password });
  return true;
}

export async function lockApp(): Promise<void> {
  if (inTauri()) await invoke("lock_app");
}

/// オンボーディングの中断。作成途中のアカウント(鍵・フレーズ)をホスト側で破棄する。
export async function abandonOnboarding(): Promise<void> {
  if (inTauri()) await invoke("abandon_onboarding");
}

/// 自分のアカウント ID(16 進 64 文字)。ロック中などで取得できなければ null。
export async function getAccountId(): Promise<string | null> {
  if (inTauri()) {
    try {
      return await invoke<string>("get_account_id");
    } catch {
      return null;
    }
  }
  return mock.me.account;
}

/// リカバリーフレーズをテキストファイルに書き出す。作成中以外はパスワードが必要。
export async function exportRecoveryPhrase(path: string, password?: string): Promise<void> {
  if (inTauri()) await invoke("export_recovery_phrase", { path, password: password ?? null });
}

/** リカバリーフレーズのテキストファイルの中身(ダウンロード用。デスクトップはホストが書く)。 */
export function recoveryPhraseFileBody(phrase: string): string {
  return [
    "kamelio リカバリーフレーズ",
    "========================",
    "",
    "このファイルはアカウントを復元する唯一の手段です。",
    "安全な場所に保管し、他人と共有しないでください。",
    "紙に書き写して保管することを推奨します。",
    "",
    phrase,
    "",
  ].join("\n");
}

/** テキストをファイルとしてダウンロードさせる(ブラウザ版・ブラウザ開発)。 */
export function downloadText(filename: string, body: string): void {
  const blob = new Blob([body], { type: "text/plain;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/** フレーズをファイルに保存できるか(Android の WebView はダウンロードを扱えないので書き写す)。 */
export const canSavePhraseFile = (): boolean => runtime() !== "android";

/// リカバリーフレーズを再表示する(パスワードの再入力が必要)。
export async function revealRecoveryPhrase(password: string): Promise<string> {
  if (inTauri()) return invoke<string>("reveal_recovery_phrase", { password });
  if (password.length < 8) throw "wrong password";
  return mock.phrase;
}

export interface AccountInfo {
  file: string;
  account: string;
  active: boolean;
}

export async function listAccounts(): Promise<AccountInfo[]> {
  if (!inTauri()) return [];
  return invoke<AccountInfo[]>("list_accounts");
}

export async function switchAccount(file: string, password: string): Promise<void> {
  if (inTauri()) await invoke("switch_account", { file, password });
}

// ---------------------------------------------------------------------------
// 自分のプロフィール
// ---------------------------------------------------------------------------

export interface MyProfile {
  account: string;
  name: string;
  bio: string;
  avatar: string;
  following: number;
  published: boolean;
  device_revoked: boolean;
}

export async function getMyProfile(): Promise<MyProfile> {
  if (inTauri()) return invoke<MyProfile>("get_my_profile");
  return { ...mock.me };
}

/// 表示名・自己紹介・アバターを公開する。`avatar` は添付参照(空文字で外す、undefined で据え置き)。
export async function updateProfile(displayName: string, bio: string, avatar?: string): Promise<void> {
  if (inTauri()) {
    await invoke("update_profile", { displayName, bio, avatar: avatar ?? null });
    return;
  }
  mock.me.name = displayName;
  mock.me.bio = bio;
  if (avatar !== undefined) mock.me.avatar = avatar;
  mock.me.published = true;
}

export interface PublishStatus {
  needs_manual_publish: boolean;
  last_publish: number;
}

/// 公開情報の状態(期限切れで手動の再公開が必要か)。
export async function getPublishStatus(): Promise<PublishStatus> {
  if (!inTauri()) return { needs_manual_publish: false, last_publish: 0 };
  return invoke<PublishStatus>("get_publish_status");
}

export async function publishIdentity(displayName: string, bio: string): Promise<void> {
  if (inTauri()) await invoke("publish_identity", { displayName, bio });
}

// ---------------------------------------------------------------------------
// ノード
// ---------------------------------------------------------------------------

export async function getNodes(): Promise<string[]> {
  if (inTauri()) return invoke<string[]>("get_nodes");
  return [];
}

export async function getDiscoveredNodes(): Promise<string[]> {
  if (!inTauri()) return [];
  return invoke<string[]>("get_discovered_nodes");
}

export async function setNodes(nodes: string[]): Promise<void> {
  if (inTauri()) await invoke("set_nodes", { nodes });
}

export interface HostingStatus {
  phase: "idle" | "bootstrapping" | "launching" | "running" | "failed";
  progress: number;
  error: string | null;
  persistent: boolean;
}

export interface NodeHostingInfo {
  enabled: boolean;
  onion_addr: string | null;
  status: HostingStatus;
  /** この版でノードになれるか(ブラウザ版は false)。 */
  supported?: boolean;
}

export const IDLE_HOSTING: NodeHostingInfo = {
  enabled: false,
  onion_addr: null,
  status: { phase: "idle", progress: 0, error: null, persistent: true },
};

export async function getNodeHosting(): Promise<NodeHostingInfo> {
  if (!inTauri()) return IDLE_HOSTING;
  return invoke<NodeHostingInfo>("get_node_hosting");
}

export async function setNodeHosting(enabled: boolean): Promise<void> {
  if (!inTauri()) return;
  return invoke<void>("set_node_hosting", { enabled });
}

export async function getCommMode(): Promise<string> {
  if (inTauri()) return invoke<string>("get_comm_mode");
  return "standard";
}

export async function setCommMode(mode: string): Promise<void> {
  if (inTauri()) await invoke("set_comm_mode", { mode });
}

// ---------------------------------------------------------------------------
// 連絡先・フォロー・ブロック
// ---------------------------------------------------------------------------

export interface ContactInfo {
  account: string;
  name: string;
  devices: number;
  avatar: string;
  bio: string;
  following: boolean;
  verified: boolean;
}

export async function listContacts(): Promise<ContactInfo[]> {
  if (inTauri()) return invoke<ContactInfo[]>("list_contacts");
  return mock.contacts.map((c) => ({ ...c }));
}

export async function addContact(accountHex: string): Promise<void> {
  if (inTauri()) await invoke("add_contact", { accountHex });
}

/// フォロー(連絡先に追加してタイムラインに表示する)。招待リンクも受け付ける。
export async function followAccount(account: string): Promise<void> {
  if (inTauri()) {
    await invoke("follow_account", { account });
    return;
  }
  const c = mock.contacts.find((x) => x.account === account);
  if (c) c.following = true;
}

export async function unfollowAccount(account: string): Promise<void> {
  if (inTauri()) {
    await invoke("unfollow_account", { account });
    return;
  }
  const c = mock.contacts.find((x) => x.account === account);
  if (c) c.following = false;
}

export async function removeContact(account: string): Promise<void> {
  if (inTauri()) await invoke("remove_contact", { account });
}

/// 相互検証の照合結果を記録する(今の端末鍵に対して。鍵が変わると外れる)。
export async function setContactVerified(accountHex: string, verified: boolean): Promise<void> {
  if (inTauri()) {
    await invoke("set_contact_verified", { accountHex, verified });
    return;
  }
  const c = mock.contacts.find((x) => x.account === accountHex);
  if (c) c.verified = verified;
}

export async function verificationCode(accountHex: string): Promise<string[]> {
  if (inTauri()) return invoke<string[]>("verification_code_cmd", { accountHex });
  return ["10394", "88213", "00412", "73920", "11847", "56023", "90311", "42098", "67120", "38841", "20973", "51168"];
}

/// 自分の招待リンク(アカウント ID + 自分が公開しているノード)。
export async function getInviteLink(): Promise<string> {
  if (!inTauri()) return `kamelio://add?a=${mock.me.account}`;
  return invoke<string>("get_invite_link");
}

/// アカウントをブロックする(DM は捨て、投稿は表示しない)。
export async function blockAccount(accountHex: string): Promise<void> {
  if (inTauri()) await invoke("block_account", { accountHex });
}

export async function unblockAccount(accountHex: string): Promise<void> {
  if (inTauri()) await invoke("unblock_account", { accountHex });
}

export async function listBlocked(): Promise<string[]> {
  if (!inTauri()) return [];
  return invoke<string[]>("list_blocked");
}

// ---------------------------------------------------------------------------
// DM
// ---------------------------------------------------------------------------

export interface PollResult {
  received: number;
  errors: number;
}

export async function pollMessages(): Promise<PollResult> {
  if (inTauri()) return invoke<PollResult>("poll_messages");
  return { received: 0, errors: 0 };
}

export interface MessageInfo {
  id: string;
  peer: string;
  from_me: boolean;
  body: string;
  at: number;
  atts: string[];
}

export async function getConversation(accountHex: string): Promise<MessageInfo[]> {
  if (inTauri()) return invoke<MessageInfo[]>("get_conversation", { accountHex });
  return (mock.messages[accountHex] ?? []).map((m) => ({ ...m }));
}

export async function sendDm(accountHex: string, body: string, attachments: string[] = []): Promise<void> {
  if (inTauri()) {
    await invoke("send_dm", { accountHex, body, attachments });
    return;
  }
  (mock.messages[accountHex] ??= []).push({
    id: `local-${Date.now()}`,
    peer: accountHex,
    from_me: true,
    body,
    at: Math.floor(Date.now() / 1000),
    atts: attachments,
  });
}

export interface ConversationSummary {
  peer: string;
  name: string;
  avatar: string;
  last_body: string;
  last_at: number;
}

export async function listConversations(): Promise<ConversationSummary[]> {
  if (inTauri()) return invoke<ConversationSummary[]>("list_conversations");
  return mock.contacts.map((c) => {
    const msgs = mock.messages[c.account] ?? [];
    const last = msgs[msgs.length - 1];
    return { peer: c.account, name: c.name, avatar: c.avatar, last_body: last?.body ?? "", last_at: last?.at ?? 0 };
  });
}

// ---------------------------------------------------------------------------
// 公開投稿
// ---------------------------------------------------------------------------

export interface PostInfo {
  id: string;
  /// 投稿キー(`著者.端末.連番.投稿ID`)。返信・反応・リンクに使う。
  key: string;
  author: string;
  author_name: string;
  author_avatar: string;
  body: string;
  at: number;
  from_me: boolean;
  atts: string[];
  reply_to: string | null;
  repost_of: string | null;
  like_count: number;
  reply_count: number;
  repost_count: number;
  liked: boolean;
  reposted: boolean;
  bookmarked: boolean;
  verified: boolean;
}

export async function fetchTimeline(): Promise<PostInfo[]> {
  if (inTauri()) return invoke<PostInfo[]>("fetch_timeline");
  return mock.posts.filter((p) => !mock.isReaction(p)).map((p) => ({ ...p }));
}

/** 「みんなの投稿」の 1 ページ。 */
export interface PublicPage {
  posts: PostInfo[];
  /** 続きを取るときに渡す値(null なら終わり)。 */
  next: string | null;
  /** つながっているノードが「みんなの投稿」に対応しているか。 */
  supported: boolean;
}

/** 「みんなの投稿」(ノードが受け取った、投稿者が掲載を選んだ投稿。新しい順)。 */
export async function fetchPublicTimeline(before?: string): Promise<PublicPage> {
  if (inTauri()) return invoke<PublicPage>("fetch_public_timeline", { before: before ?? null });
  return { posts: mock.posts.filter((p) => !mock.isReaction(p)).map((p) => ({ ...p })), next: null, supported: true };
}

let mockListPublicly = true;

/** 自分の投稿を「みんなの投稿」に載せるか。 */
export async function getListPublicly(): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("get_list_publicly");
  return mockListPublicly;
}

export async function setListPublicly(enabled: boolean): Promise<void> {
  if (inTauri()) {
    await invoke("set_list_publicly", { enabled });
    return;
  }
  mockListPublicly = enabled;
}

export async function publishPost(content: string, attachments: string[] = [], replyTo?: string): Promise<PostInfo> {
  if (inTauri()) return invoke<PostInfo>("publish_post_cmd", { content, attachments, replyTo: replyTo ?? null });
  return mock.addPost(content, attachments, replyTo);
}

export type ReactAction = "like" | "unlike" | "repost" | "unrepost";

export async function reactPost(key: string, action: ReactAction): Promise<void> {
  if (inTauri()) {
    await invoke("react_post", { key, action });
    return;
  }
  mock.react(key, action);
}

/// ブックマークの切り替え(手元だけ)。戻り値は新しい状態。
export async function toggleBookmark(key: string): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("toggle_bookmark", { key });
  const p = mock.posts.find((x) => x.key === key);
  if (p) p.bookmarked = !p.bookmarked;
  return !!p?.bookmarked;
}

export async function listBookmarks(): Promise<PostInfo[]> {
  if (inTauri()) return invoke<PostInfo[]>("list_bookmarks");
  return mock.posts.filter((p) => p.bookmarked).map((p) => ({ ...p }));
}

export async function myPosts(): Promise<PostInfo[]> {
  if (inTauri()) return invoke<PostInfo[]>("my_posts");
  return mock.posts.filter((p) => p.from_me && !mock.isReaction(p)).map((p) => ({ ...p }));
}

export async function likedPosts(): Promise<PostInfo[]> {
  if (inTauri()) return invoke<PostInfo[]>("liked_posts");
  return mock.posts.filter((p) => p.liked).map((p) => ({ ...p }));
}

export async function getPost(key: string): Promise<PostInfo | null> {
  if (inTauri()) return invoke<PostInfo | null>("get_post", { key });
  const p = mock.posts.find((x) => x.key === key);
  return p ? { ...p } : null;
}

export async function getReplies(key: string): Promise<PostInfo[]> {
  if (inTauri()) return invoke<PostInfo[]>("get_replies", { key });
  return mock.posts.filter((p) => p.reply_to === key).map((p) => ({ ...p }));
}

// ---------------------------------------------------------------------------
// ユーザーページ・検索・通知
// ---------------------------------------------------------------------------

export interface UserView {
  account: string;
  found: boolean;
  name: string;
  bio: string;
  avatar: string;
  is_self: boolean;
  is_contact: boolean;
  following: boolean;
  blocked: boolean;
  verified: boolean;
  posts: PostInfo[];
}

export async function fetchUser(account: string): Promise<UserView> {
  if (inTauri()) return invoke<UserView>("fetch_user", { account });
  const c = mock.contacts.find((x) => x.account === account);
  const self = account === mock.me.account;
  return {
    account,
    found: !!c || self,
    name: self ? mock.me.name : (c?.name ?? `${account.slice(0, 8)}…`),
    bio: self ? mock.me.bio : (c?.bio ?? ""),
    avatar: "",
    is_self: self,
    is_contact: !!c,
    following: !!c?.following,
    blocked: false,
    verified: !!c?.verified,
    posts: mock.posts.filter((p) => p.author === account && !mock.isReaction(p)).map((p) => ({ ...p })),
  };
}

export interface UserHit {
  account: string;
  name: string;
  avatar: string;
  following: boolean;
}

export interface SearchResult {
  users: UserHit[];
  posts: PostInfo[];
  account: string | null;
}

export async function search(query: string): Promise<SearchResult> {
  if (inTauri()) return invoke<SearchResult>("search", { query });
  const q = query.trim().toLowerCase();
  const id = /^[0-9a-f]{64}$/.test(q) ? q : null;
  if (!q) return { users: [], posts: [], account: null };
  return {
    users: mock.contacts
      .filter((c) => c.name.toLowerCase().includes(q) || c.account.startsWith(q))
      .map((c) => ({ account: c.account, name: c.name, avatar: c.avatar, following: c.following })),
    posts: mock.posts.filter((p) => !mock.isReaction(p) && p.body.toLowerCase().includes(q)).map((p) => ({ ...p })),
    account: id,
  };
}

export interface NotifInfo {
  id: string;
  /// like / reply / repost / group_invite / group_removed / device_linked / device_revoked
  kind: string;
  actor: string;
  actor_name: string;
  actor_avatar: string;
  post_key: string;
  text: string;
  at: number;
  unread: boolean;
}

export async function listNotifications(): Promise<NotifInfo[]> {
  if (inTauri()) return invoke<NotifInfo[]>("list_notifications");
  return mock.notifications.map((n) => ({ ...n }));
}

export async function markNotificationsRead(): Promise<void> {
  if (inTauri()) {
    await invoke("mark_notifications_read");
    return;
  }
  mock.notifications.forEach((n) => (n.unread = false));
}

export interface Badges {
  notifications: number;
}

export async function getBadges(): Promise<Badges> {
  if (inTauri()) return invoke<Badges>("get_badges");
  return { notifications: mock.notifications.filter((n) => n.unread).length };
}

// ---------------------------------------------------------------------------
// 添付(画像)
// ---------------------------------------------------------------------------

/// 画像(データ URL)を暗号化してノードに置き、参照を返す。
export async function uploadMedia(dataUrl: string): Promise<string> {
  if (inTauri()) return invoke<string>("upload_media", { data: dataUrl });
  const ref = `mock:${Math.random().toString(36).slice(2)}`;
  mock.media.set(ref, dataUrl);
  return ref;
}

/// 参照の画像を取得・復号してデータ URL で返す。
export async function getMedia(ref: string): Promise<string> {
  if (inTauri()) return invoke<string>("get_media", { r: ref });
  const url = mock.media.get(ref);
  if (!url) throw "media not found";
  return url;
}

// ---------------------------------------------------------------------------
// グループ
// ---------------------------------------------------------------------------

export interface GroupInfo {
  id: string;
  members: number;
  is_creator: boolean;
  names: string[];
  last_body: string;
  last_at: number;
}

export interface GroupMessageInfo {
  id: string;
  sender: string;
  body: string;
  at: number;
}

export interface MemberInfo {
  account: string;
  name: string;
  avatar: string;
  devices: number;
  is_self: boolean;
}

export async function createGroup(): Promise<string> {
  if (!inTauri()) return "mock-group";
  return invoke<string>("create_group");
}

export async function listGroups(): Promise<GroupInfo[]> {
  if (!inTauri()) return [];
  return invoke<GroupInfo[]>("list_groups");
}

export async function inviteToGroup(groupHex: string, accountHex: string): Promise<void> {
  if (!inTauri()) return;
  return invoke<void>("invite_to_group", { groupHex, accountHex });
}

export async function sendGroupMessage(groupHex: string, body: string): Promise<void> {
  if (!inTauri()) return;
  return invoke<void>("send_group_message", { groupHex, body });
}

export async function getGroupMessages(groupHex: string): Promise<GroupMessageInfo[]> {
  if (!inTauri()) return [];
  return invoke<GroupMessageInfo[]>("get_group_messages", { groupHex });
}

export async function groupMembers(groupHex: string): Promise<MemberInfo[]> {
  if (!inTauri()) return [];
  return invoke<MemberInfo[]>("group_members", { groupHex });
}

export async function removeGroupMember(groupHex: string, accountHex: string): Promise<void> {
  if (inTauri()) await invoke("remove_group_member", { groupHex, accountHex });
}

export async function leaveGroup(groupHex: string): Promise<void> {
  if (inTauri()) await invoke("leave_group", { groupHex });
}

// ---------------------------------------------------------------------------
// 端末(複数端末・リンク)
// ---------------------------------------------------------------------------

export interface DevicesView {
  devices: { device: string; this: boolean; added: number }[];
  revoked: boolean;
}

export async function listDevices(): Promise<DevicesView> {
  if (inTauri()) return invoke<DevicesView>("list_devices");
  return { devices: [{ device: "a1b2c3d4e5f60718293a4b5c6d7e8f90", this: true, added: mock.now() - 86400 * 30 }], revoked: false };
}

export async function revokeDevice(device: string): Promise<void> {
  if (inTauri()) await invoke("revoke_device", { device });
}

export interface LinkStatus {
  phase: "waiting" | "verify" | "ready" | "done" | "expired";
  code: string[];
}

/// 新しい端末: リンクを始め、既存の端末に入力してもらうリンクコードを得る。
export async function linkJoinStart(): Promise<string> {
  if (inTauri()) return invoke<string>("link_join_start");
  mock.link.join = 0;
  return "kamelio://link?n=168.138.222.165:9393&k=0123456789abcdef0123456789abcdef";
}

export async function linkJoinPoll(): Promise<LinkStatus> {
  if (inTauri()) return invoke<LinkStatus>("link_join_poll");
  mock.link.join += 1;
  const phase = mock.link.join < 2 ? "waiting" : mock.link.join < 4 ? "verify" : "ready";
  return { phase, code: phase === "waiting" ? [] : mock.linkCode };
}

export async function linkJoinFinish(password: string): Promise<void> {
  if (inTauri()) await invoke("link_join_finish", { password });
}

export async function linkJoinCancel(): Promise<void> {
  if (inTauri()) await invoke("link_join_cancel");
}

/// 既存の端末: 新しい端末のリンクコードを受け付ける。
export async function linkAcceptStart(code: string): Promise<void> {
  if (inTauri()) {
    await invoke("link_accept_start", { code });
    return;
  }
  mock.link.accept = 0;
}

export async function linkAcceptPoll(): Promise<LinkStatus> {
  if (inTauri()) return invoke<LinkStatus>("link_accept_poll");
  mock.link.accept += 1;
  return mock.link.accept < 2 ? { phase: "waiting", code: [] } : { phase: "verify", code: mock.linkCode };
}

export async function linkAcceptConfirm(): Promise<void> {
  if (inTauri()) await invoke("link_accept_confirm");
}

export async function linkAcceptCancel(): Promise<void> {
  if (inTauri()) await invoke("link_accept_cancel");
}
