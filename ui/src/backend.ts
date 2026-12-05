// Tauri コマンドのブリッジ。Tauri 環境では実コマンドを呼び、
// ブラウザのみの開発(vite dev)ではモックで代替する。
// 秘密情報(パスワード・フレーズ)はすべてここを通り、
// UI 側の状態には残さない設計。

import { invoke } from "@tauri-apps/api/core";

export interface Status {
  onboarded: boolean;
  unlocked: boolean;
}

export const inTauri = (): boolean =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export async function getStatus(): Promise<Status> {
  if (inTauri()) {
    return invoke<Status>("get_status");
  }
  return { onboarded: true, unlocked: true };
}

/// パスワードを忘れたときのやり直し。ロック中に限り、この端末の保存データを消去する。
export async function resetDevice(): Promise<void> {
  if (inTauri()) {
    await invoke("reset_device");
  }
}

/// 新規アカウント作成。返り値はリカバリーフレーズ(表示専用・保持しない)。
export async function createAccount(): Promise<string> {
  if (inTauri()) {
    return invoke<string>("create_account");
  }
  // モックのフレーズ(ブラウザ開発用。実在の BIP-39 語で 24 語)
  return [
    "abandon", "ability", "able", "about", "above", "absent",
    "absorb", "abstract", "absurd", "abuse", "access", "accident",
    "account", "accuse", "achieve", "acid", "acoustic", "acquire",
    "across", "act", "action", "actor", "actress", "actual",
  ].join(" ");
}

/// パスワード確定で Vault をシールして永続化。
export async function finalizeAccount(password: string): Promise<void> {
  if (inTauri()) {
    await invoke("finalize_account", { password });
  }
}

export async function restoreAccount(
  phrase: string,
  password: string,
): Promise<void> {
  if (inTauri()) {
    await invoke("restore_account", { phrase, password });
  }
}

export async function unlock(password: string): Promise<boolean> {
  if (inTauri()) {
    return invoke<boolean>("unlock", { password });
  }
  return true;
}

export async function lockApp(): Promise<void> {
  if (inTauri()) {
    await invoke("lock_app");
  }
}

/// オンボーディングの中断。作成途中のアカウント(鍵・フレーズ)をホスト側で破棄する。
export async function abandonOnboarding(): Promise<void> {
  if (inTauri()) {
    await invoke("abandon_onboarding");
  }
}

/// 自分のアカウント ID(16 進 64 文字)。ロック中などで取得できなければ null。
export async function getAccountId(mockId: string): Promise<string | null> {
  if (inTauri()) {
    try {
      return await invoke<string>("get_account_id");
    } catch {
      return null;
    }
  }
  return mockId;
}
// --- メッセージング(実配線) ---

export async function getNodes(): Promise<string[]> {
  if (inTauri()) {
    return invoke<string[]>("get_nodes");
  }
  return [];
}

export async function getDiscoveredNodes(): Promise<string[]> {
  if (!inTauri()) return [];
  return invoke<string[]>("get_discovered_nodes");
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
}

export const IDLE_HOSTING: NodeHostingInfo = {
  enabled: false,
  onion_addr: null,
  status: { phase: "idle", progress: 0, error: null, persistent: true },
};

export interface GroupInfo {
  id: string;
  members: number;
  is_creator: boolean;
}

export interface GroupMessageInfo {
  id: string;
  sender: string;
  body: string;
  at: number;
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

export async function getNodeHosting(): Promise<NodeHostingInfo> {
  if (!inTauri()) return IDLE_HOSTING;
  return invoke<NodeHostingInfo>("get_node_hosting");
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

export async function setNodeHosting(enabled: boolean): Promise<void> {
  if (!inTauri()) return;
  return invoke<void>("set_node_hosting", { enabled });
}

export async function setNodes(nodes: string[]): Promise<void> {
  if (inTauri()) {
    await invoke("set_nodes", { nodes });
  }
}

export async function publishIdentity(displayName: string, bio: string): Promise<void> {
  if (inTauri()) {
    await invoke("publish_identity", { displayName, bio });
  }
}

export async function addContact(accountHex: string): Promise<void> {
  if (inTauri()) {
    await invoke("add_contact", { accountHex });
  }
}

export interface ContactInfo {
  account: string;
  name: string;
  devices: number;
}

export async function listContacts(): Promise<ContactInfo[]> {
  if (inTauri()) {
    return invoke<ContactInfo[]>("list_contacts");
  }
  return [];
}

export async function sendDm(accountHex: string, body: string): Promise<void> {
  if (inTauri()) {
    await invoke("send_dm", { accountHex, body });
  }
}

export interface PollResult {
  received: number;
  errors: number;
}

export async function pollMessages(): Promise<PollResult> {
  if (inTauri()) {
    return invoke<PollResult>("poll_messages");
  }
  return { received: 0, errors: 0 };
}

export interface MessageInfo {
  id: string;
  peer: string;
  from_me: boolean;
  body: string;
  at: number;
}

export async function getConversation(accountHex: string): Promise<MessageInfo[]> {
  if (inTauri()) {
    return invoke<MessageInfo[]>("get_conversation", { accountHex });
  }
  return [];
}

export interface ConversationSummary {
  peer: string;
  name: string;
  last_body: string;
  last_at: number;
}

export async function listConversations(): Promise<ConversationSummary[]> {
  if (inTauri()) {
    return invoke<ConversationSummary[]>("list_conversations");
  }
  return [];
}
// --- 公開投稿 ---

export async function publishPost(content: string): Promise<void> {
  if (inTauri()) {
    await invoke("publish_post_cmd", { content });
  }
}

export interface PostInfo {
  id: string;
  author: string;
  author_name: string;
  body: string;
  at: number;
  from_me: boolean;
}

/// 自分の招待リンク(アカウント ID + 自分が公開しているノード)。
export async function getInviteLink(mockId: string): Promise<string> {
  if (!inTauri()) return `kamelio://add?a=${mockId}`;
  return invoke<string>("get_invite_link");
}

/// アカウントをブロックする(DM は捨て、投稿は表示しない)。
export async function blockAccount(accountHex: string): Promise<void> {
  if (!inTauri()) return;
  await invoke("block_account", { accountHex });
}

export async function unblockAccount(accountHex: string): Promise<void> {
  if (!inTauri()) return;
  await invoke("unblock_account", { accountHex });
}

export async function listBlocked(): Promise<string[]> {
  if (!inTauri()) return [];
  return invoke<string[]>("list_blocked");
}

export async function fetchTimeline(): Promise<PostInfo[]> {
  if (inTauri()) {
    return invoke<PostInfo[]>("fetch_timeline");
  }
  return [];
}
export async function getCommMode(): Promise<string> {
  if (inTauri()) {
    return invoke<string>('get_comm_mode');
  }
  return 'standard';
}

export async function setCommMode(mode: string): Promise<void> {
  if (inTauri()) {
    await invoke('set_comm_mode', { mode });
  }
}
export async function verificationCode(accountHex: string): Promise<string[]> {
  if (inTauri()) {
    return invoke<string[]>("verification_code_cmd", { accountHex });
  }
  return [];
}
export async function exportRecoveryPhrase(path: string): Promise<void> {
  if (inTauri()) {
    await invoke("export_recovery_phrase", { path });
  }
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
  if (inTauri()) {
    await invoke("switch_account", { file, password });
  }
}
