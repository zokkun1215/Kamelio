// スペース内チャットの同じタブ内での履歴。
//
// 同じタブでスペースを退出・再入室したとき、ルームがまだ開いていれば
// 自分が見ていたチャットを表示するための最小限の保存。サーバーには送らず、
// ルーム鍵も保存しない。保存先はタブを閉じると消える sessionStorage で、
// 使えない環境ではメモリ上の控えだけに残す。本文は平文になるため、
// アカウントとルームの組で分離し、読み込み時も形式を検証する。

import {
  SPACE_CHAT_HISTORY_LIMIT,
  validateIncomingSpaceChat,
  type SpaceChatMessage,
  type SpaceChatRole,
} from "./spaceChat";

const KEY_PREFIX = "kamelio.spaces.chatHistory.v1.";
/** ルーム TTL(12 時間)+余裕。超えた履歴は読まない。 */
const HISTORY_TTL_SECS = 13 * 3600;
const MAX_ROOMS = 8;
/** 1 ルームあたりの JSON 文字列の上限(UTF-16 コード単位)。 */
const MAX_ROOM_CHARS = 128 * 1024;
const MAX_ID_CHARS = 128;
const MAX_FROM_CHARS = 128;
const MAX_NAME_CHARS = 80;
/** sessionStorage に書けなかったときの、同じタブ内での控え。 */
const memory = new Map<string, StoredSpaceChatHistory>();

interface StoredSpaceChatHistory {
  v: 1;
  account: string;
  roomId: string;
  savedAt: number;
  messages: SpaceChatMessage[];
}

function normalizeScope(
  accountInput: string,
  roomId: string,
): { account: string; key: string } | null {
  const account = accountInput.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(account)) return null;
  if (!roomId || roomId.length > 128 || /[\u0000-\u001f\u007f]/.test(roomId)) return null;
  return { account, key: `${KEY_PREFIX}${account}.${encodeURIComponent(roomId)}` };
}

function removeStored(key: string): void {
  memory.delete(key);
  try {
    sessionStorage.removeItem(key);
  } catch {
    // 保存領域が使えなくてもメモリ上の控えは消す。
  }
}

function sanitizeRole(value: unknown): SpaceChatRole | null {
  return value === "host" || value === "speaker" || value === "listener" ? value : null;
}

/** 保存・読み込みの両方でチャット 1 件の形式を検証する(保存領域は信頼しない)。 */
function sanitizeMessage(value: unknown): SpaceChatMessage | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const raw = value as Record<string, unknown>;
  const id = typeof raw.id === "string" ? raw.id : "";
  const from = typeof raw.from === "string" ? raw.from : "";
  if (!id || id.length > MAX_ID_CHARS || /[\u0000-\u001f\u007f]/.test(id)) return null;
  if (!from || from.length > MAX_FROM_CHARS || /[\u0000-\u001f\u007f]/.test(from)) return null;
  if (typeof raw.body !== "string") return null;
  const body = validateIncomingSpaceChat(raw.body);
  if (body === null) return null;
  const role = sanitizeRole(raw.role);
  if (!role) return null;
  const at = typeof raw.at === "number" && Number.isFinite(raw.at) ? Math.floor(raw.at) : 0;
  if (at <= 0 || at > 8.64e15) return null;
  const msg: SpaceChatMessage = { id, from, role, body, at };
  if (typeof raw.name === "string") {
    const name = raw.name
      .replace(/[\u0000-\u001f\u007f]/g, "")
      .trim()
      .slice(0, MAX_NAME_CHARS);
    if (name) msg.name = name;
  }
  if (typeof raw.account === "string" && /^[0-9a-f]{64}$/i.test(raw.account)) {
    msg.account = raw.account.toLowerCase();
  }
  if (
    typeof raw.avatar === "string" &&
    raw.avatar.length <= 400 &&
    raw.avatar.startsWith("km1|image/")
  ) {
    msg.avatar = raw.avatar;
  }
  return msg;
}

function capMessages(messages: SpaceChatMessage[]): SpaceChatMessage[] {
  const kept: SpaceChatMessage[] = [];
  let chars = 2; // []
  for (let i = messages.length - 1; i >= 0; i--) {
    const piece = JSON.stringify(messages[i]);
    const extra = piece.length + (kept.length > 0 ? 1 : 0);
    if (kept.length > 0 && chars + extra > MAX_ROOM_CHARS) break;
    chars += extra;
    kept.push(messages[i]);
  }
  kept.reverse();
  return kept;
}

function normalizeMessages(input: unknown): SpaceChatMessage[] {
  if (!Array.isArray(input)) return [];
  const out: SpaceChatMessage[] = [];
  const seen = new Set<string>();
  for (const item of input) {
    const msg = sanitizeMessage(item);
    if (!msg) continue;
    const key = `${msg.from}:${msg.id}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(msg);
  }
  const limited =
    out.length > SPACE_CHAT_HISTORY_LIMIT ? out.slice(-SPACE_CHAT_HISTORY_LIMIT) : out;
  return capMessages(limited);
}

function normalizeEntry(
  raw: unknown,
  account: string,
  roomId: string,
  cutoff: number,
): StoredSpaceChatHistory | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  if (obj.v !== 1 || obj.account !== account || obj.roomId !== roomId) return null;
  if (typeof obj.savedAt !== "number" || !Number.isFinite(obj.savedAt) || obj.savedAt < cutoff) {
    return null;
  }
  return {
    v: 1,
    account,
    roomId,
    savedAt: obj.savedAt,
    messages: normalizeMessages(obj.messages),
  };
}

function storedKeys(): string[] {
  try {
    const keys: string[] = [];
    for (let i = 0; i < sessionStorage.length; i++) {
      const key = sessionStorage.key(i);
      if (key?.startsWith(KEY_PREFIX)) keys.push(key);
    }
    return keys;
  } catch {
    return [];
  }
}

function pruneRooms(keepKey: string, cutoff: number): void {
  const keys = storedKeys();
  if (keys.length === 0) return;
  const others = keys.filter((key) => key !== keepKey);
  const details: Array<{ key: string; savedAt: number }> = [];
  for (const key of others) {
    let savedAt = 0;
    try {
      const raw: unknown = JSON.parse(sessionStorage.getItem(key) ?? "null");
      if (raw && typeof raw === "object" && !Array.isArray(raw)) {
        const at = (raw as { savedAt?: unknown }).savedAt;
        if (typeof at === "number" && Number.isFinite(at)) savedAt = at;
      }
    } catch {
      // 壊れた記録は古いものとして扱う。
    }
    details.push({ key, savedAt });
  }
  const remaining = details.filter((item) => {
    if (item.savedAt < cutoff) {
      removeStored(item.key);
      return false;
    }
    return true;
  });
  const maxOthers = MAX_ROOMS - 1;
  if (remaining.length > maxOthers) {
    remaining.sort((a, b) => a.savedAt - b.savedAt);
    for (const item of remaining.slice(0, remaining.length - maxOthers)) {
      removeStored(item.key);
    }
  }
}

function cloneMessages(messages: SpaceChatMessage[]): SpaceChatMessage[] {
  return messages.map((m) => ({ ...m }));
}

/** 同じタブで保存した、そのアカウントのそのルームのチャット履歴を返す。 */
export function readSpaceChatHistory(accountInput: string, roomId: string): SpaceChatMessage[] {
  const scope = normalizeScope(accountInput, roomId);
  if (!scope) return [];
  const now = Math.floor(Date.now() / 1000);
  const cutoff = now - HISTORY_TTL_SECS;
  const mem = memory.get(scope.key);
  if (mem) {
    if (mem.savedAt < cutoff) {
      removeStored(scope.key);
      return [];
    }
    return cloneMessages(mem.messages);
  }
  let raw: string | null = null;
  try {
    raw = sessionStorage.getItem(scope.key);
  } catch {
    return [];
  }
  if (raw === null) return [];
  try {
    const entry = normalizeEntry(JSON.parse(raw), scope.account, roomId, cutoff);
    if (!entry || entry.messages.length === 0) {
      removeStored(scope.key);
      return [];
    }
    memory.set(scope.key, entry);
    return cloneMessages(entry.messages);
  } catch {
    removeStored(scope.key);
    return [];
  }
}

/** チャット履歴を保存する。空なら消す。件数・容量・ルーム数を有界にする。 */
export function writeSpaceChatHistory(
  accountInput: string,
  roomId: string,
  messages: readonly SpaceChatMessage[],
): void {
  const scope = normalizeScope(accountInput, roomId);
  if (!scope) return;
  const normalized = normalizeMessages(messages);
  if (normalized.length === 0) {
    removeStored(scope.key);
    return;
  }
  const now = Math.floor(Date.now() / 1000);
  const entry: StoredSpaceChatHistory = {
    v: 1,
    account: scope.account,
    roomId,
    savedAt: now,
    messages: normalized,
  };
  pruneRooms(scope.key, now - HISTORY_TTL_SECS);
  memory.delete(scope.key);
  memory.set(scope.key, entry);
  while (memory.size > MAX_ROOMS) {
    const oldest = memory.keys().next().value;
    if (!oldest) break;
    memory.delete(oldest);
  }
  try {
    sessionStorage.setItem(scope.key, JSON.stringify(entry));
  } catch {
    // 容量超過・保存領域の無効化時も、同じタブ内ではメモリ上の控えを使う。
  }
}

/** ルーム終了・退出させられたときなどに、そのルームの履歴を消す。 */
export function forgetSpaceChatHistory(accountInput: string, roomId: string): void {
  const scope = normalizeScope(accountInput, roomId);
  if (!scope) return;
  removeStored(scope.key);
}
