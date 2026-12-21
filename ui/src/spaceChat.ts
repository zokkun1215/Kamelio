// スペース内チャット・リアクション・ホスト制御の純粋な検証。
// LiveKit の E2EE データストリーム(テキストストリーム)で送る小さなペイロードだけを扱う。

import { countGraphemes, MESSAGE_MAX_GRAPHEMES } from "./graphemes";

export const SPACE_CHAT_TOPIC = "kamelio.space.chat.v1";
export const SPACE_REACTION_TOPIC = "kamelio.space.reaction.v1";
export const SPACE_CONTROL_TOPIC = "kamelio.space.control.v1";

export const SPACE_CHAT_MAX_GRAPHEMES = MESSAGE_MAX_GRAPHEMES;
export const SPACE_CHAT_MAX_BYTES = 8192;
/** 受信側が保持するチャットの最大件数。 */
export const SPACE_CHAT_HISTORY_LIMIT = 200;

/** スペース内で送れるリアクション(受信側もこの一覧だけを受け付ける)。 */
export const SPACE_REACTIONS = ["❤️", "👏", "😂", "🎉", "🔥"] as const;

export interface SpaceChatMessage {
  id: string;
  from: string;
  body: string;
  at: number;
}

export interface SpaceReactionEvent {
  id: string;
  from: string;
  emoji: string;
  at: number;
}

export interface SpaceHostControl {
  v: 1;
  t: "mute";
}

export type SpaceChatValidation =
  | { ok: true; text: string }
  | { ok: false; error: string };

function hasDisallowedControl(text: string): boolean {
  for (const ch of text) {
    const code = ch.codePointAt(0) ?? 0;
    if (code === 0x0a || code === 0x09) continue;
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

/** チャット本文を正規化・検証する。改行は残し、制御文字・長すぎる入力を拒否する。 */
export function normalizeSpaceChatText(raw: string): SpaceChatValidation {
  const text = raw.replace(/\r\n?/g, "\n").trim();
  if (!text) return { ok: false, error: "メッセージを入力してください" };
  if (hasDisallowedControl(text)) {
    return { ok: false, error: "使用できない文字が含まれています" };
  }
  if (countGraphemes(text) > SPACE_CHAT_MAX_GRAPHEMES) {
    return {
      ok: false,
      error: `メッセージが長すぎます(${SPACE_CHAT_MAX_GRAPHEMES} 文字まで)`,
    };
  }
  if (new TextEncoder().encode(text).byteLength > SPACE_CHAT_MAX_BYTES) {
    return { ok: false, error: `メッセージが長すぎます(${SPACE_CHAT_MAX_BYTES} バイトまで)` };
  }
  return { ok: true, text };
}

/** 受信側の本文検証。送信側と同じ上限・制御文字規則を使う。 */
export function validateIncomingSpaceChat(raw: string): string | null {
  if (typeof raw !== "string") return null;
  // 受信本文は改行を含む場合があるため、前後空白のトリムだけ行う。
  const normalized = raw.replace(/\r\n?/g, "\n").trim();
  if (!normalized || hasDisallowedControl(normalized)) return null;
  if (countGraphemes(normalized) > SPACE_CHAT_MAX_GRAPHEMES) return null;
  if (new TextEncoder().encode(normalized).byteLength > SPACE_CHAT_MAX_BYTES) return null;
  return normalized;
}

export function normalizeSpaceReaction(raw: string): string | null {
  const value = raw.trim();
  return (SPACE_REACTIONS as readonly string[]).includes(value) ? value : null;
}

export function parseSpaceControlMessage(raw: string): SpaceHostControl | null {
  if (raw.length > 256) return null;
  try {
    const value: unknown = JSON.parse(raw);
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const obj = value as { v?: unknown; t?: unknown };
    if (obj.v === 1 && obj.t === "mute") return { v: 1, t: "mute" };
  } catch {
    // 壊れた制御メッセージは無視する。
  }
  return null;
}

export function encodeSpaceControlMessage(message: SpaceHostControl): string {
  return JSON.stringify(message);
}
