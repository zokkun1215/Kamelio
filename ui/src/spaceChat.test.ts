import { describe, expect, it } from "vitest";
import {
  SPACE_CHAT_MAX_BYTES,
  SPACE_CHAT_MAX_GRAPHEMES,
  encodeSpaceControlMessage,
  normalizeSpaceChatText,
  normalizeSpaceReaction,
  parseSpaceControlMessage,
  readBoundedSealedEnvelope,
  validateIncomingSpaceChat,
} from "./spaceChat";

describe("space chat validation", () => {
  it("normalizes newlines and trims empty input", () => {
    expect(normalizeSpaceChatText("  hello\r\nworld  ")).toEqual({
      ok: true,
      text: "hello\nworld",
    });
    expect(normalizeSpaceChatText("   \n ")).toEqual({
      ok: false,
      error: "メッセージを入力してください",
    });
    expect(normalizeSpaceChatText("a\u0000b")).toEqual({
      ok: false,
      error: "使用できない文字が含まれています",
    });
    expect(normalizeSpaceChatText("line1\tindent")).toEqual({
      ok: true,
      text: "line1\tindent",
    });
  });

  it("counts grapheme clusters, not UTF-16 code units", () => {
    // 国旗(8 バイト)を 1000 個。UTF-16 では 4000 コード単位だが書記素は 1000。
    const emoji = "🇯🇵".repeat(SPACE_CHAT_MAX_GRAPHEMES);
    expect(new TextEncoder().encode(emoji).byteLength).toBeLessThanOrEqual(SPACE_CHAT_MAX_BYTES);
    expect(normalizeSpaceChatText(emoji)).toEqual({ ok: true, text: emoji });
    expect(normalizeSpaceChatText(`${emoji}あ`).ok).toBe(false);
  });

  it("rejects payloads over the byte cap even within the grapheme limit", () => {
    // 750 書記素(ZJW 連結の家族絵文字 25 バイト × 750 = 18750 バイト)は文字数内でも拒否。
    const long = "👨‍👩‍👧‍👦".repeat(750);
    expect(new TextEncoder().encode(long).byteLength).toBeGreaterThan(SPACE_CHAT_MAX_BYTES);
    expect(normalizeSpaceChatText(long).ok).toBe(false);
    // 通常の 1000 文字は通る。
    expect(normalizeSpaceChatText("あ".repeat(SPACE_CHAT_MAX_GRAPHEMES)).ok).toBe(true);
    expect(normalizeSpaceChatText("a".repeat(SPACE_CHAT_MAX_GRAPHEMES + 1)).ok).toBe(false);
  });

  it("incoming validation mirrors outgoing limits", () => {
    expect(validateIncomingSpaceChat("  こんにちは\r\n ")).toBe("こんにちは");
    expect(validateIncomingSpaceChat("")).toBeNull();
    expect(validateIncomingSpaceChat("a".repeat(SPACE_CHAT_MAX_GRAPHEMES + 1))).toBeNull();
    expect(validateIncomingSpaceChat("bad\u0007bell")).toBeNull();
  });

  it("accepts only whitelisted reactions", () => {
    expect(normalizeSpaceReaction(" ❤️ ")).toBe("❤️");
    expect(normalizeSpaceReaction("🔥")).toBe("🔥");
    expect(normalizeSpaceReaction("<script>")).toBeNull();
    expect(normalizeSpaceReaction("😀")).toBeNull();
  });

  it("parses only the known host control message", () => {
    const raw = encodeSpaceControlMessage({ v: 1, t: "mute" });
    expect(parseSpaceControlMessage(raw)).toEqual({ v: 1, t: "mute" });
    expect(parseSpaceControlMessage('{"v":1,"t":"kick"}')).toBeNull();
    expect(parseSpaceControlMessage("not json")).toBeNull();
    expect(parseSpaceControlMessage(JSON.stringify({ v: 2, t: "mute" }))).toBeNull();
  });

  it("reads only bounded ASCII envelopes and drains oversized streams", async () => {
    async function* chunks(values: string[], counter?: { drained: number }) {
      for (const v of values) {
        if (counter) counter.drained += 1;
        yield v;
      }
    }
    await expect(readBoundedSealedEnvelope(chunks(['{"v":1,', '"n":"a","c":"b"}']), 128)).resolves.toBe(
      '{"v":1,"n":"a","c":"b"}',
    );
    await expect(readBoundedSealedEnvelope(chunks(["ok", "あ"]), 128)).resolves.toBeNull();
    const drain = { drained: 0 };
    await expect(
      readBoundedSealedEnvelope(chunks(["a".repeat(64), "b".repeat(64), "c".repeat(16)], drain), 128),
    ).resolves.toBeNull();
    // 上限超過後も残りを読み切って SDK 側に未消費チャンクを残さない。
    expect(drain.drained).toBe(3);
  });
});
