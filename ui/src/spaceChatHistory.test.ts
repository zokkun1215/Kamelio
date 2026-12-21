import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SpaceChatMessage } from "./spaceChat";

class MemoryStorage {
  private map = new Map<string, string>();
  failWrites = false;
  get length(): number {
    return this.map.size;
  }
  key(index: number): string | null {
    return Array.from(this.map.keys())[index] ?? null;
  }
  getItem(key: string): string | null {
    return this.map.has(key) ? (this.map.get(key) as string) : null;
  }
  setItem(key: string, value: string): void {
    if (this.failWrites) throw new Error("QuotaExceededError");
    this.map.set(key, value);
  }
  removeItem(key: string): void {
    this.map.delete(key);
  }
}

function installStorage(value: unknown): void {
  Object.defineProperty(globalThis, "sessionStorage", {
    value,
    configurable: true,
    writable: true,
  });
}

const ACCOUNT_A = "a".repeat(64);
const ACCOUNT_B = "b".repeat(64);

function message(overrides: Partial<SpaceChatMessage> = {}): SpaceChatMessage {
  return {
    id: "m1",
    from: "m_from",
    role: "listener",
    body: "こんにちは",
    at: 1_700_000_000_000,
    name: "Alice",
    account: ACCOUNT_A,
    avatar: "km1|image/png|1|1|aa|bb|cc",
    ...overrides,
  };
}

function chatKeys(storage: MemoryStorage): string[] {
  const keys: string[] = [];
  for (let i = 0; i < storage.length; i++) {
    const key = storage.key(i);
    if (key?.startsWith("kamelio.spaces.chatHistory.v1.")) keys.push(key);
  }
  return keys;
}

describe("spaceChatHistory", () => {
  beforeEach(() => {
    vi.resetModules();
    vi.useRealTimers();
  });

  it("round-trips messages isolated by account and room", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    const history = await import("./spaceChatHistory");
    history.writeSpaceChatHistory(ACCOUNT_A, "room-1", [message()]);
    history.writeSpaceChatHistory(ACCOUNT_A, "room-2", [message({ id: "m2" })]);
    history.writeSpaceChatHistory(ACCOUNT_B, "room-1", [message({ id: "m3" })]);

    expect(history.readSpaceChatHistory(ACCOUNT_A, "room-1")).toEqual([message()]);
    expect(history.readSpaceChatHistory(ACCOUNT_A, "room-2").map((m) => m.id)).toEqual(["m2"]);
    expect(history.readSpaceChatHistory(ACCOUNT_B, "room-1").map((m) => m.id)).toEqual(["m3"]);
    expect(history.readSpaceChatHistory(ACCOUNT_A, "room-3")).toEqual([]);
    expect(history.readSpaceChatHistory("not-an-account", "room-1")).toEqual([]);
    expect(history.readSpaceChatHistory(ACCOUNT_A, "")).toEqual([]);
  });

  it("revalidates stored messages and drops malformed or unsafe entries", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    const now = Math.floor(Date.now() / 1000);
    storage.setItem(
      `kamelio.spaces.chatHistory.v1.${ACCOUNT_A}.room-raw`,
      JSON.stringify({
        v: 1,
        account: ACCOUNT_A,
        roomId: "room-raw",
        savedAt: now,
        messages: [
          message({ id: "ok", name: "  Name\u0000  ", account: ACCOUNT_B.toUpperCase() }),
          message({ id: "bad-role", role: "admin" as never }),
          message({ id: "bad-body", body: "bad\u0001body" }),
          message({ id: "bad-avatar", avatar: "javascript:alert(1)" }),
          message({ id: "dup", body: "first" }),
          message({ id: "dup", body: "second" }),
        ],
      }),
    );
    const history = await import("./spaceChatHistory");
    const out = history.readSpaceChatHistory(ACCOUNT_A, "room-raw");
    expect(out.map((m) => m.id)).toEqual(["ok", "bad-avatar", "dup"]);
    expect(out[0].name).toBe("Name");
    expect(out[0].account).toBe(ACCOUNT_B);
    expect(out[1].avatar).toBeUndefined();
    expect(out[2].body).toBe("first");
  });

  it("removes corrupt or expired stored entries", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    const now = Math.floor(Date.now() / 1000);
    const key = `kamelio.spaces.chatHistory.v1.${ACCOUNT_A}.room-bad`;
    storage.setItem(key, "{not json");
    let history = await import("./spaceChatHistory");
    expect(history.readSpaceChatHistory(ACCOUNT_A, "room-bad")).toEqual([]);
    expect(storage.getItem(key)).toBeNull();

    storage.setItem(
      key,
      JSON.stringify({
        v: 1,
        account: ACCOUNT_A,
        roomId: "room-bad",
        savedAt: now - 14 * 3600,
        messages: [message()],
      }),
    );
    vi.resetModules();
    history = await import("./spaceChatHistory");
    expect(history.readSpaceChatHistory(ACCOUNT_A, "room-bad")).toEqual([]);
    expect(storage.getItem(key)).toBeNull();
  });

  it("deduplicates, keeps the latest 200, and caps per-room size", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    const history = await import("./spaceChatHistory");
    const many = Array.from({ length: 250 }, (_, i) => message({ id: `m${i}` }));
    history.writeSpaceChatHistory(ACCOUNT_A, "room-many", many);
    const read = history.readSpaceChatHistory(ACCOUNT_A, "room-many");
    expect(read).toHaveLength(200);
    expect(read[0].id).toBe("m50");
    expect(read[199].id).toBe("m249");

    history.writeSpaceChatHistory(ACCOUNT_A, "room-dup", [
      message({ id: "same", body: "first" }),
      message({ id: "same", body: "second" }),
    ]);
    expect(history.readSpaceChatHistory(ACCOUNT_A, "room-dup").map((m) => m.body)).toEqual(["first"]);

    const huge = Array.from({ length: 150 }, (_, i) =>
      message({ id: `huge-${i}`, body: "あ".repeat(1000) }),
    );
    history.writeSpaceChatHistory(ACCOUNT_A, "room-huge", huge);
    const capped = history.readSpaceChatHistory(ACCOUNT_A, "room-huge");
    expect(capped.length).toBeGreaterThan(0);
    expect(capped.length).toBeLessThan(150);
    expect(capped[capped.length - 1].id).toBe("huge-149");
    expect(capped[0].id).not.toBe("huge-0");
    expect(JSON.stringify(capped).length).toBeLessThanOrEqual(128 * 1024);
  });

  it("expires history after the room lifetime window", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-21T00:00:00Z"));
    const storage = new MemoryStorage();
    installStorage(storage);
    const history = await import("./spaceChatHistory");
    history.writeSpaceChatHistory(ACCOUNT_A, "room-ttl", [message()]);
    expect(history.readSpaceChatHistory(ACCOUNT_A, "room-ttl")).toHaveLength(1);
    vi.advanceTimersByTime(14 * 3600 * 1000);
    expect(history.readSpaceChatHistory(ACCOUNT_A, "room-ttl")).toEqual([]);
    expect(chatKeys(storage)).toEqual([]);
  });

  it("keeps working in memory when sessionStorage writes fail", async () => {
    const storage = new MemoryStorage();
    storage.failWrites = true;
    installStorage(storage);
    const history = await import("./spaceChatHistory");
    history.writeSpaceChatHistory(ACCOUNT_A, "room-mem", [message()]);
    expect(chatKeys(storage)).toEqual([]);
    expect(history.readSpaceChatHistory(ACCOUNT_A, "room-mem")).toEqual([message()]);
    history.forgetSpaceChatHistory(ACCOUNT_A, "room-mem");
    expect(history.readSpaceChatHistory(ACCOUNT_A, "room-mem")).toEqual([]);
  });

  it("bounds the number of rooms and forgets only the requested room", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-21T00:00:00Z"));
    const storage = new MemoryStorage();
    installStorage(storage);
    const history = await import("./spaceChatHistory");
    for (let i = 1; i <= 9; i++) {
      history.writeSpaceChatHistory(ACCOUNT_A, `room-${i}`, [message({ id: `id-${i}` })]);
      vi.advanceTimersByTime(1000);
    }
    expect(chatKeys(storage)).toHaveLength(8);
    expect(history.readSpaceChatHistory(ACCOUNT_A, "room-1")).toEqual([]);
    expect(history.readSpaceChatHistory(ACCOUNT_A, "room-9").map((m) => m.id)).toEqual(["id-9"]);

    history.writeSpaceChatHistory(ACCOUNT_A, "room-keep", [message({ id: "keep" })]);
    history.writeSpaceChatHistory(ACCOUNT_B, "room-keep", [message({ id: "other" })]);
    history.forgetSpaceChatHistory(ACCOUNT_A, "room-keep");
    expect(history.readSpaceChatHistory(ACCOUNT_A, "room-keep")).toEqual([]);
    expect(history.readSpaceChatHistory(ACCOUNT_B, "room-keep").map((m) => m.id)).toEqual(["other"]);
  });
});
