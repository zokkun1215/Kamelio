import { beforeEach, describe, expect, it, vi } from "vitest";

class MemoryStorage {
  private map = new Map<string, string>();
  failWrites = false;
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

const record = (roomId: string, createdAt: number) => ({
  roomId,
  hostKey: "a".repeat(64),
  title: "テスト",
  hostAccount: "b".repeat(64),
  hostName: "ホスト",
  epoch: 1,
  createdAt,
  wsUrl: "wss://space.example.test",
  selfEnvelopes: [],
});

describe("spaces storage and key helpers", () => {
  beforeEach(() => {
    vi.resetModules();
  });

  it("generates 32-byte keys and converts them to a 32-byte ArrayBuffer", async () => {
    const spaces = await import("./spaces");
    const hex = spaces.generateRoomKeyHex();
    expect(hex).toMatch(/^[0-9a-f]{64}$/);
    const buf = spaces.roomKeyBytes(hex);
    expect(buf.byteLength).toBe(32);
    expect(Array.from(new Uint8Array(buf))).toEqual(
      Array.from({ length: 32 }, (_, i) => parseInt(hex.slice(i * 2, i * 2 + 2), 16)),
    );
    expect(() => spaces.roomKeyBytes("zz")).toThrow();
  });

  it("keeps hosted records in the in-memory fallback when sessionStorage writes fail", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    const spaces = await import("./spaces");
    const now = Math.floor(Date.now() / 1000);
    spaces.rememberHostedSpace(record("room-a", now));

    storage.failWrites = true;
    spaces.rememberHostedSpace(record("room-b", now));
    spaces.updateHostedSpaceKey("room-b", 3, []);
    // 書き込みに失敗しても、保存先の古い内容でメモリ上の記録を上書きしない。
    const list = spaces.readHostedSpaces();
    expect(list.map((r) => r.roomId)).toEqual(["room-b", "room-a"]);
    expect(list[0].epoch).toBe(3);

    spaces.forgetHostedSpace("room-b");
    expect(spaces.readHostedSpaces().map((r) => r.roomId)).toEqual(["room-a"]);
  });

  it("restores persisted records, drops malformed entries, and cleans expired ones", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    const now = Math.floor(Date.now() / 1000);
    storage.setItem(
      "kamelio.spaces.hosted.v1",
      JSON.stringify([record("old", now - 14 * 3600), record("new", now), { bad: true }]),
    );
    const spaces = await import("./spaces");
    expect(spaces.readHostedSpaces().map((r) => r.roomId)).toEqual(["new"]);

    storage.setItem("kamelio.spaces.hosted.v1", "{not json");
    // 起動時に壊れた保存内容なら空。同じセッション内では直前のメモリ控えを守る。
    vi.resetModules();
    const fresh = await import("./spaces");
    expect(fresh.readHostedSpaces()).toEqual([]);
  });

  it("shortAccount keeps short values and truncates long ones", async () => {
    const spaces = await import("./spaces");
    expect(spaces.shortAccount("abcd")).toBe("abcd");
    expect(spaces.shortAccount("a".repeat(64))).toBe(`${"a".repeat(8)}…aaaa`);
  });
});
