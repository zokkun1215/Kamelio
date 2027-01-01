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

  it("builds a share URL whose token and link secret stay in the fragment", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    Object.defineProperty(globalThis, "window", {
      value: { location: { href: "https://kamelio.top/#/spaces/old" } },
      configurable: true,
      writable: true,
    });
    const spaces = await import("./spaces");
    const link = spaces.spaceJoinLink("room-a", "a".repeat(48), "b".repeat(64));
    expect(link).toBe(
      `https://kamelio.top/#/spaces/room-a?link=${"a".repeat(48)}&k=${"b".repeat(64)}`,
    );
    const fragment = link.slice(link.indexOf("#"));
    expect(fragment).toContain(`link=${"a".repeat(48)}`);
    expect(fragment).toContain(`k=${"b".repeat(64)}`);
  });

  it("reuses a valid share-link secret on reissue and generates one when missing", async () => {
    const spaces = await import("./spaces");
    const existing = "a".repeat(64);
    expect(spaces.reuseOrGenerateLinkSecret(existing)).toBe(existing);
    const generated = spaces.reuseOrGenerateLinkSecret(undefined);
    expect(generated).toMatch(/^[0-9a-f]{64}$/);
    expect(generated).not.toBe(existing);
    expect(spaces.reuseOrGenerateLinkSecret("not-hex")).toMatch(/^[0-9a-f]{64}$/);
  });

  it("persists and validates hosted share-link fields", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    const now = Math.floor(Date.now() / 1000);
    const spaces = await import("./spaces");
    spaces.rememberHostedSpace(record("room-link", now));
    spaces.updateHostedSpaceLink("room-link", "c".repeat(48), "d".repeat(64), 2);
    const loaded = spaces.readHostedSpaces()[0];
    expect(loaded.linkToken).toBe("c".repeat(48));
    expect(loaded.linkSecret).toBe("d".repeat(64));
    expect(loaded.linkEpoch).toBe(2);
    // 不正な形式のリンク情報は読み込み時に捨てる。
    const raw = JSON.parse(storage.getItem("kamelio.spaces.hosted.v1") ?? "[]");
    raw[0].linkToken = "short";
    raw[0].linkSecret = "not-hex";
    storage.setItem("kamelio.spaces.hosted.v1", JSON.stringify(raw));
    vi.resetModules();
    const fresh = await import("./spaces");
    const restored = fresh.readHostedSpaces()[0];
    expect(restored.roomId).toBe("room-link");
    expect(restored.linkToken).toBeUndefined();
    expect(restored.linkSecret).toBeUndefined();
  });

  it("persists a pending link secret before the first share-link request", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    const now = Math.floor(Date.now() / 1000);
    const spaces = await import("./spaces");
    spaces.rememberHostedSpace(record("room-pending", now));
    const secret = "e".repeat(64);
    spaces.updateHostedSpaceLinkSecret("room-pending", secret);
    let loaded = spaces.readHostedSpaces()[0];
    expect(loaded.linkSecret).toBe(secret);
    expect(loaded.linkToken).toBeUndefined();
    expect(spaces.reuseOrGenerateLinkSecret(loaded.linkSecret)).toBe(secret);
    // 読み直し(別モジュール読み込み)でもトークン無しの秘密が残る。
    vi.resetModules();
    const fresh = await import("./spaces");
    loaded = fresh.readHostedSpaces()[0];
    expect(loaded.linkSecret).toBe(secret);
    expect(loaded.linkToken).toBeUndefined();
    // 不正な形式の秘密は保存しない。
    fresh.updateHostedSpaceLinkSecret("room-pending", "not-hex");
    expect(fresh.readHostedSpaces()[0].linkSecret).toBe(secret);
  });

  it("generates rotation ids and link-secret commitments", async () => {
    const spaces = await import("./spaces");
    const a = spaces.generateRotationId();
    const b = spaces.generateRotationId();
    expect(a).toMatch(/^[0-9a-f]{32}$/);
    expect(a).not.toBe(b);
    const c1 = await spaces.linkSecretCommitment("a".repeat(64));
    const c2 = await spaces.linkSecretCommitment("b".repeat(64));
    expect(c1).toMatch(/^[0-9a-f]{64}$/);
    expect(c1).not.toBe(c2);
    expect(c1).toBe(await spaces.linkSecretCommitment("a".repeat(64)));
  });

  it("persists rotation ids and link commitments in hosted records", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    const now = Math.floor(Date.now() / 1000);
    const spaces = await import("./spaces");
    spaces.rememberHostedSpace(record("room-r", now));
    spaces.updateHostedSpaceKey("room-r", 5, [], "1".repeat(32));
    spaces.updateHostedSpaceLinkSecret("room-r", "d".repeat(64), "e".repeat(64));
    const loaded = spaces.readHostedSpaces()[0];
    expect(loaded.epoch).toBe(5);
    expect(loaded.rotationId).toBe("1".repeat(32));
    expect(loaded.linkSecret).toBe("d".repeat(64));
    expect(loaded.linkCommit).toBe("e".repeat(64));
    spaces.updateHostedSpaceLink("room-r", "c".repeat(48), "d".repeat(64), 5, "f".repeat(64));
    expect(spaces.readHostedSpaces()[0].linkCommit).toBe("f".repeat(64));
    vi.resetModules();
    const fresh = await import("./spaces");
    const restored = fresh.readHostedSpaces()[0];
    expect(restored.rotationId).toBe("1".repeat(32));
    expect(restored.linkCommit).toBe("f".repeat(64));
    // 不正な形式は読み込み時に捨てる。
    const raw = JSON.parse(storage.getItem("kamelio.spaces.hosted.v1") ?? "[]");
    raw[0].rotationId = "short";
    raw[0].linkCommit = "not-hex";
    storage.setItem("kamelio.spaces.hosted.v1", JSON.stringify(raw));
    vi.resetModules();
    const normal = await import("./spaces");
    const cleaned = normal.readHostedSpaces()[0];
    expect(cleaned.rotationId).toBeUndefined();
    expect(cleaned.linkCommit).toBeUndefined();
  });

  it("forgets a link member token only when the saved token still matches the leave", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    const spaces = await import("./spaces");
    const account = "b".repeat(64);
    const oldToken = "1".repeat(48);
    const newToken = "2".repeat(48);
    spaces.rememberSpaceLinkMemberToken(account, "room-link", oldToken);
    // 退出応答待ちの間に再入室して更新されたトークンは消さない。
    spaces.rememberSpaceLinkMemberToken(account, "room-link", newToken);
    spaces.forgetSpaceLinkMemberTokenIfMatches(account, "room-link", oldToken);
    expect(spaces.readSpaceLinkMemberToken(account, "room-link")).toBe(newToken);
    spaces.forgetSpaceLinkMemberTokenIfMatches(account, "room-link", newToken);
    expect(spaces.readSpaceLinkMemberToken(account, "room-link")).toBe("");
  });

  it("keeps link member tokens in memory when sessionStorage writes fail after an earlier save", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    const spaces = await import("./spaces");
    const account = "b".repeat(64);
    const first = "1".repeat(48);
    const second = "2".repeat(48);
    spaces.rememberSpaceLinkMemberToken(account, "room-a", first);
    storage.failWrites = true;
    spaces.rememberSpaceLinkMemberToken(account, "room-b", second);
    // 書き込みに失敗しても、保存先の古い内容でメモリ上の追加を上書きしない。
    expect(spaces.readSpaceLinkMemberToken(account, "room-b")).toBe(second);
    expect(spaces.readSpaceLinkMemberToken(account, "room-a")).toBe(first);
  });

  it("keeps the committed key while a rotation is staged and clears it when rejected or committed", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    const now = Math.floor(Date.now() / 1000);
    const spaces = await import("./spaces");
    const envelope = (device: string) => ({
      v: 1,
      alg: "kamelio-room-key-wrap-v1",
      room: "room-p",
      epoch: 1,
      sender: "a".repeat(64),
      account: "b".repeat(64),
      device,
      signer: "c".repeat(64),
      epk: "AA",
      kem: "AA",
      nonce: "AA",
      ct: "AA",
      sig: "AA",
    });
    const committed = envelope("1".repeat(32));
    const staged = envelope("2".repeat(32));
    spaces.rememberHostedSpace({
      ...record("room-p", now),
      selfEnvelopes: [committed],
      rotationId: "a".repeat(32),
    });
    spaces.stageHostedSpaceRotation("room-p", 2, [staged], "b".repeat(32));
    let loaded = spaces.readHostedSpaces()[0];
    expect(loaded.epoch).toBe(1);
    expect(loaded.rotationId).toBe("a".repeat(32));
    expect(loaded.selfEnvelopes).toEqual([committed]);
    expect(loaded.pendingRotation).toMatchObject({ epoch: 2, rotationId: "b".repeat(32) });

    // 読み直しでも確定済みの鍵と未確定の候補が分離したまま残る。
    vi.resetModules();
    const fresh = await import("./spaces");
    loaded = fresh.readHostedSpaces()[0];
    expect(loaded.epoch).toBe(1);
    expect(loaded.selfEnvelopes).toEqual([committed]);
    expect(loaded.pendingRotation?.selfEnvelopes).toEqual([staged]);

    fresh.clearHostedSpacePendingRotation("room-p", "c".repeat(32));
    expect(fresh.readHostedSpaces()[0].pendingRotation).toBeDefined();
    fresh.clearHostedSpacePendingRotation("room-p", "b".repeat(32));
    expect(fresh.readHostedSpaces()[0].pendingRotation).toBeUndefined();

    fresh.stageHostedSpaceRotation("room-p", 2, [staged], "b".repeat(32));
    fresh.updateHostedSpaceKey("room-p", 2, [staged], "b".repeat(32));
    loaded = fresh.readHostedSpaces()[0];
    expect(loaded.epoch).toBe(2);
    expect(loaded.rotationId).toBe("b".repeat(32));
    expect(loaded.selfEnvelopes).toEqual([staged]);
    expect(loaded.pendingRotation).toBeUndefined();
  });

  it("sends leave and forward-compatible public approval invite fields", async () => {
    const fetchMock = vi.fn(() =>
      Promise.resolve({
        ok: true,
        status: 200,
        json: async () => ({ ok: true }),
      }),
    );
    try {
      vi.stubGlobal("fetch", fetchMock);
      const spaces = await import("./spaces");
      await spaces.leaveSpace("room-a", "a".repeat(48));
      await spaces.createSpaceInvite("room-a", {
        hostKey: "h".repeat(64),
        account: "b".repeat(64),
        role: "listener",
        name: "ゲスト",
        envelopes: [],
        keepJoinedRole: true,
      });
      await spaces.cancelSpaceInvite("room-a", {
        hostKey: "h".repeat(64),
        account: "b".repeat(64),
        inviteToken: "c".repeat(48),
      });
      expect(fetchMock).toHaveBeenCalledTimes(3);
      const [leavePath, leaveInit] = fetchMock.mock.calls[0] as unknown as [
        string,
        RequestInit,
      ];
      expect(leavePath).toBe("/space/rooms/room-a/leave");
      expect(leaveInit.method).toBe("POST");
      expect(JSON.parse(String(leaveInit.body))).toEqual({ memberToken: "a".repeat(48) });
      const [invitePath, inviteInit] = fetchMock.mock.calls[1] as unknown as [
        string,
        RequestInit,
      ];
      expect(invitePath).toBe("/space/rooms/room-a/invites");
      expect(JSON.parse(String(inviteInit.body))).toMatchObject({
        keepJoinedRole: true,
        role: "listener",
      });
      const [cancelPath, cancelInit] = fetchMock.mock.calls[2] as unknown as [
        string,
        RequestInit,
      ];
      expect(cancelPath).toBe("/space/rooms/room-a/invite-cancel");
      expect(JSON.parse(String(cancelInit.body))).toEqual({
        hostKey: "h".repeat(64),
        account: "b".repeat(64),
        inviteToken: "c".repeat(48),
      });
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("keeps the request timeout active while reading the response body", async () => {
    vi.useFakeTimers();
    let signal: AbortSignal | undefined;
    const fetchMock = vi.fn((_path: string, init?: RequestInit) => {
      signal = init?.signal as AbortSignal | undefined;
      return Promise.resolve({
        ok: true,
        status: 200,
        json: () =>
          new Promise((_resolve, reject) => {
            const rejectAbort = () => {
              const err = new Error("aborted");
              err.name = "AbortError";
              reject(err);
            };
            if (signal?.aborted) rejectAbort();
            else signal?.addEventListener("abort", rejectAbort, { once: true });
          }),
      });
    });
    try {
      vi.stubGlobal("fetch", fetchMock);
      vi.resetModules();
      const spaces = await import("./spaces");
      const pending = spaces.getSpaceConfig();
      const assertion = expect(pending).rejects.toMatchObject({
        name: "SpaceApiError",
        code: "network",
        message: "ノードからの応答がありませんでした",
      });
      await vi.advanceTimersByTimeAsync(14_999);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(signal?.aborted).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await assertion;
      expect(signal?.aborted).toBe(true);
    } finally {
      vi.useRealTimers();
      vi.unstubAllGlobals();
    }
  });
});

describe("spaceRotationTargetAccounts", () => {
  const invite = (account: string) => ({
    inviteToken: "t",
    account,
    role: "listener" as const,
    name: "",
    joined: false,
    hasKey: false,
    createdAt: 0,
  });
  const member = (account: string, role: "host" | "speaker" | "listener", viaLink?: boolean) => ({
    memberId: "m",
    identity: "i",
    account,
    role,
    name: "",
    viaLink,
    joinedAt: 0,
  });

  it("excludes via-link members so the server does not reject the rotation", async () => {
    const spaces = await import("./spaces");
    const invited = "aa".repeat(32);
    const invitedJoined = "bb".repeat(32);
    const linkMember = "cc".repeat(32);
    const linkSpeaker = "ee".repeat(32);
    const host = "dd".repeat(32);
    const roster = {
      invites: [invite(invited)],
      members: [
        member(host, "host"),
        member(invitedJoined, "speaker"),
        member(linkMember, "listener", true),
        member(linkSpeaker, "speaker", true),
      ],
    };
    const targets = spaces.spaceRotationTargetAccounts(roster as never);
    expect(targets).toContain(invited);
    expect(targets).toContain(invitedJoined);
    expect(targets).not.toContain(linkMember);
    expect(targets).not.toContain(linkSpeaker);
    expect(targets).not.toContain(host);
  });

  it("normalizes Android space API base URLs and builds https://kamelio.top share links on Android", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    Object.defineProperty(globalThis, "localStorage", {
      value: new MemoryStorage(),
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, "window", {
      value: {
        __TAURI_INTERNALS__: {},
        location: { href: "http://tauri.localhost/#/spaces", origin: "http://tauri.localhost" },
      },
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, "navigator", {
      value: { userAgent: "Mozilla/5.0 (Linux; Android 15; Pixel 10)" },
      configurable: true,
      writable: true,
    });
    vi.resetModules();
    const spaces = await import("./spaces");
    expect(spaces.isSpaceRuntime()).toBe(true);
    expect(spaces.spaceApiBase()).toBe("https://kamelio.top");
    expect(spaces.spaceOrigin()).toBe("https://kamelio.top");
    expect(spaces.spaceInviteLink("room-a", "inv123")).toBe(
      "https://kamelio.top/#/spaces/room-a?invite=inv123",
    );
    expect(spaces.spaceJoinLink("room-a", "a".repeat(48), "b".repeat(64))).toBe(
      `https://kamelio.top/#/spaces/room-a?link=${"a".repeat(48)}&k=${"b".repeat(64)}`,
    );
    expect(spaces.normalizeSpaceApiBase("https://node.example/foo")).toBe("https://node.example");
    expect(spaces.normalizeSpaceApiBase("http://10.0.2.2:9393/")).toBe("http://10.0.2.2:9393");
    expect(spaces.normalizeSpaceApiBase("http://evil.example")).toBeNull();
    expect(spaces.normalizeSpaceApiBase("javascript:alert(1)")).toBeNull();
    // 後続テストへ影響しないようクリーンアップ
    Object.defineProperty(globalThis, "window", {
      value: { location: { href: "https://kamelio.top/#/spaces/old" } },
      configurable: true,
      writable: true,
    });
  });

  it("excludes the kicked account and deduplicates", async () => {
    const spaces = await import("./spaces");
    const acc = "aa".repeat(32);
    const other = "bb".repeat(32);
    const roster = {
      invites: [invite(acc)],
      members: [member(acc, "listener"), member(other, "listener")],
    };
    expect(spaces.spaceRotationTargetAccounts(roster as never)).toEqual([acc, other]);
    expect(spaces.spaceRotationTargetAccounts(roster as never, acc)).toEqual([other]);
  });
});
