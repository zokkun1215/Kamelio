import { describe, expect, it } from "vitest";
import {
  markAutoReloadNow,
  readLastAutoReloadAt,
  shouldAutoReloadForUpdate,
  SW_AUTO_RELOAD_KEY,
} from "./swUpdate";

describe("shouldAutoReloadForUpdate", () => {
  const base = { onboarded: true, unlocked: false, now: 100_000, lastReloadAt: 0 };

  it("ロック画面(onboarded かつ未アンロック)では true", () => {
    expect(shouldAutoReloadForUpdate(base)).toBe(true);
  });

  it("ロック解除中は false(入力中の投稿などを失わせない)", () => {
    expect(shouldAutoReloadForUpdate({ ...base, unlocked: true })).toBe(false);
  });

  it("オンボーディング中は false(作成途中の pending を失わせない)", () => {
    expect(shouldAutoReloadForUpdate({ ...base, onboarded: false })).toBe(false);
  });

  it("直前にリロードしていれば false(暴走防止)", () => {
    expect(
      shouldAutoReloadForUpdate({ ...base, lastReloadAt: 99_000, now: 100_000 }),
    ).toBe(false);
  });

  it("間隔が空いていれば true", () => {
    expect(
      shouldAutoReloadForUpdate({ ...base, lastReloadAt: 1, now: 100_000, minIntervalMs: 1000 }),
    ).toBe(true);
  });

  it("lastReloadAt=0(未リロード)は間隔に関係なく true", () => {
    expect(shouldAutoReloadForUpdate({ ...base, lastReloadAt: 0, now: 100 })).toBe(true);
  });
});

describe("自動リロードの記録", () => {
  it("localStorage の無い環境では 0/false に倒れる(暴走防止優先)", () => {
    // vitest の node 環境には localStorage が無い
    expect(readLastAutoReloadAt()).toBe(0);
    expect(markAutoReloadNow(123)).toBe(false);
  });

  it("記録と読み出しが往復する", () => {
    const store = new Map<string, string>();
    (globalThis as Record<string, unknown>).localStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => void store.set(k, v),
    };
    try {
      expect(readLastAutoReloadAt()).toBe(0);
      expect(markAutoReloadNow(456)).toBe(true);
      expect(readLastAutoReloadAt()).toBe(456);
      expect(store.get(SW_AUTO_RELOAD_KEY)).toBe("456");
    } finally {
      delete (globalThis as Record<string, unknown>).localStorage;
    }
  });
});
