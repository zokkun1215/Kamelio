import { afterEach, describe, expect, it, vi } from "vitest";
import { formatBytes, getWebStorageInfo, isIosDevice } from "./storageInfo";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("storageInfo", () => {
  it("formatBytes formats valid and invalid values", () => {
    expect(formatBytes(null)).toBe("不明");
    expect(formatBytes(-1)).toBe("不明");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MB");
    expect(formatBytes(2 * 1024 * 1024 * 1024)).toBe("2.00 GB");
  });

  it("isIosDevice detects iPhone and iPadOS 13+ desktop UA", () => {
    vi.stubGlobal("navigator", { userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)", platform: "iPhone", maxTouchPoints: 5 });
    expect(isIosDevice()).toBe(true);

    vi.stubGlobal("navigator", { userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", platform: "MacIntel", maxTouchPoints: 5 });
    expect(isIosDevice()).toBe(true);

    vi.stubGlobal("navigator", { userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", platform: "MacIntel", maxTouchPoints: 0 });
    expect(isIosDevice()).toBe(false);
  });

  it("getWebStorageInfo reports supported=false when storage manager lacks methods", async () => {
    vi.stubGlobal("navigator", { storage: {} });
    const info = await getWebStorageInfo();
    expect(info.supported).toBe(false);
  });
});
