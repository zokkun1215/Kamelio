import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./transport", () => ({
  runtime: vi.fn(() => "android"),
}));

import { runtime } from "./transport";
import {
  ANDROID_MIC_PERMISSION_EVENT,
  ANDROID_SPACE_ACTION_EVENT,
  isAndroidSpaceBridgeAvailable,
  prepareAndroidSpaceMicrophone,
  requestAndroidSpaceNotificationPermission,
  stopAndroidSpaceService,
  subscribeAndroidSpaceActions,
  syncAndroidSpaceService,
  type NativeAndroidSpaceBridge,
} from "./spaceAndroidBridge";

class FakeEventTarget {
  private listeners = new Map<string, Set<(e: Event) => void>>();
  addEventListener(type: string, fn: (e: Event) => void) {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(fn);
  }
  removeEventListener(type: string, fn: (e: Event) => void) {
    this.listeners.get(type)?.delete(fn);
  }
  dispatchEvent(event: Event): boolean {
    const set = this.listeners.get(event.type);
    if (!set) return true;
    for (const fn of [...set]) fn(event);
    return true;
  }
}

describe("spaceAndroidBridge", () => {
  let target: FakeEventTarget;
  let bridge: {
    startOrUpdate: ReturnType<typeof vi.fn>;
    stop: ReturnType<typeof vi.fn>;
    prepareMicrophone: ReturnType<typeof vi.fn>;
    requestNotificationPermission: ReturnType<typeof vi.fn>;
  };

  beforeEach(() => {
    vi.mocked(runtime).mockReturnValue("android");
    target = new FakeEventTarget();
    bridge = {
      startOrUpdate: vi.fn(),
      stop: vi.fn(),
      prepareMicrophone: vi.fn(),
      requestNotificationPermission: vi.fn(),
    };
    Object.defineProperty(globalThis, "window", {
      value: Object.assign(target, {
        __kamelioAndroidSpace: bridge as unknown as NativeAndroidSpaceBridge,
      }),
      configurable: true,
      writable: true,
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("syncs foreground service state and notification text on Android", () => {
    expect(isAndroidSpaceBridgeAvailable()).toBe(true);
    requestAndroidSpaceNotificationPermission();
    expect(bridge.requestNotificationPermission).toHaveBeenCalledTimes(1);

    syncAndroidSpaceService({
      active: true,
      title: "夜の雑談",
      hostName: "アリス",
      micActive: false,
    });
    expect(bridge.startOrUpdate).toHaveBeenLastCalledWith(
      "夜の雑談",
      "アリス・音声スペースに参加中",
      false,
    );

    syncAndroidSpaceService({
      active: true,
      title: "夜の雑談",
      hostName: "アリス",
      micActive: true,
    });
    expect(bridge.startOrUpdate).toHaveBeenLastCalledWith(
      "夜の雑談",
      "アリス・発言中（マイクオン）",
      true,
    );

    stopAndroidSpaceService();
    expect(bridge.stop).toHaveBeenCalledTimes(1);
  });

  it("resolves prepareAndroidSpaceMicrophone from matching native permission event", async () => {
    bridge.prepareMicrophone.mockImplementation((reqId: number) => {
      // 別 ID のイベントは無視する
      target.dispatchEvent(
        new CustomEvent(ANDROID_MIC_PERMISSION_EVENT, {
          detail: { requestId: reqId + 99, granted: false },
        }),
      );
      target.dispatchEvent(
        new CustomEvent(ANDROID_MIC_PERMISSION_EVENT, {
          detail: { requestId: reqId, granted: true },
        }),
      );
    });

    const ok = await prepareAndroidSpaceMicrophone({
      title: "スペース",
      hostName: "ボブ",
      timeoutMs: 1000,
    });
    expect(ok).toBe(true);
    expect(bridge.prepareMicrophone).toHaveBeenCalledWith(
      expect.any(Number),
      "スペース",
      "ボブ・発言中（マイクオン）",
    );
  });

  it("returns true immediately and acts as no-op on non-Android runtimes", async () => {
    vi.mocked(runtime).mockReturnValue("web");
    expect(isAndroidSpaceBridgeAvailable()).toBe(false);
    syncAndroidSpaceService({ active: true, title: "x", micActive: true });
    expect(bridge.startOrUpdate).not.toHaveBeenCalled();
    expect(await prepareAndroidSpaceMicrophone({ title: "x" })).toBe(true);
    expect(bridge.prepareMicrophone).not.toHaveBeenCalled();
  });

  it("dispatches mute and leave actions from Android notification buttons", () => {
    const onMute = vi.fn();
    const onLeave = vi.fn();
    const unsub = subscribeAndroidSpaceActions({ onMute, onLeave });
    target.dispatchEvent(
      new CustomEvent(ANDROID_SPACE_ACTION_EVENT, { detail: { action: "mute" } }),
    );
    target.dispatchEvent(
      new CustomEvent(ANDROID_SPACE_ACTION_EVENT, { detail: { action: "leave" } }),
    );
    expect(onMute).toHaveBeenCalledTimes(1);
    expect(onLeave).toHaveBeenCalledTimes(1);
    unsub();
    target.dispatchEvent(
      new CustomEvent(ANDROID_SPACE_ACTION_EVENT, { detail: { action: "leave" } }),
    );
    expect(onLeave).toHaveBeenCalledTimes(1);
  });
});
