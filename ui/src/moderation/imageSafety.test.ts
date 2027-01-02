import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  getModerationPolicy: vi.fn(),
  listBlockedPdqHashes: vi.fn(),
}));

vi.mock("../backend", () => ({
  getModerationPolicy: mocks.getModerationPolicy,
  listBlockedPdqHashes: mocks.listBlockedPdqHashes,
}));

import {
  invalidateAutoModerationCache,
  releaseImageSafetySession,
  screenPublicImage,
  warmUpImageSafety,
} from "./imageSafety";
import { computePdqFromImageData } from "./pdq";

class FakeImage {
  decoding = "";
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  naturalWidth = 8;
  naturalHeight = 8;
  width = 8;
  height = 8;
  private value = "";
  get src(): string {
    return this.value;
  }
  set src(v: string) {
    this.value = v;
    imageLoadCount += 1;
    if (v.startsWith("slow://")) {
      slowImages.push(this);
    } else {
      queueMicrotask(() => this.onload?.());
    }
  }
}

const slowImages: FakeImage[] = [];
let imageLoadCount = 0;

function patternedPixels(w: number, h: number): Uint8ClampedArray {
  const out = new Uint8ClampedArray(w * h * 4);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const v = (x * 37 + y * 53 + ((x ^ y) & 3) * 60) % 256;
      const o = (y * w + x) * 4;
      out[o] = v;
      out[o + 1] = (v * 3) % 256;
      out[o + 2] = 255 - v;
      out[o + 3] = 255;
    }
  }
  return out;
}

function patternHash(): string {
  const pdq = computePdqFromImageData({
    width: 8,
    height: 8,
    data: patternedPixels(8, 8),
  } as ImageData);
  if (pdq.quality < 10) throw new Error(`pattern quality too low: ${pdq.quality}`);
  return pdq.hashHex;
}

async function waitFor(predicate: () => boolean, timeoutMs = 2000): Promise<void> {
  const start = Date.now();
  while (!predicate()) {
    if (Date.now() - start > timeoutMs) throw new Error("waitFor timeout");
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

function installFakeDom(): void {
  let drawn: FakeImage | null = null;
  const ctx = {
    fillStyle: "",
    imageSmoothingEnabled: false,
    imageSmoothingQuality: "",
    fillRect() {},
    drawImage(img: FakeImage) {
      drawn = img;
    },
    getImageData(_x: number, _y: number, w: number, h: number) {
      const data = drawn?.src.includes("pattern")
        ? patternedPixels(w, h)
        : new Uint8ClampedArray(w * h * 4).fill(128);
      return { data, width: w, height: h };
    },
  };
  const canvas = {
    width: 0,
    height: 0,
    getContext: () => ctx,
  };
  vi.stubGlobal("Image", FakeImage);
  vi.stubGlobal("document", {
    baseURI: "http://localhost/",
    createElement: () => canvas,
  });
}

beforeEach(() => {
  slowImages.length = 0;
  imageLoadCount = 0;
  mocks.getModerationPolicy.mockReset();
  mocks.listBlockedPdqHashes.mockReset();
  mocks.getModerationPolicy.mockResolvedValue({
    account_threshold: 2,
    sensitive_mode: "fold",
    image_safety_enabled: false,
    image_nsfw_enabled: false,
    image_nsfl_enabled: false,
    pdq_enabled: true,
    pdq_threshold: 31,
  });
  mocks.listBlockedPdqHashes.mockResolvedValue(["11".repeat(32)]);
  invalidateAutoModerationCache();
  installFakeDom();
});

afterEach(() => {
  vi.unstubAllGlobals();
  releaseImageSafetySession();
});

describe("imageSafety release epoch", () => {
  it("release 後の同じ参照は古い in-flight Promise を共有せず新しい世代で判定する", async () => {
    // 解放前のポリシーでは非 allow(fold) になる画像を使って、古い非 allow が
    // 再利用・キャッシュされないことを確かめる。
    mocks.listBlockedPdqHashes.mockResolvedValue([patternHash()]);
    const first = screenPublicImage("same-ref", "slow://pattern-image");
    await waitFor(() => slowImages.length === 1);

    // 解放後は古い判定を待たず、新しい世代・Promise で判定を始める。
    releaseImageSafetySession();
    const second = screenPublicImage("same-ref", "fast://image");
    await expect(second).resolves.toEqual({ action: "allow" });
    const loadsAfterSecond = imageLoadCount;

    // 解放前に始まった判定は解放後に古い非 allow を返さず allow へ倒れる。
    slowImages[0].onload?.();
    await expect(first).resolves.toEqual({ action: "allow" });

    // 現行世代の allow がキャッシュされ、同じ参照の再判定で画像を読み直さない。
    await expect(screenPublicImage("same-ref", "fast://image")).resolves.toEqual({ action: "allow" });
    expect(imageLoadCount).toBe(loadsAfterSecond);
  });

  it("invalidate 中に古い非 allow 判定が完了しても現行ポリシーで判定し直しキャッシュする", async () => {
    mocks.listBlockedPdqHashes.mockResolvedValue([patternHash()]);
    const first = screenPublicImage("policy-ref", "slow://pattern-image");
    await waitFor(() => slowImages.length === 1);

    // 判定中に一致しないハッシュだけの新ポリシーへ無効化する。
    mocks.listBlockedPdqHashes.mockResolvedValue(["11".repeat(32)]);
    invalidateAutoModerationCache();

    slowImages[0].onload?.();
    // 古い判定は破棄されて新ポリシーで画像を読み直し、判定し直す。
    await waitFor(() => slowImages.length === 2);
    slowImages[1].onload?.();
    await expect(first).resolves.toEqual({ action: "allow" });
    const loadsAfterFirst = imageLoadCount;

    // 現行ポリシーの結果がキャッシュされている(再判定で画像を読み直さない)。
    await expect(screenPublicImage("policy-ref", "fast://pattern-image")).resolves.toEqual({
      action: "allow",
    });
    expect(imageLoadCount).toBe(loadsAfterFirst);
  });

  it("invalidate 中に古い allow 判定が完了しても新ポリシーの非 allow を返してキャッシュする", async () => {
    mocks.listBlockedPdqHashes.mockResolvedValue(["11".repeat(32)]);
    const first = screenPublicImage("policy-ref-2", "slow://pattern-image");
    await waitFor(() => slowImages.length === 1);

    const match = patternHash();
    mocks.listBlockedPdqHashes.mockResolvedValue([match]);
    invalidateAutoModerationCache();

    slowImages[0].onload?.();
    await waitFor(() => slowImages.length === 2);
    slowImages[1].onload?.();
    const verdict = await first;
    expect(verdict.action).not.toBe("allow");
    expect(verdict).toMatchObject({ reason: "pdq", action: "fold" });
    const loadsAfterFirst = imageLoadCount;

    await expect(screenPublicImage("policy-ref-2", "fast://pattern-image")).resolves.toMatchObject({
      reason: "pdq",
      action: "fold",
    });
    expect(imageLoadCount).toBe(loadsAfterFirst);
  });
});

class FakeSafetyWorker {
  static created: FakeSafetyWorker[] = [];
  onmessage: ((e: MessageEvent) => void) | null = null;
  onerror: (() => void) | null = null;
  posts: Array<Record<string, unknown>> = [];
  terminated = false;
  constructor() {
    FakeSafetyWorker.created.push(this);
  }
  postMessage(msg: Record<string, unknown>) {
    this.posts.push(msg);
  }
  terminate() {
    this.terminated = true;
  }
}

describe("imageSafety warmup", () => {
  it("無効状態の warmUp 後に設定を有効化すると、次の warmUp が初期化を実行する", async () => {
    FakeSafetyWorker.created = [];
    vi.stubGlobal("Worker", FakeSafetyWorker);

    // 既定オフ(有効化前)の warmUp は何も初期化しない。
    warmUpImageSafety();
    await waitFor(() => mocks.getModerationPolicy.mock.calls.length >= 1);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(FakeSafetyWorker.created).toHaveLength(0);

    // Settings での有効化相当: ポリシー変更 + invalidate 後に再度 warmUp する。
    mocks.getModerationPolicy.mockResolvedValue({
      account_threshold: 2,
      sensitive_mode: "fold",
      image_safety_enabled: true,
      image_nsfw_enabled: true,
      image_nsfl_enabled: true,
      pdq_enabled: false,
      pdq_threshold: 31,
    });
    invalidateAutoModerationCache();
    warmUpImageSafety();

    await waitFor(
      () => FakeSafetyWorker.created.length === 1 && FakeSafetyWorker.created[0].posts.length > 0,
    );
    expect(FakeSafetyWorker.created[0].posts[0]).toMatchObject({ type: "init" });
  });
});
