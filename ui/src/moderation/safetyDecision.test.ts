import { describe, expect, it } from "vitest";
import { decideSafetyHit } from "./safetyDecision";

describe("decideSafetyHit", () => {
  const both = { checkNsfl: true, checkNsfw: true };

  it("allows a skin-heavy SFW anime image that the small model rates moderately NSFW", () => {
    // 実際に誤判定されたアニメ画像の出力に近い値。0.65 程度では弾かない。
    expect(decideSafetyHit({ nsfl: 0.038, nsfw: 0.691, sfw: 0.271 }, both)).toBeNull();
    expect(decideSafetyHit({ nsfl: 0.02, nsfw: 0.849, sfw: 0.131 }, both)).toBeNull();
  });

  it("still flags high-confidence NSFW and NSFL images", () => {
    expect(decideSafetyHit({ nsfl: 0.02, nsfw: 0.92, sfw: 0.06 }, both)).toEqual({
      reason: "nsfw",
      score: 0.92,
    });
    expect(decideSafetyHit({ nsfl: 0.7, nsfw: 0.05, sfw: 0.25 }, both)).toEqual({
      reason: "nsfl",
      score: 0.7,
    });
  });

  it("respects the per-category toggles", () => {
    const nsfl = { nsfl: 0.9, nsfw: 0.02, sfw: 0.08 };
    expect(decideSafetyHit(nsfl, { checkNsfl: false, checkNsfw: true })).toBeNull();
    const nsfw = { nsfl: 0.01, nsfw: 0.95, sfw: 0.04 };
    expect(decideSafetyHit(nsfw, { checkNsfl: true, checkNsfw: false })).toBeNull();
    expect(decideSafetyHit(nsfw, { checkNsfl: false, checkNsfw: true })).toEqual({
      reason: "nsfw",
      score: 0.95,
    });
  });
});
