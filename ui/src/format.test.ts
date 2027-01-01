import { describe, expect, it } from "vitest";
import { friendlyError } from "./format";

describe("friendlyError", () => {
  it("strips a custom Error subclass name before passing Japanese messages through", () => {
    class SpaceApiError extends Error {
      code: string;
      constructor(message: string, code = "test") {
        super(message);
        this.name = "SpaceApiError";
        this.code = code;
      }
    }
    // String(err) は "SpaceApiError: ..." になる。画面には理由だけを出す。
    expect(friendlyError(new SpaceApiError("話者の上限(5人)に達しています"))).toBe(
      "話者の上限(5人)に達しています",
    );
    expect(friendlyError(new Error("問題の理由"))).toBe("問題の理由");
  });

  it("still maps known engine errors and falls back for unknown English errors", () => {
    expect(friendlyError("account switched")).toContain("アカウント");
    expect(friendlyError(new Error("some unexpected failure"), "失敗しました")).toBe("失敗しました");
  });

  it("does not resolve inherited Object.prototype properties as messages", () => {
    for (const key of ["toString", "constructor", "hasOwnProperty", "__proto__"]) {
      expect(typeof friendlyError(new Error(key), "失敗しました")).toBe("string");
      expect(friendlyError(new Error(key), "失敗しました")).toBe("失敗しました");
    }
  });
});
