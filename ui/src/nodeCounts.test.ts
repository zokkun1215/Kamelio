import { beforeEach, describe, expect, it } from "vitest";
import {
  applyCachedNodeCounts,
  clearNodeCountsCache,
  clearOwnToggles,
  reactPost,
  seedNodeCountsForTest,
  type PostInfo,
} from "./backend";
import { extractModListAccount } from "./format";

function samplePost(overrides: Partial<PostInfo> = {}): PostInfo {
  return {
    key: "k1",
    id: "id1",
    author: "a".repeat(64),
    author_name: "Alice",
    author_avatar: "",
    from_me: false,
    body: "hello",
    atts: [],
    mentions: [],
    reply_to: null,
    repost_of: null,
    at: 1000,
    like_count: 1,
    repost_count: 0,
    reply_count: 0,
    liked: true,
    reposted: false,
    bookmarked: false,
    verified: false,
    ...overrides,
  };
}

describe("extractModListAccount", () => {
  const hex = "a1".repeat(32);

  it("extracts from plain links, trailing Japanese punctuation, and query params", () => {
    expect(extractModListAccount(`kamelio://modlist?a=${hex}`)).toBe(hex);
    expect(extractModListAccount(`おすすめ: kamelio://modlist/?foo=1&a=${hex.toUpperCase()}。`)).toBe(hex);
    expect(extractModListAccount(`（kamelio://modlist?a=${hex}）`)).toBe(hex);
    expect(extractModListAccount(`kamelio://modlist?a=${hex}#frag`)).toBe(hex);
  });

  it("rejects overlong hex or malformed links", () => {
    expect(extractModListAccount(`kamelio://modlist?a=${hex}f`)).toBeNull();
    expect(extractModListAccount(`kamelio://modlist?x=1#a=${hex}`)).toBeNull();
  });
});

describe("nodeCountsCache + reactPost", () => {
  beforeEach(() => {
    clearNodeCountsCache();
    clearOwnToggles();
  });

  it("preserves remote likes on unlike instead of dropping to 0", async () => {
    seedNodeCountsForTest([{ key: "k1", likes: 4, reposts: 2, replies: 1 }]);
    const before = applyCachedNodeCounts([samplePost({ like_count: 1, liked: true })])[0];
    expect(before.like_count).toBe(4);

    await reactPost("k1", "unlike");
    // エンジン側がローカル件数 0 を返しても、他人の 3 件は維持される。
    const afterUnlike = applyCachedNodeCounts([samplePost({ like_count: 0, liked: false })])[0];
    expect(afterUnlike.like_count).toBe(3);

    // 再度いいねすると 4 件に戻る。
    await reactPost("k1", "like");
    const afterRelike = applyCachedNodeCounts([samplePost({ like_count: 1, liked: true })])[0];
    expect(afterRelike.like_count).toBe(4);
  });

  it("clears cache cleanly on session reset", () => {
    seedNodeCountsForTest([{ key: "k1", likes: 9, reposts: 0, replies: 0 }]);
    clearNodeCountsCache();
    const afterClear = applyCachedNodeCounts([samplePost({ like_count: 1 })])[0];
    expect(afterClear.like_count).toBe(1);
  });
});
