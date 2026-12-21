import { describe, expect, it } from "vitest";
import type { PostInfo } from "./backend";
import { mergeExtendedPosts, reconcilePosts, samePost } from "./postReconcile";

function post(overrides: Partial<PostInfo> = {}): PostInfo {
  return {
    id: "post1",
    key: "aa.bb.1.post1",
    author: "aa",
    author_name: "Alice",
    author_avatar: "",
    body: "hello",
    at: 100,
    from_me: false,
    atts: [],
    reply_to: null,
    repost_of: null,
    like_count: 0,
    reply_count: 0,
    repost_count: 0,
    liked: false,
    reposted: false,
    bookmarked: false,
    verified: false,
    mentions: [],
    ...overrides,
  };
}

describe("postReconcile", () => {
  it("同一内容の投稿はオブジェクトを再利用する", () => {
    const prev = [post(), post({ id: "post2", key: "aa.bb.2.post2", body: "second" })];
    const next = prev.map((p) => ({ ...p }));
    const out = reconcilePosts(prev, next);
    expect(out).toBe(prev);
    expect(out[0]).toBe(prev[0]);
    expect(out[1]).toBe(prev[1]);
  });

  it("変わった投稿だけ差し替え、他は再利用する", () => {
    const prev = [
      post(),
      post({ id: "post2", key: "aa.bb.2.post2", body: "second" }),
      post({ id: "post3", key: "aa.bb.3.post3", body: "third" }),
    ];
    const next = [
      { ...prev[0], like_count: 7, liked: true },
      { ...prev[1] },
      { ...prev[2] },
    ];
    const out = reconcilePosts(prev, next);
    expect(out).not.toBe(prev);
    expect(out[0]).toBe(next[0]);
    expect(out[0].like_count).toBe(7);
    expect(out[1]).toBe(prev[1]);
    expect(out[2]).toBe(prev[2]);
  });

  it("配列・ネストした項目の変化も検出する", () => {
    const prev = [
      post({
        poll: {
          options: ["a", "b"],
          end: 200,
          multi: false,
          counts: [1, 0],
          total: 1,
          my_votes: [],
        },
        moderation: {
          kind: "cw",
          text: "note",
          count: 1,
          categories: [],
          sensitive_only: false,
        },
      }),
    ];
    expect(samePost(prev[0], { ...prev[0], atts: ["x"] })).toBe(false);
    expect(samePost(prev[0], { ...prev[0], mentions: [{ account: "cc", name: "C" }] })).toBe(false);
    expect(
      samePost(prev[0], {
        ...prev[0],
        poll: { ...prev[0].poll!, counts: [0, 1], total: 1 },
      }),
    ).toBe(false);
    expect(
      samePost(prev[0], {
        ...prev[0],
        moderation: { ...prev[0].moderation!, text: "changed" },
      }),
    ).toBe(false);
    expect(samePost(prev[0], { ...prev[0] })).toBe(true);
  });

  it("並び順の変化は新しい配列を返しつつ既存オブジェクトを保つ", () => {
    const a = post();
    const b = post({ id: "post2", key: "aa.bb.2.post2", body: "second" });
    const prev = [a, b];
    const out = reconcilePosts(prev, [b, a]);
    expect(out).not.toBe(prev);
    expect(out).toEqual([b, a]);
    expect(out[0]).toBe(b);
    expect(out[1]).toBe(a);
  });

  it("空の前回値では新しい一覧をそのまま返す", () => {
    const next = [post()];
    expect(reconcilePosts(null, next)).toBe(next);
    expect(reconcilePosts([], next)).toBe(next);
  });

  it("続きを読み込んだ後の更新で新着を先頭に足し既存を保つ", () => {
    const p1 = post();
    const p2 = post({ id: "post2", key: "aa.bb.2.post2", body: "second" });
    const p3 = post({ id: "post3", key: "aa.bb.3.post3", body: "third" });
    const freshNew = post({ id: "post4", key: "aa.bb.4.post4", body: "new" });
    const p1Updated = { ...p1, like_count: 3 };
    const merged = mergeExtendedPosts([p1, p2, p3], [freshNew, p1Updated, p2]);
    expect(merged.map((p) => p.id)).toEqual(["post4", "post1", "post2", "post3"]);
    expect(merged[0]).toBe(freshNew);
    expect(merged[1]).toBe(p1Updated);
    expect(merged[2]).toBe(p2);
    expect(merged[3]).toBe(p3);
  });

  it("続きを読み込んでいても新着が無ければ参照を保つ", () => {
    const p1 = post();
    const p2 = post({ id: "post2", key: "aa.bb.2.post2", body: "second" });
    const prev = [p1, p2];
    const merged = mergeExtendedPosts(prev, [{ ...p1 }, { ...p2 }]);
    expect(merged).not.toBe(prev);
    expect(merged[0]).toBe(p1);
    expect(merged[1]).toBe(p2);
  });
});
