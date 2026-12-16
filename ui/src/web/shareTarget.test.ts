import { afterEach, describe, expect, it, vi } from "vitest";
import { consumeShareTarget } from "./shareTarget";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("consumeShareTarget", () => {
  it("取り出した共有内容を返し、キャッシュから消す", async () => {
    const base = "https://example.test/app/";
    const store = new Map<string, Response>();
    const metaKey = `${base}__share/tok1/meta`;
    const fileKey = `${base}__share/tok1/file/0`;
    store.set(
      metaKey,
      new Response(
        JSON.stringify({
          text: "hello",
          url: "https://example.org/p",
          title: "title",
          files: [{ name: "photo.png", type: "image/png" }],
        }),
        { headers: { "content-type": "application/json" } },
      ),
    );
    store.set(fileKey, new Response("png-bytes", { headers: { "content-type": "image/png" } }));
    const fakeCache = {
      async match(key: string) {
        const r = store.get(key);
        return r ? r.clone() : undefined;
      },
      async delete(key: string) {
        return store.delete(key);
      },
    };
    vi.stubGlobal("window", { location: { href: `${base}#/compose?share=tok1` } });
    vi.stubGlobal("caches", {
      async open() {
        return fakeCache;
      },
    });
    const out = await consumeShareTarget("tok1");
    expect(out?.text).toBe("hello https://example.org/p");
    expect(out?.files).toHaveLength(1);
    expect(out?.files[0].name).toBe("photo.png");
    expect(out?.files[0].type).toBe("image/png");
    expect(await out?.files[0].text()).toBe("png-bytes");
    expect(store.size).toBe(0);
  });

  it("不正なトークンや存在しない共有は null", async () => {
    const base = "https://example.test/app/";
    vi.stubGlobal("window", { location: { href: `${base}#/compose` } });
    vi.stubGlobal("caches", {
      async open() {
        return {
          async match() {
            return undefined;
          },
          async delete() {
            return false;
          },
        };
      },
    });
    expect(await consumeShareTarget("../x")).toBeNull();
    expect(await consumeShareTarget("missing")).toBeNull();
  });

  it("StrictMode の二重呼び出しでも同一トークンを失わず返し、URL 重複や title+url を整える", async () => {
    const base = "https://example.test/app/";
    const store = new Map<string, Response>();
    store.set(
      `${base}__share/tok-dedup/meta`,
      new Response(
        JSON.stringify({
          text: "見て https://example.org/p",
          url: "https://example.org/p",
          title: "ignored",
          files: [],
        }),
        { headers: { "content-type": "application/json" } },
      ),
    );
    store.set(
      `${base}__share/tok-title/meta`,
      new Response(
        JSON.stringify({
          text: "",
          url: "https://example.org/a",
          title: "記事タイトル",
          files: [
            { name: "0.png", type: "image/png" },
            { name: "1.png", type: "image/png" },
            { name: "2.png", type: "image/png" },
            { name: "3.png", type: "image/png" },
            { name: "4.png", type: "image/png" },
          ],
        }),
        { headers: { "content-type": "application/json" } },
      ),
    );
    for (let i = 0; i < 5; i += 1) {
      store.set(`${base}__share/tok-title/file/${i}`, new Response(`b${i}`, { headers: { "content-type": "image/png" } }));
    }
    const fakeCache = {
      async match(key: string) {
        const r = store.get(key);
        return r ? r.clone() : undefined;
      },
      async delete(key: string) {
        return store.delete(key);
      },
    };
    vi.stubGlobal("window", { location: { href: `${base}#/compose` } });
    vi.stubGlobal("caches", {
      async open() {
        return fakeCache;
      },
    });

    const [first, second] = await Promise.all([
      consumeShareTarget("tok-dedup"),
      consumeShareTarget("tok-dedup"),
    ]);
    expect(first?.text).toBe("見て https://example.org/p");
    expect(second?.text).toBe("見て https://example.org/p");

    const titled = await consumeShareTarget("tok-title");
    expect(titled?.text).toBe("記事タイトル https://example.org/a");
    expect(titled?.files).toHaveLength(4);
  });
});
