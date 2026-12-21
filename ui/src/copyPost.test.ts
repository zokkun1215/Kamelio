import { describe, expect, it, vi } from "vitest";
import {
  buildPostClipboardHtml,
  copyPostContent,
  dataUrlToBlob,
  escapeHtml,
  type ClipboardItemCtor,
  type ClipboardWriterLike,
} from "./copyPost";
import { forgetMediaBlobUrl, mediaBlobForUrl, rememberMediaBlobUrl } from "./mediaObjectUrls";

interface FakeItem {
  parts: Record<string, Blob>;
}

function fakeClipboard(fail?: (item: FakeItem) => boolean) {
  const writes: FakeItem[][] = [];
  const texts: string[] = [];
  const writer: ClipboardWriterLike = {
    write: async (items: unknown[]) => {
      const typed = items as FakeItem[];
      writes.push(typed);
      if (fail && typed.some((it) => fail(it))) throw new Error("write rejected");
    },
    writeText: async (text: string) => {
      texts.push(text);
    },
  };
  return { writer, writes, texts };
}

class FakeClipboardItem implements FakeItem {
  parts: Record<string, Blob>;
  constructor(parts: Record<string, Blob>) {
    this.parts = parts;
  }
}

const itemCtor = FakeClipboardItem as unknown as ClipboardItemCtor;

function deps(
  overrides: Partial<Parameters<typeof copyPostContent>[2]> = {},
): Parameters<typeof copyPostContent>[2] {
  return {
    loadMediaUrl: async (ref) => `mock-url:${ref}`,
    fetchBlob: async () => new Blob([new Uint8Array([1, 2, 3])], { type: "image/png" }),
    toDataUrl: async () => "data:image/png;base64,AAA=",
    toPng: async () => new Blob([new Uint8Array([9, 9])], { type: "image/png" }),
    ...overrides,
  };
}

describe("buildPostClipboardHtml", () => {
  it("escapes body text, keeps line breaks as <br>, and embeds images with alt", () => {
    const html = buildPostClipboardHtml(`a < b & "c"\nsecond`, [
      { dataUrl: "data:image/png;base64,AAA=", alt: `x & "y"` },
    ]);
    expect(escapeHtml(`<&>"'`)).toBe("&lt;&amp;&gt;&quot;&#39;");
    expect(html).toBe(
      `<div><div>a &lt; b &amp; &quot;c&quot;<br>second</div>` +
        `<div><img src="data:image/png;base64,AAA=" alt="x &amp; &quot;y&quot;"></div></div>`,
    );
  });

  it("handles image-only and empty bodies", () => {
    expect(buildPostClipboardHtml("", [{ dataUrl: "data:image/png;base64,AAA=" }])).toBe(
      `<div><div><img src="data:image/png;base64,AAA=" alt=""></div></div>`,
    );
    expect(buildPostClipboardHtml("body\r\nline", [])).toBe(
      `<div><div>body<br>line</div></div>`,
    );
  });
});

describe("copyPostContent", () => {
  it("writes plain text, HTML with all images, and the first image as PNG", async () => {
    const clip = fakeClipboard();
    const result = await copyPostContent(
      "hello",
      [
        { ref: "km1|image/png|1|1|aa|bb|cc", alt: "first" },
        { ref: "km1|image/jpeg|2|1|dd|ee|ff", alt: "second" },
      ],
      deps({ clipboard: clip.writer, ClipboardItem: itemCtor }),
    );
    expect(result).toEqual({
      copied: true,
      method: "rich",
      imagesRequested: 2,
      imagesLoaded: 2,
      imagesIncluded: 2,
      hasImageFlavor: true,
    });
    expect(clip.writes).toHaveLength(1);
    const parts = clip.writes[0][0].parts;
    expect(Object.keys(parts).sort()).toEqual(["image/png", "text/html", "text/plain"]);
    expect(await parts["text/plain"].text()).toBe("hello");
    const html = await parts["text/html"].text();
    expect(html).toContain("hello");
    expect(html.match(/<img /g)).toHaveLength(2);
    expect(html).toContain("alt=\"first\"");
    expect(html).toContain("data:image/png;base64,AAA=");
    expect(parts["image/png"].type).toBe("image/png");
    // 一時操作の切れに備えた本文コピーを先に開始し、リッチ書き込みで上書きする。
    expect(clip.texts).toEqual(["hello"]);
  });

  it("converts a non-PNG first image to PNG for the image flavor", async () => {
    const clip = fakeClipboard();
    const toPng = vi.fn(async () => new Blob([new Uint8Array([5])], { type: "image/png" }));
    const result = await copyPostContent(
      "photo",
      [{ ref: "km1|image/jpeg|1|1|aa|bb|cc" }],
      deps({
        clipboard: clip.writer,
        ClipboardItem: itemCtor,
        loadMediaUrl: async () => "blob:photo",
        fetchBlob: async () => new Blob([new Uint8Array([4])], { type: "image/jpeg" }),
        toDataUrl: async () => "data:image/jpeg;base64,BBBB",
        toPng,
      }),
    );
    expect(toPng).toHaveBeenCalledTimes(1);
    expect(result.imagesIncluded).toBe(1);
    expect(result.hasImageFlavor).toBe(true);
    const parts = clip.writes[0][0].parts;
    expect(parts["image/png"].size).toBe(1);
    expect(await parts["text/html"].text()).toContain("data:image/jpeg;base64,BBBB");
  });

  it("still writes HTML and text when image/png is rejected, then reports flavor false", async () => {
    const clip = fakeClipboard((item) => "image/png" in item.parts);
    const result = await copyPostContent(
      "body",
      [{ ref: "km1|image/png|1|1|aa|bb|cc" }],
      deps({ clipboard: clip.writer, ClipboardItem: itemCtor }),
    );
    expect(clip.writes).toHaveLength(2);
    expect("image/png" in clip.writes[0][0].parts).toBe(true);
    expect("image/png" in clip.writes[1][0].parts).toBe(false);
    expect(result.copied).toBe(true);
    expect(result.method).toBe("rich");
    expect(result.imagesIncluded).toBe(1);
    expect(result.hasImageFlavor).toBe(false);
  });

  it("skips the image flavor when ClipboardItem.supports says image/png is unsupported", async () => {
    const clip = fakeClipboard();
    class NoImageItem extends FakeClipboardItem {
      static supports = (type: string) => type !== "image/png";
    }
    const result = await copyPostContent(
      "body",
      [{ ref: "km1|image/png|1|1|aa|bb|cc" }],
      deps({
        clipboard: clip.writer,
        ClipboardItem: NoImageItem as unknown as ClipboardItemCtor,
      }),
    );
    expect(clip.writes).toHaveLength(1);
    expect("image/png" in clip.writes[0][0].parts).toBe(false);
    expect(result.hasImageFlavor).toBe(false);
    expect(result.imagesIncluded).toBe(1);
  });

  it("falls back to text-only ClipboardItem and then writeText", async () => {
    const clip1 = fakeClipboard(() => true);
    const r1 = await copyPostContent(
      "body",
      [{ ref: "km1|image/png|1|1|aa|bb|cc" }],
      deps({ clipboard: clip1.writer, ClipboardItem: itemCtor }),
    );
    expect(r1).toMatchObject({ copied: true, method: "text", imagesIncluded: 0 });
    expect(clip1.texts).toEqual(["body"]);

    const clip2 = fakeClipboard(() => true);
    const r2 = await copyPostContent(
      "body",
      [{ ref: "km1|image/png|1|1|aa|bb|cc" }],
      deps({ clipboard: clip2.writer, ClipboardItem: null }),
    );
    expect(r2).toMatchObject({ copied: true, method: "text", imagesRequested: 1, imagesLoaded: 1 });
    expect(clip2.texts).toEqual(["body"]);
  });

  it("returns copied false when every clipboard path fails", async () => {
    const clip = fakeClipboard(() => true);
    const noWriteText: ClipboardWriterLike = {
      write: clip.writer.write,
      writeText: async () => {
        throw new Error("denied");
      },
    };
    const r = await copyPostContent("body", [], deps({ clipboard: noWriteText, ClipboardItem: itemCtor }));
    expect(r.copied).toBe(false);
    expect(r.method).toBe("none");
  });

  it("counts failed image loads and still copies what remains", async () => {
    const clip = fakeClipboard();
    const result = await copyPostContent(
      "caption",
      [
        { ref: "km1|image/png|1|1|aa|bb|cc", alt: "ok" },
        { ref: "km1|image/png|2|1|dd|ee|ff" },
      ],
      deps({
        clipboard: clip.writer,
        ClipboardItem: itemCtor,
        loadMediaUrl: async (ref) => {
          if (ref.includes("|2|")) throw new Error("missing");
          return "data:image/png;base64,AAA=";
        },
        fetchBlob: async () => new Blob([new Uint8Array([1])], { type: "image/png" }),
      }),
    );
    expect(result).toMatchObject({
      copied: true,
      imagesRequested: 2,
      imagesLoaded: 1,
      imagesIncluded: 1,
    });
    const html = await clip.writes[0][0].parts["text/html"].text();
    expect(html.match(/<img /g)).toHaveLength(1);
  });

  it("uses the ref MIME when the fetched blob has no type and skips non-image blobs", async () => {
    const clip = fakeClipboard();
    const result = await copyPostContent(
      "x",
      [
        { ref: "km1|image/webp|1|1|aa|bb|cc" },
        { ref: "km1|image/png|2|1|dd|ee|ff" },
        { ref: "km1|text/plain|3|1|gg|hh|ii" },
      ],
      deps({
        clipboard: clip.writer,
        ClipboardItem: itemCtor,
        fetchBlob: async () => new Blob([new Uint8Array([8])]),
        toDataUrl: async (blob) => `data:${blob.type};base64,CCCC`,
        toPng: async () => null,
      }),
    );
    // ref の MIME が image/* のものだけを採用し、text/plain の ref は除外する。
    expect(result.imagesRequested).toBe(3);
    expect(result.imagesLoaded).toBe(2);
    const html = await clip.writes[0][0].parts["text/html"].text();
    expect(html).toContain("data:image/webp;base64,CCCC");
    expect(html).toContain("data:image/png;base64,CCCC");
    expect(html).not.toContain("data:text/plain");
  });

  it("does not write an empty clipboard as success for image-only posts whose images failed", async () => {
    const clip = fakeClipboard();
    const result = await copyPostContent(
      "   ",
      [{ ref: "km1|image/png|1|1|aa|bb|cc" }],
      deps({
        clipboard: clip.writer,
        ClipboardItem: itemCtor,
        loadMediaUrl: async () => {
          throw new Error("media missing");
        },
      }),
    );
    expect(result).toMatchObject({
      copied: false,
      method: "none",
      imagesRequested: 1,
      imagesLoaded: 0,
      imagesIncluded: 0,
    });
    expect(clip.writes).toHaveLength(0);
    expect(clip.texts).toHaveLength(0);
  });

  it("keeps the body copied when the image load outlasts transient activation and rich write fails", async () => {
    const clip = fakeClipboard(() => true);
    const result = await copyPostContent(
      "caption",
      [{ ref: "km1|image/png|1|1|aa|bb|cc" }],
      deps({
        clipboard: clip.writer,
        ClipboardItem: itemCtor,
        loadMediaUrl: async () => {
          await new Promise((r) => setTimeout(r, 5));
          return "data:image/png;base64,AAA=";
        },
      }),
    );
    expect(result).toMatchObject({
      copied: true,
      method: "text",
      imagesRequested: 1,
      imagesLoaded: 1,
      imagesIncluded: 0,
    });
    expect(clip.texts).toEqual(["caption"]);
  });

  it("does not fall back to writeText for an image-only post when rich write fails", async () => {
    const clip = fakeClipboard(() => true);
    const result = await copyPostContent(
      "",
      [{ ref: "km1|image/png|1|1|aa|bb|cc" }],
      deps({ clipboard: clip.writer, ClipboardItem: itemCtor }),
    );
    expect(result.copied).toBe(false);
    expect(clip.texts).toEqual([]);
  });

  it("decodes data: URLs without fetch (desktop CSP) and keeps the data URL in HTML", async () => {
    const clip = fakeClipboard();
    const fetchBlob = vi.fn(async () => {
      throw new Error("fetch must not be called for data URLs");
    });
    const png = "data:image/png;base64,iVBORw0KGgo=";
    const result = await copyPostContent(
      "desktop",
      [{ ref: "km1|image/png|1|1|aa|bb|cc" }],
      deps({
        clipboard: clip.writer,
        ClipboardItem: itemCtor,
        fetchBlob,
        loadMediaUrl: async () => png,
      }),
    );
    expect(fetchBlob).not.toHaveBeenCalled();
    expect(result).toMatchObject({ copied: true, imagesLoaded: 1, hasImageFlavor: true });
    const parts = clip.writes[0][0].parts;
    expect(parts["image/png"].type).toBe("image/png");
    expect(parts["image/png"].size).toBe(dataUrlToBlob(png)?.size);
    expect(await parts["text/html"].text()).toContain(png);
    expect(dataUrlToBlob("data:text/plain,hello%20world")).toBeInstanceOf(Blob);
    expect(dataUrlToBlob("data:image/png;base64,")).toBeNull();
    expect(dataUrlToBlob("not-a-data-url")).toBeNull();
  });

  it("uses a remembered Blob for blob: URLs instead of fetching (CSP blocks blob fetch)", async () => {
    const clip = fakeClipboard();
    const blob = new Blob([new Uint8Array([1, 2, 3, 4])], { type: "image/png" });
    const url = rememberMediaBlobUrl("blob:kamelio-test-copy", blob);
    expect(mediaBlobForUrl(url)).toBe(blob);
    const fetchBlob = vi.fn(async () => {
      throw new Error("fetch must not be called when the Blob is remembered");
    });
    try {
      const result = await copyPostContent(
        "blob copy",
        [{ ref: "km1|image/png|1|1|aa|bb|cc" }],
        deps({
          clipboard: clip.writer,
          ClipboardItem: itemCtor,
          fetchBlob,
          toDataUrl: async (b) => `data:${b.type};base64,BAUG`,
          loadMediaUrl: async () => url,
        }),
      );
      expect(fetchBlob).not.toHaveBeenCalled();
      expect(result).toMatchObject({ copied: true, imagesLoaded: 1, hasImageFlavor: true });
      const parts = clip.writes[0][0].parts;
      expect(parts["image/png"].size).toBe(4);
      expect(await parts["text/html"].text()).toContain("data:image/png;base64,BAUG");
    } finally {
      forgetMediaBlobUrl(url);
    }
    expect(mediaBlobForUrl(url)).toBeUndefined();
  });

  it("caps copied images at four", async () => {
    const clip = fakeClipboard();
    const refs = Array.from({ length: 6 }, (_, i) => ({ ref: `km1|image/png|${i}|1|aa|bb|cc` }));
    const result = await copyPostContent(
      "many",
      refs,
      deps({ clipboard: clip.writer, ClipboardItem: itemCtor }),
    );
    expect(result.imagesRequested).toBe(4);
    expect(result.imagesLoaded).toBe(4);
    expect((await clip.writes[0][0].parts["text/html"].text()).match(/<img /g)).toHaveLength(4);
  });
});
