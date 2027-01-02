import { describe, expect, it } from "vitest";
import { matchUrlAt, splitUrls } from "./external-link";

function urlsOf(text: string): string[] {
  return splitUrls(text)
    .filter((s) => s.url !== null)
    .map((s) => s.url as string);
}

describe("外部リンクの URL 切り出し", () => {
  it("URL の後ろに続く対応しない閉じ括弧以降を URL に含めない", () => {
    const text = "https://example.com/path)を参照";
    const segments = splitUrls(text);
    expect(segments).toEqual([
      { text: "https://example.com/path", url: "https://example.com/path" },
      { text: ")を参照", url: null },
    ]);
    expect(urlsOf(text)).toEqual(["https://example.com/path"]);
    expect(matchUrlAt(text, 0)).toBe("https://example.com/path".length);
  });

  it("対応の取れた括弧は URL に残す", () => {
    const url = "https://en.wikipedia.org/wiki/Foo_(bar)";
    expect(splitUrls(url)).toEqual([{ text: url, url }]);
    expect(matchUrlAt(url, 0)).toBe(url.length);
    expect(urlsOf(`参照: ${url} を確認`)).toEqual([url]);
  });

  it("対応の取れた括弧の後に続く句読点は URL に含めない", () => {
    expect(urlsOf("https://en.wikipedia.org/wiki/Foo_(bar).")).toEqual([
      "https://en.wikipedia.org/wiki/Foo_(bar)",
    ]);
    expect(splitUrls("https://en.wikipedia.org/wiki/Foo_(bar).")).toEqual([
      { text: "https://en.wikipedia.org/wiki/Foo_(bar)", url: "https://en.wikipedia.org/wiki/Foo_(bar)" },
      { text: ".", url: null },
    ]);
  });

  it("文末の句読点(ASCII・全角)を URL に含めない", () => {
    expect(urlsOf("https://example.com/a.")).toEqual(["https://example.com/a"]);
    expect(urlsOf("https://example.com/a,")).toEqual(["https://example.com/a"]);
    expect(urlsOf("https://example.com/a。")).toEqual(["https://example.com/a"]);
    const segments = splitUrls("https://example.com/a。");
    expect(segments[segments.length - 1]).toEqual({ text: "。", url: null });
    expect(urlsOf("https://example.com/a?")).toEqual(["https://example.com/a"]);
  });

  it("括弧の外側の句読点も URL の本文に混ぜない", () => {
    expect(urlsOf("(https://example.com/a)")).toEqual(["https://example.com/a"]);
    expect(splitUrls("(https://example.com/a)")).toEqual([
      { text: "(", url: null },
      { text: "https://example.com/a", url: "https://example.com/a" },
      { text: ")", url: null },
    ]);
  });
});
