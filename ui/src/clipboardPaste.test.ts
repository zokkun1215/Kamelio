import { describe, expect, it } from "vitest";
import {
  clipboardImageFiles,
  extractDataImageFilesFromHtml,
  pastedImageFiles,
  type ClipboardDataLike,
} from "./clipboardPaste";

// 1x1 の透明 PNG。
const PNG_B64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
const DATA_URL = `data:image/png;base64,${PNG_B64}`;

function imageFile(name = "shot.png", type = "image/png", bytes = 4): File {
  return new File([new Uint8Array(bytes).fill(7)], name, { type });
}

function fakeClipboardData(init: {
  html?: string;
  items?: Array<{ kind: string; type: string; file: File | null }>;
  files?: File[];
}): ClipboardDataLike {
  const items = (init.items ?? []).map((it) => ({
    kind: it.kind,
    type: it.type,
    getAsFile: () => it.file,
  }));
  return {
    items,
    files: init.files ?? [],
    getData: (format: string) => (format === "text/html" ? (init.html ?? "") : ""),
  };
}

describe("extractDataImageFilesFromHtml", () => {
  it("restores data:image <img> tags to files in order", () => {
    const jpeg = "data:image/jpeg;base64,/9j/AA==";
    const html = `<div><img src="${DATA_URL}" alt="one"><img src='${jpeg}' alt='two'><img src="https://example.test/a.png"></div>`;
    const files = extractDataImageFilesFromHtml(html);
    expect(files).toHaveLength(2);
    expect(files[0].name).toBe("pasted-1.png");
    expect(files[0].type).toBe("image/png");
    expect(files[0].size).toBe(atob(PNG_B64).length);
    expect(files[1].name).toBe("pasted-2.jpg");
    expect(files[1].type).toBe("image/jpeg");
  });

  it("supports the documented image types and unquoted src attributes", () => {
    const webp = "data:image/webp;base64,UklGRg==";
    const gif = "data:image/gif;base64,R0lGODlh";
    const html = `<img src=${webp}><img src="${gif}">`;
    const files = extractDataImageFilesFromHtml(html);
    expect(files.map((f) => f.type)).toEqual(["image/webp", "image/gif"]);
  });

  it("skips invalid, empty, oversized and non-image sources", () => {
    const html = [
      `<img src="data:image/png;base64,!!!">`,
      `<img src="data:image/png;base64,">`,
      `<img src="data:text/html;base64,PGh0bWw+">`,
      `<img src="https://example.test/x.png">`,
      `<img src="${DATA_URL}">`,
    ].join("");
    const files = extractDataImageFilesFromHtml(html);
    expect(files).toHaveLength(1);
    expect(extractDataImageFilesFromHtml(html, 0)).toHaveLength(0);
  });

  it("respects the image limit", () => {
    const html = `<img src="${DATA_URL}"><img src="${DATA_URL}"><img src="${DATA_URL}">`;
    expect(extractDataImageFilesFromHtml(html, 2)).toHaveLength(2);
    expect(extractDataImageFilesFromHtml(html)).toHaveLength(3);
  });
});

describe("pastedImageFiles", () => {
  it("prefers data:image images in copied HTML (multi-image copy)", () => {
    const data = fakeClipboardData({
      html: `<div><img src="${DATA_URL}"><img src="${DATA_URL}"></div>`,
      items: [{ kind: "file", type: "image/png", file: imageFile("clip.png") }],
      files: [imageFile("clip.png")],
    });
    const files = pastedImageFiles(data);
    expect(files).toHaveLength(2);
    expect(files.every((f) => f.type === "image/png")).toBe(true);
  });

  it("falls back to clipboard image file items when HTML has no data images", () => {
    const shot = imageFile("screenshot.png");
    const data = fakeClipboardData({
      html: `<img src="https://example.test/remote.png">`,
      items: [
        { kind: "string", type: "text/plain", file: null },
        { kind: "file", type: "image/png", file: shot },
        { kind: "file", type: "application/pdf", file: imageFile("doc.pdf", "application/pdf") },
      ],
    });
    const files = pastedImageFiles(data);
    expect(files).toEqual([shot]);
  });

  it("uses clipboard files when items are absent and handles missing MIME", () => {
    const noMime = imageFile("photo.png", "");
    const data: ClipboardDataLike = { files: [noMime, imageFile("note.txt", "text/plain")] };
    expect(clipboardImageFiles(data)).toEqual([noMime]);
    expect(pastedImageFiles(data)).toEqual([noMime]);
  });

  it("returns an empty list for text-only clipboard data", () => {
    const data = fakeClipboardData({
      html: "<p>plain text</p>",
      items: [{ kind: "string", type: "text/plain", file: null }],
    });
    expect(pastedImageFiles(data)).toEqual([]);
    expect(pastedImageFiles(null)).toEqual([]);
    expect(pastedImageFiles(undefined)).toEqual([]);
  });

  it("caps the number of pasted files", () => {
    const files = [imageFile("a.png"), imageFile("b.png"), imageFile("c.png")];
    expect(clipboardImageFiles({ files }, 2)).toHaveLength(2);
    expect(clipboardImageFiles({ files }, 0)).toHaveLength(0);
  });
});
