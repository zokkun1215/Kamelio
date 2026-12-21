// 投稿の「本文をコピー」で、本文に加えて添付画像もクリップボードへ入れる。
//
// クリップボードには 1 つの ClipboardItem で
//   - text/plain: 本文(従来どおり)
//   - text/html: 本文 + 全画像(data:image)。リッチテキスト宛先でテキストと画像が一緒に貼れる
//   - image/png: 1 枚目の画像。画像ファイルとして貼り付ける宛先向け
// を置く。image/png 非対応・権限不足の環境では画像なしの HTML/テキストへ順に落とす。

import { mediaBlobForUrl } from "./mediaObjectUrls";

export interface CopyPostImageInput {
  ref: string;
  alt?: string;
}

export interface ClipboardWriterLike {
  write?(items: unknown[]): Promise<void>;
  writeText?(text: string): Promise<void>;
}

export type ClipboardItemCtor = new (items: Record<string, Blob>) => unknown;

export interface CopyPostDeps {
  /** 添付参照から復号済みの表示 URL(object URL または data URL)を得る。 */
  loadMediaUrl: (ref: string) => Promise<string>;
  fetchBlob?: (url: string) => Promise<Blob>;
  toDataUrl?: (blob: Blob) => Promise<string>;
  toPng?: (blob: Blob) => Promise<Blob | null>;
  /** テスト用の差し替え。未指定なら navigator.clipboard を使う。 */
  clipboard?: ClipboardWriterLike | null;
  /** テスト用の差し替え。未指定なら ClipboardItem を使う。 */
  ClipboardItem?: ClipboardItemCtor | null;
}

export interface CopyPostResult {
  copied: boolean;
  method: "rich" | "text" | "none";
  imagesRequested: number;
  imagesLoaded: number;
  /** 実際にクリップボードへ画像を含められた枚数(リッチ書き込み成功時)。 */
  imagesIncluded: number;
  /** image/png の単体表現を置けたか(1 枚目)。 */
  hasImageFlavor: boolean;
}

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** リッチテキスト宛先向けの HTML。本文の改行を保ち、画像は data URL で埋め込む。 */
export function buildPostClipboardHtml(
  body: string,
  images: Array<{ dataUrl: string; alt?: string }>,
): string {
  const normalized = body.replace(/\r\n?/g, "\n");
  const bodyHtml = normalized
    ? `<div>${escapeHtml(normalized).replace(/\n/g, "<br>")}</div>`
    : "";
  const imagesHtml = images
    .map(
      (img) =>
        `<div><img src="${escapeHtml(img.dataUrl)}" alt="${escapeHtml(img.alt ?? "")}"></div>`,
    )
    .join("");
  return `<div>${bodyHtml}${imagesHtml}</div>`;
}

export function blobToDataUrl(blob: Blob): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ""));
    reader.onerror = () => reject(new Error("read failed"));
    reader.readAsDataURL(blob);
  });
}

interface DecodedCanvasSource {
  source: CanvasImageSource;
  width: number;
  height: number;
  close?: () => void;
  revokeUrl?: string;
}

async function decodeForCanvas(blob: Blob): Promise<DecodedCanvasSource | null> {
  if (typeof createImageBitmap === "function") {
    try {
      const bitmap = await createImageBitmap(blob);
      if (bitmap.width > 0 && bitmap.height > 0) {
        return {
          source: bitmap,
          width: bitmap.width,
          height: bitmap.height,
          close: () => bitmap.close(),
        };
      }
      bitmap.close();
    } catch {
      // 下の Image フォールバックへ。
    }
  }
  if (typeof Image === "undefined" || typeof URL.createObjectURL !== "function") return null;
  const url = URL.createObjectURL(blob);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("image decode failed"));
      el.src = url;
    });
    if (img.naturalWidth <= 0 || img.naturalHeight <= 0) {
      URL.revokeObjectURL(url);
      return null;
    }
    return {
      source: img,
      width: img.naturalWidth,
      height: img.naturalHeight,
      revokeUrl: url,
    };
  } catch (e) {
    URL.revokeObjectURL(url);
    throw e;
  }
}

/** クリップボードの image/png 表現を作るため PNG へ変換する(非対応・失敗は null)。 */
export async function blobToPng(blob: Blob): Promise<Blob | null> {
  if (blob.type === "image/png") return blob;
  if (typeof document === "undefined") return null;
  let decoded: DecodedCanvasSource | null = null;
  try {
    decoded = await decodeForCanvas(blob);
    if (!decoded) return null;
    const canvas = document.createElement("canvas");
    canvas.width = decoded.width;
    canvas.height = decoded.height;
    try {
      const ctx = canvas.getContext("2d");
      if (!ctx || typeof canvas.toBlob !== "function") return null;
      ctx.drawImage(decoded.source, 0, 0, decoded.width, decoded.height);
      return await new Promise<Blob | null>((resolve) => {
        try {
          canvas.toBlob(
            (out) => resolve(out && out.type === "image/png" ? out : null),
            "image/png",
          );
        } catch {
          resolve(null);
        }
      });
    } finally {
      canvas.width = 0;
      canvas.height = 0;
    }
  } catch {
    return null;
  } finally {
    decoded?.close?.();
    if (decoded?.revokeUrl) URL.revokeObjectURL(decoded.revokeUrl);
  }
}

function refMime(ref: string): string | undefined {
  if (!ref.startsWith("km1|")) return undefined;
  const end = ref.indexOf("|", 4);
  if (end <= 4) return undefined;
  const mime = ref.slice(4, end).toLowerCase();
  return /^image\/(?:png|jpeg|gif|webp)$/.test(mime) ? mime : undefined;
}

async function defaultFetchBlob(url: string): Promise<Blob> {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`fetch failed: ${res.status}`);
  return res.blob();
}

function defaultClipboard(): ClipboardWriterLike | null {
  if (typeof navigator === "undefined" || !navigator.clipboard) return null;
  const clip = navigator.clipboard;
  const out: ClipboardWriterLike = {};
  if (typeof clip.write === "function") {
    out.write = (items) => clip.write(items as ClipboardItem[]);
  }
  if (typeof clip.writeText === "function") {
    out.writeText = (text) => clip.writeText(text);
  }
  return out;
}

function defaultClipboardItemCtor(): ClipboardItemCtor | null {
  if (typeof ClipboardItem === "undefined") return null;
  return ClipboardItem as unknown as ClipboardItemCtor;
}

interface LoadedImage {
  dataUrl: string;
  alt?: string;
  blob: Blob;
}

interface ResolvedDeps {
  loadMediaUrl: (ref: string) => Promise<string>;
  fetchBlob: (url: string) => Promise<Blob>;
  toDataUrl: (blob: Blob) => Promise<string>;
  toPng: (blob: Blob) => Promise<Blob | null>;
  clipboard: ClipboardWriterLike | null;
  ClipboardItem: ClipboardItemCtor | null;
}

/** data URL を fetch せずに Blob へ戻す(デスクトップ版の CSP 下でも確実に動かす)。 */
export function dataUrlToBlob(url: string): Blob | null {
  if (!url.startsWith("data:")) return null;
  const comma = url.indexOf(",");
  if (comma < 0) return null;
  const meta = url.slice(5, comma).split(";");
  const mime = (meta[0] || "application/octet-stream").toLowerCase();
  const isBase64 = meta.slice(1).some((part) => part.toLowerCase() === "base64");
  const body = url.slice(comma + 1);
  try {
    if (isBase64) {
      const clean = body.replace(/\s+/g, "");
      if (!clean) return null;
      const binary = atob(clean);
      if (binary.length === 0) return null;
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
      return new Blob([bytes], { type: mime });
    }
    const text = decodeURIComponent(body);
    if (!text) return null;
    return new Blob([text], { type: mime });
  } catch {
    return null;
  }
}

async function loadPostImage(image: CopyPostImageInput, deps: ResolvedDeps): Promise<LoadedImage | null> {
  try {
    const url = await deps.loadMediaUrl(image.ref);
    if (!url) return null;
    const fetched = url.startsWith("data:")
      ? dataUrlToBlob(url)
      : (mediaBlobForUrl(url) ?? (await deps.fetchBlob(url)));
    if (!fetched) return null;
    const blobType = (fetched.type || "").toLowerCase();
    const mime = blobType.startsWith("image/") ? blobType : (refMime(image.ref) ?? "");
    if (!mime.startsWith("image/")) return null;
    const blob = fetched.type === mime ? fetched : new Blob([fetched], { type: mime });
    const dataUrl = url.startsWith("data:image/") ? url : await deps.toDataUrl(blob);
    if (!dataUrl.startsWith("data:image/")) return null;
    return { dataUrl, alt: image.alt, blob };
  } catch {
    return null;
  }
}

async function writeRichClipboard(
  deps: ResolvedDeps,
  body: string,
  html: string,
  png: Blob | null,
): Promise<{ ok: boolean; hasImage: boolean }> {
  const clip = deps.clipboard;
  const Ctor = deps.ClipboardItem;
  const writeFn = clip?.write;
  if (!clip || typeof writeFn !== "function" || !Ctor) return { ok: false, hasImage: false };
  const textBlob = new Blob([body], { type: "text/plain" });
  const htmlBlob = new Blob([html], { type: "text/html" });
  const tryWrite = async (withImage: boolean): Promise<boolean> => {
    const parts: Record<string, Blob> = { "text/plain": textBlob, "text/html": htmlBlob };
    if (withImage && png) parts["image/png"] = png;
    try {
      await writeFn.call(clip, [new Ctor(parts)]);
      return true;
    } catch {
      return false;
    }
  };
  let canImage = !!png;
  if (canImage && Ctor) {
    const supports = (Ctor as unknown as { supports?: (type: string) => boolean }).supports;
    if (typeof supports === "function") {
      try {
        canImage = !!supports.call(Ctor, "image/png");
      } catch {
        canImage = true;
      }
    }
  }
  if (canImage && (await tryWrite(true))) return { ok: true, hasImage: true };
  if (await tryWrite(false)) return { ok: true, hasImage: false };
  return { ok: false, hasImage: false };
}

/**
 * 投稿の本文と画像をクリップボードへコピーする。
 * クリップボード API が使えない環境では false を返す。
 */
export async function copyPostContent(
  body: string,
  images: CopyPostImageInput[],
  deps: CopyPostDeps,
): Promise<CopyPostResult> {
  const inputs = images.slice(0, 4);
  const resolved: ResolvedDeps = {
    loadMediaUrl: deps.loadMediaUrl,
    fetchBlob: deps.fetchBlob ?? defaultFetchBlob,
    toDataUrl: deps.toDataUrl ?? blobToDataUrl,
    toPng: deps.toPng ?? blobToPng,
    clipboard: deps.clipboard !== undefined ? deps.clipboard : defaultClipboard(),
    ClipboardItem:
      deps.ClipboardItem !== undefined ? deps.ClipboardItem : defaultClipboardItemCtor(),
  };
  // 画像の復号を待つ間に一時ユーザー操作が切れるブラウザでも本文だけは
  // 確実にコピーできるよう、本文があるときは writeText を先に開始しておく
  // (リッチ書き込みが成功すれば後で上書きされ、失敗すれば本文が残る)。
  let textFallback: Promise<boolean> | null = null;
  const fallbackClip = resolved.clipboard;
  const fallbackWriteText = fallbackClip?.writeText;
  if (
    inputs.length > 0 &&
    body.trim().length > 0 &&
    fallbackClip &&
    typeof fallbackWriteText === "function"
  ) {
    try {
      textFallback = fallbackWriteText.call(fallbackClip, body).then(
        () => true,
        () => false,
      );
    } catch {
      textFallback = Promise.resolve(false);
    }
  }
  const loadedList =
    inputs.length === 0
      ? []
      : await Promise.all(inputs.map((image) => loadPostImage(image, resolved)));
  const loaded = loadedList.filter((x): x is LoadedImage => x !== null);
  // 本文も無く画像も読めなかった場合は、空の内容を成功として書き込まない。
  if (body.trim().length === 0 && loaded.length === 0) {
    if (textFallback) await textFallback;
    return {
      copied: false,
      method: "none",
      imagesRequested: inputs.length,
      imagesLoaded: 0,
      imagesIncluded: 0,
      hasImageFlavor: false,
    };
  }
  let png: Blob | null = null;
  const first = loaded[0];
  if (first) {
    if (first.blob.type === "image/png") {
      png = first.blob;
    } else {
      try {
        const converted = await resolved.toPng(first.blob);
        png = converted && converted.type === "image/png" ? converted : null;
      } catch {
        png = null;
      }
    }
  }
  const html = buildPostClipboardHtml(
    body,
    loaded.map((img) => ({ dataUrl: img.dataUrl, alt: img.alt })),
  );
  // 先に開始した本文コピーが後からリッチ書き込みを上書きしないよう完了を待つ。
  const fallbackSaved = textFallback ? await textFallback : false;
  const rich = await writeRichClipboard(resolved, body, html, png);
  if (rich.ok) {
    return {
      copied: true,
      method: "rich",
      imagesRequested: inputs.length,
      imagesLoaded: loaded.length,
      imagesIncluded: loaded.length,
      hasImageFlavor: rich.hasImage,
    };
  }
  if (fallbackSaved) {
    return {
      copied: true,
      method: "text",
      imagesRequested: inputs.length,
      imagesLoaded: loaded.length,
      imagesIncluded: 0,
      hasImageFlavor: false,
    };
  }
  if (body.length > 0 && resolved.clipboard && typeof resolved.clipboard.writeText === "function") {
    try {
      await resolved.clipboard.writeText(body);
      return {
        copied: true,
        method: "text",
        imagesRequested: inputs.length,
        imagesLoaded: loaded.length,
        imagesIncluded: 0,
        hasImageFlavor: false,
      };
    } catch {
      // 下の失敗結果へ。
    }
  }
  return {
    copied: false,
    method: "none",
    imagesRequested: inputs.length,
    imagesLoaded: loaded.length,
    imagesIncluded: 0,
    hasImageFlavor: false,
  };
}
