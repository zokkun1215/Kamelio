// クリップボードの貼り付けから画像ファイルを取り出す。
//
// 1. スクリーンショットや画像コピーで OS が置くファイル項目(image/*)
// 2. このアプリの「本文をコピー」が置く text/html 内の data:image(複数画像に対応)
//
// HTML に data:image があればそちらを優先する(本文コピーで複数枚の画像を
// 貼り付けたとき、ファイル項目は 1 枚目しか無い環境があるため)。
// 外部サービスのような data:image 以外の <img> はここでは読まず、
// ファイル項目にフォールバックする。

export const MAX_PASTED_IMAGES = 4;

export interface ClipboardFileItemLike {
  kind?: string;
  type?: string;
  getAsFile?: () => File | null;
}

export interface ClipboardDataLike {
  items?: ArrayLike<ClipboardFileItemLike> | null;
  files?: ArrayLike<File> | null;
  getData?: (format: string) => string;
}

/** HTML 全体の取り込み上限(巨大なクリップボードで固まらないため)。 */
const MAX_HTML_CHARS = 64 * 1024 * 1024;
/** 1 枚の data URL の上限。添付の最大サイズ(縮小後 2048px)を十分に上回る値。 */
const MAX_DATA_URL_CHARS = 32 * 1024 * 1024;
const IMAGE_EXT_RE = /\.(?:png|jpe?g|gif|webp)$/i;
const IMG_SRC_RE = /<img\b[^>]*?\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/gi;
const DATA_IMAGE_RE = /^data:(image\/(?:png|jpe?g|gif|webp));base64,([a-z0-9+/=\s]+)$/i;

function decodeHtmlAttr(value: string): string {
  return value
    .replace(/&quot;/gi, '"')
    .replace(/&#0*39;|&apos;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&amp;/gi, "&");
}

function dataUrlToFile(dataUrl: string, index: number): File | null {
  if (dataUrl.length > MAX_DATA_URL_CHARS) return null;
  const match = DATA_IMAGE_RE.exec(dataUrl);
  if (!match) return null;
  const mime = match[1].toLowerCase() === "image/jpg" ? "image/jpeg" : match[1].toLowerCase();
  const base64 = match[2].replace(/\s+/g, "");
  if (!base64) return null;
  let binary: string;
  try {
    binary = atob(base64);
  } catch {
    return null;
  }
  if (binary.length === 0) return null;
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  const ext = mime === "image/jpeg" ? "jpg" : mime.slice("image/".length);
  try {
    return new File([bytes], `pasted-${index + 1}.${ext}`, { type: mime });
  } catch {
    return null;
  }
}

/** HTML 内の data:image の <img> を上から順に画像ファイルへ戻す。 */
export function extractDataImageFilesFromHtml(
  html: string,
  limit: number = MAX_PASTED_IMAGES,
): File[] {
  if (!html || limit <= 0 || html.length > MAX_HTML_CHARS) return [];
  const out: File[] = [];
  IMG_SRC_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while (out.length < limit && (match = IMG_SRC_RE.exec(html)) !== null) {
    const raw = match[1] ?? match[2] ?? match[3] ?? "";
    const src = decodeHtmlAttr(raw).trim();
    if (!/^data:image\//i.test(src)) continue;
    const file = dataUrlToFile(src, out.length);
    if (file) out.push(file);
  }
  return out;
}

function isImageCandidate(itemType: string, file: File): boolean {
  const type = (itemType || file.type || "").toLowerCase();
  if (type.startsWith("image/")) return true;
  // 一部の環境は貼り付けた画像の MIME が空になることがあるため拡張子でも拾う。
  return !type && IMAGE_EXT_RE.test(file.name || "");
}

/** ClipboardData のファイル項目から画像ファイルを取り出す。 */
export function clipboardImageFiles(
  data: ClipboardDataLike | null | undefined,
  limit: number = MAX_PASTED_IMAGES,
): File[] {
  if (!data || limit <= 0) return [];
  const out: File[] = [];
  const items = data.items;
  if (items) {
    for (let i = 0; i < items.length && out.length < limit; i += 1) {
      const item = items[i];
      if (!item || item.kind !== "file") continue;
      let file: File | null = null;
      try {
        file = item.getAsFile?.() ?? null;
      } catch {
        file = null;
      }
      if (!file || file.size <= 0) continue;
      if (!isImageCandidate(item.type ?? "", file)) continue;
      out.push(file);
    }
  }
  if (out.length === 0 && data.files) {
    for (let i = 0; i < data.files.length && out.length < limit; i += 1) {
      const file = data.files[i];
      if (file && file.size > 0 && isImageCandidate("", file)) out.push(file);
    }
  }
  return out;
}

/** 貼り付けイベントの ClipboardData から画像ファイルを取り出す(画像が無ければ空配列)。 */
export function pastedImageFiles(
  data: ClipboardDataLike | null | undefined,
  limit: number = MAX_PASTED_IMAGES,
): File[] {
  if (!data || limit <= 0) return [];
  let html = "";
  try {
    html = data.getData?.("text/html") ?? "";
  } catch {
    html = "";
  }
  if (html) {
    const fromHtml = extractDataImageFilesFromHtml(html, limit);
    if (fromHtml.length > 0) return fromHtml;
  }
  return clipboardImageFiles(data, limit);
}
