import { reportQuiet } from "./format";
import { fitDimensions, orientedDimensions, parseImageMetadata } from "./image-metadata";
import type { ImageMetadata } from "./image-metadata";

const DECODE_ERROR = "この画像は読み込めませんでした。対応していない形式か、ファイルが壊れている可能性があります";
const ENCODE_ERROR = "画像を変換できませんでした。画像が大きすぎるか、メモリが不足している可能性があります";
const MAX_PASSTHROUGH_BYTES = 1.5 * 1024 * 1024;
const METADATA_READ_BYTES = 4 * 1024 * 1024;

function validOrientation(orientation: number | undefined): number {
  return orientation !== undefined && orientation >= 1 && orientation <= 8 ? orientation : 1;
}

async function readMetadata(file: File): Promise<ImageMetadata | null> {
  try {
    const head = file.slice(0, Math.min(file.size, METADATA_READ_BYTES));
    return parseImageMetadata(new Uint8Array(await head.arrayBuffer()));
  } catch (e) {
    reportQuiet("prepareImage: metadata", e, "debug");
    return null;
  }
}

function blobToDataUrl(blob: Blob): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result));
    r.onerror = () => reject(new Error("read failed"));
    r.readAsDataURL(blob);
  });
}

function isValidJpegDataUrl(url: string): boolean {
  return url.startsWith("data:image/jpeg;base64,") && url.length > 100;
}

// 3x2 px・orientation=6 の JPEG。向きが効く環境では 2x3 としてデコードされる。
const EXIF_TEST_JPEG_BASE64 =
  "/9j/4AAQSkZJRgABAQAAAQABAAD/4QAiRXhpZgAATU0AKgAAAAgAAQESAAMAAAABAAYAAAAAAAD/2wBDAAIBAQEBAQIBAQECAgICAgQDAgICAgUEBAMEBgUGBgYFBgYGBwkIBgcJBwYGCAsICQoKCgoKBggLDAsKDAkKCgr/2wBDAQICAgICAgUDAwUKBwYHCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgr/wAARCAACAAMDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD8w/8AguRq2q6N/wAFLvGOkaRqdxaWlp4T8GQ2trbTNHHDGvhPSFVEVSAqgAAAcADFFFFf1/4Tf8msyH/sCwv/AKYpnz+O/wB+q/4pfmf/2Q==";

function exifTestBlob(): Blob {
  const bin = atob(EXIF_TEST_JPEG_BASE64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return new Blob([bytes], { type: "image/jpeg" });
}

interface DecodedImage {
  source: CanvasImageSource;
  width: number;
  height: number;
  close?: () => void;
}

let bitmapOrientationCheck: Promise<boolean> | null = null;
async function bitmapAppliesExifOrientation(): Promise<boolean> {
  if (typeof createImageBitmap !== "function") return false;
  bitmapOrientationCheck ??= (async () => {
    try {
      const bitmap = await createImageBitmap(exifTestBlob(), { imageOrientation: "from-image" });
      const applied = bitmap.width === 2 && bitmap.height === 3;
      bitmap.close();
      return applied;
    } catch (e) {
      reportQuiet("prepareImage: orientation probe(bitmap)", e, "debug");
      return false;
    }
  })();
  return bitmapOrientationCheck;
}

let bitmapResizeCheck: Promise<boolean> | null = null;
async function bitmapSupportsResize(): Promise<boolean> {
  if (typeof createImageBitmap !== "function") return false;
  bitmapResizeCheck ??= (async () => {
    try {
      const bitmap = await createImageBitmap(exifTestBlob(), { resizeWidth: 2, resizeHeight: 2, resizeQuality: "high" });
      const supported = bitmap.width === 2 && bitmap.height === 2;
      bitmap.close();
      return supported;
    } catch (e) {
      reportQuiet("prepareImage: resize probe", e, "debug");
      return false;
    }
  })();
  return bitmapResizeCheck;
}

function loadImageFromUrl(url: string): Promise<HTMLImageElement> {
  return new Promise<HTMLImageElement>((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error("image decode failed"));
    img.src = url;
  });
}

let imageOrientationCheck: Promise<boolean> | null = null;
async function imageAppliesExifOrientation(): Promise<boolean> {
  imageOrientationCheck ??= (async () => {
    try {
      const img = await loadImageFromUrl(`data:image/jpeg;base64,${EXIF_TEST_JPEG_BASE64}`);
      return img.naturalWidth === 2 && img.naturalHeight === 3;
    } catch (e) {
      reportQuiet("prepareImage: orientation probe(image)", e, "debug");
      return false;
    }
  })();
  return imageOrientationCheck;
}

async function decodeWithBitmap(file: Blob, options?: ImageBitmapOptions): Promise<DecodedImage> {
  if (typeof createImageBitmap !== "function") throw new Error("createImageBitmap unavailable");
  const bitmap = await createImageBitmap(file, options);
  if (bitmap.width <= 0 || bitmap.height <= 0) {
    bitmap.close();
    throw new Error("empty bitmap");
  }
  return { source: bitmap, width: bitmap.width, height: bitmap.height, close: () => bitmap.close() };
}

async function decodeWithImageElement(file: Blob): Promise<DecodedImage> {
  const url = URL.createObjectURL(file);
  let img: HTMLImageElement;
  try {
    img = await loadImageFromUrl(url);
    if (typeof img.decode === "function") await img.decode();
    if (img.naturalWidth <= 0 || img.naturalHeight <= 0) throw new Error("empty image");
  } catch (e) {
    URL.revokeObjectURL(url);
    throw e;
  }
  return {
    source: img,
    width: img.naturalWidth,
    height: img.naturalHeight,
    close: () => URL.revokeObjectURL(url),
  };
}

function expectedDimensions(rawWidth: number, rawHeight: number, orientation: number, manual: boolean): { width: number; height: number } {
  return manual ? { width: rawWidth, height: rawHeight } : orientedDimensions(rawWidth, rawHeight, orientation);
}

function dimensionsMatch(actual: { width: number; height: number }, expected: { width: number; height: number }): boolean {
  return actual.width === expected.width && actual.height === expected.height;
}

function applyExifTransform(ctx: CanvasRenderingContext2D, orientation: number, width: number, height: number) {
  switch (orientation) {
    case 2:
      ctx.transform(-1, 0, 0, 1, width, 0);
      break;
    case 3:
      ctx.transform(-1, 0, 0, -1, width, height);
      break;
    case 4:
      ctx.transform(1, 0, 0, -1, 0, height);
      break;
    case 5:
      ctx.transform(0, 1, 1, 0, 0, 0);
      break;
    case 6:
      ctx.transform(0, 1, -1, 0, height, 0);
      break;
    case 7:
      ctx.transform(0, -1, -1, 0, height, width);
      break;
    case 8:
      ctx.transform(0, -1, 1, 0, 0, width);
      break;
    default:
      break;
  }
}

function assertCanvasPainted(ctx: CanvasRenderingContext2D, width: number, height: number) {
  try {
    const points: [number, number][] = [
      [0, 0],
      [Math.max(0, width - 1), 0],
      [0, Math.max(0, height - 1)],
      [Math.max(0, width - 1), Math.max(0, height - 1)],
      [Math.floor(width / 2), Math.floor(height / 2)],
    ];
    for (const [x, y] of points) {
      const px = ctx.getImageData(Math.min(x, width - 1), Math.min(y, height - 1), 1, 1).data;
      if (px[3] !== 0) return;
    }
    throw new Error("canvas draw produced no pixels");
  } catch (e) {
    if (e instanceof Error && e.message === "canvas draw produced no pixels") throw e;
    reportQuiet("prepareImage: canvas validation", e, "debug");
  }
}

async function canvasToJpegDataUrl(canvas: HTMLCanvasElement, quality: number): Promise<string> {
  if (typeof canvas.toBlob === "function") {
    try {
      const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/jpeg", quality));
      if (blob && blob.size > 0) {
        const url = await blobToDataUrl(blob);
        if (isValidJpegDataUrl(url)) return url;
      }
    } catch (e) {
      reportQuiet("prepareImage: canvas toBlob", e, "debug");
    }
  }
  let url = "";
  try {
    url = canvas.toDataURL("image/jpeg", quality);
  } catch (e) {
    reportQuiet("prepareImage: canvas toDataURL", e, "debug");
  }
  if (!isValidJpegDataUrl(url)) throw new Error(ENCODE_ERROR);
  return url;
}

async function drawAndEncode(
  decoded: DecodedImage,
  outputWidth: number,
  outputHeight: number,
  orientation: number,
  manualOrientation: boolean,
  quality: number,
): Promise<string> {
  const canvas = document.createElement("canvas");
  canvas.width = outputWidth;
  canvas.height = outputHeight;
  try {
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error(ENCODE_ERROR);
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";
    const swap = manualOrientation && orientation >= 5 && orientation <= 8;
    const drawWidth = swap ? outputHeight : outputWidth;
    const drawHeight = swap ? outputWidth : outputHeight;
    if (manualOrientation) applyExifTransform(ctx, orientation, drawWidth, drawHeight);
    ctx.drawImage(decoded.source, 0, 0, drawWidth, drawHeight);
    assertCanvasPainted(ctx, outputWidth, outputHeight);
    return await canvasToJpegDataUrl(canvas, quality);
  } catch (e) {
    if (e instanceof Error && e.message === ENCODE_ERROR) throw e;
    reportQuiet("prepareImage: canvas encode", e, "debug");
    throw new Error(ENCODE_ERROR);
  } finally {
    decoded.close?.();
    canvas.width = 0;
    canvas.height = 0;
  }
}

async function decodeFullWithOrientation(file: File, rawWidth: number, rawHeight: number, orientation: number) {
  let manual = false;
  if (typeof createImageBitmap === "function") {
    manual = orientation !== 1 && !(await bitmapAppliesExifOrientation());
    try {
      const decoded = await decodeWithBitmap(file, { imageOrientation: manual ? "none" : "from-image" });
      const expected = expectedDimensions(rawWidth, rawHeight, orientation, manual);
      if (!dimensionsMatch(decoded, expected)) {
        decoded.close?.();
        throw new Error(`unexpected bitmap dimensions ${decoded.width}x${decoded.height}`);
      }
      return { decoded, manual };
    } catch (e) {
      reportQuiet("prepareImage: full bitmap decode", e, "debug");
    }
  }
  try {
    manual = orientation !== 1 && !(await imageAppliesExifOrientation());
    const decoded = await decodeWithImageElement(file);
    const expected = expectedDimensions(rawWidth, rawHeight, orientation, manual);
    if (!dimensionsMatch(decoded, expected)) {
      decoded.close?.();
      throw new Error(`unexpected image dimensions ${decoded.width}x${decoded.height}`);
    }
    return { decoded, manual };
  } catch (e) {
    reportQuiet("prepareImage: image decode", e, "debug");
    throw new Error(DECODE_ERROR);
  }
}

async function transcodeKnownImage(file: File, meta: ImageMetadata, maxDim: number, quality: number): Promise<string> {
  const orientation = validOrientation(meta.orientation);
  const oriented = orientedDimensions(meta.width, meta.height, orientation);
  const requestedOutput = fitDimensions(oriented.width, oriented.height, maxDim);
  if (requestedOutput.width <= 0 || requestedOutput.height <= 0) throw new Error(ENCODE_ERROR);

  if (typeof createImageBitmap === "function" && (await bitmapSupportsResize())) {
    const manual = orientation !== 1 && !(await bitmapAppliesExifOrientation());
    const fullExpected = expectedDimensions(meta.width, meta.height, orientation, manual);
    const retryMaxDims = [maxDim, 1024, 512].filter((n, i, xs) => n <= maxDim && xs.indexOf(n) === i);
    for (const retryMaxDim of retryMaxDims) {
      const scale = Math.min(1, retryMaxDim / Math.max(oriented.width, oriented.height));
      const output = fitDimensions(oriented.width, oriented.height, retryMaxDim);
      const resizedExpected = {
        width: Math.max(1, Math.round(fullExpected.width * scale)),
        height: Math.max(1, Math.round(fullExpected.height * scale)),
      };
      try {
        const decoded = await decodeWithBitmap(file, {
          imageOrientation: manual ? "none" : "from-image",
          resizeWidth: resizedExpected.width,
          resizeHeight: resizedExpected.height,
          resizeQuality: "high",
        });
        if (!dimensionsMatch(decoded, resizedExpected)) {
          decoded.close?.();
          throw new Error(`unexpected resized bitmap dimensions ${decoded.width}x${decoded.height}`);
        }
        return await drawAndEncode(decoded, output.width, output.height, orientation, manual, quality);
      } catch (e) {
        reportQuiet(`prepareImage: resized bitmap decode(${retryMaxDim})`, e, "debug");
      }
    }
  }

  const output = requestedOutput;
  const { decoded, manual } = await decodeFullWithOrientation(file, meta.width, meta.height, orientation);
  return drawAndEncode(decoded, output.width, output.height, orientation, manual, quality);
}

async function decodeAny(file: File): Promise<DecodedImage> {
  if (typeof createImageBitmap === "function") {
    try {
      return await decodeWithBitmap(file, { imageOrientation: "from-image" });
    } catch (e) {
      reportQuiet("prepareImage: bitmap decode", e, "debug");
    }
  }
  try {
    return await decodeWithImageElement(file);
  } catch (e) {
    reportQuiet("prepareImage: image element decode", e, "debug");
    throw new Error(DECODE_ERROR);
  }
}

async function validateDecodable(file: File): Promise<void> {
  const decoded = await decodeAny(file);
  decoded.close?.();
}

/**
 * 選んだ画像ファイルを、送れる大きさのデータ URL にする。
 * 小さな PNG/GIF/WebP はそのまま(GIF/WebP のアニメーションを保つ)、
 * それ以外は長辺 `maxDim` 以下の JPEG に縮める(位置情報などのメタデータも落ちる)。
 */
export async function prepareImage(file: File, maxDim = 2048): Promise<string> {
  if (file.size <= 0) throw new Error(DECODE_ERROR);
  const meta = await readMetadata(file);
  const passTypes = ["image/png", "image/gif", "image/webp"];
  if (
    meta &&
    passTypes.includes(file.type) &&
    meta.width <= maxDim &&
    meta.height <= maxDim &&
    file.size <= MAX_PASSTHROUGH_BYTES
  ) {
    await validateDecodable(file);
    return blobToDataUrl(file);
  }
  if (meta) return transcodeKnownImage(file, meta, maxDim, 0.85);

  const decoded = await decodeAny(file);
  const output = fitDimensions(decoded.width, decoded.height, maxDim);
  return drawAndEncode(decoded, output.width, output.height, 1, false, 0.85);
}

/** GIF をそのまま送る上限(アニメーションを保つ)。 */
const MAX_GIF_BYTES = 5 * 1024 * 1024;

/** MP4 のブランド(エンジンの sniff_mime と同じ。QuickTime 独自の qt は含まない)。 */
const MP4_BRANDS = ["isom", "iso2", "iso4", "iso5", "iso6", "mp41", "mp42", "avc1", "dash", "M4V "];

async function sniffVideo(file: File): Promise<"mp4" | "webm" | null> {
  const head = new Uint8Array(await file.slice(0, 16).arrayBuffer());
  if (head.length >= 4 && head[0] === 0x1a && head[1] === 0x45 && head[2] === 0xdf && head[3] === 0xa3) return "webm";
  const ascii = (xs: Uint8Array) => Array.from(xs).map((b) => String.fromCharCode(b)).join("");
  if (head.length >= 12 && ascii(head.slice(4, 8)) === "ftyp" && MP4_BRANDS.includes(ascii(head.slice(8, 12)))) {
    return "mp4";
  }
  return null;
}

async function isGifBytes(file: File): Promise<boolean> {
  const head = new Uint8Array(await file.slice(0, 6).arrayBuffer());
  if (head.length < 6) return false;
  const sig = Array.from(head).map((b) => String.fromCharCode(b)).join("");
  return sig === "GIF87a" || sig === "GIF89a";
}

/**
 * 選んだ画像ファイルを送れるデータ URL にする。GIF はそのまま、
 * ほかの画像は `prepareImage` で整える。動画は添付できない。
 */
export async function prepareMedia(file: File): Promise<string> {
  if ((await sniffVideo(file)) || file.type.startsWith("video/")) {
    throw new Error("動画は添付できません。画像を選んでください");
  }
  if (file.type === "image/gif" && file.size <= MAX_GIF_BYTES && (await isGifBytes(file))) return blobToDataUrl(file);
  return prepareImage(file);
}

/** アバター用: 中央を正方形に切り抜いて縮める。 */
export async function prepareAvatar(file: File, size = 400): Promise<string> {
  const src = await prepareImage(file, 2048);
  const img = await loadImageFromUrl(src);
  const side = Math.min(img.naturalWidth, img.naturalHeight);
  const canvas = document.createElement("canvas");
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error(ENCODE_ERROR);
  try {
    ctx.drawImage(img, (img.naturalWidth - side) / 2, (img.naturalHeight - side) / 2, side, side, 0, 0, size, size);
    assertCanvasPainted(ctx, size, size);
    return await canvasToJpegDataUrl(canvas, 0.88);
  } catch (e) {
    reportQuiet("prepareAvatar", e, "debug");
    throw new Error(ENCODE_ERROR);
  } finally {
    canvas.width = 0;
    canvas.height = 0;
  }
}
