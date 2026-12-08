export type RasterFormat = "jpeg" | "png" | "gif" | "webp";

export interface ImageMetadata {
  format: RasterFormat;
  width: number;
  height: number;
  orientation?: number;
}

function u16be(xs: Uint8Array, at: number): number {
  return (xs[at] << 8) | xs[at + 1];
}

function u16le(xs: Uint8Array, at: number): number {
  return xs[at] | (xs[at + 1] << 8);
}

function u32be(xs: Uint8Array, at: number): number {
  return ((xs[at] << 24) | (xs[at + 1] << 16) | (xs[at + 2] << 8) | xs[at + 3]) >>> 0;
}

function u32le(xs: Uint8Array, at: number): number {
  return (xs[at] | (xs[at + 1] << 8) | (xs[at + 2] << 16) | (xs[at + 3] << 24)) >>> 0;
}

function parseExifOrientation(segment: Uint8Array): number | undefined {
  if (segment.length < 14) return undefined;
  if (
    segment[0] !== 0x45 || // E
    segment[1] !== 0x78 || // x
    segment[2] !== 0x69 || // i
    segment[3] !== 0x66 || // f
    segment[4] !== 0 ||
    segment[5] !== 0
  ) {
    return undefined;
  }
  const tiff = 6;
  const little = segment[tiff] === 0x49 && segment[tiff + 1] === 0x49;
  const big = segment[tiff] === 0x4d && segment[tiff + 1] === 0x4d;
  if (!little && !big) return undefined;
  const u16 = (at: number) => (little ? u16le(segment, at) : u16be(segment, at));
  const u32 = (at: number) => (little ? u32le(segment, at) : u32be(segment, at));
  if (u16(tiff + 2) !== 42) return undefined;
  const ifd = tiff + u32(tiff + 4);
  if (ifd < tiff || ifd + 2 > segment.length) return undefined;
  const count = u16(ifd);
  const entries = ifd + 2;
  if (entries + count * 12 + 4 > segment.length) return undefined;
  for (let i = 0; i < count; i += 1) {
    const entry = entries + i * 12;
    if (u16(entry) !== 0x0112) continue;
    const type = u16(entry + 2);
    const n = u32(entry + 4);
    if (n < 1) return undefined;
    const value = type === 3 ? u16(entry + 8) : type === 4 ? u32(entry + 8) : 0;
    return value >= 1 && value <= 8 ? value : undefined;
  }
  return undefined;
}

function parseJpeg(bytes: Uint8Array): ImageMetadata | null {
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return null;
  let pos = 2;
  let width = 0;
  let height = 0;
  let orientation: number | undefined;
  while (pos + 4 <= bytes.length) {
    if (bytes[pos] !== 0xff) return null;
    while (pos < bytes.length && bytes[pos] === 0xff) pos += 1;
    if (pos >= bytes.length) break;
    const marker = bytes[pos];
    pos += 1;
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
    if (marker === 0xd9 || marker === 0xda) break;
    if (pos + 2 > bytes.length) break;
    const size = u16be(bytes, pos);
    if (size < 2 || pos + size > bytes.length) break;
    const start = pos + 2;
    const end = pos + size;
    const isSof =
      marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
    if (isSof && size >= 7) {
      height = u16be(bytes, start + 1);
      width = u16be(bytes, start + 3);
    } else if (marker === 0xe1) {
      orientation ??= parseExifOrientation(bytes.subarray(start, end));
    }
    pos = end;
  }
  return width > 0 && height > 0 ? { format: "jpeg", width, height, orientation } : null;
}

function parsePng(bytes: Uint8Array): ImageMetadata | null {
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (bytes.length < 24 || sig.some((b, i) => bytes[i] !== b)) return null;
  const width = u32be(bytes, 16);
  const height = u32be(bytes, 20);
  return width > 0 && height > 0 ? { format: "png", width, height } : null;
}

function parseGif(bytes: Uint8Array): ImageMetadata | null {
  if (bytes.length < 10) return null;
  const sig = Array.from(bytes.slice(0, 6)).map((b) => String.fromCharCode(b)).join("");
  if (sig !== "GIF87a" && sig !== "GIF89a") return null;
  const width = u16le(bytes, 6);
  const height = u16le(bytes, 8);
  return width > 0 && height > 0 ? { format: "gif", width, height } : null;
}

function parseWebp(bytes: Uint8Array): ImageMetadata | null {
  if (bytes.length < 20) return null;
  const ascii = (at: number, len: number) =>
    Array.from(bytes.slice(at, at + len)).map((b) => String.fromCharCode(b)).join("");
  if (ascii(0, 4) !== "RIFF" || ascii(8, 4) !== "WEBP") return null;
  const chunk = ascii(12, 4);
  const data = 20;
  if (chunk === "VP8X" && bytes.length >= data + 10) {
    const width = 1 + bytes[data + 4] + (bytes[data + 5] << 8) + (bytes[data + 6] << 16);
    const height = 1 + bytes[data + 7] + (bytes[data + 8] << 8) + (bytes[data + 9] << 16);
    return width > 0 && height > 0 ? { format: "webp", width, height } : null;
  }
  if (chunk === "VP8 " && bytes.length >= data + 10) {
    const width = u16le(bytes, data + 6) & 0x3fff;
    const height = u16le(bytes, data + 8) & 0x3fff;
    return width > 0 && height > 0 ? { format: "webp", width, height } : null;
  }
  if (chunk === "VP8L" && bytes.length >= data + 5 && bytes[data] === 0x2f) {
    const b1 = bytes[data + 1];
    const b2 = bytes[data + 2];
    const b3 = bytes[data + 3];
    const b4 = bytes[data + 4];
    const width = 1 + (b1 | ((b2 & 0x3f) << 8));
    const height = 1 + ((b2 >> 6) | (b3 << 2) | ((b4 & 0x0f) << 10));
    return width > 0 && height > 0 ? { format: "webp", width, height } : null;
  }
  return null;
}

/** 画像ヘッダーからピクセル上の寸法と JPEG の EXIF 回転だけを読む(失敗時は null)。 */
export function parseImageMetadata(bytes: Uint8Array): ImageMetadata | null {
  return parseJpeg(bytes) ?? parsePng(bytes) ?? parseGif(bytes) ?? parseWebp(bytes);
}

/** EXIF 回転を表示上の寸法に反映する。 */
export function orientedDimensions(width: number, height: number, orientation = 1): { width: number; height: number } {
  return orientation >= 5 && orientation <= 8 ? { width: height, height: width } : { width, height };
}

/** 長辺 maxDim に収まる整数サイズ(アスペクト比維持)。 */
export function fitDimensions(width: number, height: number, maxDim: number): { width: number; height: number } {
  if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0 || maxDim <= 0) {
    return { width: 0, height: 0 };
  }
  const scale = Math.min(1, maxDim / Math.max(width, height));
  return {
    width: Math.max(1, Math.round(width * scale)),
    height: Math.max(1, Math.round(height * scale)),
  };
}
