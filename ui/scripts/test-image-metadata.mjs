import test from "node:test";
import assert from "node:assert/strict";
import { fitDimensions, orientedDimensions, parseImageMetadata } from "../src/image-metadata.ts";

function u16be(v) {
  return [(v >> 8) & 0xff, v & 0xff];
}

function u16le(v) {
  return [v & 0xff, (v >> 8) & 0xff];
}

function u32be(v) {
  return [(v >> 24) & 0xff, (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff];
}

function u32le(v) {
  return [v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff];
}

function exifPayload(orientation, endian) {
  const little = endian === "little";
  const u16 = little ? u16le : u16be;
  const u32 = little ? u32le : u32be;
  return [
    0x45, 0x78, 0x69, 0x66, 0, 0,
    ...(little ? [0x49, 0x49] : [0x4d, 0x4d]),
    ...u16(42),
    ...u32(8),
    ...u16(1),
    ...u16(0x0112),
    ...u16(3),
    ...u32(1),
    ...(little ? [orientation, 0, 0, 0] : [0, orientation, 0, 0]),
    ...u32(0),
  ];
}

function jpegWithExif(width, height, orientation, endian = "big") {
  const exif = exifPayload(orientation, endian);
  const exifLen = exif.length + 2;
  const sofData = [
    8,
    ...u16be(height),
    ...u16be(width),
    3,
    1, 0x11, 0,
    2, 0x11, 0,
    3, 0x11, 0,
  ];
  return new Uint8Array([
    0xff, 0xd8,
    0xff, 0xe1, ...u16be(exifLen), ...exif,
    0xff, 0xc0, ...u16be(sofData.length + 2), ...sofData,
    0xff, 0xda,
  ]);
}

test("JPEG の寸法と EXIF orientation(ビッグエンディアン)を読む", () => {
  assert.deepEqual(parseImageMetadata(jpegWithExif(4000, 3000, 6)), {
    format: "jpeg",
    width: 4000,
    height: 3000,
    orientation: 6,
  });
});

test("JPEG の EXIF orientation(リトルエンディアン)を読む", () => {
  assert.equal(parseImageMetadata(jpegWithExif(1200, 900, 8, "little"))?.orientation, 8);
});

test("PNG・GIF の寸法を読む", () => {
  const png = new Uint8Array([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0, 0, 0, 13,
    0x49, 0x48, 0x44, 0x52,
    ...u32be(640), ...u32be(480),
  ]);
  assert.deepEqual(parseImageMetadata(png), { format: "png", width: 640, height: 480 });

  const gif = new Uint8Array([0x47, 0x49, 0x46, 0x38, 0x39, 0x61, ...u16le(320), ...u16le(200)]);
  assert.deepEqual(parseImageMetadata(gif), { format: "gif", width: 320, height: 200 });
});

test("WebP(VP8X/VP8/VP8L)の寸法を読む", () => {
  const vp8xData = [0, 0, 0, 0, ...u32le(299).slice(0, 3), ...u32le(199).slice(0, 3)];
  const vp8x = new Uint8Array([
    0x52, 0x49, 0x46, 0x46, ...u32le(30), 0x57, 0x45, 0x42, 0x50,
    0x56, 0x50, 0x38, 0x58, ...u32le(10), ...vp8xData,
  ]);
  assert.deepEqual(parseImageMetadata(vp8x), { format: "webp", width: 300, height: 200 });

  const vp8Data = [0, 0, 0, 0x9d, 0x01, 0x2a, ...u16le(320), ...u16le(240)];
  const vp8 = new Uint8Array([
    0x52, 0x49, 0x46, 0x46, ...u32le(30), 0x57, 0x45, 0x42, 0x50,
    0x56, 0x50, 0x38, 0x20, ...u32le(10), ...vp8Data,
  ]);
  assert.deepEqual(parseImageMetadata(vp8), { format: "webp", width: 320, height: 240 });

  const wm = 299;
  const hm = 199;
  const b1 = wm & 0xff;
  const b2 = ((wm >> 8) & 0x3f) | ((hm & 0x03) << 6);
  const b3 = (hm >> 2) & 0xff;
  const b4 = (hm >> 10) & 0x0f;
  const vp8lData = [0x2f, b1, b2, b3, b4];
  const vp8l = new Uint8Array([
    0x52, 0x49, 0x46, 0x46, ...u32le(30), 0x57, 0x45, 0x42, 0x50,
    0x56, 0x50, 0x38, 0x4c, ...u32le(5), ...vp8lData,
  ]);
  assert.deepEqual(parseImageMetadata(vp8l), { format: "webp", width: 300, height: 200 });
});

test("壊れた入力でも例外なく null を返す", () => {
  assert.equal(parseImageMetadata(new Uint8Array()), null);
  assert.equal(parseImageMetadata(new Uint8Array([1, 2, 3, 4, 5])), null);
  assert.equal(parseImageMetadata(new Uint8Array([0xff, 0xd8, 0xff, 0xe1, 0xff, 0xff])), null);
});

test("EXIF 5〜8 で表示上の幅と高さが入れ替わる", () => {
  assert.deepEqual(orientedDimensions(4000, 3000, 1), { width: 4000, height: 3000 });
  assert.deepEqual(orientedDimensions(4000, 3000, 6), { width: 3000, height: 4000 });
  assert.deepEqual(orientedDimensions(4000, 3000, 8), { width: 3000, height: 4000 });
});

test("長辺に合わせて縮小し、小さい画像は拡大しない", () => {
  assert.deepEqual(fitDimensions(4000, 3000, 2048), { width: 2048, height: 1536 });
  assert.deepEqual(fitDimensions(3000, 4000, 2048), { width: 1536, height: 2048 });
  assert.deepEqual(fitDimensions(800, 600, 2048), { width: 800, height: 600 });
  assert.deepEqual(fitDimensions(1, 1, 2048), { width: 1, height: 1 });
  assert.deepEqual(fitDimensions(0, 100, 2048), { width: 0, height: 0 });
});
