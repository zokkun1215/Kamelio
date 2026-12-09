import { prepareImage, prepareMedia } from "../src/image-prepare.ts";

const TRANSPARENT_GIF_BASE64 = "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";
const VISIBLE_RED_GIF_BASE64 = "R0lGODlhAQABAIAAAAAAAP8AACwAAAAAAQABAAACAkQBADs=";

const EXIF_TEST_JPEG_BASE64 =
  "/9j/4AAQSkZJRgABAQAAAQABAAD/4QAiRXhpZgAATU0AKgAAAAgAAQESAAMAAAABAAYAAAAAAAD/2wBDAAIBAQEBAQIBAQECAgICAgQDAgICAgUEBAMEBgUGBgYFBgYGBwkIBgcJBwYGCAsICQoKCgoKBggLDAsKDAkKCgr/2wBDAQICAgICAgUDAwUKBwYHCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgr/wAARCAACAAMDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD8w/8AguRq2q6N/wAFLvGOkaRqdxaWlp4T8GQ2trbTNHHDGvhPSFVEVSAqgAAAcADFFFFf1/4Tf8msyH/sCwv/AKYpnz+O/wB+q/4pfmf/2Q==";

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function canvasToBlob(canvas, type, quality) {
  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (blob) resolve(blob);
      else reject(new Error("test image encode failed"));
    }, type, quality);
  });
}

function fileToDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error("test file read failed"));
    reader.readAsDataURL(file);
  });
}

function bytesFromBase64(base64) {
  const bin = atob(base64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function loadImage(url) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error("output decode failed"));
    img.src = url;
  });
}

async function inspectJpeg(dataUrl) {
  const img = await loadImage(dataUrl);
  const canvas = document.createElement("canvas");
  canvas.width = img.naturalWidth;
  canvas.height = img.naturalHeight;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) throw new Error("inspect canvas unavailable");
  ctx.drawImage(img, 0, 0);
  const data = ctx.getImageData(0, 0, canvas.width, canvas.height).data;
  let red = 0;
  let dark = 0;
  for (let i = 0; i < data.length; i += 4) {
    const [r, g, b] = [data[i], data[i + 1], data[i + 2]];
    if (r > 140 && r > g * 1.25 && r > b * 1.25) red += 1;
    if (r < 80 && g < 80 && b < 80) dark += 1;
  }
  const corner = ctx.getImageData(0, 0, 1, 1).data;
  return {
    width: img.naturalWidth,
    height: img.naturalHeight,
    red,
    dark,
    corner: [corner[0], corner[1], corner[2], corner[3]],
  };
}

async function makeTransparentPng(width, height, paint) {
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("test canvas unavailable");
  if (paint) paint(ctx);
  const blob = await canvasToBlob(canvas, "image/png");
  return new File([blob], "transparent.png", { type: "image/png" });
}

async function makeLargeJpeg() {
  const canvas = document.createElement("canvas");
  canvas.width = 3600;
  canvas.height = 2400;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("large test canvas unavailable");
  ctx.fillStyle = "#e8eef8";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#c51f2e";
  ctx.fillRect(2100, 1250, 420, 280);
  ctx.fillStyle = "#1d5fbf";
  for (let x = 0; x < canvas.width; x += 160) ctx.fillRect(x, 0, 8, canvas.height);
  const blob = await canvasToBlob(canvas, "image/jpeg", 0.82);
  return new File([blob], "large.jpg", { type: "image/jpeg" });
}

async function transparentLargeCase() {
  const file = await makeTransparentPng(2200, 1100, (ctx) => {
    ctx.fillStyle = "#d71920";
    ctx.fillRect(1500, 700, 120, 100);
  });
  const out = await prepareImage(file);
  assert(out.startsWith("data:image/jpeg;base64,"), "transparent PNG did not become JPEG");
  const info = await inspectJpeg(out);
  assert(info.width === 2048 && info.height === 1024, `unexpected transparent output size ${info.width}x${info.height}`);
  assert(info.red > 0, "transparent PNG content was not painted");
  assert(info.corner[0] > 180 && info.corner[1] > 180 && info.corner[2] > 180, `transparent margin is not white: ${info.corner}`);
  return { name: "transparent-png", ...info };
}

async function fullyTransparentCase() {
  const file = await makeTransparentPng(2200, 300);
  let error = null;
  try {
    await prepareImage(file);
  } catch (e) {
    error = e;
  }
  assert(error, "fully transparent PNG was accepted even though nothing visible can be sent");
  assert(String(error.message).includes("画像を変換できません"), `unexpected error: ${error.message}`);
  return { name: "fully-transparent-png-rejected", width: 0, height: 0, note: "invisible input rejected" };
}

async function smallPassThroughCase() {
  const file = await makeTransparentPng(64, 32, (ctx) => {
    ctx.fillStyle = "#d71920";
    ctx.fillRect(8, 6, 12, 10);
  });
  const out = await prepareImage(file);
  assert(out === (await fileToDataUrl(file)), "small visible PNG was not passed through unchanged");
  return { name: "small-png-pass-through", width: 64, height: 32 };
}

async function smallFullyTransparentCase() {
  const file = await makeTransparentPng(64, 32);
  let error = null;
  try {
    await prepareImage(file);
  } catch (e) {
    error = e;
  }
  assert(error, "small fully transparent PNG was accepted through the pass-through path");
  assert(String(error.message).includes("画像を変換できません"), `unexpected error: ${error.message}`);
  return { name: "small-fully-transparent-png-rejected", width: 0, height: 0, note: "pass-through invisible input rejected" };
}

async function opaqueWhiteCase() {
  const file = await makeTransparentPng(2200, 300, (ctx) => {
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, 2200, 300);
  });
  const out = await prepareImage(file);
  assert(out.startsWith("data:image/jpeg;base64,"), "opaque white PNG did not become JPEG");
  const info = await inspectJpeg(out);
  assert(info.width === 2048 && info.height === 279, `unexpected white output size ${info.width}x${info.height}`);
  return { name: "opaque-white-png-accepted", ...info };
}

async function drawImageNoopCase() {
  const file = await makeTransparentPng(2200, 1100, (ctx) => {
    ctx.fillStyle = "#d71920";
    ctx.fillRect(1500, 700, 120, 100);
  });
  const original = CanvasRenderingContext2D.prototype.drawImage;
  let error = null;
  let output = null;
  CanvasRenderingContext2D.prototype.drawImage = function drawImage() {};
  try {
    try {
      output = await prepareImage(file);
    } catch (e) {
      error = e;
    }
  } finally {
    CanvasRenderingContext2D.prototype.drawImage = original;
  }
  assert(!output, "prepareImage returned a blank-looking JPEG while drawImage was a no-op");
  assert(error, "prepareImage did not fail while drawImage was a no-op");
  assert(String(error.message).includes("画像を変換できません"), `unexpected error: ${error.message}`);
  return { name: "drawimage-noop-rejected", width: 0, height: 0, note: "silent draw failure rejected" };
}

async function exifRotationCase() {
  const file = new File([bytesFromBase64(EXIF_TEST_JPEG_BASE64)], "exif.jpg", { type: "image/jpeg" });
  const out = await prepareImage(file);
  const info = await inspectJpeg(out);
  assert(info.width === 2 && info.height === 3, `EXIF orientation was not applied: ${info.width}x${info.height}`);
  return { name: "exif-rotation", width: info.width, height: info.height };
}

async function singlePixelLargePassThroughCase() {
  const file = await makeTransparentPng(2048, 2048, (ctx) => {
    ctx.fillStyle = "rgba(255, 0, 0, 1)";
    ctx.fillRect(1024, 1024, 1, 1);
  });
  const out = await prepareImage(file);
  assert(out === (await fileToDataUrl(file)), "2048x2048 PNG with one faint visible pixel was not passed through");
  return { name: "single-pixel-2048-pass-through", width: 2048, height: 2048 };
}

function gifFile(base64, name) {
  return new File([bytesFromBase64(base64)], name, { type: "image/gif" });
}

async function transparentGifMediaCase() {
  const file = gifFile(TRANSPARENT_GIF_BASE64, "transparent.gif");
  let error = null;
  try {
    await prepareMedia(file);
  } catch (e) {
    error = e;
  }
  assert(error, "fully transparent GIF was accepted through prepareMedia");
  assert(String(error.message).includes("画像を変換できません"), `unexpected error: ${error.message}`);
  return { name: "transparent-gif-media-rejected", width: 1, height: 1 };
}

async function visibleGifMediaCase() {
  const file = gifFile(VISIBLE_RED_GIF_BASE64, "visible.gif");
  const out = await prepareMedia(file);
  assert(out === (await fileToDataUrl(file)), "visible GIF was not passed through unchanged by prepareMedia");
  return { name: "visible-gif-media-pass-through", width: 1, height: 1 };
}

async function hugeGifMediaCase() {
  const bytes = bytesFromBase64(VISIBLE_RED_GIF_BASE64);
  bytes[6] = 0xff;
  bytes[7] = 0xff;
  bytes[8] = 0xff;
  bytes[9] = 0xff;
  const file = new File([bytes], "huge-logical-screen.gif", { type: "image/gif" });
  let error = null;
  try {
    await prepareMedia(file);
  } catch (e) {
    error = e;
  }
  assert(error, "GIF with a 65535x65535 logical screen was accepted through prepareMedia");
  assert(String(error.message).includes("GIF の画面サイズが大きすぎます"), `unexpected error: ${error.message}`);
  return { name: "huge-gif-media-rejected", width: 65535, height: 65535 };
}

async function hugeGifWrongMimeCase() {
  const bytes = bytesFromBase64(VISIBLE_RED_GIF_BASE64);
  bytes[6] = 0xff;
  bytes[7] = 0xff;
  bytes[8] = 0xff;
  bytes[9] = 0xff;
  const file = new File([bytes], "huge-logical-screen.png", { type: "image/png" });
  let error = null;
  try {
    await prepareMedia(file);
  } catch (e) {
    error = e;
  }
  assert(error, "GIF bytes with a non-GIF MIME type bypassed the logical-screen limit");
  assert(String(error.message).includes("GIF の画面サイズが大きすぎます"), `unexpected error: ${error.message}`);
  return { name: "huge-gif-wrong-mime-rejected", width: 65535, height: 65535 };
}

async function largeJpegCase() {
  const file = await makeLargeJpeg();
  const out = await prepareImage(file);
  const info = await inspectJpeg(out);
  assert(info.width === 2048 && info.height === 1365, `unexpected large output size ${info.width}x${info.height}`);
  assert(info.red > 0, "large JPEG content was not painted");
  return { name: "large-jpeg", ...info };
}

async function runImagePrepareTests() {
  const results = [];
  for (const test of [
    transparentLargeCase,
    fullyTransparentCase,
    smallPassThroughCase,
    smallFullyTransparentCase,
    opaqueWhiteCase,
    drawImageNoopCase,
    exifRotationCase,
    singlePixelLargePassThroughCase,
    transparentGifMediaCase,
    visibleGifMediaCase,
    hugeGifMediaCase,
    hugeGifWrongMimeCase,
    largeJpegCase,
  ]) {
    results.push(await test());
  }
  return results;
}

window.runImagePrepareTests = runImagePrepareTests;
