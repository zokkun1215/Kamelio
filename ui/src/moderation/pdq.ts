// Meta ThreatExchange PDQ 256-bit perceptual hash (pure TypeScript, 100% local).
//
// Reference algorithm:
// 1. Rec.601 luma (0.299*R + 0.587*G + 0.114*B)
// 2. Two-pass Jarosz 2D box filter + decimation to 64x64
// 3. 2D DCT-II (frequencies 1..16, skipping DC) -> 16x16 = 256 coefficients
// 4. Threshold at lower median (sorted[127]) -> 256-bit hash in Meta PDQ hex order

const DCT_SIZE = 16;
const DOWNSAMPLED_SIZE = 64;

// Precomputed 16x64 DCT-II basis matrix (frequencies 1..16, skipping DC).
const DCT_MATRIX: Float32Array = (() => {
  const m = new Float32Array(DCT_SIZE * DOWNSAMPLED_SIZE);
  const scale = Math.sqrt(2 / DOWNSAMPLED_SIZE);
  for (let u = 0; u < DCT_SIZE; u++) {
    for (let x = 0; x < DOWNSAMPLED_SIZE; x++) {
      m[u * DOWNSAMPLED_SIZE + x] =
        scale * Math.cos((Math.PI / (2 * DOWNSAMPLED_SIZE)) * (u + 1) * (2 * x + 1));
    }
  }
  return m;
})();

// Precomputed popcount for 0..255.
const POPCOUNT_8: Uint8Array = (() => {
  const t = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    let n = i;
    let c = 0;
    while (n > 0) {
      c += n & 1;
      n >>>= 1;
    }
    t[i] = c;
  }
  return t;
})();

function computeJaroszFilterWindowSize(oldDim: number, newDim: number): number {
  return Math.floor((oldDim + 2 * newDim - 1) / (2 * newDim));
}

function box1DFloat(
  inVec: Float32Array,
  inStart: number,
  outVec: Float32Array,
  outStart: number,
  length: number,
  stride: number,
  fullWindowSize: number,
): void {
  const halfWindowSize = Math.floor((fullWindowSize - 1) / 2);
  const phase1End = Math.min(halfWindowSize + 1, length);
  const phase2Start = halfWindowSize + 1;
  const phase2End = Math.max(phase2Start, length - fullWindowSize + halfWindowSize + 1);

  let sum = 0;
  let currentWindowSize = 0;

  // Initial half-window accumulation
  const initEnd = Math.min(fullWindowSize - halfWindowSize - 1, length);
  for (let ri = 0; ri < initEnd; ri++) {
    sum += inVec[inStart + ri * stride];
    currentWindowSize++;
  }

  // Phase 1: growing window at left edge
  let ri = initEnd;
  let oi = 0;
  for (; oi < phase1End; oi++) {
    if (ri < length) {
      sum += inVec[inStart + ri * stride];
      currentWindowSize++;
      ri++;
    }
    outVec[outStart + oi * stride] = currentWindowSize > 0 ? sum / currentWindowSize : 0;
  }

  // Phase 2: full sliding window
  let li = 0;
  for (; oi < phase2End; oi++) {
    if (ri < length) {
      sum += inVec[inStart + ri * stride];
      ri++;
    } else {
      currentWindowSize--;
    }
    sum -= inVec[inStart + li * stride];
    li++;
    outVec[outStart + oi * stride] = currentWindowSize > 0 ? sum / currentWindowSize : 0;
  }

  // Phase 3: shrinking window at right edge
  for (; oi < length; oi++) {
    if (li < length) {
      sum -= inVec[inStart + li * stride];
      li++;
      currentWindowSize--;
    }
    outVec[outStart + oi * stride] = currentWindowSize > 0 ? sum / currentWindowSize : 0;
  }
}

function jaroszFilter2D(
  buf1: Float32Array,
  buf2: Float32Array,
  numRows: number,
  numCols: number,
  windowRows: number,
  windowCols: number,
  reps: number,
): void {
  for (let rep = 0; rep < reps; rep++) {
    // Horizontal pass: buf1 -> buf2
    for (let r = 0; r < numRows; r++) {
      box1DFloat(buf1, r * numCols, buf2, r * numCols, numCols, 1, windowCols);
    }
    // Vertical pass: buf2 -> buf1
    for (let c = 0; c < numCols; c++) {
      box1DFloat(buf2, c, buf1, c, numRows, numCols, windowRows);
    }
  }
}

function computeQuality(buf64: Float32Array): number {
  let gradientSum = 0;
  for (let r = 0; r < DOWNSAMPLED_SIZE - 1; r++) {
    for (let c = 0; c < DOWNSAMPLED_SIZE; c++) {
      const d = Math.abs(
        buf64[(r + 1) * DOWNSAMPLED_SIZE + c] - buf64[r * DOWNSAMPLED_SIZE + c],
      );
      gradientSum += Math.floor((d * 100) / 255);
    }
  }
  for (let r = 0; r < DOWNSAMPLED_SIZE; r++) {
    for (let c = 0; c < DOWNSAMPLED_SIZE - 1; c++) {
      const d = Math.abs(
        buf64[r * DOWNSAMPLED_SIZE + (c + 1)] - buf64[r * DOWNSAMPLED_SIZE + c],
      );
      gradientSum += Math.floor((d * 100) / 255);
    }
  }
  const quality = Math.floor(gradientSum / 90);
  return quality > 100 ? 100 : quality;
}

export interface PdqResult {
  /** 64-character lowercase hex string representing the 256-bit PDQ hash. */
  hashHex: string;
  /** 0..100 image gradient quality score (low values mean near-solid/blank images). */
  quality: number;
}

/** Compute 256-bit PDQ perceptual hash from RGBA ImageData. */
export function computePdqFromImageData(imageData: ImageData): PdqResult {
  const { width, height, data } = imageData;
  if (width <= 0 || height <= 0) {
    throw new Error("invalid image dimensions");
  }

  const numPixels = width * height;
  const buf1 = new Float32Array(numPixels);
  for (let i = 0; i < numPixels; i++) {
    const o = i * 4;
    buf1[i] = 0.299 * data[o] + 0.587 * data[o + 1] + 0.114 * data[o + 2];
  }

  const buf64 = new Float32Array(DOWNSAMPLED_SIZE * DOWNSAMPLED_SIZE);
  if (width >= DOWNSAMPLED_SIZE || height >= DOWNSAMPLED_SIZE) {
    const buf2 = new Float32Array(numPixels);
    const winRows = Math.max(1, computeJaroszFilterWindowSize(height, DOWNSAMPLED_SIZE));
    const winCols = Math.max(1, computeJaroszFilterWindowSize(width, DOWNSAMPLED_SIZE));
    jaroszFilter2D(buf1, buf2, height, width, winRows, winCols, 2);
  }

  // Decimate / sample to 64x64
  for (let r = 0; r < DOWNSAMPLED_SIZE; r++) {
    const srcR = Math.min(height - 1, Math.floor(((r + 0.5) * height) / DOWNSAMPLED_SIZE));
    const srcRowOffset = srcR * width;
    const dstRowOffset = r * DOWNSAMPLED_SIZE;
    for (let c = 0; c < DOWNSAMPLED_SIZE; c++) {
      const srcC = Math.min(width - 1, Math.floor(((c + 0.5) * width) / DOWNSAMPLED_SIZE));
      buf64[dstRowOffset + c] = buf1[srcRowOffset + srcC];
    }
  }

  const quality = computeQuality(buf64);

  // 2D DCT-II: T = D * buf64 (16x64), then dct = T * D^T (16x16)
  const temp = new Float32Array(DCT_SIZE * DOWNSAMPLED_SIZE);
  for (let u = 0; u < DCT_SIZE; u++) {
    const dRow = u * DOWNSAMPLED_SIZE;
    const tRow = u * DOWNSAMPLED_SIZE;
    for (let c = 0; c < DOWNSAMPLED_SIZE; c++) {
      let sum = 0;
      for (let r = 0; r < DOWNSAMPLED_SIZE; r++) {
        sum += DCT_MATRIX[dRow + r] * buf64[r * DOWNSAMPLED_SIZE + c];
      }
      temp[tRow + c] = sum;
    }
  }

  const dct = new Float32Array(DCT_SIZE * DCT_SIZE);
  for (let u = 0; u < DCT_SIZE; u++) {
    const tRow = u * DOWNSAMPLED_SIZE;
    const oRow = u * DCT_SIZE;
    for (let v = 0; v < DCT_SIZE; v++) {
      const dRow = v * DOWNSAMPLED_SIZE;
      let sum = 0;
      for (let c = 0; c < DOWNSAMPLED_SIZE; c++) {
        sum += temp[tRow + c] * DCT_MATRIX[dRow + c];
      }
      dct[oRow + v] = sum;
    }
  }

  // Lower median (matches ThreatExchange torben median for N=256)
  const sorted = Float32Array.from(dct).sort();
  const median = sorted[127];

  // Pack 256 bits in Meta PDQ hex order (bit 255 = MSB of byte 0, bit 0 = LSB of byte 31).
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 256; i++) {
    if (dct[i] > median) {
      const byteIdx = 31 - (i >> 3);
      const bitIdx = i & 7;
      bytes[byteIdx] |= 1 << bitIdx;
    }
  }

  let hashHex = "";
  for (let i = 0; i < 32; i++) {
    hashHex += bytes[i].toString(16).padStart(2, "0");
  }
  return { hashHex, quality };
}

/** Validate a 64-character hex PDQ hash. */
export function isValidPdqHex(hex: string): boolean {
  return /^[0-9a-f]{64}$/i.test(hex.trim());
}

/** Convert a 64-character hex string to 32 bytes (returns null if invalid). */
export function pdqHexToBytes(hex: string): Uint8Array | null {
  const s = hex.trim();
  if (!/^[0-9a-f]{64}$/i.test(s)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Compute Hamming distance (0..256) between two 32-byte PDQ hashes. */
export function hammingDistanceBytes(a: Uint8Array, b: Uint8Array): number {
  let dist = 0;
  for (let i = 0; i < 32; i++) {
    dist += POPCOUNT_8[a[i] ^ b[i]];
  }
  return dist;
}

/** Compute Hamming distance (0..256) between two 64-char hex PDQ hashes. Returns 256 on invalid input. */
export function hammingDistanceHex(a: string, b: string): number {
  const ba = pdqHexToBytes(a);
  const bb = pdqHexToBytes(b);
  if (!ba || !bb) return 256;
  return hammingDistanceBytes(ba, bb);
}

/** Find the closest matching PDQ hash in a list within `threshold` (inclusive). */
export function matchPdqBlacklist(
  hashHex: string,
  blacklistBytes: readonly Uint8Array[],
  threshold: number,
): { matched: boolean; distance: number } {
  const target = pdqHexToBytes(hashHex);
  if (!target || blacklistBytes.length === 0) {
    return { matched: false, distance: 256 };
  }
  let best = 256;
  for (let i = 0; i < blacklistBytes.length; i++) {
    const d = hammingDistanceBytes(target, blacklistBytes[i]);
    if (d < best) {
      best = d;
      if (best <= threshold) {
        return { matched: true, distance: best };
      }
    }
  }
  return { matched: best <= threshold, distance: best };
}
