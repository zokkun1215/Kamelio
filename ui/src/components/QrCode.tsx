// 軽量 QR コード生成(SVG)と読み取り(BarcodeDetector)ユーティリティ。
// 外部依存ゼロ。ISO/IEC 18004 Byte モード・誤り訂正レベル M(Version 1–10、最大 213 バイト)。
import React from "react";

interface VersionSpec {
  size: number;
  ecPerBlock: number;
  blocks: [number, number][]; // [count, dataCodewords]
  align: number[];
}

// ISO/IEC 18004 Table 9 (ECC Level M) & Table E.1 (Alignment Patterns)
const VERSIONS: VersionSpec[] = [
  { size: 21, ecPerBlock: 10, blocks: [[1, 16]], align: [] },
  { size: 25, ecPerBlock: 16, blocks: [[1, 28]], align: [6, 18] },
  { size: 29, ecPerBlock: 26, blocks: [[1, 44]], align: [6, 22] },
  { size: 33, ecPerBlock: 18, blocks: [[2, 32]], align: [6, 26] },
  { size: 37, ecPerBlock: 24, blocks: [[2, 43]], align: [6, 30] },
  { size: 41, ecPerBlock: 16, blocks: [[4, 27]], align: [6, 34] },
  { size: 45, ecPerBlock: 18, blocks: [[4, 31]], align: [6, 22, 38] },
  { size: 49, ecPerBlock: 22, blocks: [[2, 38], [2, 39]], align: [6, 24, 42] },
  { size: 53, ecPerBlock: 22, blocks: [[3, 36], [2, 37]], align: [6, 26, 46] },
  { size: 57, ecPerBlock: 26, blocks: [[4, 43], [1, 44]], align: [6, 28, 50] },
];

// GF(256) (原始多項式 0x11D) の乗算。
function gfMul(a: number, b: number): number {
  let r = 0;
  let x = a;
  let y = b;
  for (let i = 0; i < 8; i++) {
    if (y & 1) r ^= x;
    const hi = x & 0x80;
    x = (x << 1) & 0xff;
    if (hi) x ^= 0x1d;
    y >>= 1;
  }
  return r;
}

function rsGenerator(degree: number): number[] {
  let poly = [1];
  let root = 1;
  for (let i = 0; i < degree; i++) {
    const next = new Array<number>(poly.length + 1).fill(0);
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
    root = gfMul(root, 2);
  }
  return poly.slice(1);
}

function rsRemainder(data: number[], ecLen: number): number[] {
  const gen = rsGenerator(ecLen);
  const rem = new Array<number>(ecLen).fill(0);
  for (const byte of data) {
    const factor = byte ^ rem[0];
    rem.shift();
    rem.push(0);
    for (let i = 0; i < ecLen; i++) {
      rem[i] ^= gfMul(gen[i], factor);
    }
  }
  return rem;
}

function formatBits(mask: number): number {
  // ECC M = 00
  const data = (0b00 << 3) | mask;
  let rem = data;
  for (let i = 0; i < 10; i++) {
    rem = (rem << 1) ^ ((rem >> 9) * 0x537);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function versionBits(version: number): number {
  let rem = version;
  for (let i = 0; i < 12; i++) {
    rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
  }
  return (version << 12) | rem;
}

function maskCond(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function penaltyScore(grid: number[][]): number {
  const n = grid.length;
  let score = 0;
  // Rule 1: 5+ consecutive same-color modules
  for (let r = 0; r < n; r++) {
    let run = 1;
    for (let c = 1; c < n; c++) {
      if (grid[r][c] === grid[r][c - 1]) {
        run++;
        if (run === 5) score += 3;
        else if (run > 5) score += 1;
      } else {
        run = 1;
      }
    }
  }
  for (let c = 0; c < n; c++) {
    let run = 1;
    for (let r = 1; r < n; r++) {
      if (grid[r][c] === grid[r - 1][c]) {
        run++;
        if (run === 5) score += 3;
        else if (run > 5) score += 1;
      } else {
        run = 1;
      }
    }
  }
  // Rule 2: 2x2 blocks
  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = grid[r][c];
      if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) {
        score += 3;
      }
    }
  }
  // Rule 3: finder-like 1:1:3:1:1 patterns (10111010000 or 00001011101)
  const isFinderLike = (a: number[]) =>
    (a[0] === 1 && a[1] === 0 && a[2] === 1 && a[3] === 1 && a[4] === 1 && a[5] === 0 && a[6] === 1 && a[7] === 0 && a[8] === 0 && a[9] === 0 && a[10] === 0) ||
    (a[0] === 0 && a[1] === 0 && a[2] === 0 && a[3] === 0 && a[4] === 1 && a[5] === 0 && a[6] === 1 && a[7] === 1 && a[8] === 1 && a[9] === 0 && a[10] === 1);
  for (let r = 0; r < n; r++) {
    for (let c = 0; c <= n - 11; c++) {
      if (isFinderLike(grid[r].slice(c, c + 11))) score += 40;
    }
  }
  for (let c = 0; c < n; c++) {
    for (let r = 0; r <= n - 11; r++) {
      const col = [
        grid[r][c], grid[r + 1][c], grid[r + 2][c], grid[r + 3][c], grid[r + 4][c],
        grid[r + 5][c], grid[r + 6][c], grid[r + 7][c], grid[r + 8][c], grid[r + 9][c], grid[r + 10][c],
      ];
      if (isFinderLike(col)) score += 40;
    }
  }
  // Rule 4: balance
  let dark = 0;
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (grid[r][c]) dark++;
    }
  }
  const ratio = Math.abs((dark * 100) / (n * n) - 50);
  score += Math.floor(ratio / 5) * 10;
  return score;
}

/** UTF-8 文字列を QR コードの真偽値マトリクスに変換する。収まらない場合は null。 */
export function encodeQrMatrix(text: string): boolean[][] | null {
  const bytes = new TextEncoder().encode(text);
  let verIdx = -1;
  for (let i = 0; i < VERSIONS.length; i++) {
    const totalData = VERSIONS[i].blocks.reduce((s, [cnt, dc]) => s + cnt * dc, 0);
    const countBits = i + 1 <= 9 ? 8 : 16;
    const neededBits = 4 + countBits + bytes.length * 8;
    if (neededBits <= totalData * 8) {
      verIdx = i;
      break;
    }
  }
  if (verIdx < 0) return null;

  const version = verIdx + 1;
  const spec = VERSIONS[verIdx];
  const totalData = spec.blocks.reduce((s, [cnt, dc]) => s + cnt * dc, 0);

  // ビット列の組み立て(Byte モード = 0100)
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1);
  };
  pushBits(0b0100, 4);
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);
  const capBits = totalData * 8;
  for (let i = 0; i < 4 && bits.length < capBits; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);
  const dataBytes: number[] = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    dataBytes.push(b);
  }
  let padToggle = 0;
  while (dataBytes.length < totalData) {
    dataBytes.push(padToggle % 2 === 0 ? 0xec : 0x11);
    padToggle++;
  }

  // ブロック分割と Reed-Solomon 付加・インターリーブ
  const dataBlocks: number[][] = [];
  const ecBlocks: number[][] = [];
  let offset = 0;
  for (const [cnt, dc] of spec.blocks) {
    for (let i = 0; i < cnt; i++) {
      const blk = dataBytes.slice(offset, offset + dc);
      offset += dc;
      dataBlocks.push(blk);
      ecBlocks.push(rsRemainder(blk, spec.ecPerBlock));
    }
  }
  const codewords: number[] = [];
  const maxDc = Math.max(...dataBlocks.map((b) => b.length));
  for (let i = 0; i < maxDc; i++) {
    for (const b of dataBlocks) if (i < b.length) codewords.push(b[i]);
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (const b of ecBlocks) codewords.push(b[i]);
  }

  // 機能パターン配置
  const n = spec.size;
  const base: number[][] = Array.from({ length: n }, () => new Array<number>(n).fill(0));
  const isFunc: boolean[][] = Array.from({ length: n }, () => new Array<boolean>(n).fill(false));
  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r >= 0 && r < n && c >= 0 && c < n) {
      base[r][c] = dark ? 1 : 0;
      isFunc[r][c] = true;
    }
  };

  // ファインダーパターン + セパレータ
  const drawFinder = (tr: number, tc: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = tr + dr;
        const c = tc + dc;
        if (r < 0 || r >= n || c < 0 || c >= n) continue;
        const inside = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const dark =
          inside &&
          (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        setFunc(r, c, dark);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, n - 7);
  drawFinder(n - 7, 0);

  // タイミングパターン
  for (let i = 8; i < n - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // アライメントパターン(ファインダー領域と重なる 3 隅のみ除外。タイミングパターン上の (6, mid)/(mid, 6) は配置する)
  for (const ar of spec.align) {
    for (const ac of spec.align) {
      const inFinder =
        (ar < 9 && ac < 9) ||
        (ar < 9 && ac >= n - 8) ||
        (ar >= n - 8 && ac < 9);
      if (inFinder) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0);
          setFunc(ar + dr, ac + dc, dark);
        }
      }
    }
  }

  // フォーマット情報領域とダークモジュールを予約
  for (let i = 0; i < 9; i++) {
    if (!isFunc[8][i]) setFunc(8, i, false);
    if (!isFunc[i][8]) setFunc(i, 8, false);
  }
  for (let i = 0; i < 8; i++) {
    setFunc(8, n - 1 - i, false);
    setFunc(n - 1 - i, 8, false);
  }
  setFunc(n - 8, 8, true);

  // バージョン情報 (V7 以上)
  if (version >= 7) {
    const vb = versionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = ((vb >> i) & 1) === 1;
      const a = n - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunc(b, a, bit);
      setFunc(a, b, bit);
    }
  }

  // データビット配置
  let bitIdx = 0;
  let up = true;
  for (let right = n - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < n; step++) {
      const r = up ? n - 1 - step : step;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (!isFunc[r][c]) {
          const byteIdx = bitIdx >> 3;
          const bit = byteIdx < codewords.length ? (codewords[byteIdx] >> (7 - (bitIdx & 7))) & 1 : 0;
          base[r][c] = bit;
          bitIdx++;
        }
      }
    }
    up = !up;
  }

  // マスク 0..7 を試して最もペナルティが低いものを採用
  let bestGrid: number[][] | null = null;
  let bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const g = base.map((row) => row.slice());
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (!isFunc[r][c] && maskCond(mask, r, c)) {
          g[r][c] ^= 1;
        }
      }
    }
    const fb = formatBits(mask);
    for (let i = 0; i < 6; i++) g[8][i] = (fb >> (14 - i)) & 1;
    g[8][7] = (fb >> 8) & 1;
    g[8][8] = (fb >> 7) & 1;
    g[7][8] = (fb >> 6) & 1;
    for (let i = 0; i < 6; i++) g[5 - i][8] = (fb >> (5 - i)) & 1;
    for (let i = 0; i < 8; i++) g[8][n - 1 - i] = (fb >> i) & 1;
    for (let i = 0; i < 7; i++) g[n - 1 - i][8] = (fb >> (14 - i)) & 1;

    const s = penaltyScore(g);
    if (s < bestScore) {
      bestScore = s;
      bestGrid = g;
    }
  }
  return bestGrid ? bestGrid.map((row) => row.map((v) => v === 1)) : null;
}

/** リンクコードなどを SVG の QR コードで表示する。 */
export function QrCodeSvg({ value, size = 196, label = "QR コード" }: { value: string; size?: number; label?: string }) {
  const matrix = React.useMemo(() => (value ? encodeQrMatrix(value) : null), [value]);
  if (!matrix) return null;
  const n = matrix.length;
  const quiet = 4;
  const total = n + quiet * 2;
  const rects: string[] = [];
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (matrix[r][c]) {
        rects.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
      }
    }
  }
  return (
    <div
      style={{
        display: "inline-flex",
        padding: 10,
        borderRadius: "var(--radius-card)",
        backgroundColor: "#ffffff",
        boxShadow: "var(--shadow-menu)",
      }}
    >
      <svg
        role="img"
        aria-label={label}
        width={size}
        height={size}
        viewBox={`0 0 ${total} ${total}`}
        shapeRendering="crispEdges"
      >
        <rect width={total} height={total} fill="#ffffff" />
        <path d={rects.join("")} fill="#000000" />
      </svg>
    </div>
  );
}

// BarcodeDetector の型(Chromium 系 WebView / ブラウザで利用可能)。
interface DetectedBarcode {
  rawValue?: string;
}
interface BarcodeDetectorLike {
  detect(source: ImageBitmapSource): Promise<DetectedBarcode[]>;
}
type BarcodeDetectorCtor = new (opts?: { formats?: string[] }) => BarcodeDetectorLike;

function getBarcodeDetectorCtor(): BarcodeDetectorCtor | null {
  const ctor = (globalThis as unknown as { BarcodeDetector?: BarcodeDetectorCtor }).BarcodeDetector;
  return typeof ctor === "function" ? ctor : null;
}

/** 現在の環境が BarcodeDetector による QR 読み取りに対応しているか。 */
export function supportsQrScan(): boolean {
  return getBarcodeDetectorCtor() !== null;
}

/** 画像ファイルから QR コードを読み取る。 */
export async function decodeQrFromImageFile(file: File): Promise<string | null> {
  const Ctor = getBarcodeDetectorCtor();
  if (!Ctor) return null;
  const bitmap = await createImageBitmap(file);
  try {
    const detector = new Ctor({ formats: ["qr_code"] });
    const found = await detector.detect(bitmap);
    for (const item of found) {
      if (item.rawValue && item.rawValue.trim()) {
        return item.rawValue.trim();
      }
    }
    return null;
  } finally {
    bitmap.close();
  }
}

/** カメラ映像から QR コードを読み取るインラインスキャナ。 */
export function QrCameraScanner({
  onDetected,
  onError,
  onClose,
}: {
  onDetected: (value: string) => void;
  onError: (message: string) => void;
  onClose: () => void;
}) {
  const videoRef = React.useRef<HTMLVideoElement | null>(null);
  const onDetectedRef = React.useRef(onDetected);
  const onErrorRef = React.useRef(onError);
  onDetectedRef.current = onDetected;
  onErrorRef.current = onError;

  React.useEffect(() => {
    const Ctor = getBarcodeDetectorCtor();
    if (!Ctor || !navigator.mediaDevices?.getUserMedia) {
      onErrorRef.current("この環境ではカメラからの QR コード読み取りに対応していません");
      return;
    }
    let detector: BarcodeDetectorLike;
    try {
      detector = new Ctor({ formats: ["qr_code"] });
    } catch {
      onErrorRef.current("この環境ではカメラからの QR コード読み取りに対応していません");
      return;
    }
    let alive = true;
    let detecting = false;
    let stream: MediaStream | null = null;
    let timer: ReturnType<typeof setInterval> | null = null;
    const stopAll = () => {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
      if (stream) {
        stream.getTracks().forEach((t) => t.stop());
        stream = null;
      }
      if (videoRef.current) {
        videoRef.current.srcObject = null;
      }
    };

    navigator.mediaDevices
      .getUserMedia({ video: { facingMode: "environment" }, audio: false })
      .then((s) => {
        if (!alive) {
          s.getTracks().forEach((t) => t.stop());
          return;
        }
        stream = s;
        const v = videoRef.current;
        if (v) {
          v.srcObject = s;
          void v.play().catch(() => {});
        }
        timer = setInterval(() => {
          const el = videoRef.current;
          if (!alive || detecting || !el || el.readyState < 2) return;
          detecting = true;
          detector
            .detect(el)
            .then((codes) => {
              if (!alive) return;
              const hit = codes.find((c) => c.rawValue && c.rawValue.trim());
              if (hit?.rawValue) {
                alive = false;
                stopAll();
                onDetectedRef.current(hit.rawValue.trim());
              }
            })
            .catch(() => {})
            .finally(() => {
              detecting = false;
            });
        }, 350);
      })
      .catch(() => {
        if (alive) {
          onErrorRef.current("カメラを起動できませんでした。権限を確認するか、コードを手入力してください");
        }
      });

    return () => {
      alive = false;
      stopAll();
    };
  }, []);

  return (
    <div style={{ marginTop: 8, marginBottom: 8 }}>
      <div style={{ position: "relative", borderRadius: "var(--radius-card)", overflow: "hidden", backgroundColor: "#000", maxWidth: 320 }}>
        <video
          ref={videoRef}
          playsInline
          muted
          style={{ width: "100%", display: "block", aspectRatio: "4 / 3", objectFit: "cover" }}
        />
      </div>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginTop: 6, gap: 8 }}>
        <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>新しい端末の QR コードを枠内に映してください</span>
        <button
          type="button"
          onClick={onClose}
          style={{ background: "none", border: "none", color: "var(--text-secondary)", fontSize: 12, cursor: "pointer" }}
        >
          カメラを閉じる
        </button>
      </div>
    </div>
  );
}
