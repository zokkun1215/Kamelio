// PDQ 知覚ハッシュの性質テスト。ブラウザ API に依存しない純粋な数値コアを検証する
// (ImageData と同じ形のプレーンオブジェクトを渡す)。
//
// 守りたい性質: 同じ画像は同じハッシュ(決定性)、軽い劣化や拡大縮小では近い
// ハッシュ(知覚頑健性)、無関係な画像は遠いハッシュ(分離性)。これらが崩れると
// クライアント間でハッシュが合わず、ModList の pdq 照合が意味をなさなくなる。
import { describe, expect, it } from "vitest";
import {
  computePdqFromImageData,
  hammingDistanceHex,
  isValidPdqHex,
  matchPdqBlacklist,
  pdqHexToBytes,
} from "./pdq";

function makeImageData(width: number, height: number, px: (x: number, y: number) => number[]): ImageData {
  const data = new Uint8ClampedArray(width * height * 4);
  for (let i = 0; i < width * height; i++) {
    const [r, g, b] = px(i % width, Math.floor(i / width));
    data[i * 4] = r;
    data[i * 4 + 1] = g;
    data[i * 4 + 2] = b;
    data[i * 4 + 3] = 255;
  }
  return { width, height, data, colorSpace: "srgb" } as ImageData;
}

// 勾配と円のある決定的な合成画像
function scene(seed: number) {
  return (x: number, y: number): number[] => {
    const v = (x * 3 + y * 5 + seed * 7) % 256;
    const cx = 100 + seed;
    const cy = 100;
    const inCircle = (x - cx) ** 2 + (y - cy) ** 2 < 40 ** 2;
    return inCircle ? [255, 80, 40] : [v, (v * 2) % 256, (v * 3) % 256];
  };
}

function noisy(sceneFn: (x: number, y: number) => number[], amp: number) {
  let s = 42;
  const rnd = () => (s = (s * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  return (x: number, y: number): number[] => {
    const [r, g, b] = sceneFn(x, y);
    const n = () => (rnd() - 0.5) * 2 * amp;
    return [r + n(), g + n(), b + n()];
  };
}

const base = () => makeImageData(256, 256, scene(10));

describe("computePdqFromImageData", () => {
  it("同じ入力で同じハッシュ(決定性)", () => {
    const a = computePdqFromImageData(base());
    const b = computePdqFromImageData(base());
    expect(a.hashHex).toBe(b.hashHex);
    expect(a.hashHex).toMatch(/^[0-9a-f]{64}$/);
  });

  it("軽いノイズではハミング距離がしきい値内(知覚頑健性)", () => {
    const a = computePdqFromImageData(base());
    const n = computePdqFromImageData(makeImageData(256, 256, noisy(scene(10), 8)));
    expect(hammingDistanceHex(a.hashHex, n.hashHex)).toBeLessThanOrEqual(31);
  });

  it("拡大縮小(近傍補間)でも大きくは離れない", () => {
    const a = computePdqFromImageData(base());
    const scaled = makeImageData(384, 384, (x, y) =>
      scene(10)(Math.floor((x * 256) / 384), Math.floor((y * 256) / 384)),
    );
    const s = computePdqFromImageData(scaled);
    // 最近傍の荒い再標本化でも既定しきい値 31 に概ね収まること
    expect(hammingDistanceHex(a.hashHex, s.hashHex)).toBeLessThanOrEqual(31);
  });

  it("無関係な画像は遠い(分離性)", () => {
    const a = computePdqFromImageData(base());
    const other = computePdqFromImageData(makeImageData(256, 256, scene(77)));
    expect(hammingDistanceHex(a.hashHex, other.hashHex)).toBeGreaterThan(31);
  });

  it("近単色画像は品質スコアが低い", () => {
    const solid = computePdqFromImageData(makeImageData(256, 256, () => [128, 128, 128]));
    expect(solid.quality).toBeLessThan(10);
  });

  it("小さい・横長の画像でも計算できる", () => {
    expect(() => computePdqFromImageData(makeImageData(32, 32, scene(10)))).not.toThrow();
    expect(() =>
      computePdqFromImageData(makeImageData(512, 128, (x, y) => scene(10)(Math.floor(x / 2), y))),
    ).not.toThrow();
  });

  it("0 サイズは拒否する", () => {
    expect(() => computePdqFromImageData(makeImageData(0, 0, scene(10)))).toThrow();
  });
});

describe("hex 変換とハミング距離", () => {
  it("hex → bytes の往復と検証", () => {
    const hex = computePdqFromImageData(base()).hashHex;
    expect(isValidPdqHex(hex)).toBe(true);
    expect(isValidPdqHex(hex.toUpperCase())).toBe(true);
    expect(isValidPdqHex("zz")).toBe(false);
    const bytes = pdqHexToBytes(hex);
    expect(bytes).not.toBeNull();
    expect(bytes!.length).toBe(32);
    expect(pdqHexToBytes("abcd")).toBeNull();
  });

  it("ハミング距離の基本性質", () => {
    const a = computePdqFromImageData(base()).hashHex;
    expect(hammingDistanceHex(a, a)).toBe(0);
    expect(hammingDistanceHex(a, "not-hex")).toBe(256);
  });
});

describe("matchPdqBlacklist", () => {
  it("しきい値内で一致・外で不一致", () => {
    const a = computePdqFromImageData(base());
    const n = computePdqFromImageData(makeImageData(256, 256, noisy(scene(10), 8)));
    const other = computePdqFromImageData(makeImageData(256, 256, scene(77)));
    const bytes = pdqHexToBytes(a.hashHex)!;
    expect(matchPdqBlacklist(n.hashHex, [bytes], 31).matched).toBe(true);
    expect(matchPdqBlacklist(other.hashHex, [bytes], 31).matched).toBe(false);
    // 同一ハッシュはしきい値 0 でも一致する
    expect(matchPdqBlacklist(a.hashHex, [bytes], 0).matched).toBe(true);
    // 空のブラックリストは常に不一致
    expect(matchPdqBlacklist(a.hashHex, [], 31).matched).toBe(false);
  });
});

// ThreatExchange の公式回帰ベクタ(pdq/data/reg-test-input/dih/bridge-1-original.jpg、
// 参照実装の期待ハッシュは pdq/cpp/reg_test/expected/out)との相互運用性を検証する。
// ModList の pdq 照合は「外部の参照実装で計算されたハッシュ一覧」を取り込んで初めて
// 意味を持つため、独自実装が参照とズレると機能全体が空転する。JPEG デコーダ差・
// 浮動小数点差で数ビットは動くため、本番のしきい値(31)に対して十分な余裕を持つ
// 16 を上限として確認する(構造的な破綻 — ビット順序・median・DCT の取り違え —
// では距離は 100 前後になる)。
describe("ThreatExchange 参照ベクタとの相互運用性", () => {
  it("bridge-1-original.jpg が参照ハッシュの近傍に計算される", async () => {
    const { readFileSync } = await import("node:fs");
    const { fileURLToPath } = await import("node:url");
    const jpeg = (await import("jpeg-js")).default;
    const path = fileURLToPath(new URL("./fixtures/pdq-reference-bridge.jpg", import.meta.url));
    const dec = jpeg.decode(readFileSync(path), { useTArray: true, formatAsRGBA: true });
    const imageData = {
      width: dec.width,
      height: dec.height,
      data: new Uint8ClampedArray(dec.data.buffer, dec.data.byteOffset, dec.data.byteLength),
      colorSpace: "srgb",
    } as ImageData;
    const res = computePdqFromImageData(imageData);
    // 参照実装の回帰テスト期待値(quality 100)
    const REFERENCE = "d8f8f0cee0f4a84f0637022a078f67f0b36e2ed596621e1d33e6339c4e9c9b22";
    expect(res.quality).toBe(100);
    expect(hammingDistanceHex(res.hashHex, REFERENCE)).toBeLessThanOrEqual(16);
  });
});
