import { beforeEach, describe, expect, it, vi } from "vitest";

// decryptMediaBinary はワーカーへの受け渡しなので、ここでは中身をそのまま返す
// フェイクに差し替える(暗号文 = 平文とすると、組み立ての順序をそのまま検証できる)。
const decryptCalls: { ref: string; ciphertext: Uint8Array }[] = [];
vi.mock("kamelio:web-engine", () => ({
  decryptMediaBinary: (ref: string, ciphertext: Uint8Array) => {
    decryptCalls.push({ ref, ciphertext: new Uint8Array(ciphertext) });
    return Promise.resolve(new Uint8Array(ciphertext));
  },
}));

import { fetchMediaParallel, objEndpointSupported, parseMediaRef } from "./mediaFetch";

// URL.createObjectURL は node 環境に無いので、作られた Blob を記録するフェイクにする。
const madeBlobs: Blob[] = [];
let urlSeq = 0;
(URL as unknown as Record<string, unknown>).createObjectURL = (b: Blob) => {
  madeBlobs.push(b);
  return `blob:mock-${(urlSeq += 1)}`;
};

async function sha256hexBytes(data: Uint8Array): Promise<string> {
  const copy = new Uint8Array(data);
  const digest = await crypto.subtle.digest("SHA-256", copy.buffer as ArrayBuffer);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const TEST_PIECE_LEN = 200 * 1024;

/** 断片 2 つ(1 断片目は 200 KiB ちょうど)の画像 1 枚ぶんの素材を作る。
 *  暗号文長 = 12 + 平文長 + 20 * チャンク数の関係を満たす平文長を選ぶ。 */
async function makeMedia() {
  const pieceA = new Uint8Array(TEST_PIECE_LEN);
  for (let i = 0; i < pieceA.length; i++) pieceA[i] = i & 0xff;
  const pieceB = new Uint8Array([5, 6, 7]);
  const hA = await sha256hexBytes(pieceA);
  const hB = await sha256hexBytes(pieceB);
  const index = new Uint8Array(64);
  for (let i = 0; i < 32; i++) {
    index[i] = parseInt(hA.slice(i * 2, i * 2 + 2), 16);
    index[32 + i] = parseInt(hB.slice(i * 2, i * 2 + 2), 16);
  }
  const indexHash = await sha256hexBytes(index);
  const cipherLen = pieceA.length + pieceB.length;
  let len = 0;
  let chunks = 0;
  for (let c = 1; c <= 8; c++) {
    const l = cipherLen - 12 - 20 * c;
    if (l > 0 && Math.ceil(l / 65536) === c) {
      len = l;
      chunks = c;
      break;
    }
  }
  if (chunks === 0) throw new Error("test fixture cannot satisfy cipher length");
  const ref = `km1|image/png|${len}|${chunks}|${indexHash}|${"11".repeat(32)}|${"22".repeat(32)}`;
  return { ref, index, indexHash, hA, hB, pieceA, pieceB };
}

type FetchImpl = (url: string) => Promise<{ ok: boolean; status: number; body?: Uint8Array }>;

/** fetch のフェイクを仕込む。応答は URL ごとに用意する。 */
function installFetch(impl: FetchImpl) {
  const f = vi.fn(async (input: unknown) => {
    const url = String(input);
    const r = await impl(url);
    return {
      ok: r.ok,
      status: r.status,
      arrayBuffer: async () => {
        const b = r.body ?? new Uint8Array();
        return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
      },
      json: async () => JSON.parse(new TextDecoder().decode(r.body ?? new Uint8Array())),
    };
  });
  (globalThis as Record<string, unknown>).fetch = f;
  return f;
}

function objResponse(body: Uint8Array) {
  return { ok: true, status: 200, body };
}
const NOT_FOUND = { ok: false, status: 404 };

beforeEach(() => {
  decryptCalls.length = 0;
  madeBlobs.length = 0;
  urlSeq = 0;
});

describe("parseMediaRef", () => {
  it("正しい参照を解釈する", () => {
    const ref = `km1|image/png|100000|2|${"aa".repeat(32)}|${"bb".repeat(32)}|${"cc".repeat(32)}`;
    const p = parseMediaRef(ref);
    expect(p?.mime).toBe("image/png");
    expect(p?.len).toBe(100000);
    expect(p?.chunks).toBe(2);
  });

  it("チャンク数の辻褄が合わないもの・未知の種類・壊れた hex は拒否する", () => {
    const base = `km1|image/png|100000|2|${"aa".repeat(32)}|${"bb".repeat(32)}|${"cc".repeat(32)}`;
    expect(parseMediaRef(base.replace("|100000|2|", "|100000|3|"))).toBeNull();
    expect(parseMediaRef(base.replace("image/png", "image/svg+xml"))).toBeNull();
    expect(parseMediaRef(base.replace("aa".repeat(32), "zz".repeat(32)))).toBeNull();
    expect(parseMediaRef(`${base}|extra`)).toBeNull();
    expect(parseMediaRef("km1|image/png|0|1|" + "aa".repeat(32) + "|" + "bb".repeat(32) + "|" + "cc".repeat(32))).toBeNull();
  });
});

describe("fetchMediaParallel", () => {
  it("目録と断片を取り、順序どおりに組み立てて復号に渡す", async () => {
    const m = await makeMedia();
    const { pieceA, pieceB } = m;
    installFetch(async (url) => {
      if (url.includes(`/obj/${m.indexHash}`)) return objResponse(m.index);
      if (url.includes(`/obj/${m.hA}`)) return objResponse(pieceA);
      if (url.includes(`/obj/${m.hB}`)) return objResponse(pieceB);
      return NOT_FOUND;
    });
    const out = await fetchMediaParallel([m.ref], "https://gw/", ["1.2.3.4:9393"]);
    expect(out[m.ref]).toMatch(/^blob:mock-/);
    expect(decryptCalls).toHaveLength(1);
    // 断片は目録の順に連結される。
    expect(decryptCalls[0].ciphertext.length).toBe(pieceA.length + pieceB.length);
    expect([...decryptCalls[0].ciphertext.subarray(0, 4)]).toEqual([...pieceA.subarray(0, 4)]);
    expect([...decryptCalls[0].ciphertext.subarray(-3)]).toEqual([5, 6, 7]);
    // object URL は参照の種類を持つ Blob から作られる。
    expect(madeBlobs[0].type).toBe("image/png");
  });

  it("配信元に無ければ中継で探し、届かないノードはそれ以降当たらない", async () => {
    const m = await makeMedia();
    const { pieceA, pieceB } = m;
    const seen: string[] = [];
    installFetch(async (url) => {
      seen.push(url);
      // 配信元(直接)には何も無い。
      if (!url.includes("?to=")) return NOT_FOUND;
      // 最初のノードは 502(届かない)。
      if (url.includes(encodeURIComponent("10.0.0.1:9393"))) return { ok: false, status: 502 };
      // 2 番目のノードに全部ある。
      if (url.includes(encodeURIComponent("10.0.0.2:9393"))) {
        if (url.includes(`/obj/${m.indexHash}`)) return objResponse(m.index);
        if (url.includes(`/obj/${m.hA}`)) return objResponse(pieceA);
        if (url.includes(`/obj/${m.hB}`)) return objResponse(pieceB);
      }
      return NOT_FOUND;
    });
    const out = await fetchMediaParallel([m.ref], "https://gw/", ["10.0.0.1:9393", "10.0.0.2:9393"]);
    expect(out[m.ref]).toBeTruthy();
    // 502 を返したノードには断片の取得では当たっていない(dead として共有される)。
    const hA_urls = seen.filter((u) => u.includes(m.hA));
    expect(hA_urls.some((u) => u.includes(encodeURIComponent("10.0.0.1:9393")))).toBe(false);
    expect(hA_urls.some((u) => u.includes(encodeURIComponent("10.0.0.2:9393")))).toBe(true);
  });

  it("内容がキーに合わない応答は使わない(キャッシュ汚染・改ざんの無効化)", async () => {
    const m = await makeMedia();
    const { pieceB } = m;
    installFetch(async (url) => {
      if (url.includes(`/obj/${m.indexHash}`)) return objResponse(m.index);
      if (url.includes(`/obj/${m.hA}`)) return objResponse(new Uint8Array([9, 9, 9])); // 偽物
      if (url.includes(`/obj/${m.hB}`)) return objResponse(pieceB);
      return NOT_FOUND;
    });
    const out = await fetchMediaParallel([m.ref], "https://gw/", []);
    // 断片が揃わないので結果に含めない(フォールバックに回る)。
    expect(out[m.ref]).toBeUndefined();
    expect(decryptCalls).toHaveLength(0);
  });

  it("目録が壊れている(32 の倍数でない)参照は取り込まない", async () => {
    const m = await makeMedia();
    const badIndex = new Uint8Array(10); // 32 の倍数でない
    const badIndexHash = await sha256hexBytes(badIndex);
    const badRef = m.ref.replace(m.indexHash, badIndexHash);
    installFetch(async (url) => {
      if (url.includes(`/obj/${badIndexHash}`)) return objResponse(badIndex);
      return NOT_FOUND;
    });
    // badIndex はハッシュが正しくても形が悪いので断片取得に進まない。
    const out = await fetchMediaParallel([badRef], "https://gw/", []);
    expect(out[badRef]).toBeUndefined();
  });

  it("配信元に届かないときは中継に当たらない(中継も同じ経路なので)", async () => {
    const m = await makeMedia();
    const f = installFetch(async () => {
      throw new Error("network down");
    });
    const out = await fetchMediaParallel([m.ref], "https://gw/", ["10.0.0.1:9393", "10.0.0.2:9393"]);
    expect(out[m.ref]).toBeUndefined();
    // 中継の URL には一度も出ていない(全部 direct のみ。しかも dead 共有で少数に収まる)。
    const relayed = f.mock.calls.filter((c) => String(c[0]).includes("?to="));
    expect(relayed).toHaveLength(0);
  });

  it("同じ画像を指す参照が重なっていても目録・断片は一度だけ取る", async () => {
    const m = await makeMedia();
    const { pieceA, pieceB } = m;
    const f = installFetch(async (url) => {
      if (url.includes(`/obj/${m.indexHash}`) && !url.includes("?to=")) return objResponse(m.index);
      if (url.includes(`/obj/${m.hA}`) && !url.includes("?to=")) return objResponse(pieceA);
      if (url.includes(`/obj/${m.hB}`) && !url.includes("?to=")) return objResponse(pieceB);
      return NOT_FOUND;
    });
    const out = await fetchMediaParallel([m.ref, m.ref], "https://gw/", []);
    expect(out[m.ref]).toBeTruthy();
    const indexFetches = f.mock.calls.filter((c) => String(c[0]).includes(`/obj/${m.indexHash}`));
    expect(indexFetches).toHaveLength(1);
  });
});

describe("objEndpointSupported", () => {
  it("objget の告知を見る。確認に失敗しても 60 秒後にはやり直す", async () => {
    let objget = true;
    installFetch(async () => ({
      ok: true,
      status: 200,
      body: new TextEncoder().encode(JSON.stringify({ kamelio: 1, objget })),
    }));
    // 注: このテストはモジュールのキャッシュに依存するため、base を変えて独立に確かめる。
    const base = `https://gw-${Math.random().toString(36).slice(2)}/`;
    expect(await objEndpointSupported(base)).toBe(true);
    objget = false;
    // 肯定はキャッシュされる(変えても引き続き true)。
    expect(await objEndpointSupported(base)).toBe(true);
  });

  it("json に objget が無ければ未対応(古いノード)", async () => {
    installFetch(async () => ({
      ok: true,
      status: 200,
      body: new TextEncoder().encode(JSON.stringify({ kamelio: 1 })),
    }));
    const base = `https://gw-${Math.random().toString(36).slice(2)}/`;
    expect(await objEndpointSupported(base)).toBe(false);
  });

  it("否定の判定は 60 秒でやり直す(一時的な失敗でセッション全体を無効化しない)", async () => {
    vi.useFakeTimers();
    try {
      let reachable = false;
      const f = installFetch(async () => {
        if (!reachable) throw new Error("down");
        return { ok: true, status: 200, body: new TextEncoder().encode(JSON.stringify({ kamelio: 1, objget: true })) };
      });
      const base = `https://gw-${Math.random().toString(36).slice(2)}/`;
      expect(await objEndpointSupported(base)).toBe(false);
      expect(f).toHaveBeenCalledTimes(1);
      reachable = true;
      // 直後はキャッシュで失敗のまま(再取得しない)。
      expect(await objEndpointSupported(base)).toBe(false);
      expect(f).toHaveBeenCalledTimes(1);
      // 60 秒後にはやり直して対応を拾う。
      vi.setSystemTime(Date.now() + 61_000);
      expect(await objEndpointSupported(base)).toBe(true);
      expect(f).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });
});
