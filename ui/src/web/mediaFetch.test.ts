import { beforeEach, describe, expect, it, vi } from "vitest";

// decryptMediaBinary はワーカーへの受け渡しなので、ここでは中身をそのまま返す
// フェイクに差し替える(暗号文 = 平文とすると、組み立ての順序をそのまま検証できる)。
const decryptCalls: { ref: string; ciphertext: Uint8Array }[] = [];
let rejectDecryptFor: string | null = null;
vi.mock("kamelio:web-engine", () => ({
  decryptMediaBinary: (ref: string, ciphertext: Uint8Array) => {
    decryptCalls.push({ ref, ciphertext: new Uint8Array(ciphertext) });
    if (rejectDecryptFor !== null && ref === rejectDecryptFor) {
      return Promise.reject(new Error("decrypt failed"));
    }
    return Promise.resolve(new Uint8Array(ciphertext));
  },
}));

import {
  fetchMediaParallel,
  fetchMediaParallelDetailed,
  objEndpointSupported,
  parseMediaRef,
} from "./mediaFetch";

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

/** installFetch を通さないフェイク fetch 用の Response 相当。 */
function responseFromBytes(body: Uint8Array) {
  return {
    ok: true,
    status: 200,
    headers: { get: (): string | null => null },
    arrayBuffer: async () =>
      body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength) as ArrayBuffer,
  };
}
const NOT_FOUND = { ok: false, status: 404 };

beforeEach(() => {
  decryptCalls.length = 0;
  madeBlobs.length = 0;
  urlSeq = 0;
  rejectDecryptFor = null;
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

  it("大文字の 16 進ハッシュも受理し、小文字に正規化して返す(エンジンと同じ)", () => {
    const ref = `km1|image/png|100000|2|${"AB".repeat(32)}|${"CD".repeat(32)}|${"EF".repeat(32)}`;
    const p = parseMediaRef(ref);
    expect(p).not.toBeNull();
    expect(p?.indexHash).toBe("ab".repeat(32));
    expect(p?.keyHash).toBe("cd".repeat(32));
    expect(p?.plainHash).toBe("ef".repeat(32));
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
    // 断片は目録の順に最後まで連結される。
    const expected = new Uint8Array(pieceA.length + pieceB.length);
    expected.set(pieceA, 0);
    expected.set(pieceB, pieceA.length);
    expect(decryptCalls[0].ciphertext.length).toBe(expected.length);
    expect(decryptCalls[0].ciphertext.every((b, i) => b === expected[i])).toBe(true);
    // object URL は参照の種類を持つ Blob から作られる。
    expect(madeBlobs[0].type).toBe("image/png");
  });

  it("大文字 hex の参照も小文字の URL で fast path 取得・復号できる", async () => {
    const m = await makeMedia();
    const { pieceA, pieceB } = m;
    const parts = m.ref.split("|");
    const upperRef = [
      parts[0],
      parts[1],
      parts[2],
      parts[3],
      parts[4].toUpperCase(),
      "AB".repeat(32),
      "CD".repeat(32),
    ].join("|");
    const seen: string[] = [];
    installFetch(async (url) => {
      seen.push(url);
      if (url.includes(`/obj/${m.indexHash}`)) return objResponse(m.index);
      if (url.includes(`/obj/${m.hA}`)) return objResponse(pieceA);
      if (url.includes(`/obj/${m.hB}`)) return objResponse(pieceB);
      return NOT_FOUND;
    });
    const res = await fetchMediaParallelDetailed([upperRef], "https://gw/", []);
    expect(res.urls[upperRef]).toMatch(/^blob:mock-/);
    expect(res.rejected.has(upperRef)).toBe(false);
    expect(seen.some((u) => u.includes("/obj/") && /[A-F]/.test(u.split("/obj/")[1]))).toBe(false);
    expect(decryptCalls).toHaveLength(1);
    // 復号には元の参照を渡す(エンジン側も大文字 hex を受理する)。
    expect(decryptCalls[0].ref).toBe(upperRef);
  });

  it("大文字の参照が取得できなかったときは rejected にせずエンジンへフォールバックする", async () => {
    const m = await makeMedia();
    const parts = m.ref.split("|");
    const upperRef = [
      parts[0],
      parts[1],
      parts[2],
      parts[3],
      parts[4].toUpperCase(),
      parts[5].toUpperCase(),
      parts[6].toUpperCase(),
    ].join("|");
    installFetch(async () => NOT_FOUND);
    const res = await fetchMediaParallelDetailed([upperRef], "https://gw/", []);
    expect(res.urls[upperRef]).toBeUndefined();
    expect(res.rejected.has(upperRef)).toBe(false);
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

  it("中継で 403 を受けたら同じオブジェクトの残りの中継先を試さない", async () => {
    const m = await makeMedia();
    const seen: string[] = [];
    installFetch(async (url) => {
      seen.push(url);
      if (url.includes("?to=")) return { ok: false, status: 403 };
      return NOT_FOUND;
    });
    const out = await fetchMediaParallel([m.ref], "https://gw/", ["10.0.0.1:9393", "10.0.0.2:9393"]);
    expect(out[m.ref]).toBeUndefined();
    const relayed = seen.filter((u) => u.includes("?to="));
    expect(relayed).toHaveLength(1);
    expect(relayed[0]).toContain(encodeURIComponent("10.0.0.1:9393"));
    expect(relayed.some((u) => u.includes(encodeURIComponent("10.0.0.2:9393")))).toBe(false);
  });

  it("中継で 403 を受けたらバッチ内の他の中継も試さない", async () => {
    const m = await makeMedia();
    const secondIndexHash = "ab".repeat(32);
    const secondRef = `km1|image/png|100000|2|${secondIndexHash}|${"11".repeat(32)}|${"22".repeat(32)}`;
    const relayed: string[] = [];
    let releaseSecondDirect: (() => void) | null = null;
    const secondDirectGate = new Promise<void>((resolve) => {
      releaseSecondDirect = resolve;
    });
    installFetch(async (url) => {
      if (url.includes("?to=")) {
        relayed.push(url);
        if (url.includes(`/obj/${m.indexHash}`)) {
          // 1 件目の 403 を処理させてから 2 件目の直通へ進ませる。
          setTimeout(() => releaseSecondDirect?.(), 0);
          return { ok: false, status: 403 };
        }
        return objResponse(new Uint8Array([1]));
      }
      if (url.includes(`/obj/${m.indexHash}`)) return NOT_FOUND;
      if (url.includes(`/obj/${secondIndexHash}`)) {
        await secondDirectGate;
        return NOT_FOUND;
      }
      return NOT_FOUND;
    });
    const out = await fetchMediaParallel([m.ref, secondRef], "https://gw/", ["10.0.0.1:9393"]);
    expect(out[m.ref]).toBeUndefined();
    expect(out[secondRef]).toBeUndefined();
    expect(relayed).toHaveLength(1);
    expect(relayed[0]).toContain(m.indexHash);
  });

  it("配信元への直通が届かない(502)ときは中継を一切試さない", async () => {
    const m = await makeMedia();
    const f = installFetch(async (url) => {
      if (url.includes("?to=")) return objResponse(new Uint8Array([1]));
      return { ok: false, status: 502 };
    });
    const out = await fetchMediaParallel([m.ref], "https://gw/", ["10.0.0.1:9393", "10.0.0.2:9393"]);
    expect(out[m.ref]).toBeUndefined();
    expect(f.mock.calls.filter((c) => String(c[0]).includes("?to="))).toHaveLength(0);
    expect(f).toHaveBeenCalledTimes(1);
  });

  it("目録の断片数が暗号文長と合わない参照は断片を取得しない", async () => {
    const m = await makeMedia();
    // 平文長 100000 / 2 チャンクなら暗号文長 100052 で断片 1 つぶん。目録は 2 断片なので不一致。
    const badRef = `km1|image/png|100000|2|${m.indexHash}|${"11".repeat(32)}|${"22".repeat(32)}`;
    const f = installFetch(async (url) => {
      if (url.includes(`/obj/${m.indexHash}`)) return objResponse(m.index);
      return NOT_FOUND;
    });
    const out = await fetchMediaParallel([badRef], "https://gw/", []);
    expect(out[badRef]).toBeUndefined();
    expect(decryptCalls).toHaveLength(0);
    const pieceFetches = f.mock.calls.filter(
      (c) => String(c[0]).includes(`/obj/${m.hA}`) || String(c[0]).includes(`/obj/${m.hB}`),
    );
    expect(pieceFetches).toHaveLength(0);
  });

  it("連結した暗号文の長さが参照の平文長と合わない参照は復号しない", async () => {
    const m = await makeMedia();
    const { pieceA, pieceB } = m;
    // 断片数は 2 のままだが、暗号文全体の期待長(204892)が実際(204803)と異なる。
    const badRef = `km1|image/png|204800|4|${m.indexHash}|${"11".repeat(32)}|${"22".repeat(32)}`;
    installFetch(async (url) => {
      if (url.includes(`/obj/${m.indexHash}`)) return objResponse(m.index);
      if (url.includes(`/obj/${m.hA}`)) return objResponse(pieceA);
      if (url.includes(`/obj/${m.hB}`)) return objResponse(pieceB);
      return NOT_FOUND;
    });
    const out = await fetchMediaParallel([badRef], "https://gw/", []);
    expect(out[badRef]).toBeUndefined();
    expect(decryptCalls).toHaveLength(0);
  });

  it("暗号文がハッシュに合っても復号に失敗した参照は結果に含めない", async () => {
    const m = await makeMedia();
    const { pieceA, pieceB } = m;
    rejectDecryptFor = m.ref;
    installFetch(async (url) => {
      if (url.includes(`/obj/${m.indexHash}`)) return objResponse(m.index);
      if (url.includes(`/obj/${m.hA}`)) return objResponse(pieceA);
      if (url.includes(`/obj/${m.hB}`)) return objResponse(pieceB);
      return NOT_FOUND;
    });
    const out = await fetchMediaParallel([m.ref], "https://gw/", []);
    expect(out[m.ref]).toBeUndefined();
    expect(decryptCalls).toHaveLength(1);
    expect(madeBlobs).toHaveLength(0);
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

  it("応答ヘッダー後の読み取り失敗は unreachable として配信元を dead にし中継を試さない", async () => {
    const m = await makeMedia();
    const f = vi.fn(async (input: unknown) => {
      const url = String(input);
      if (url.includes("?to=")) return responseFromBytes(new Uint8Array([1]));
      return {
        ok: true,
        status: 200,
        headers: { get: (): string | null => null },
        body: {
          getReader() {
            let first = true;
            return {
              async read() {
                if (first) {
                  first = false;
                  return { done: false, value: new Uint8Array([1, 2, 3]) };
                }
                throw new Error("socket closed mid-body");
              },
              async cancel() {},
            };
          },
        },
      };
    });
    (globalThis as Record<string, unknown>).fetch = f;
    const out = await fetchMediaParallel([m.ref], "https://gw/", ["10.0.0.1:9393"]);
    expect(out[m.ref]).toBeUndefined();
    expect(f).toHaveBeenCalledTimes(1);
    expect(f.mock.calls.filter((c) => String(c[0]).includes("?to="))).toHaveLength(0);
  });

  it("直通の本文読み取りがタイムアウトしたら中継を試さず配信元を dead にする", async () => {
    const m = await makeMedia();
    vi.useFakeTimers();
    try {
      let markReadStarted: (() => void) | null = null;
      const readStarted = new Promise<void>((resolve) => {
        markReadStarted = resolve;
      });
      let abortFired = false;
      const f = vi.fn(async (input: unknown, init?: { signal?: AbortSignal }) => {
        const url = String(input);
        if (url.includes("?to=")) return responseFromBytes(new Uint8Array([1]));
        return {
          ok: true,
          status: 200,
          headers: { get: (): string | null => null },
          body: {
            getReader() {
              return {
                read() {
                  markReadStarted?.();
                  return new Promise((_resolve, reject) => {
                    const signal = init?.signal;
                    const onAbort = () => {
                      abortFired = true;
                      reject(new DOMException("aborted", "AbortError"));
                    };
                    if (signal?.aborted) onAbort();
                    else signal?.addEventListener("abort", onAbort, { once: true });
                  });
                },
                async cancel() {},
              };
            },
          },
        };
      });
      (globalThis as Record<string, unknown>).fetch = f;
      const pending = fetchMediaParallel([m.ref], "https://gw/", ["10.0.0.1:9393"]);
      await readStarted;
      await vi.advanceTimersByTimeAsync(15_000);
      const out = await pending;
      expect(out[m.ref]).toBeUndefined();
      expect(abortFired).toBe(true);
      expect(f).toHaveBeenCalledTimes(1);
      expect(f.mock.calls.filter((c) => String(c[0]).includes("?to="))).toHaveLength(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it("ストリームの明確なサイズ超過は miss として中継フォールバックする", async () => {
    const m = await makeMedia();
    const { pieceA, pieceB } = m;
    let cancelled = false;
    let directOversizeServed = false;
    const f = vi.fn(async (input: unknown) => {
      const url = String(input);
      if (!url.includes("?to=")) {
        if (!directOversizeServed) {
          directOversizeServed = true;
          // 1 応答の上限(256 KiB)を超える断片をストリームで返す。
          return {
            ok: true,
            status: 200,
            headers: { get: (): string | null => null },
            body: {
              getReader() {
                let sent = false;
                return {
                  async read() {
                    if (sent) return { done: true, value: undefined };
                    sent = true;
                    return { done: false, value: new Uint8Array(300 * 1024) };
                  },
                  async cancel() {
                    cancelled = true;
                  },
                };
              },
            },
          };
        }
        return NOT_FOUND;
      }
      if (url.includes(`/obj/${m.indexHash}`)) return responseFromBytes(m.index);
      if (url.includes(`/obj/${m.hA}`)) return responseFromBytes(pieceA);
      if (url.includes(`/obj/${m.hB}`)) return responseFromBytes(pieceB);
      return NOT_FOUND;
    });
    (globalThis as Record<string, unknown>).fetch = f;
    const out = await fetchMediaParallel([m.ref], "https://gw/", ["10.0.0.1:9393"]);
    expect(out[m.ref]).toBeTruthy();
    expect(cancelled).toBe(true);
    expect(f.mock.calls.some((c) => String(c[0]).includes("?to="))).toBe(true);
  });

  it("Content-Length 超過の応答は miss として中継フォールバックする", async () => {
    const m = await makeMedia();
    const { pieceA, pieceB } = m;
    installFetch(async (url) => {
      if (!url.includes("?to=")) return { ok: true, status: 200, body: new Uint8Array(0) };
      if (url.includes(`/obj/${m.indexHash}`)) return objResponse(m.index);
      if (url.includes(`/obj/${m.hA}`)) return objResponse(pieceA);
      if (url.includes(`/obj/${m.hB}`)) return objResponse(pieceB);
      return NOT_FOUND;
    });
    const originalFetch = (globalThis as Record<string, unknown>).fetch as (
      ...args: unknown[]
    ) => Promise<Record<string, unknown>>;
    (globalThis as Record<string, unknown>).fetch = async (...args: unknown[]) => {
      const res = await originalFetch(...args);
      const url = String(args[0]);
      if (!url.includes("?to=")) {
        res.headers = { get: (name: string) => (name === "content-length" ? String(300 * 1024) : null) };
      }
      return res;
    };
    const out = await fetchMediaParallel([m.ref], "https://gw/", ["10.0.0.1:9393"]);
    expect(out[m.ref]).toBeTruthy();
  });

  it("中継の読み取り途中の中断はそのノードを dead にし以降も当たらない", async () => {
    const m = await makeMedia();
    const { pieceA, pieceB } = m;
    const seen: string[] = [];
    const f = vi.fn(async (input: unknown) => {
      const url = String(input);
      seen.push(url);
      if (!url.includes("?to=")) return NOT_FOUND;
      if (url.includes(encodeURIComponent("10.0.0.1:9393"))) {
        return {
          ok: true,
          status: 200,
          headers: { get: (): string | null => null },
          body: {
            getReader() {
              return {
                async read() {
                  throw new DOMException("aborted", "AbortError");
                },
                async cancel() {},
              };
            },
          },
        };
      }
      if (url.includes(encodeURIComponent("10.0.0.2:9393"))) {
        if (url.includes(`/obj/${m.indexHash}`)) return responseFromBytes(m.index);
        if (url.includes(`/obj/${m.hA}`)) return responseFromBytes(pieceA);
        if (url.includes(`/obj/${m.hB}`)) return responseFromBytes(pieceB);
      }
      return NOT_FOUND;
    });
    (globalThis as Record<string, unknown>).fetch = f;
    const out = await fetchMediaParallel([m.ref], "https://gw/", ["10.0.0.1:9393", "10.0.0.2:9393"]);
    expect(out[m.ref]).toBeTruthy();
    // 断片取得では dead になった 1 号機を再度当たらない。
    const pieceUrls = seen.filter((u) => u.includes(m.hA) && u.includes("?to="));
    expect(pieceUrls.some((u) => u.includes(encodeURIComponent("10.0.0.1:9393")))).toBe(false);
    expect(pieceUrls.some((u) => u.includes(encodeURIComponent("10.0.0.2:9393")))).toBe(true);
  });

  it("detailed は構造的に不正な参照を rejected にし、ネットワーク miss はフォールバック対象に残す", async () => {
    const m = await makeMedia();
    const { pieceA, pieceB } = m;
    const missRef = `km1|image/png|100000|2|${"cd".repeat(32)}|${"11".repeat(32)}|${"22".repeat(32)}`;
    const badIndex = new Uint8Array(10);
    const badIndexHash = await sha256hexBytes(badIndex);
    const badManifestRef = m.ref.replace(m.indexHash, badIndexHash);
    const mismatchRef = `km1|image/png|204800|4|${m.indexHash}|${"11".repeat(32)}|${"22".repeat(32)}`;
    rejectDecryptFor = m.ref;
    installFetch(async (url) => {
      if (url.includes(`/obj/${m.indexHash}`)) return objResponse(m.index);
      if (url.includes(`/obj/${badIndexHash}`)) return objResponse(badIndex);
      if (url.includes(`/obj/${m.hA}`)) return objResponse(pieceA);
      if (url.includes(`/obj/${m.hB}`)) return objResponse(pieceB);
      return NOT_FOUND;
    });
    const res = await fetchMediaParallelDetailed(
      [missRef, badManifestRef, mismatchRef, m.ref, "not-a-ref"],
      "https://gw/",
      [],
    );
    expect(res.rejected.has(missRef)).toBe(false);
    expect(res.urls[missRef]).toBeUndefined();
    expect(res.rejected.has(badManifestRef)).toBe(true);
    expect(res.rejected.has(mismatchRef)).toBe(true);
    expect(res.rejected.has(m.ref)).toBe(true);
    expect(res.rejected.has("not-a-ref")).toBe(true);
  });

  // 並列取得(mapPool)では別の worker がバッチの停止フラグを立てる。待機中・
  // ループ先頭・直通応答後のいずれでも即座に従い、残りの中継を発行しない。
  function deferred() {
    let resolve!: () => void;
    const promise = new Promise<void>((r) => {
      resolve = r;
    });
    return { promise, resolve };
  }
  const flushTasks = () => new Promise<void>((r) => setTimeout(r, 0));
  const secondRefWithIndex = (indexHash: string) =>
    `km1|image/png|100000|2|${indexHash}|${"11".repeat(32)}|${"22".repeat(32)}`;
  const NODE1 = encodeURIComponent("10.0.0.1:9393");
  const NODE2 = encodeURIComponent("10.0.0.2:9393");

  it("中継を待っている間に別の取得が中継拒否を確定させたら残りの中継を試さない", async () => {
    const m = await makeMedia();
    const otherHash = "ab".repeat(32);
    const otherRef = secondRefWithIndex(otherHash);
    const mRelayStarted = deferred();
    const releaseMRelay = deferred();
    const seen: string[] = [];
    installFetch(async (url) => {
      seen.push(url);
      const isRelay = url.includes("?to=");
      const isOther = url.includes(otherHash);
      if (!isRelay) return NOT_FOUND;
      if (isOther) {
        await mRelayStarted.promise;
        return { ok: false, status: 403 };
      }
      if (url.includes(NODE1)) {
        mRelayStarted.resolve();
        await releaseMRelay.promise;
        return NOT_FOUND;
      }
      return NOT_FOUND;
    });
    const pending = fetchMediaParallel(
      [m.ref, otherRef],
      "https://gw/",
      ["10.0.0.1:9393", "10.0.0.2:9393"],
    );
    await mRelayStarted.promise;
    await flushTasks(); // もう一方の 403 が relayDenied を立てるまで進める
    releaseMRelay.resolve();
    const out = await pending;
    expect(out[m.ref]).toBeUndefined();
    expect(out[otherRef]).toBeUndefined();
    const relays = seen.filter((u) => u.includes("?to="));
    expect(relays).toHaveLength(2);
    expect(relays.every((u) => u.includes(NODE1))).toBe(true);
    expect(relays.some((u) => u.includes(NODE2))).toBe(false);
  });

  it("中継を待っている間に別の取得が配信元の死を確定させたら残りの中継を試さない", async () => {
    const m = await makeMedia();
    const otherHash = "ab".repeat(32);
    const otherRef = secondRefWithIndex(otherHash);
    const mRelayStarted = deferred();
    const releaseMRelay = deferred();
    const seen: string[] = [];
    installFetch(async (url) => {
      seen.push(url);
      const isRelay = url.includes("?to=");
      const isOther = url.includes(otherHash);
      if (isOther && !isRelay) {
        await mRelayStarted.promise;
        return { ok: false, status: 502 };
      }
      if (!isOther && !isRelay) return NOT_FOUND;
      if (!isOther && isRelay && url.includes(NODE1)) {
        mRelayStarted.resolve();
        await releaseMRelay.promise;
        return NOT_FOUND;
      }
      return NOT_FOUND;
    });
    const pending = fetchMediaParallel(
      [m.ref, otherRef],
      "https://gw/",
      ["10.0.0.1:9393", "10.0.0.2:9393"],
    );
    await mRelayStarted.promise;
    await flushTasks(); // もう一方の 502 が baseDead を立てるまで進める
    releaseMRelay.resolve();
    const out = await pending;
    expect(out[m.ref]).toBeUndefined();
    expect(out[otherRef]).toBeUndefined();
    const relays = seen.filter((u) => u.includes("?to="));
    expect(relays).toHaveLength(1);
    expect(relays[0]).toContain(NODE1);
    expect(relays.some((u) => u.includes(NODE2))).toBe(false);
  });

  it("直通の応答待ちの間に別の取得が配信元の死を確定させたら中継へ進まない", async () => {
    const m = await makeMedia();
    const otherHash = "ab".repeat(32);
    const otherRef = secondRefWithIndex(otherHash);
    const mDirectStarted = deferred();
    const releaseMDirect = deferred();
    const seen: string[] = [];
    installFetch(async (url) => {
      seen.push(url);
      const isRelay = url.includes("?to=");
      const isOther = url.includes(otherHash);
      if (!isRelay && !isOther) {
        mDirectStarted.resolve();
        await releaseMDirect.promise;
        return NOT_FOUND;
      }
      if (!isRelay && isOther) {
        await mDirectStarted.promise;
        return { ok: false, status: 502 };
      }
      return NOT_FOUND;
    });
    const pending = fetchMediaParallel(
      [m.ref, otherRef],
      "https://gw/",
      ["10.0.0.1:9393", "10.0.0.2:9393"],
    );
    await mDirectStarted.promise;
    await flushTasks(); // もう一方の 502 が baseDead を立てるまで進める
    releaseMDirect.resolve();
    const out = await pending;
    expect(out[m.ref]).toBeUndefined();
    expect(out[otherRef]).toBeUndefined();
    expect(seen.some((u) => u.includes("?to="))).toBe(false);
  });

  it("直通の応答待ちの間に別の取得が中継拒否を確定させたら中継へ進まない", async () => {
    const m = await makeMedia();
    const otherHash = "ab".repeat(32);
    const otherRef = secondRefWithIndex(otherHash);
    const mDirectStarted = deferred();
    const releaseMDirect = deferred();
    const otherRelayStarted = deferred();
    const seen: string[] = [];
    installFetch(async (url) => {
      seen.push(url);
      const isRelay = url.includes("?to=");
      const isOther = url.includes(otherHash);
      if (!isRelay && !isOther) {
        mDirectStarted.resolve();
        await releaseMDirect.promise;
        return NOT_FOUND;
      }
      if (!isRelay && isOther) return NOT_FOUND;
      if (isRelay && isOther) {
        otherRelayStarted.resolve();
        return { ok: false, status: 403 };
      }
      return NOT_FOUND;
    });
    const pending = fetchMediaParallel(
      [m.ref, otherRef],
      "https://gw/",
      ["10.0.0.1:9393", "10.0.0.2:9393"],
    );
    await mDirectStarted.promise;
    await otherRelayStarted.promise;
    await flushTasks(); // 403 が relayDenied を立てるまで進める
    releaseMDirect.resolve();
    const out = await pending;
    expect(out[m.ref]).toBeUndefined();
    expect(out[otherRef]).toBeUndefined();
    const relays = seen.filter((u) => u.includes("?to="));
    expect(relays).toHaveLength(1);
    expect(relays[0]).toContain(otherHash);
    expect(relays[0]).toContain(NODE1);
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
