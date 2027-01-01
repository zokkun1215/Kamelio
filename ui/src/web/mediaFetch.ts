// ブラウザ版のメディア並列取得パイプライン。
//
// 従来はエンジン(単一ワーカー・同期 XHR)が画像 1 枚ずつ逐次往復で取っていた。
// ここではノードの GET 配信(`GET /obj/<sha256>`、内容アドレスの暗号文を返す)を
// ブラウザの fetch で直接並列に呼び、復号だけワーカーに頼む。
//
// - オブジェクトは内容アドレス: 受け取ったバイト列の SHA-256 がキーと一致するものだけを
//   使う(ノード・中継を信頼しない。エンドポイント側も照合するが、こちらでも必ず照合する)
// - 応答は immutable でキャッシュされるので、2 回目以降の表示はネットワークに出ない
// - 復号・検証(長さ・チャンク認証・平文ハッシュ・種類の一致)は wasm のエンジンが行う
// - 取れなかった参照は呼び出し側がエンジンの従来経路(RPC)に落とす
//   (GET 配信を知らない古いノード・届かないノードのための後方互換)

import { decryptMediaBinary } from "kamelio:web-engine";
import { rememberMediaBlobUrl } from "../mediaObjectUrls";

interface ParsedRef {
  mime: string;
  len: number;
  chunks: number;
  indexHash: string; // hex
}

const MAX_MEDIA_BYTES = 12 * 1024 * 1024;
const CHUNK_SIZE = 64 * 1024;
/** 1 断片の暗号文サイズの上限(エンジン側の PIECE_LEN と同じ)。 */
const PIECE_LEN = 200 * 1024;
/** 断片の目録に並ぶハッシュ数の上限(エンジンの MAX_PIECES と同じ)。 */
const MAX_PIECES = Math.floor(MAX_MEDIA_BYTES / PIECE_LEN) + 4;
/** 同時に開く取得の数(ブラウザのオリジンあたり接続上限を考慮)。 */
const OBJECT_CONCURRENCY = 6;
/** 1 回の取得をあきらめるまでの時間。ゲートウェイの中継は接続に最大 10 秒かかりうる。 */
const FETCH_TIMEOUT_MS = 15_000;
/** 1 つのオブジェクト応答の上限。目録は最大 2 KiB、断片は 200 KiB 程度。 */
const MAX_OBJECT_RESPONSE_BYTES = 256 * 1024;
/** 1 回のまとめ取得で受け入れる全オブジェクトの合計バイト上限。 */
const MAX_BATCH_FETCH_BYTES = 64 * 1024 * 1024;
/** 1 つのオブジェクトを中継で探すノード数の上限(残りはエンジン経路に任せる)。 */
const MAX_RELAY_TRIES = 6;

/** 参照(`km1|<mime>|<平文長>|<チャンク数>|<目録 hex>|<鍵 hex>|<平文ハッシュ hex>`)を解釈する。
 *  ここでの検査は取得の足がかりのためのもので、最終的な検証はすべて wasm 側でやり直される。 */
export function parseMediaRef(ref: string): ParsedRef | null {
  if (ref.length > 400) return null;
  const parts = ref.split("|");
  if (parts.length !== 7 || parts[0] !== "km1") return null;
  const mime = parts[1];
  if (!/^(image\/(png|jpeg|gif|webp)|video\/(mp4|webm))$/.test(mime)) return null;
  const len = Number(parts[2]);
  const chunks = Number(parts[3]);
  if (!Number.isSafeInteger(len) || !Number.isSafeInteger(chunks) || len <= 0 || len > MAX_MEDIA_BYTES) return null;
  if (chunks !== Math.max(1, Math.ceil(len / CHUNK_SIZE))) return null;
  if (!/^[0-9a-f]{64}$/.test(parts[4])) return null;
  if (!/^[0-9a-f]{64}$/.test(parts[5])) return null;
  if (!/^[0-9a-f]{64}$/.test(parts[6])) return null;
  return { mime, len, chunks, indexHash: parts[4] };
}

function hexOf(bytes: ArrayBuffer | Uint8Array): string {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  for (let i = 0; i < b.length; i++) out += b[i].toString(16).padStart(2, "0");
  return out;
}

// 入力は fetch の arrayBuffer() から作る非共有のものだけ(共有バッファのビューは来ない)。
async function sha256hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  // digest は入力を detach も変更もしないので、ビューをそのまま渡せる(写さない)。
  return hexOf(await crypto.subtle.digest("SHA-256", bytes));
}

type FetchOutcome =
  | { kind: "ok"; bytes: Uint8Array }
  /** 応答はあったが無い(404)・内容がキーに合わなかった。探す意味はある。 */
  | { kind: "miss" }
  /** 403。中継では中継拒否としてバッチ全体で中継を止める。 */
  | { kind: "denied" }
  /** 相手に届かなかった(タイムアウト・中継先への接続失敗・ネットワークエラー)。 */
  | { kind: "unreachable" };

interface FetchBudget {
  remaining: number;
}

interface FetchState {
  deadNodes: Set<string>;
  /** 配信元ノードに届かなかった。同じ配信元経由の中継も含めて残りを諦める。 */
  baseDead: boolean;
  /** ゲートウェイが中継を拒否した。残りのオブジェクトで中継を試さない。 */
  relayDenied: boolean;
  budget: FetchBudget;
}

function discardBody(res: Response): void {
  try {
    void res.body?.cancel?.().catch(() => {});
  } catch {
    // 既に消費済み等
  }
}

/** Content-Length とストリーム読み取りの両方で応答サイズを制限する。 */
async function readBounded(res: Response, maxBytes: number): Promise<Uint8Array<ArrayBuffer> | null> {
  const contentLength = res.headers?.get?.("content-length");
  if (contentLength != null && contentLength !== "") {
    const n = Number(contentLength);
    if (!Number.isFinite(n) || n < 0 || n > maxBytes) return null;
  }
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        total += value.length;
        if (total > maxBytes) {
          try {
            await reader.cancel();
          } catch {
            // cancel 失敗は無視して結果を捨てる
          }
          return null;
        }
        chunks.push(value);
      }
    } catch {
      try {
        await reader.cancel();
      } catch {
        // ignore
      }
      return null;
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      out.set(c, off);
      off += c.length;
    }
    return out;
  }
  const bytes = new Uint8Array(await res.arrayBuffer());
  return bytes.length > maxBytes ? null : bytes;
}

async function fetchOne(
  url: string,
  expectHex: string,
  budget: FetchBudget,
  viaRelay: boolean,
): Promise<FetchOutcome> {
  if (budget.remaining <= 0) return { kind: "miss" };
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, { signal: ctl.signal });
    if (res.status === 502 || res.status === 504) {
      discardBody(res);
      return { kind: "unreachable" };
    }
    if (!res.ok) {
      discardBody(res);
      if (res.status === 403 && viaRelay) return { kind: "denied" };
      return { kind: "miss" };
    }
    const limit = Math.min(MAX_OBJECT_RESPONSE_BYTES, budget.remaining);
    const bytes = await readBounded(res, limit);
    if (!bytes) {
      discardBody(res);
      return { kind: "miss" };
    }
    // 内容アドレスの照合: 合わないものは使わない(キャッシュ汚染・中継の改ざんを無効化)。
    if (bytes.length > 0 && (await sha256hex(bytes)) === expectHex) {
      if (bytes.length > budget.remaining) return { kind: "miss" };
      budget.remaining -= bytes.length;
      return { kind: "ok", bytes };
    }
    return { kind: "miss" };
  } catch {
    return { kind: "unreachable" };
  } finally {
    clearTimeout(timer);
  }
}

/** 内容アドレスのオブジェクトを 1 つ取る。配信元ノードの保管を先に当たり、
 *  無ければ探索ノードへ中継で順に当たる。届かなかったノードはバッチの残りでは
 *  当たらない(デッドノードの待ちをオブジェクトごとに繰り返さない)。 */
async function fetchObject(
  base: string,
  hexKey: string,
  nodes: string[],
  state: FetchState,
): Promise<Uint8Array | null> {
  if (state.baseDead) return null;
  const direct = await fetchOne(`${base}obj/${hexKey}`, hexKey, state.budget, false);
  if (direct.kind === "ok") return direct.bytes;
  if (direct.kind === "denied") return null;
  // 配信元に届かなかったときは中継も同じ経路なので当たらない
  // (中継の要求も配信元が捌く。到達不能を断片ごとに繰り返すとバッチ全体が止まる)。
  if (direct.kind === "unreachable") {
    state.baseDead = true;
    return null;
  }
  if (state.relayDenied) return null;
  let tried = 0;
  for (const node of nodes) {
    if (state.deadNodes.has(node)) continue;
    if (tried >= MAX_RELAY_TRIES) break;
    tried += 1;
    const url = `${base}obj/${hexKey}?to=${encodeURIComponent(node)}`;
    const got = await fetchOne(url, hexKey, state.budget, true);
    if (got.kind === "ok") return got.bytes;
    if (got.kind === "unreachable") state.deadNodes.add(node);
    else if (got.kind === "denied") {
      state.relayDenied = true;
      break;
    }
  }
  return null;
}

async function mapPool<T, R>(items: T[], n: number, fn: (t: T, i: number) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next;
      next += 1;
      out[i] = await fn(items[i], i);
    }
  }
  const workers = Array.from({ length: Math.min(n, items.length) }, () => worker());
  await Promise.all(workers);
  return out;
}

/** 配信元ノードが GET 配信(`/obj/`)に対応しているか。対応していればセッションでは
 *  1 回だけ調べる。対応していない・確認できなかった判定は 60 秒でやり直す
 *  (立ち上がり直後の一時的な失敗やノードの更新で、セッション全体が無効化されないように)。 */
let objSupport: { base: string; ok: boolean; at: number } | null = null;

export async function objEndpointSupported(base: string): Promise<boolean> {
  if (objSupport && objSupport.base === base && (objSupport.ok || Date.now() - objSupport.at < 60_000)) {
    return objSupport.ok;
  }
  let ok = false;
  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), FETCH_TIMEOUT_MS);
    try {
      const res = await fetch(`${base}kamelio-node.json`, {
        cache: "no-store",
        signal: ctl.signal,
      });
      if (res.ok) {
        const j = await res.json();
        ok = j?.objget === true;
      }
    } finally {
      clearTimeout(timer);
    }
  } catch {
    ok = false;
  }
  objSupport = { base, ok, at: Date.now() };
  return ok;
}

/** 参照群を GET 配信で並列に取り、復号して object URL にする。
 *  返り値は参照 → object URL。取れなかった参照は結果に含めない(呼び出し側がフォールバックする)。
 *  `base` は配信元ノードの基底 URL(末尾 /)。`nodes` はエンジンの探索ノード(優先順)。 */
export async function fetchMediaParallel(
  refs: string[],
  base: string,
  nodes: string[],
): Promise<Record<string, string>> {
  const parsed = new Map<string, ParsedRef>();
  for (const r of refs) {
    if (!parsed.has(r)) {
      const p = parseMediaRef(r);
      if (p) parsed.set(r, p);
    }
  }
  const out: Record<string, string> = {};
  if (parsed.size === 0) return out;

  const state: FetchState = {
    deadNodes: new Set<string>(),
    baseDead: false,
    relayDenied: false,
    budget: { remaining: MAX_BATCH_FETCH_BYTES },
  };

  // フェーズ 1: 目録を並列に取る(重複は除く)。
  const indexHashes = [...new Set([...parsed.values()].map((p) => p.indexHash))];
  const indices = new Map<string, Uint8Array>();
  await mapPool(indexHashes, OBJECT_CONCURRENCY, async (h) => {
    const got = await fetchObject(base, h, nodes, state);
    if (got) indices.set(h, got);
  });
  if (indices.size === 0) return out;

  // フェーズ 2: 断片ハッシュを全部集めて並列に取る。
  const pieceHashes = new Set<string>();
  const refPieces = new Map<string, string[]>();
  for (const [r, p] of parsed) {
    const index = indices.get(p.indexHash);
    if (!index || index.length === 0 || index.length % 32 !== 0) continue;
    const pieceCount = index.length / 32;
    // 暗号文全体の長さはヘッダー 12 + 平文長 + チャンクごとの 20 バイト。
    // その長さから決まる断片数と目録の件数が一致しない参照は先に捨てる
    // (大きな目録を取得・連結してから wasm に拒否させる無駄を避ける)。
    const expectedCipherLen = 12 + p.len + 20 * p.chunks;
    const expectedPieces = Math.ceil(expectedCipherLen / PIECE_LEN);
    if (pieceCount === 0 || pieceCount > MAX_PIECES || pieceCount !== expectedPieces) continue;
    const hashes: string[] = [];
    for (let i = 0; i < index.length; i += 32) {
      hashes.push(hexOf(index.subarray(i, i + 32)));
    }
    refPieces.set(r, hashes);
    for (const h of hashes) pieceHashes.add(h);
  }
  const pieces = new Map<string, Uint8Array>();
  await mapPool([...pieceHashes], OBJECT_CONCURRENCY, async (h) => {
    const got = await fetchObject(base, h, nodes, state);
    if (got) pieces.set(h, got);
  });

  // フェーズ 3: 参照ごとに組み立てて復号(復号はワーカーで行われる。数ミリ秒)。
  await mapPool([...refPieces.entries()], OBJECT_CONCURRENCY, async ([r, hashes]) => {
    const p = parsed.get(r);
    if (!p) return;
    const expectedCipherLen = 12 + p.len + 20 * p.chunks;
    const parts: Uint8Array[] = [];
    let total = 0;
    for (let i = 0; i < hashes.length; i += 1) {
      const piece = pieces.get(hashes[i]);
      if (!piece) return;
      const last = i === hashes.length - 1;
      if ((!last && piece.length !== PIECE_LEN) || piece.length === 0 || piece.length > PIECE_LEN) return;
      total += piece.length;
      parts.push(piece);
    }
    if (total !== expectedCipherLen) return;
    const ciphertext = new Uint8Array(total);
    let off = 0;
    for (const x of parts) {
      ciphertext.set(x, off);
      off += x.length;
    }
    try {
      // ciphertext は転移する(ここでしか使わない)。
      const plain = await decryptMediaBinary(r, ciphertext);
      if (plain.length > 0) {
        // Uint8Array をそのまま渡す(.buffer だとビューの裏付け全体が入る。
        // 現状のワーカーは正確なバッファを返すが、ここで前提にしない)。
        // ワーカーからの転移なので裏付けは必ず ArrayBuffer(共有ではない)。
        const blob = new Blob([plain as Uint8Array<ArrayBuffer>], { type: p.mime });
        out[r] = rememberMediaBlobUrl(URL.createObjectURL(blob), blob);
      }
    } catch {
      // 復号・検証に落ちたものは壊れている。ハッシュ照合を通った暗号文が復号に
      // 失敗するのは参照と内容の不整合だけなので、エンジン経路でも同じ結末になる。
    }
  });
  return out;
}
