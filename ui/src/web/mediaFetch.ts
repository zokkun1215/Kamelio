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
  indexHash: string; // 小文字 hex(URL・照合のキー)
  keyHash: string; // 小文字 hex
  plainHash: string; // 小文字 hex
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

/** エンジン(Rust)の符号なし整数パースと同じ十進表記だけを受け付ける。 */
function parseUnsignedDecimal(text: string): number | null {
  if (!/^\+?[0-9]+$/.test(text)) return null;
  const n = Number(text);
  return Number.isSafeInteger(n) ? n : null;
}

/** 64 桁の 16 進を大文字小文字とも受理して小文字へ正規化する
 *  (エンジンの `hex_decode` / `parse_ref` と同じく大文字も有効)。 */
function normalizeHex64(text: string): string | null {
  if (!/^[0-9a-fA-F]{64}$/.test(text)) return null;
  return text.toLowerCase();
}

/** 参照(`km1|<mime>|<平文長>|<チャンク数>|<目録 hex>|<鍵 hex>|<平文ハッシュ hex>`)を解釈する。
 *  ここでの検査は取得の足がかりのためのもので、最終的な検証はすべて wasm 側でやり直される。
 *  16 進は大文字も受理し、URL・照合に使う値は小文字へ揃える。 */
export function parseMediaRef(ref: string): ParsedRef | null {
  if (ref.length > 400) return null;
  const parts = ref.split("|");
  if (parts.length !== 7 || parts[0] !== "km1") return null;
  const mime = parts[1];
  if (!/^(image\/(png|jpeg|gif|webp)|video\/(mp4|webm))$/.test(mime)) return null;
  const len = parseUnsignedDecimal(parts[2]);
  const chunks = parseUnsignedDecimal(parts[3]);
  if (len === null || chunks === null || len <= 0 || len > MAX_MEDIA_BYTES) return null;
  if (chunks !== Math.max(1, Math.ceil(len / CHUNK_SIZE))) return null;
  const indexHash = normalizeHex64(parts[4]);
  const keyHash = normalizeHex64(parts[5]);
  const plainHash = normalizeHex64(parts[6]);
  if (!indexHash || !keyHash || !plainHash) return null;
  return { mime, len, chunks, indexHash, keyHash, plainHash };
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

type ReadBoundedOutcome =
  | { kind: "ok"; bytes: Uint8Array<ArrayBuffer> }
  /** 応答サイズが上限を超える等の明確な拒否。取得先を変えれば成功しうる(miss)。 */
  | { kind: "miss" }
  /** 読み取り途中の切断・タイムアウト中断・arrayBuffer 失敗。到達不能として扱う。 */
  | { kind: "error" };

/** Content-Length とストリーム読み取りの両方で応答サイズを制限する。
 *  サイズ超過は miss、読み取り途中の失敗・中断は error と区別して返す。 */
async function readBounded(
  res: Response,
  maxBytes: number,
  signal: AbortSignal,
): Promise<ReadBoundedOutcome> {
  try {
    const contentLength = res.headers?.get?.("content-length");
    if (contentLength != null && contentLength !== "") {
      const n = Number(contentLength);
      if (!Number.isFinite(n) || n < 0 || n > maxBytes) return { kind: "miss" };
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
            return { kind: "miss" };
          }
          chunks.push(value);
        }
      } catch {
        try {
          await reader.cancel();
        } catch {
          // ignore
        }
        return { kind: "error" };
      }
      if (signal.aborted) return { kind: "error" };
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        out.set(c, off);
        off += c.length;
      }
      return { kind: "ok", bytes: out };
    }
    const bytes = new Uint8Array(await res.arrayBuffer());
    if (signal.aborted) return { kind: "error" };
    return bytes.length > maxBytes ? { kind: "miss" } : { kind: "ok", bytes };
  } catch {
    return { kind: "error" };
  }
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
    const read = await readBounded(res, limit, ctl.signal);
    if (read.kind !== "ok") {
      discardBody(res);
      // 読み取り途中の切断・タイムアウト中断は「無い」ではなく「届かなかった」。
      return read.kind === "error" || ctl.signal.aborted ? { kind: "unreachable" } : { kind: "miss" };
    }
    const bytes = read.bytes;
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
  // 直通の応答を待っている間に、別の取得が配信元の死・中継拒否を確定させた
  // かもしれない。中継へ進む前に必ず確かめ直す。
  if (state.baseDead || state.relayDenied) return null;
  let tried = 0;
  for (const node of nodes) {
    // 並列に動く別の取得がフラグを立てたら、残りの中継は試さない。
    if (state.baseDead || state.relayDenied) return null;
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
    // 中継の応答を待っている間にもフラグが立ちうる(自分の失敗を記録した後も含む)。
    if (state.baseDead || state.relayDenied) return null;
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

export interface FetchMediaParallelResult {
  /** 取得・復号できた参照 → object URL。取れなかった参照は含めない。 */
  urls: Record<string, string>;
  /** 参照・目録・暗号文の構造が不正で、別経路でも成功しない参照。
   *  呼び出し側はこれらをエンジン経路へフォールバックさせない。 */
  rejected: Set<string>;
}

/** 参照群を GET 配信で並列に取り、復号して object URL にする。
 *  `urls` は参照 → object URL、`rejected` は構造的に不正な参照(フォールバック不要)。
 *  `base` は配信元ノードの基底 URL(末尾 /)。`nodes` はエンジンの探索ノード(優先順)。 */
export async function fetchMediaParallelDetailed(
  refs: string[],
  base: string,
  nodes: string[],
): Promise<FetchMediaParallelResult> {
  const out: Record<string, string> = {};
  const rejected = new Set<string>();
  const parsed = new Map<string, ParsedRef>();
  for (const r of refs) {
    if (parsed.has(r)) continue;
    const p = parseMediaRef(r);
    if (p) parsed.set(r, p);
    else rejected.add(r);
  }
  if (parsed.size === 0) return { urls: out, rejected };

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
  if (indices.size === 0) return { urls: out, rejected };

  // フェーズ 2: 断片ハッシュを全部集めて並列に取る。
  const pieceHashes = new Set<string>();
  const refPieces = new Map<string, string[]>();
  for (const [r, p] of parsed) {
    if (rejected.has(r)) continue;
    const index = indices.get(p.indexHash);
    // 目録が取れなかった参照はネットワーク miss(フォールバックで拾える)。
    if (!index) continue;
    if (index.length === 0 || index.length % 32 !== 0) {
      rejected.add(r);
      continue;
    }
    const pieceCount = index.length / 32;
    // 暗号文全体の長さはヘッダー 12 + 平文長 + チャンクごとの 20 バイト。
    // その長さから決まる断片数と目録の件数が一致しない参照は先に捨てる
    // (大きな目録を取得・連結してから wasm に拒否させる無駄を避ける)。
    const expectedCipherLen = 12 + p.len + 20 * p.chunks;
    const expectedPieces = Math.ceil(expectedCipherLen / PIECE_LEN);
    if (pieceCount === 0 || pieceCount > MAX_PIECES || pieceCount !== expectedPieces) {
      rejected.add(r);
      continue;
    }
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
    let missing = false;
    for (let i = 0; i < hashes.length; i += 1) {
      const piece = pieces.get(hashes[i]);
      if (!piece) {
        missing = true;
        continue;
      }
      const last = i === hashes.length - 1;
      if ((!last && piece.length !== PIECE_LEN) || piece.length === 0 || piece.length > PIECE_LEN) {
        // ハッシュ照合を通った断片が参照の暗号文レイアウトに合わない = 目録の構造不正。
        rejected.add(r);
        return;
      }
      total += piece.length;
      parts.push(piece);
    }
    // 断片が届かなかっただけなら取得先を変えれば取れるかもしれない(miss)。
    if (missing) return;
    if (total !== expectedCipherLen) {
      rejected.add(r);
      return;
    }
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
      } else {
        rejected.add(r);
      }
    } catch {
      // 復号・検証に落ちたものは壊れている。ハッシュ照合を通った暗号文が復号に
      // 失敗するのは参照と内容の不整合だけなので、エンジン経路でも同じ結末になる。
      rejected.add(r);
    }
  });
  return { urls: out, rejected };
}

/** 参照群を GET 配信で並列に取り、復号して object URL にする。
 *  返り値は参照 → object URL。取れなかった参照は結果に含めない(呼び出し側がフォールバックする)。 */
export async function fetchMediaParallel(
  refs: string[],
  base: string,
  nodes: string[],
): Promise<Record<string, string>> {
  return (await fetchMediaParallelDetailed(refs, base, nodes)).urls;
}
