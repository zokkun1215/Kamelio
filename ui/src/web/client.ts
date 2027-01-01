// ブラウザ版: エンジン(WebAssembly)を動かす Web Worker との窓口。
//
// 鍵・Vault・暗号処理はすべて Worker の中に閉じ、ここはコマンドの受け渡しだけをする。
// 配信元が kamelio のノード(`/kamelio-node.json` に応答する)なら、そのノードを
// 中継口として使う(HTTPS のページから http:// のノードを直接は呼べないため)。

import {
  classifyGatewayResponse,
  fallbackGatewayConfig,
  nodeGatewayCache,
  nodeGatewayConfig,
  parseGatewayCache,
  provisionalGatewayConfig,
  serializeGatewayCache,
  type GatewayConfig,
  type NodeGatewayCache,
} from "./gateway";
import { AUTO_UNLOCK_DB_NAME } from "./autoUnlock";
import { rememberMediaBlobUrl } from "../mediaObjectUrls";

type Pending = { resolve: (v: unknown) => void; reject: (e: unknown) => void };
/** 直近の RPC 失敗理由(接続診断の表示用。再読み込みで消える一時情報)。 */
export interface WebRpcStatus {
  reason: string;
  at: number;
}
const rpcStatuses = new Map<string, WebRpcStatus>();
const RPC_STATUS_CAP = 64;

export function webRpcStatus(addr: string): WebRpcStatus | null {
  return rpcStatuses.get(addr) ?? null;
}
/** 呼び出しの優先度。background は画像復号や通常コマンドが落ち着いてから Worker に渡す。 */
export type InvokePriority = "high" | "normal" | "background";
type QueuedCall =
  | { kind: "call"; id: number; cmd: string; args: string; priority: InvokePriority }
  | { kind: "import-vault"; id: number; bytes: ArrayBuffer; password: string }
  | {
      kind: "auto-unlock";
      id: number;
      op: "enable" | "disable" | "status" | "consume";
      vaultFile?: string;
    };

// 単一スレッドの WASM Worker は 1 コマンドずつ同期 XHR で処理するため、
// 大量の画像取得や定期ポーリングがユーザーの操作(投稿・いいね・画面遷移)の
// 先頭に詰まらないよう、client 側で優先度付きキューにして 1 件ずつ渡す。
const LOW_PRIORITY_CMDS = new Set([
  "fetch_timeline",
  "get_media",
  "get_media_batch_meta",
  "reaction_counts",
  "poll_messages",
  "list_notifications",
  "get_badges",
  "sync_mod_lists_now",
  "get_discovered_nodes",
  "list_operator_directory",
  "resolve_operator_badges",
]);

/** background キューを始める前に、他の処理や復号が静かであることを求める時間。 */
const BACKGROUND_IDLE_MS = 120;

let worker: Worker | null = null;
let seq = 0;
let workerBusy = false;
// 配信元ノードの設定取得。オフライン起動でも Worker はフォールバック設定で起動し、
// 取得でき次第 Worker に設定を送り直す(初回取得失敗のまま再接続不能になるのを防ぐ)。
let gatewaySettled = false;
let gatewayProbePending = false;
let gatewayAttempt = 0;
let gatewayTimer: ReturnType<typeof setTimeout> | undefined;
let gatewayInitSent = false;
const highQueue: QueuedCall[] = [];
const lowQueue: QueuedCall[] = [];
const backgroundQueue: QueuedCall[] = [];
let backgroundTimer: ReturnType<typeof setTimeout> | undefined;
/** 最後に前景の処理(通常コマンド・復号)があった時刻。 */
let foregroundAt = Date.now();
const pending = new Map<number, Pending>();
/** キュー内の同じ読み取りコマンド(get_connection_diagnostics)に相乗りした呼び出し ID。 */
const callAliases = new Map<number, number[]>();
const eventListeners = new Map<string, Set<(payload: unknown) => void>>();
let fatal: string | null = null;
let markReady: () => void = () => {};
const ready = new Promise<void>((r) => {
  markReady = r;
});

const GATEWAY_PROBE_TIMEOUT_MS = 8_000;
const GATEWAY_RETRY_MS = [1_000, 2_000, 5_000, 10_000, 20_000, 30_000] as const;
const GATEWAY_CACHE_KEY = "kamelio.gateway.node.v1";

function loadGatewayCache(): NodeGatewayCache | null {
  try {
    return parseGatewayCache(localStorage.getItem(GATEWAY_CACHE_KEY));
  } catch {
    return null;
  }
}

function saveGatewayCache(cache: NodeGatewayCache): void {
  try {
    localStorage.setItem(GATEWAY_CACHE_KEY, serializeGatewayCache(cache));
  } catch {
    // 保存できない環境(ストレージ拒否等)でも動作を続ける。
  }
}

function clearGatewayCache(): void {
  try {
    localStorage.removeItem(GATEWAY_CACHE_KEY);
  } catch {
    // 消せなくても続行する。
  }
}

async function probeGatewayConfig(): Promise<{ cfg: GatewayConfig; transient: boolean }> {
  const devIsolated = import.meta.env.VITE_KAMELIO_ISOLATED === "1";
  const provisional = () => provisionalGatewayConfig(location.href, devIsolated, loadGatewayCache());
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), GATEWAY_PROBE_TIMEOUT_MS);
  try {
    const r = await fetch(new URL("kamelio-node.json", location.href), {
      cache: "no-store",
      signal: ctl.signal,
    });
    const text = await r.text();
    const cls = classifyGatewayResponse(r.status, r.ok, text);
    if (cls.kind === "retry") {
      // 設定を取得できない間も、同じオリジンのノード中継はそのまま使えるものとして
      // 暫定設定で起動する(取得でき次第、確定した設定へ更新する)。
      return { cfg: provisional(), transient: true };
    }
    if (cls.kind === "none") {
      // ノードから配信されていない(開発サーバー・静的ホスティング)。
      clearGatewayCache();
      return { cfg: fallbackGatewayConfig(devIsolated), transient: false };
    }
    saveGatewayCache(nodeGatewayCache(cls));
    return { cfg: nodeGatewayConfig(location.href, devIsolated, cls), transient: false };
  } catch {
    // オフライン・タイムアウト・回線切替中。暫定設定で動かしつつ再試行する。
    return { cfg: provisional(), transient: true };
  } finally {
    clearTimeout(timer);
  }
}

function scheduleGatewayRetry() {
  if (gatewaySettled || gatewayTimer !== undefined || fatal) return;
  const delay = GATEWAY_RETRY_MS[Math.min(gatewayAttempt, GATEWAY_RETRY_MS.length - 1)];
  gatewayAttempt += 1;
  gatewayTimer = setTimeout(() => {
    gatewayTimer = undefined;
    void probeAndApplyGateway();
  }, delay);
}

async function probeAndApplyGateway(force = false): Promise<void> {
  if (gatewayProbePending || (gatewaySettled && !force) || !worker || fatal) return;
  gatewayProbePending = true;
  let res: { cfg: GatewayConfig; transient: boolean };
  try {
    res = await probeGatewayConfig();
  } catch {
    res = {
      cfg: provisionalGatewayConfig(
        location.href,
        import.meta.env.VITE_KAMELIO_ISOLATED === "1",
        loadGatewayCache(),
      ),
      transient: true,
    };
  } finally {
    gatewayProbePending = false;
  }
  if (!worker || fatal) return;
  if (res.transient) {
    if (!gatewayInitSent) {
      // 取得できるまで起動を待たせない(オフラインでも Vault を開いてキャッシュを読める)。
      gatewayInitSent = true;
      mediaGatewayBase = res.cfg.base;
      worker.postMessage({ type: "init", ...res.cfg });
    }
    // 再確認(force)が一時失敗しても、確定済みの設定を維持したまま再試行できるよう
    // gatewaySettled を戻す(scheduleGatewayRetry が gatewaySettled=true で止まらないように)。
    gatewaySettled = false;
    scheduleGatewayRetry();
    return;
  }
  gatewaySettled = true;
  gatewayAttempt = 0;
  if (gatewayTimer !== undefined) {
    clearTimeout(gatewayTimer);
    gatewayTimer = undefined;
  }
  mediaGatewayBase = res.cfg.base;
  if (!gatewayInitSent) {
    gatewayInitSent = true;
    worker.postMessage({ type: "init", ...res.cfg });
  } else {
    // Worker はフォールバック設定で起動済み。中継口・シード・isolated を更新する。
    worker.postMessage({ type: "gateway", ...res.cfg });
    if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("kamelio:gateway-ready"));
    }
  }
}

function fail(reason: string) {
  fatal = reason;
  if (gatewayTimer !== undefined) {
    clearTimeout(gatewayTimer);
    gatewayTimer = undefined;
  }
  workerBusy = false;
  highQueue.length = 0;
  lowQueue.length = 0;
  backgroundQueue.length = 0;
  if (backgroundTimer !== undefined) {
    clearTimeout(backgroundTimer);
    backgroundTimer = undefined;
  }
  for (const p of pending.values()) p.reject(reason);
  pending.clear();
  callAliases.clear();
  // 復号の側路も同じ理由で失敗させる。放置すると待っている側が永遠に解決せず、
  // メディアの取得パイプラインがハングする。
  for (const d of pendingDecrypts.values()) d.reject(new Error(reason));
  pendingDecrypts.clear();
  markReady();
}

/** メインスレッドの文書が非表示(バックグラウンド)か。 */
function isDocumentHidden(): boolean {
  return typeof document !== "undefined" && document.visibilityState === "hidden";
}

/** 前景の処理が入ったとき、待機中の背景コマンド開始タイマーを引き直す。 */
function noteForegroundActivity() {
  foregroundAt = Date.now();
  if (backgroundTimer !== undefined) {
    clearTimeout(backgroundTimer);
    backgroundTimer = undefined;
  }
}

function dispatch(next: QueuedCall) {
  if (!worker) return;
  workerBusy = true;
  if (next.kind === "import-vault") {
    worker.postMessage(
      { type: "import-vault", id: next.id, bytes: next.bytes, password: next.password },
      [next.bytes],
    );
  } else if (next.kind === "auto-unlock") {
    worker.postMessage({
      type: "auto-unlock",
      id: next.id,
      op: next.op,
      vaultFile: next.vaultFile ?? "",
    });
  } else {
    worker.postMessage({
      type: "call",
      id: next.id,
      cmd: next.cmd,
      args: next.args,
      hidden: isDocumentHidden(),
    });
  }
}

function pumpQueue() {
  if (workerBusy || !worker || fatal) return;
  const next = highQueue.shift() ?? lowQueue.shift();
  if (next) {
    dispatch(next);
    return;
  }
  const background = backgroundQueue[0];
  if (!background) {
    if (backgroundTimer !== undefined) {
      clearTimeout(backgroundTimer);
      backgroundTimer = undefined;
    }
    return;
  }
  // 非表示タブでは定期同期のような背景コマンドを始めない(可視になったら再開)。
  if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
  // 復号が残っている間は背景コマンドを Worker に流さない(復号結果の側で再開する)。
  if (pendingDecrypts.size > 0) return;
  // 画面内の画像復号などを優先するため、前景の処理が落ち着くまで少し待つ。
  const wait = foregroundAt + BACKGROUND_IDLE_MS - Date.now();
  if (wait > 0) {
    if (backgroundTimer === undefined) {
      backgroundTimer = setTimeout(() => {
        backgroundTimer = undefined;
        pumpQueue();
      }, wait);
    }
    return;
  }
  backgroundQueue.shift();
  dispatch(background);
}

/** 配信元ノードの基底 URL(末尾 /)。静的ホスティング・開発サーバーでは null。 */
let mediaGatewayBase: string | null = null;

/** 配信元ノードの基底 URL(メディアの GET 配信 `/obj/` の置き場所)。 */
export function gatewayBase(): string | null {
  return mediaGatewayBase;
}

// メディア復号の側路(コマンドキューを通さないバイナリの受け渡し)。
const pendingDecrypts = new Map<number, Pending>();
let decryptSeq = 0;

/** 集め終えた暗号文をワーカーで復号する。検証はエンジンの取得経路と同じだけ行われる。
 *  ciphertext は転移する(呼び出し側は使い回さない)。 */
export function decryptMediaBinary(ref: string, ciphertext: Uint8Array): Promise<Uint8Array> {
  return (async () => {
    // 未起動なら起こす(ready が決まらず待ちっぱなしになるのを防ぐ)。
    start();
    // wasm の初期化が終わる前に復号を投げるとモジュール未準備で失敗するので待つ。
    // (onmessage の非同期ハンドラは await で譲るため、init の完了をまたいで
    // 後続メッセージが動き出しうる)
    await ready;
    if (!worker || fatal) throw new Error(fatal ?? "worker not running");
    return new Promise<Uint8Array>((resolve, reject) => {
      const id = (decryptSeq += 1);
      pendingDecrypts.set(id, { resolve: resolve as (v: unknown) => void, reject });
      noteForegroundActivity();
      // 転移で複製を省く。ただしビュー(部分的な Uint8Array)の .buffer には
      // 範囲外のバイトが混ざるので、その場合はぴったりの大きさに写してから渡す。
      const exact =
        ciphertext.byteOffset === 0 && ciphertext.byteLength === ciphertext.buffer.byteLength
          ? ciphertext
          : ciphertext.slice();
      worker!.postMessage(
        { type: "decrypt-media", id, ref, ciphertext: exact.buffer },
        [exact.buffer],
      );
    });
  })();
}

function start() {
  if (worker) return;
  worker = new Worker(new URL("./engine.worker.ts", import.meta.url), { type: "module" });
  if (typeof document !== "undefined") {
    worker.postMessage({ type: "visibility", hidden: isDocumentHidden() });
    document.addEventListener("visibilitychange", () => {
      worker?.postMessage({ type: "visibility", hidden: isDocumentHidden() });
    });
  }
  worker.onmessage = (e: MessageEvent) => {
    const m = e.data;
    if (m?.type === "ready") {
      markReady();
      return;
    }
    if (m?.type === "fatal") {
      fail(String(m.error));
      return;
    }
    if (m?.type === "event" && typeof m.event === "string") {
      if (m.event === "kamelio:rpc-status" && m.payload && typeof m.payload === "object") {
        const p = m.payload as { addr?: unknown; ok?: unknown; reason?: unknown };
        if (typeof p.addr === "string") {
          if (p.ok === true) {
            rpcStatuses.delete(p.addr);
          } else {
            if (!rpcStatuses.has(p.addr) && rpcStatuses.size >= RPC_STATUS_CAP) {
              const first = rpcStatuses.keys().next().value;
              if (first !== undefined) rpcStatuses.delete(first);
            }
            rpcStatuses.set(p.addr, {
              reason: typeof p.reason === "string" ? p.reason : "unknown",
              at: Math.floor(Date.now() / 1000),
            });
          }
        }
      }
      for (const cb of eventListeners.get(m.event) ?? []) {
        try {
          cb(m.payload);
        } catch {
          // 1 つのリスナーの例外で他の購読者への配信を止めない
        }
      }
      return;
    }
    if (m?.type === "decrypt-media-result") {
      const d = pendingDecrypts.get(m.id);
      if (d) {
        pendingDecrypts.delete(m.id);
        if (m.ok) d.resolve(m.bytes);
        else d.reject(new Error(String(m.error)));
        // 復号直後に次の前景処理(続けて画面に入った画像など)を待つ。
        noteForegroundActivity();
        pumpQueue();
      }
      return;
    }
    if (m?.type === "import-vault-result") {
      const p = pending.get(m.id);
      if (p) {
        pending.delete(m.id);
        workerBusy = false;
        if (m.ok) p.resolve(m.value);
        else p.reject(m.error);
        noteForegroundActivity();
        pumpQueue();
      }
      return;
    }
    const p = pending.get(m?.id);
    if (!p) return;
    pending.delete(m.id);
    const aliasIds = callAliases.get(m.id) ?? [];
    callAliases.delete(m.id);
    const settleAll = (apply: (pr: Pending) => void) => {
      apply(p);
      for (const aid of aliasIds) {
        const ap = pending.get(aid);
        if (!ap) continue;
        pending.delete(aid);
        apply(ap);
      }
    };
    workerBusy = false;
    if (m.ok) {
      // Vault バックアップはメタ情報に本体のバイト列を添えて返す。
      if (m.backup instanceof ArrayBuffer) {
        const value = m.value && typeof m.value === "object" ? (m.value as Record<string, unknown>) : {};
        settleAll((pr) => pr.resolve({ ...value, bytes: new Uint8Array(m.backup) }));
        noteForegroundActivity();
        pumpQueue();
        return;
      }
      // メディアのバッチ取得の応答には Blob が添えられる。object URL に変換し、
      // 参照 → URL の対応表として返す(Blob の中身はコピーされない)。
      if (m.blobs && typeof m.blobs === "object") {
        const blobs = m.blobs as Record<string, Blob>;
        const out: Record<string, string | null> = {};
        if (Array.isArray(m.value)) {
          for (const item of m.value) {
            if (typeof item?.r !== "string") continue;
            const blob = blobs[item.r];
            out[item.r] = blob ? rememberMediaBlobUrl(URL.createObjectURL(blob), blob) : null;
          }
        }
        settleAll((pr) => pr.resolve(out));
      } else {
        settleAll((pr) => pr.resolve(m.value));
      }
    } else {
      settleAll((pr) => pr.reject(m.error));
    }
    // 応答を待っていた UI が次に画像復号などを頼む余地を残してから背景へ進む。
    noteForegroundActivity();
    pumpQueue();
  };
  worker.onerror = (e) => {
    fail(
      e.message
        ? `エンジンを起動できませんでした: ${e.message}`
        : "エンジンを起動できませんでした。ページを再読み込みしてください",
    );
  };
  // 保存領域を勝手に消されないよう、ブラウザに永続化を求める(断られても動く)。
  try {
    const persist = navigator.storage?.persist?.();
    void persist?.catch(() => {});
  } catch {
    // 非対応
  }
  // 起動は配信元設定の取得を待たない。暫定設定(キャッシュ・同一オリジン中継)で
  // すぐ Worker を初期化し、取得でき次第 {type:"gateway"} で確定設定へ更新する。
  const initialGateway = provisionalGatewayConfig(
    location.href,
    import.meta.env.VITE_KAMELIO_ISOLATED === "1",
    loadGatewayCache(),
  );
  gatewayInitSent = true;
  mediaGatewayBase = initialGateway.base;
  worker.postMessage({ type: "init", ...initialGateway });
  void probeAndApplyGateway();
  // オンライン復帰・タブ復帰時は、次のバックオフを待たずに配信元設定を取り直す。
  if (typeof window !== "undefined") {
    const retryNow = (force = false) => {
      if (fatal || (gatewaySettled && !force)) return;
      if (gatewayTimer !== undefined) {
        clearTimeout(gatewayTimer);
        gatewayTimer = undefined;
      }
      gatewayAttempt = 0;
      void probeAndApplyGateway(force);
    };
    // 回線復帰(online)のときは確定済みの設定が一時的な拒否(403 等)由来でも再確認できるようにする。
    window.addEventListener("online", () => retryNow(true));
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible") {
        retryNow();
        pumpQueue();
      }
    });
  }
}

export async function webInvoke(
  cmd: string,
  args?: Record<string, unknown>,
  priority?: InvokePriority,
): Promise<unknown> {
  if (cmd === "lock_app") {
    suppressAutoUnlockTouch = true;
  }
  start();
  await ready;
  if (fatal) throw fatal;
  const result = await new Promise((resolve, reject) => {
    seq += 1;
    const id = seq;
    pending.set(id, { resolve, reject });
    const effective: InvokePriority =
      priority ?? (LOW_PRIORITY_CMDS.has(cmd) ? "normal" : "high");
    // 診断情報の読み取りは副作用がないため、まだ Worker に渡していない同一の要求が
    // キューに既にあれば相乗りさせる(タイムアウト後のリトライや定期 tick が
    // キューに何件も積み上がるのを防ぐ)。
    if (cmd === "get_connection_diagnostics") {
      const existing = highQueue.find(
        (c) => c.kind === "call" && c.cmd === cmd && c.args === JSON.stringify(args ?? {}),
      );
      if (existing) {
        const ids = callAliases.get(existing.id) ?? [];
        ids.push(id);
        callAliases.set(existing.id, ids);
        return;
      }
    }
    const item: QueuedCall = {
      kind: "call",
      id,
      cmd,
      args: JSON.stringify(args ?? {}),
      priority: effective,
    };
    if (effective === "background") {
      backgroundQueue.push(item);
    } else if (effective === "normal") {
      noteForegroundActivity();
      lowQueue.push(item);
    } else {
      noteForegroundActivity();
      highQueue.push(item);
    }
    pumpQueue();
  });
  if (cmd === "logout_account") {
    suppressAutoUnlockTouch = true;
  } else if (
    (cmd === "unlock" && result === true) ||
    cmd === "switch_account" ||
    cmd === "finalize_account" ||
    cmd === "restore_account"
  ) {
    suppressAutoUnlockTouch = false;
  }
  return result;
}

/** ブラウザ版で Vault バックアップを復元する。成功時はアカウント ID を返す。 */
export async function importVaultBackup(bytes: Uint8Array, password: string): Promise<string> {
  start();
  await ready;
  if (!worker || fatal) throw fatal ?? "エンジンを起動できませんでした";
  const account = await new Promise<string>((resolve, reject) => {
    seq += 1;
    const id = seq;
    pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
    const buf: ArrayBuffer =
      bytes.buffer instanceof ArrayBuffer &&
      bytes.byteOffset === 0 &&
      bytes.byteLength === bytes.buffer.byteLength
        ? bytes.buffer
        : bytes.slice().buffer;
    noteForegroundActivity();
    highQueue.push({ kind: "import-vault", id, bytes: buf, password });
    pumpQueue();
  });
  suppressAutoUnlockTouch = false;
  return account;
}

async function sendAutoUnlock<T>(
  op: "enable" | "disable" | "status" | "consume",
  extra: { vaultFile?: string } = {},
): Promise<T> {
  start();
  await ready;
  if (!worker || fatal) throw fatal ?? "エンジンを起動できませんでした";
  return new Promise<T>((resolve, reject) => {
    seq += 1;
    const id = seq;
    pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
    noteForegroundActivity();
    highQueue.push({ kind: "auto-unlock", id, op, ...extra });
    pumpQueue();
  });
}

export function webAutoUnlockStatus(vaultFile: string): Promise<{ enabled: boolean; vaultFile: string; vaultFiles: string[] }> {
  return sendAutoUnlock("status", { vaultFile });
}

export async function webAutoUnlockEnable(): Promise<{ enabled: boolean; vaultFile: string }> {
  const res = await sendAutoUnlock<{ enabled: boolean; vaultFile: string }>("enable");
  suppressAutoUnlockTouch = false;
  return res;
}

export function webAutoUnlockDisable(vaultFile?: string): Promise<void> {
  if (!vaultFile) suppressAutoUnlockTouch = true;
  return sendAutoUnlock("disable", { vaultFile });
}

export async function webAutoUnlockConsume(
  vaultFile: string,
): Promise<{ ok: boolean; reason: string; retryable: boolean }> {
  const res = await sendAutoUnlock<{ ok: boolean; reason: string; retryable: boolean }>("consume", {
    vaultFile,
  });
  if (res.ok) suppressAutoUnlockTouch = false;
  return res;
}

/** タブを離れた・閉じた時刻を Worker 側 IndexedDB に記録するフックを登録する。
 *  非表示へ移った時点で一度記録し、非表示のまま閉じられた場合は pagehide /
 *  beforeunload で実際に閉じた時点へ更新する(Android のタブ切り替え・終了対策)。
 *  また lock_app / 全件 disable が発行された直後は、再読み込み等の beforeunload が
 *  キュー内のロック処理より先に閉鎖時刻を上書きしないよう記録を抑止する。 */
let lifecycleBound = false;
let suppressAutoUnlockTouch = false;
export function webAutoUnlockBindLifecycle(): void {
  if (lifecycleBound || typeof window === "undefined") return;
  lifecycleBound = true;
  let touchedWhileHidden = false;
  const postTouch = () => {
    if (!worker || suppressAutoUnlockTouch) return;
    worker.postMessage({ type: "auto-unlock-touch" });
  };
  const touchHidden = () => {
    if (touchedWhileHidden) return;
    touchedWhileHidden = true;
    postTouch();
  };
  if (typeof document !== "undefined") {
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "hidden") {
        touchHidden();
      } else {
        touchedWhileHidden = false;
      }
    });
  }
  window.addEventListener("pageshow", () => {
    touchedWhileHidden = false;
  });
  // 非表示のまま閉じられる場合(Android 等)は、実際に閉じた時点で closed_at を
  // 更新する。隠れたときの時刻のままだと、長時間バックグラウンドに置いた後に
  // 閉じただけで自動ロック時間を超過した扱いになる。
  const touchOnUnload = () => postTouch();
  window.addEventListener("pagehide", touchOnUnload);
  window.addEventListener("beforeunload", touchOnUnload);
}


/** 保存領域(OPFS)を初期化してページを再読み込みする。
 *  ワーカーに同期ハンドルを閉じさせてからディレクトリを消す — ハンドルを保持した
 *  ままだと削除できず、ブラウザのサイトデータ消去も確実に働かないため、壊れた状態からの
 *  回復はこの経路だけが確実。アカウントのデータは失われる(呼び出し側で利用者に確認すること)。 */
export async function resetWebStorage(): Promise<void> {
  start();
  if (worker) {
    const w = worker;
    await new Promise<void>((resolve) => {
      const finish = () => {
        clearTimeout(timer);
        w.removeEventListener("message", onMsg);
        resolve();
      };
      const onMsg = (e: MessageEvent) => {
        if (e.data?.type === "reset-done") finish();
      };
      const timer = setTimeout(finish, 3000);
      w.addEventListener("message", onMsg);
      w.postMessage({ type: "reset" });
    });
  }
  try {
    const root = await navigator.storage.getDirectory();
    await root.removeEntry("kamelio", { recursive: true });
  } catch {
    // 消せなくても再読み込みは行う(別タブが保持している等。この場合は別タブを閉じる案内が出る)。
  }
  try {
    if (typeof indexedDB !== "undefined") {
      await new Promise<void>((resolve) => {
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          resolve();
        };
        const timer = setTimeout(finish, 2000);
        const del = indexedDB.deleteDatabase(AUTO_UNLOCK_DB_NAME);
        del.onsuccess = finish;
        del.onerror = finish;
        del.onblocked = finish;
      });
    }
  } catch {
    // 無くても再読み込みへ進む
  }
  window.location.reload();
}

/** Worker のエンジンからのイベントを購読する。戻り値で解除する。 */
export function webListen(event: string, cb: (payload: unknown) => void): () => void {
  start();
  let set = eventListeners.get(event);
  if (!set) {
    set = new Set();
    eventListeners.set(event, set);
  }
  set.add(cb);
  return () => {
    set.delete(cb);
    if (set.size === 0) eventListeners.delete(event);
  };
}

// 不具合の調査用: localStorage の kamelio-debug を "1" にすると、コンソールから
// `__kamelioDebug.invoke("poll_messages")` のようにコマンドを直接呼べる。
// (同じページのスクリプトはもともと Worker に何でも頼めるので、権限は増えない。)
try {
  if (localStorage.getItem("kamelio-debug") === "1") {
    (globalThis as unknown as { __kamelioDebug: unknown }).__kamelioDebug = { invoke: webInvoke };
  }
} catch {
  // localStorage が使えない環境
}
