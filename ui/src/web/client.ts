// ブラウザ版: エンジン(WebAssembly)を動かす Web Worker との窓口。
//
// 鍵・Vault・暗号処理はすべて Worker の中に閉じ、ここはコマンドの受け渡しだけをする。
// 配信元が kamelio のノード(`/kamelio-node.json` に応答する)なら、そのノードを
// 中継口として使う(HTTPS のページから http:// のノードを直接は呼べないため)。

type Pending = { resolve: (v: unknown) => void; reject: (e: unknown) => void };
type QueuedCall = { id: number; cmd: string; args: string; low: boolean };

// 単一スレッドの WASM Worker は 1 コマンドずつ同期 XHR で処理するため、
// 大量の画像取得や定期ポーリングがユーザーの操作(投稿・いいね・画面遷移)の
// 先頭に詰まらないよう、client 側で優先度付きキューにして 1 件ずつ渡す。
const LOW_PRIORITY_CMDS = new Set([
  "get_media",
  "reaction_counts",
  "poll_messages",
  "list_notifications",
  "get_badges",
  "sync_mod_lists_now",
  "get_discovered_nodes",
]);

let worker: Worker | null = null;
let seq = 0;
let workerBusy = false;
const highQueue: QueuedCall[] = [];
const lowQueue: QueuedCall[] = [];
const pending = new Map<number, Pending>();
const eventListeners = new Map<string, Set<(payload: unknown) => void>>();
let fatal: string | null = null;
let markReady: () => void = () => {};
const ready = new Promise<void>((r) => {
  markReady = r;
});

interface GatewayConfig {
  /** 配信元ノードの基底 URL(末尾 /)。ノードから配信されていなければ null。 */
  base: string | null;
  /** 配信元ノードが他ノードへの中継を許すか。 */
  relay: boolean;
  /** 配信元ノードが `.onion` ノードへの中継を許すか。 */
  onionRelay: boolean;
  /** 公式シードを使わない(配信元ノードの --web-isolated、または開発時の VITE_KAMELIO_ISOLATED=1)。 */
  isolated: boolean;
  /** 配信元ノードのアドレス(IP:ポート)。シードとして使う。 */
  seed: string | null;
}

const IP_PORT = /^(\d{1,3}(\.\d{1,3}){3}|\[[0-9a-fA-F:]+\]):\d{1,5}$/;

async function gatewayConfig(): Promise<GatewayConfig> {
  const devIsolated = import.meta.env.VITE_KAMELIO_ISOLATED === "1";
  try {
    const r = await fetch(new URL("kamelio-node.json", location.href), { cache: "no-store" });
    if (r.ok) {
      const j = await r.json();
      if (j && j.kamelio === 1) {
        const advertise = typeof j.advertise === "string" ? j.advertise : null;
        return {
          base: new URL(".", location.href).href,
          relay: j.gateway === true,
          onionRelay: j.gateway === true && j.onion_gateway === true,
          isolated: j.isolated === true || devIsolated,
          seed: advertise ?? (IP_PORT.test(location.host) ? location.host : null),
        };
      }
    }
  } catch {
    // ノードから配信されていない(開発サーバー・静的ホスティング)。
  }
  return { base: null, relay: false, onionRelay: false, isolated: devIsolated, seed: null };
}

function fail(reason: string) {
  fatal = reason;
  workerBusy = false;
  highQueue.length = 0;
  lowQueue.length = 0;
  for (const p of pending.values()) p.reject(reason);
  pending.clear();
  markReady();
}

function pumpQueue() {
  if (workerBusy || !worker || fatal) return;
  const next = highQueue.shift() ?? lowQueue.shift();
  if (!next) return;
  workerBusy = true;
  worker.postMessage({ type: "call", id: next.id, cmd: next.cmd, args: next.args });
}

function start() {
  if (worker) return;
  worker = new Worker(new URL("./engine.worker.ts", import.meta.url), { type: "module" });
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
      for (const cb of eventListeners.get(m.event) ?? []) cb(m.payload);
      return;
    }
    const p = pending.get(m?.id);
    if (!p) return;
    pending.delete(m.id);
    workerBusy = false;
    if (m.ok) p.resolve(m.value);
    else p.reject(m.error);
    pumpQueue();
  };
  worker.onerror = (e) => {
    fail(`エンジンを起動できませんでした: ${e.message || "unknown error"}`);
  };
  // 保存領域を勝手に消されないよう、ブラウザに永続化を求める(断られても動く)。
  try {
    void navigator.storage?.persist?.();
  } catch {
    // 非対応
  }
  void gatewayConfig().then((cfg) => worker?.postMessage({ type: "init", ...cfg }));
}

export async function webInvoke(cmd: string, args?: Record<string, unknown>): Promise<unknown> {
  start();
  await ready;
  if (fatal) throw fatal;
  return new Promise((resolve, reject) => {
    seq += 1;
    const id = seq;
    pending.set(id, { resolve, reject });
    const item: QueuedCall = {
      id,
      cmd,
      args: JSON.stringify(args ?? {}),
      low: LOW_PRIORITY_CMDS.has(cmd),
    };
    if (item.low) lowQueue.push(item);
    else highQueue.push(item);
    pumpQueue();
  });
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
      const timer = setTimeout(resolve, 3000);
      const onMsg = (e: MessageEvent) => {
        if (e.data?.type === "reset-done") {
          clearTimeout(timer);
          w.removeEventListener("message", onMsg);
          resolve();
        }
      };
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
