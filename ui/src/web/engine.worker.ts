// ブラウザ版のエンジン本体を動かす Web Worker。
//
// - 保存: OPFS(オリジン専用の保存領域)のファイル 2 つを同期アクセスハンドルで開き、
//   WebAssembly 側の仮想ファイルシステム(追記型)に読み書きさせる。書き込みは毎回
//   flush してから成功を返す(Vault の保存が確定してから送信する、という規律を保つ)。
//   同期アクセスハンドルは同時に 1 つしか開けないので、2 つ目のタブは起動できない。
// - 通信: ノードの HTTP 受け口へ同期 XHR(Worker 内では許される)。
// - コマンドは 1 つずつ順に実行し、応答を返した後に後回しの処理を実行する。

import init, { kamelio_configure_platform, kamelio_decrypt_media, kamelio_has_deferred, kamelio_import_vault_backup, kamelio_invoke, kamelio_run_deferred, kamelio_start, kamelio_take_media, kamelio_take_vault_backup } from "kamelio:wasm";

interface SyncHandle {
  getSize(): number;
  read(buf: Uint8Array, opts: { at: number }): number;
  write(buf: Uint8Array, opts: { at: number }): number;
  truncate(len: number): void;
  flush(): void;
  close(): void;
}

let handles: SyncHandle[] = [];
let gateway: string | null = null;
let relay = false;
/** 配信元ノードのアドレス(中継せず直接 /rpc を呼ぶ)。 */
let selfAddr: string | null = null;
let latestIsolated = false;
let started = false;
let dead: string | null = null;
/** メインスレッドの document が非表示か(可視性メッセージで更新)。 */
let latestHidden = false;
/** 現在実行中の WASM 呼び出しが非表示のタブで始まったか。 */
let hiddenDuringInvocation = false;
/** 直近の RPC が失敗したノード(成功したら解除する)。通信エラー理由を画面の診断に出す。 */
const rpcErrored = new Set<string>();
/**
 * 直近の `host_rpc` が null を返した理由の種別。
 * "" = 直接経路の失敗(ノード障害として記録してよい)、
 * "route-unavailable" = 通信経路未構成、"denied" = ゲートウェイが中継を拒否(ノード障害ではない)、
 * "transient" = 中継経路の一時的な失敗(中継の混雑・中継先への一時的な接続失敗で、ノード本体の障害とは限らない)。
 */
let lastRpcErrorKind = "";
/** 直前に成功した `host_rpc` の所要時間(ミリ秒)。失敗時や未実行は 0。 */
let lastRpcRttMs = 0;

const post = (m: unknown) => (self as unknown as Worker).postMessage(m);

function reportRpcOutcome(addr: string, reason: string | null) {
  if (reason === null) {
    if (!rpcErrored.delete(addr)) return;
    post({ type: "event", event: "kamelio:rpc-status", payload: { addr, ok: true } });
    return;
  }
  rpcErrored.add(addr);
  post({ type: "event", event: "kamelio:rpc-status", payload: { addr, ok: false, reason } });
}

/** ノードのアドレス(IP:ポート)から HTTP の受け口の URL を決める。 */
function rpcUrl(addr: string): string | null {
  // onion(.onion)は廃止した。
  if (/\.onion(:\d+)?$/i.test(addr)) return null;
  if (gateway) {
    const own = new URL(gateway).host;
    if (own === addr || selfAddr === addr) return `${gateway}rpc`;
    if (relay) return `${gateway}rpc?to=${encodeURIComponent(addr)}`;
  }
  // HTTPS ページから http:// ノードへは混在コンテンツで届かない。直接投げて
  // 失敗を積むのではなく、ゲートウェイの中継口経由でのみ接続する。
  if (self.location.protocol === "https:") return null;
  return `http://${addr}/rpc`;
}

(self as unknown as { __kamelioHost: unknown }).__kamelioHost = {
  storeRead(slot: number): Uint8Array {
    const h = handles[slot];
    const size = h.getSize();
    const buf = new Uint8Array(size);
    let off = 0;
    while (off < size) {
      const n = h.read(buf.subarray(off), { at: off });
      if (n <= 0) throw new Error("storage read failed");
      off += n;
    }
    return buf;
  },
  storeWrite(slot: number, at: number, data: Uint8Array): boolean {
    try {
      const h = handles[slot];
      let off = 0;
      while (off < data.length) {
        const n = h.write(data.subarray(off), { at: at + off });
        if (n <= 0) return false;
        off += n;
      }
      h.flush();
      return true;
    } catch {
      return false;
    }
  },
  storeTruncate(slot: number, len: number): boolean {
    try {
      handles[slot].truncate(len);
      handles[slot].flush();
      return true;
    } catch {
      return false;
    }
  },
  emit(event: string, payloadJson: string): void {
    try {
      post({ type: "event", event, payload: JSON.parse(payloadJson) });
    } catch {
      // 通知イベントの失敗でエンジン本体を止めない。
    }
  },
  /** ノードへの通信経路が構成されているか(ゲートウェイ未確定・非中継なら false)。 */
  routeAvailable(addr: string): boolean {
    return rpcUrl(addr) !== null;
  },
  /** 実行中の WASM 呼び出しがバックグラウンドのタブで始まったか。 */
  isInvocationHidden(): boolean {
    return hiddenDuringInvocation;
  },
  /** 直前の `rpc` が失敗した理由の種別(rust 側が失敗をノードの障害として記録するかの判定に使う)。 */
  lastRpcErrorKind(): string {
    return lastRpcErrorKind;
  },
  lastRpcRttMs(): number {
    return lastRpcRttMs;
  },
  rpc(addr: string, body: Uint8Array): Uint8Array | null {
    lastRpcRttMs = 0;
    const url = rpcUrl(addr);
    if (!url) {
      lastRpcErrorKind = "route-unavailable";
      reportRpcOutcome(addr, "route-unavailable");
      return null;
    }
    const viaRelay = url.includes("?to=");
    lastRpcErrorKind = "";
    const startedAt = performance.now();
    try {
      const x = new XMLHttpRequest();
      x.open("POST", url, false);
      x.responseType = "arraybuffer";
      // 中継(?to=)はゲートウェイ側が接続最大 4 秒 + フレーム最大 8 秒で 502 を返す。
      // それより少し長い 14 秒にして、中継先が届かないときは 502 で確実に区別できるようにする
      // (先にブラウザ側が切るとゲートウェイ本体の応答と区別できなくなる)。
      // 直接(/rpc)はモバイル回線で大きな取得に時間がかかっても途中で失敗扱いにしないよう長めに取る。
      x.timeout = viaRelay ? 14_000 : 15_000;
      // Content-Type を付けない(単純リクエストにして事前確認の往復を省く)。
      x.send(body.slice());
      if (x.status !== 200 || !(x.response instanceof ArrayBuffer)) {
        const statusText = typeof x.statusText === "string" ? x.statusText.slice(0, 40) : "";
        if (viaRelay) {
          // 403/400 等は中継先や中継設定に対する拒否(ノード本体の障害ではない)。
          // 502/503/504 や status 0 は中継経路の混雑・一時失敗の可能性がある。
          lastRpcErrorKind =
            x.status === 403 || x.status === 400 || x.status === 404 || x.status === 413 || x.status === 431
              ? "denied"
              : x.status === 502 || x.status === 503 || x.status === 504 || x.status === 0
                ? "transient"
                : "";
        }
        reportRpcOutcome(addr, x.status === 0 ? "no-response" : `HTTP ${x.status}${statusText ? " " + statusText : ""}`);
        return null;
      }
      lastRpcRttMs = Math.max(1, Math.min(0xffffffff, Math.round(performance.now() - startedAt)));
      reportRpcOutcome(addr, null);
      return new Uint8Array(x.response);
    } catch (e) {
      if (viaRelay) lastRpcErrorKind = "transient";
      const name =
        e && typeof e === "object" && "name" in e ? String((e as { name?: unknown }).name) : "";
      reportRpcOutcome(addr, name === "TimeoutError" ? "timeout" : `network error (${name || "error"})`);
      return null;
    }
  },
  nodeInfo(addr: string): Uint8Array | null {
    if (/\.onion(:\d+)?$/i.test(addr)) return null;
    const urls: string[] = [];
    if (gateway) {
      const own = new URL(gateway).host;
      if (own === addr || selfAddr === addr) urls.push(`${gateway}kamelio-node.json`);
      if (relay) urls.push(`${gateway}node-info?to=${encodeURIComponent(addr)}`);
    }
    // HTTPS のページからは混在コンテンツで直接 HTTP を読めないので、http の時だけ直接も試す。
    if (self.location.protocol !== "https:") urls.push(`http://${addr}/kamelio-node.json`);
    for (const url of urls) {
      const started = performance.now();
      try {
        const x = new XMLHttpRequest();
        x.open("GET", url, false);
        x.responseType = "arraybuffer";
        x.timeout = 2_500;
        x.send();
        if (x.status === 200 && x.response instanceof ArrayBuffer) {
          return new Uint8Array(x.response);
        }
        // ゲートウェイ自体が 502(上流到達不能)やタイムアウトで落ちた場合は同じ dead IP への直接フォールバックを省く。
        if (x.status === 502) break;
      } catch {
        if (performance.now() - started >= 2_200) break;
        // 次の経路を試す
      }
    }
    return null;
  },
};

function describe(err: unknown): string {
  if (err instanceof DOMException && err.name === "NoModificationAllowedError") {
    return "別のタブで kamelio が開いています。そちらを閉じてから再読み込みしてください";
  }
  if (err instanceof Error) return err.message;
  return String(err);
}

async function openStorage() {
  const storage = navigator.storage as StorageManager | undefined;
  if (!storage?.getDirectory) {
    throw new Error("このブラウザは保存領域(OPFS)に対応していません。最新の Chrome・Edge・Firefox・Safari で開いてください");
  }
  const root = await storage.getDirectory();
  const dir = await root.getDirectoryHandle("kamelio", { create: true });
  const out: SyncHandle[] = [];
  for (const name of ["store-a.bin", "store-b.bin"]) {
    const fh = await dir.getFileHandle(name, { create: true });
    const create = (fh as unknown as { createSyncAccessHandle?: () => Promise<SyncHandle> }).createSyncAccessHandle;
    if (!create) {
      throw new Error("このブラウザは保存領域への同期書き込みに対応していません");
    }
    out.push(await create.call(fh));
  }
  handles = out;
}

/** WebAssembly が止まった(panic)ら、以後のコマンドはすべて断る。 */
function crashed(err: unknown): boolean {
  if (err instanceof WebAssembly.RuntimeError) {
    dead = "内部エラーでエンジンが停止しました。ページを再読み込みしてください";
    post({ type: "fatal", error: dead });
    return true;
  }
  return false;
}

let deferredTimer: ReturnType<typeof setTimeout> | undefined;
let initPromise: Promise<void> | null = null;
let resetting = false;

function clearDeferredTimer() {
  if (deferredTimer !== undefined) {
    clearTimeout(deferredTimer);
    deferredTimer = undefined;
  }
}

function closeAllHandles() {
  for (const h of handles) {
    try {
      h.close();
    } catch {
      // 既に閉じている等。続行。
    }
  }
  handles = [];
}

function scheduleDeferred(soon = false) {
  // 連続する UI コマンドの合間に重い裏同期が割り込まないよう、アイドル時間(800ms)を待つ。
  // ただし後回しのタスクがまだ残っている間の分割実行では、次のタスクを短い間隔(100ms)で回し、
  // 8 パス一括実行で前景コマンドを長時間塞いでいた従来の占有を防ぐ。
  clearDeferredTimer();
  deferredTimer = setTimeout(() => {
    deferredTimer = undefined;
    if (dead || resetting) return;
    hiddenDuringInvocation = latestHidden;
    let more = false;
    try {
      kamelio_run_deferred();
      more = kamelio_has_deferred();
    } catch (err) {
      crashed(err);
    } finally {
      hiddenDuringInvocation = false;
    }
    if (more && !dead && !resetting) {
      scheduleDeferred(true);
    }
  }, soon ? 100 : 800);
}

self.onmessage = async (e: MessageEvent) => {
  const m = e.data;
  if (m?.type === "visibility") {
    latestHidden = m.hidden === true;
    return;
  }
  if (m?.type === "init") {
    if (resetting) return;
    const runInit = async () => {
      try {
        gateway = typeof m.base === "string" ? m.base : null;
        relay = m.relay === true;
        selfAddr = typeof m.seed === "string" ? m.seed : null;
        latestIsolated = m.isolated === true;
        await Promise.all([openStorage(), init()]);
        if (resetting) {
          closeAllHandles();
          return;
        }
        // init の待機中に配信元設定の更新が届いていれば、そちらを反映する。
        kamelio_start(latestIsolated, selfAddr ?? "");
        started = true;
        post({ type: "ready" });
      } catch (err) {
        if (!resetting) {
          post({ type: "fatal", error: describe(err) });
        }
      }
    };
    initPromise = runInit();
    await initPromise;
    return;
  }
  // 配信元ノードの設定更新(起動時に取得できなかった場合の遅延取得)。
  if (m?.type === "gateway") {
    gateway = typeof m.base === "string" ? m.base : null;
    relay = m.relay === true;
    selfAddr = typeof m.seed === "string" ? m.seed : null;
    latestIsolated = m.isolated === true;
    if (started && !dead) {
      try {
        kamelio_configure_platform(latestIsolated, selfAddr ?? "");
      } catch (err) {
        crashed(err);
      }
    }
    return;
  }
  // 保存領域の初期化: 同期ハンドルを閉じる。ハンドルを保持したままだとブラウザの
  // サイトデータ消去も JS からの削除もできない(NoModificationAllowedError)ので、
  // ここで明示的に手放し、メインスレッド側でディレクトリを消して再読み込みする。
  // dead(エンジン停止)でも受け付ける — 壊れた状態からの回復経路なので。
  if (m?.type === "reset") {
    resetting = true;
    clearDeferredTimer();
    dead = "保存領域を初期化しています";
    if (initPromise) {
      try {
        await initPromise;
      } catch {
        // 初期化失敗でもハンドル解放へ進む
      }
    }
    closeAllHandles();
    post({ type: "reset-done" });
    return;
  }
  // メディア復号の側路: JS 側でノードの GET 配信から並列に集めた暗号文を復号する。
  // コマンドのキュー(優先度づけ)を通さないのは、ネットワークを使わない数ミリ秒の
  // 純粋な計算で、順番を他のコマンドと揃える必要がないため。検証(長さ・チャンク認証・
  // 平文ハッシュ・種類の一致)はエンジンの取得経路と同じだけ wasm 側で行われる。
  if (m?.type === "decrypt-media") {
    if (dead) {
      post({ type: "decrypt-media-result", id: m.id, ok: false, error: dead });
      return;
    }
    try {
      const bytes = kamelio_decrypt_media(m.ref, new Uint8Array(m.ciphertext));
      (self as unknown as Worker).postMessage(
        { type: "decrypt-media-result", id: m.id, ok: true, bytes },
        { transfer: [bytes.buffer] },
      );
    } catch (err) {
      if (crashed(err)) {
        post({ type: "decrypt-media-result", id: m.id, ok: false, error: dead });
        return;
      }
      post({ type: "decrypt-media-result", id: m.id, ok: false, error: String(err) });
    }
    return;
  }
  // Vault バックアップの復元: 選択されたバイト列を wasm のエンジンへ直接渡す。
  // ファイル本体は JSON を経由せず transferable で運ぶ。client 側のキューで直列化される。
  if (m?.type === "import-vault") {
    clearDeferredTimer();
    if (dead) {
      post({ type: "import-vault-result", id: m.id, ok: false, error: dead });
      return;
    }
    try {
      const account = kamelio_import_vault_backup(new Uint8Array(m.bytes), String(m.password ?? ""));
      post({ type: "import-vault-result", id: m.id, ok: true, value: account });
    } catch (err) {
      if (crashed(err)) {
        post({ type: "import-vault-result", id: m.id, ok: false, error: dead });
        return;
      }
      post({ type: "import-vault-result", id: m.id, ok: false, error: String(err) });
    }
    return;
  }
  if (m?.type !== "call") return;
  clearDeferredTimer();
  if (dead) {
    post({ id: m.id, ok: false, error: dead });
    return;
  }
  try {
    hiddenDuringInvocation = typeof m.hidden === "boolean" ? m.hidden : latestHidden;
    let out = "";
    try {
      out = kamelio_invoke(m.cmd, m.args);
    } finally {
      hiddenDuringInvocation = false;
    }
    const value = JSON.parse(out);
    // メディアのバッチ取得: 復号済みの平文は JSON ではなく Blob のまま添える。
    // base64 の data URL にするとエンコード・巨大文字列の JSON 解析・structured clone で
    // 何重にもコピーが走るため、バイト列を 1 回だけ複製して Blob に包んで渡す。
    if (m.cmd === "get_media_batch_meta" && Array.isArray(value)) {
      const blobs: Record<string, Blob> = {};
      for (const item of value) {
        if (item?.ok && typeof item.r === "string") {
          const bytes = kamelio_take_media(item.r);
          if (bytes.length > 0) {
            blobs[item.r] = new Blob([bytes], { type: typeof item.mime === "string" && item.mime ? item.mime : "application/octet-stream" });
          }
        }
      }
      post({ id: m.id, ok: true, value, blobs });
      scheduleDeferred();
      return;
    }
    // Vault バックアップの書き出し: 本体は JSON ではなくバイナリのまま添えて transfer する。
    if (m.cmd === "prepare_vault_backup") {
      const bytes = kamelio_take_vault_backup();
      (self as unknown as Worker).postMessage(
        { id: m.id, ok: true, value, backup: bytes.buffer },
        { transfer: [bytes.buffer] },
      );
      scheduleDeferred();
      return;
    }
    post({ id: m.id, ok: true, value });
  } catch (err) {
    if (crashed(err)) {
      post({ id: m.id, ok: false, error: dead });
      return;
    }
    post({ id: m.id, ok: false, error: String(err) });
  }
  scheduleDeferred();
};
