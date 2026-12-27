// エンジンの呼び出し口。実行環境ごとに経路だけを切り替える。
//
// - desktop / android: Tauri のコマンド(Rust のエンジンはアプリ本体の中)
// - web: ブラウザ内の Web Worker で動く WebAssembly のエンジン(src/web/)
// - mock: `npm run dev` のブラウザ開発(エンジンなし。backend.ts がモックを返す)
//
// どの経路もコマンド名と引数(camelCase)・戻り値の形は同じ。

import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import {
  gatewayBase,
  importVaultBackup,
  webAutoUnlockBindLifecycle,
  webAutoUnlockConsume,
  webAutoUnlockDisable,
  webAutoUnlockEnable,
  webAutoUnlockStatus,
  webInvoke,
  webListen,
  resetWebStorage,
  webRpcStatus,
} from "kamelio:web-engine";

export type Runtime = "desktop" | "android" | "web" | "mock";

const WEB_BUILD = import.meta.env.MODE === "web";

export function runtime(): Runtime {
  if (typeof window !== "undefined" && "__TAURI_INTERNALS__" in window) {
    return /android/i.test(navigator.userAgent) ? "android" : "desktop";
  }
  return WEB_BUILD ? "web" : "mock";
}

/** 本物のエンジンがあるか(モックでないか)。 */
export const hasEngine = (): boolean => runtime() !== "mock";

export type InvokePriority = "high" | "normal" | "background";

export function invoke<T>(
  cmd: string,
  args?: Record<string, unknown>,
  priority?: InvokePriority,
): Promise<T> {
  if (runtime() === "web") return webInvoke(cmd, args, priority) as Promise<T>;
  return tauriInvoke<T>(cmd, args);
}

/** ブラウザ版の保存領域(OPFS)を初期化して再読み込みする。web 以外では何もしない。
 *  アカウントのデータはすべて失われる — 呼び出し側で利用者に必ず確認すること。 */
export async function resetWebAppStorage(): Promise<void> {
  if (runtime() !== "web") return;
  await resetWebStorage();
}

/** ブラウザ版の配信元ノード基底 URL(静的ホスティング等では null)。 */
export function webGatewayBase(): string | null {
  return gatewayBase();
}

/** ブラウザ版: そのノードへの直近の RPC 失敗理由(成功したら消える)。 */
export function webRpcErrorOf(addr: string): { reason: string; at: number } | null {
  if (runtime() !== "web") return null;
  return webRpcStatus(addr);
}

/** ブラウザ版で Vault バックアップを復元する。 */
export function webImportVaultBackup(bytes: Uint8Array, password: string): Promise<string> {
  return importVaultBackup(bytes, password);
}

export const webAutoUnlock = {
  status: webAutoUnlockStatus,
  enable: webAutoUnlockEnable,
  disable: webAutoUnlockDisable,
  consume: webAutoUnlockConsume,
  bindLifecycle: webAutoUnlockBindLifecycle,
};

/** エンジンからのイベントを購読する(デスクトップ/Android は Tauri、ブラウザ版は Worker)。 */
export async function listenEngineEvent<T>(event: string, cb: (payload: T) => void): Promise<() => void> {
  if (runtime() === "web") {
    return webListen(event, (payload) => cb(payload as T));
  }
  if (runtime() === "mock") return () => {};
  const { listen } = await import("@tauri-apps/api/event");
  return listen<T>(event, (e) => cb(e.payload));
}
