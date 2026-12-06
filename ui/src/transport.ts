// エンジンの呼び出し口。実行環境ごとに経路だけを切り替える。
//
// - desktop / android: Tauri のコマンド(Rust のエンジンはアプリ本体の中)
// - web: ブラウザ内の Web Worker で動く WebAssembly のエンジン(src/web/)
// - mock: `npm run dev` のブラウザ開発(エンジンなし。backend.ts がモックを返す)
//
// どの経路もコマンド名と引数(camelCase)・戻り値の形は同じ。

import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import { webInvoke } from "kamelio:web-engine";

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

export function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (runtime() === "web") return webInvoke(cmd, args) as Promise<T>;
  return tauriInvoke<T>(cmd, args);
}
