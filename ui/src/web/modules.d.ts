/// <reference types="vite/client" />
// ビルド時の別名(vite.config.ts の resolve.alias)で差し替わるモジュールの型。

declare module "kamelio:web-engine" {
  /** ブラウザ版のエンジンでコマンドを実行する(web 以外のビルドでは常に失敗)。 */
  export function webInvoke(cmd: string, args?: Record<string, unknown>): Promise<unknown>;
  export function webListen(event: string, cb: (payload: unknown) => void): () => void;
  /** 保存領域(OPFS)を初期化してページを再読み込みする。アカウントのデータはすべて失われる。 */
  export function resetWebStorage(): Promise<void>;
  /** エンジンの起動に失敗していればその理由(起動前・成功時は null)。 */
  export function webEngineError(): string | null;
  /** 起動の完了(または失敗)を待つ。 */
  export function webEngineReady(): Promise<void>;
}

// wasm-bindgen(--target web)が生成する糊(src/web/pkg/kamelio_web.js)。
declare module "kamelio:wasm" {
  export default function init(input?: { module_or_path?: unknown }): Promise<unknown>;
  export function kamelio_start(isolated: boolean, seed: string, onionRelay: boolean): void;
  export function kamelio_invoke(cmd: string, argsJson: string): string;
  export function kamelio_run_deferred(): void;
}
