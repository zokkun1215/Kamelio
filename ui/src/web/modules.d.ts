/// <reference types="vite/client" />
// ビルド時の別名(vite.config.ts の resolve.alias)で差し替わるモジュールの型。

declare module "kamelio:web-engine" {
  /** ブラウザ版のエンジンでコマンドを実行する(web 以外のビルドでは常に失敗)。 */
  export function webInvoke(
    cmd: string,
    args?: Record<string, unknown>,
    priority?: "high" | "normal" | "background",
  ): Promise<unknown>;
  export function webListen(event: string, cb: (payload: unknown) => void): () => void;
  /** 保存領域(OPFS)を初期化してページを再読み込みする。アカウントのデータはすべて失われる。 */
  export function resetWebStorage(): Promise<void>;
  /** 集め終えた暗号文をワーカーで復号・検証する(ciphertext は転移する)。 */
  export function decryptMediaBinary(ref: string, ciphertext: Uint8Array): Promise<Uint8Array>;
  /** 配信元ノードの基底 URL(末尾 /)。静的ホスティング・開発サーバーでは null。 */
  export function gatewayBase(): string | null;
  /** そのノードへの直近の RPC 失敗理由(成功したら消える)。無ければ null。 */
  export function webRpcStatus(addr: string): { reason: string; at: number } | null;
  /** ブラウザ版で Vault バックアップを復元する。成功時はアカウント ID を返す。 */
  export function importVaultBackup(bytes: Uint8Array, password: string): Promise<string>;
}

// wasm-bindgen(--target web)が生成する糊(src/web/pkg/kamelio_web.js)。
declare module "kamelio:wasm" {
  export default function init(input?: { module_or_path?: unknown }): Promise<unknown>;
  export function kamelio_start(isolated: boolean, seed: string): void;
  export function kamelio_configure_platform(isolated: boolean, seed: string): void;
  export function kamelio_invoke(cmd: string, argsJson: string): string;
  export function kamelio_run_deferred(): void;
  export function kamelio_has_deferred(): boolean;
  /** 復号済みメディアの平文をバイト列で取り出す(無ければ空)。 */
  export function kamelio_take_media(r: string): Uint8Array<ArrayBuffer>;
  /** 用意した Vault バックアップの本体をバイト列で取り出す(prepare_vault_backup の後に呼ぶ)。 */
  export function kamelio_take_vault_backup(): Uint8Array<ArrayBuffer>;
  /** ブラウザ版で Vault バックアップを復元する。成功時はアカウント ID を返す。 */
  export function kamelio_import_vault_backup(bytes: Uint8Array, password: string): string;
  /** 集め終えた暗号文を参照にもとづいて復号・検証する(純粋な計算。失敗は例外)。 */
  export function kamelio_decrypt_media(r: string, ciphertext: Uint8Array): Uint8Array<ArrayBuffer>;
}
