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
  /** この端末での自動解除(非抽出 CryptoKey ラップ)の有効状態。 */
  export function webAutoUnlockStatus(vaultFile: string): Promise<{ enabled: boolean; vaultFile: string; vaultFiles: string[] }>;
  /** アンロック中の Vault 鍵を非抽出 CryptoKey でラップして IndexedDB に保存する。 */
  export function webAutoUnlockEnable(): Promise<{ enabled: boolean; vaultFile: string }>;
  /** 自動解除用ラップを破棄する(vaultFile 省略で全件)。 */
  export function webAutoUnlockDisable(vaultFile?: string): Promise<void>;
  /** 保存済みラップでパスワードなしにアンロックする。できなければ false。 */
  export function webAutoUnlockConsume(
    vaultFile: string,
  ): Promise<{ ok: boolean; reason: string; retryable: boolean }>;
  /** タブを閉じた時刻を記録するためのフックを登録する。 */
  export function webAutoUnlockBindLifecycle(): void;
}

// wasm-bindgen(--target web)が生成する糊(src/web/pkg/kamelio_web.js)。
declare module "kamelio:wasm" {
  export default function init(input?: { module_or_path?: unknown }): Promise<unknown>;
  export function kamelio_start(isolated: boolean, seeds: string): void;
  export function kamelio_configure_platform(isolated: boolean, seeds: string): void;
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
  /** 自動解除用ラップのための Vault 鍵マテリアル(必ず暗号化して保存する)。 */
  export function kamelio_export_unlock_wrap_material(): Uint8Array<ArrayBuffer>;
  /** アクティブな Vault ファイル名(`requireUnlocked` が true ならアンロック中のみ返す)。 */
  export function kamelio_active_vault_file(requireUnlocked: boolean): string;
  /** ラップを開いたマテリアルでパスワードなしに Vault を開く。 */
  export function kamelio_unlock_with_vault_key(vaultFile: string, material: Uint8Array, closedAtMs: number): boolean;
}
