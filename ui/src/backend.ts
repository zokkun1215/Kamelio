// Tauri コマンドのブリッジ。Tauri 環境では実コマンドを呼び、
// ブラウザのみの開発(vite dev)ではモックで代替する。
// 秘密情報(パスワード・フレーズ)はすべてここを通り、
// UI 側の状態には残さない設計。

import { invoke } from "@tauri-apps/api/core";

export interface Status {
  onboarded: boolean;
  unlocked: boolean;
}

const inTauri = (): boolean =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export async function getStatus(): Promise<Status> {
  if (inTauri()) {
    return invoke<Status>("get_status");
  }
  return { onboarded: true, unlocked: true };
}

/// 新規アカウント作成。返り値はリカバリーフレーズ(表示専用・保持しない)。
export async function createAccount(): Promise<string> {
  if (inTauri()) {
    return invoke<string>("create_account");
  }
  // モックのフレーズ(ブラウザ開発用)
  return "mock recovery phrase for browser development only".repeat(2);
}

/// パスワード確定で Vault をシールして永続化。
export async function finalizeAccount(password: string): Promise<void> {
  if (inTauri()) {
    await invoke("finalize_account", { password });
  }
}

export async function restoreAccount(
  phrase: string,
  password: string,
): Promise<void> {
  if (inTauri()) {
    await invoke("restore_account", { phrase, password });
  }
}

export async function unlock(password: string): Promise<boolean> {
  if (inTauri()) {
    return invoke<boolean>("unlock", { password });
  }
  return true;
}

export async function lockApp(): Promise<void> {
  if (inTauri()) {
    await invoke("lock_app");
  }
}
