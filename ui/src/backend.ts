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

/// パスワードを忘れたときのやり直し。ロック中に限り、この端末の保存データを消去する。
export async function resetDevice(): Promise<void> {
  if (inTauri()) {
    await invoke("reset_device");
  }
}

/// 新規アカウント作成。返り値はリカバリーフレーズ(表示専用・保持しない)。
export async function createAccount(): Promise<string> {
  if (inTauri()) {
    return invoke<string>("create_account");
  }
  // モックのフレーズ(ブラウザ開発用。実在の BIP-39 語で 24 語)
  return [
    "abandon", "ability", "able", "about", "above", "absent",
    "absorb", "abstract", "absurd", "abuse", "access", "accident",
    "account", "accuse", "achieve", "acid", "acoustic", "acquire",
    "across", "act", "action", "actor", "actress", "actual",
  ].join(" ");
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

/// オンボーディングの中断。作成途中のアカウント(鍵・フレーズ)をホスト側で破棄する。
export async function abandonOnboarding(): Promise<void> {
  if (inTauri()) {
    await invoke("abandon_onboarding");
  }
}

/// 自分のアカウント ID(16 進 64 文字)。ロック中などで取得できなければ null。
export async function getAccountId(mockId: string): Promise<string | null> {
  if (inTauri()) {
    try {
      return await invoke<string>("get_account_id");
    } catch {
      return null;
    }
  }
  return mockId;
}
