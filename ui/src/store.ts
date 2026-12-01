import { create } from "zustand";

// UI 全体の状態。スキャフォールド段階ではモック駆動。
// 実配線時は vaultLocked/onboarded が Tauri コマンドの実状態と同期する。

interface UiState {
  composeOpen: boolean;
  setComposeOpen: (open: boolean) => void;
  // オンボーディング・ロック状態(配線時に実態化)
  onboarded: boolean;
  unlocked: boolean;
  setOnboarded: (v: boolean) => void;
  setUnlocked: (v: boolean) => void;
}

export const useUiStore = create<UiState>((set) => ({
  composeOpen: false,
  setComposeOpen: (open) => set({ composeOpen: open }),
  // スキャフォールドでは最初からメイン画面を見せるため true 開始。
  // オンボーディング確認時は false に変えて遷移を確認できる。
  onboarded: true,
  unlocked: true,
  setOnboarded: (v) => set({ onboarded: v }),
  setUnlocked: (v) => set({ unlocked: v }),
}));
