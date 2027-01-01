import { useSyncExternalStore } from "react";

// 外観(テーマ)の設定。Vault ではなく端末ローカル(localStorage)に保存し、
// ロック画面やオンボーディングにもロック解除前から反映する。
// 初回描画前の適用は ui/public/theme-init.js が同じキーを読んで行う。
export type ThemeMode = "dark" | "light" | "system";
export type ResolvedTheme = "dark" | "light";

export const THEME_STORAGE_KEY = "kamelio.theme";
export const DEFAULT_THEME_MODE: ThemeMode = "dark";

const LIGHT_QUERY = "(prefers-color-scheme: light)";
const THEME_COLORS: Record<ResolvedTheme, string> = {
  dark: "#000000",
  light: "#ffffff",
};

export function parseThemeMode(value: string | null | undefined): ThemeMode {
  return value === "light" || value === "system" || value === "dark"
    ? value
    : DEFAULT_THEME_MODE;
}

export function resolveTheme(mode: ThemeMode, prefersLight: boolean): ResolvedTheme {
  if (mode === "system") return prefersLight ? "light" : "dark";
  return mode;
}

type ThemeStorage = Pick<Storage, "getItem">;

export function readThemeMode(storage?: ThemeStorage | null): ThemeMode {
  try {
    const target =
      storage ?? (typeof localStorage !== "undefined" ? localStorage : null);
    return parseThemeMode(target?.getItem(THEME_STORAGE_KEY));
  } catch {
    return DEFAULT_THEME_MODE;
  }
}

function writeThemeMode(mode: ThemeMode): void {
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(THEME_STORAGE_KEY, mode);
    }
  } catch {
    // 保存領域が使えない環境ではメモリ上の選択だけを反映する
  }
}

function systemPrefersLight(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia(LIGHT_QUERY).matches;
}

function setMetaContent(selector: string, content: string): void {
  if (typeof document === "undefined") return;
  const el = document.querySelector<HTMLMetaElement>(selector);
  if (el) el.content = content;
}

export function applyTheme(resolved: ResolvedTheme): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.dataset.theme = resolved;
  root.style.colorScheme = resolved;
  setMetaContent('meta[name="theme-color"]', THEME_COLORS[resolved]);
  setMetaContent(
    'meta[name="apple-mobile-web-app-status-bar-style"]',
    resolved === "light" ? "default" : "black-translucent",
  );
}

let currentMode: ThemeMode = DEFAULT_THEME_MODE;
let initialized = false;
const listeners = new Set<() => void>();
let mediaQuery: MediaQueryList | null = null;

function resolveAndApply(): void {
  applyTheme(resolveTheme(currentMode, systemPrefersLight()));
}

function notify(): void {
  for (const listener of listeners) listener();
}

function bindSystemListener(): void {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
  if (mediaQuery) return;
  mediaQuery = window.matchMedia(LIGHT_QUERY);
  const onChange = () => {
    if (currentMode === "system") resolveAndApply();
  };
  if (typeof mediaQuery.addEventListener === "function") {
    mediaQuery.addEventListener("change", onChange);
  } else if (typeof mediaQuery.addListener === "function") {
    mediaQuery.addListener(onChange);
  }
}

export function initTheme(): void {
  if (typeof window === "undefined") return;
  currentMode = readThemeMode();
  resolveAndApply();
  if (initialized) return;
  initialized = true;
  bindSystemListener();
  window.addEventListener("storage", (event) => {
    if (event.key !== THEME_STORAGE_KEY && event.key !== null) return;
    currentMode =
      event.key === null ? DEFAULT_THEME_MODE : parseThemeMode(event.newValue);
    resolveAndApply();
    notify();
  });
}

export function getThemeMode(): ThemeMode {
  return currentMode;
}

export function setThemeMode(next: ThemeMode): void {
  const mode = parseThemeMode(next);
  currentMode = mode;
  writeThemeMode(mode);
  resolveAndApply();
  notify();
}

export function subscribeTheme(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function useThemeMode(): ThemeMode {
  return useSyncExternalStore(subscribeTheme, getThemeMode, () => DEFAULT_THEME_MODE);
}
