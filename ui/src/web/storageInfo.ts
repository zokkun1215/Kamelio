// Web 版の保存領域の状態(永続化可否・使用量)と iOS の注意喚起用ヘルパー。

export interface WebStorageInfo {
  supported: boolean;
  persisted: boolean;
  usage: number | null;
  quota: number | null;
}

function storageManager(): StorageManager | null {
  if (typeof navigator === "undefined") return null;
  try {
    return (navigator as Navigator & { storage?: StorageManager }).storage ?? null;
  } catch {
    return null;
  }
}

export function isStandalonePwa(): boolean {
  if (typeof window === "undefined") return false;
  try {
    if (window.matchMedia("(display-mode: standalone)").matches) return true;
  } catch {
    // matchMedia 非対応
  }
  const nav = window.navigator as Navigator & { standalone?: boolean };
  return nav.standalone === true;
}

export function isIosDevice(): boolean {
  if (typeof navigator === "undefined") return false;
  if (/iP(hone|ad|od)/.test(navigator.userAgent)) return true;
  // iPadOS 13+ の Safari は MacIntel + マルチタッチとして UA を偽装する。
  return navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1;
}

export function isIosBrowserNotInstalled(): boolean {
  return isIosDevice() && !isStandalonePwa();
}

export async function getWebStorageInfo(): Promise<WebStorageInfo> {
  const sm = storageManager();
  if (!sm) return { supported: false, persisted: false, usage: null, quota: null };
  const supported = typeof sm.persisted === "function" || typeof sm.estimate === "function";
  if (!supported) return { supported: false, persisted: false, usage: null, quota: null };
  let persisted = false;
  try {
    if (typeof sm.persisted === "function") persisted = await sm.persisted();
  } catch {
    // 取得できない環境では未永続として扱う
  }
  let usage: number | null = null;
  let quota: number | null = null;
  try {
    if (typeof sm.estimate === "function") {
      const est = await sm.estimate();
      if (typeof est.usage === "number") usage = est.usage;
      if (typeof est.quota === "number") quota = est.quota;
    }
  } catch {
    // 使用量は補助情報
  }
  return { supported: true, persisted, usage, quota };
}

/** 保存領域の永続化をブラウザへ要求する(自動削除の対象から外れやすくする)。 */
export async function requestPersistentStorage(): Promise<boolean> {
  const sm = storageManager();
  if (!sm || typeof sm.persist !== "function") return false;
  try {
    return await sm.persist();
  } catch {
    return false;
  }
}

export function formatBytes(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n) || n < 0) return "不明";
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}
