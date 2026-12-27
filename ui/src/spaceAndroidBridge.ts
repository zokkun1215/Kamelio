// Android アプリ版(Tauri Mobile)のネイティブ Foreground Service ブリッジ。
//
// MainActivity.kt が WebView へ注入する `window.__kamelioAndroidSpace` を通じて、
// - スペース参加中のメディア再生用 Foreground Service(MEDIA_PLAYBACK)の開始・更新・停止
// - 話者がマイクをオンにする直前の RECORD_AUDIO 権限確認と MICROPHONE FGS への昇格
// - 通知バーの「ミュート」「退出」操作の受信
// を行う。Web 版・デスクトップ版・テスト環境では安全な no-op として振る舞う。

import { runtime } from "./transport";

export interface NativeAndroidSpaceBridge {
  startOrUpdate(title: string, subtitle: string, micActive: boolean): void;
  stop(): void;
  prepareMicrophone(requestId: number, title: string, subtitle: string): void;
  requestNotificationPermission(): void;
}

declare global {
  interface Window {
    __kamelioAndroidSpace?: NativeAndroidSpaceBridge;
  }
}

export const ANDROID_MIC_PERMISSION_EVENT = "kamelio:android-mic-permission";
export const ANDROID_SPACE_ACTION_EVENT = "kamelio:android-space-action";

let nextMicRequestId = 1;

function getNativeBridge(): NativeAndroidSpaceBridge | null {
  if (runtime() !== "android") return null;
  if (typeof window === "undefined") return null;
  const bridge = window.__kamelioAndroidSpace;
  if (!bridge || typeof bridge.startOrUpdate !== "function") return null;
  return bridge;
}

export function isAndroidSpaceBridgeAvailable(): boolean {
  return getNativeBridge() !== null;
}

function buildNotificationText(opts: {
  title?: string;
  hostName?: string;
  micActive?: boolean;
}): { title: string; subtitle: string } {
  const title = (opts.title ?? "").trim() || "音声スペース";
  const host = (opts.hostName ?? "").trim();
  const status = opts.micActive ? "発言中（マイクオン）" : "音声スペースに参加中";
  const subtitle = host ? `${host}・${status}` : status;
  return { title, subtitle };
}

/** Android 13+ で常駐通知を表示するための通知権限を(未許可時のみ)確認する。 */
export function requestAndroidSpaceNotificationPermission(): void {
  const bridge = getNativeBridge();
  if (!bridge) return;
  try {
    bridge.requestNotificationPermission();
  } catch {
    // 通知権限が拒否・非対応でもスペース自体は継続できる。
  }
}

/**
 * Android の Foreground Service を現在のスペース参加状態と同期する。
 * active=false でサービス・WakeLock・AudioFocus をすべて停止する。
 */
export function syncAndroidSpaceService(opts: {
  active: boolean;
  title?: string;
  hostName?: string;
  micActive?: boolean;
}): void {
  const bridge = getNativeBridge();
  if (!bridge) return;
  try {
    if (!opts.active) {
      bridge.stop();
      return;
    }
    const { title, subtitle } = buildNotificationText(opts);
    bridge.startOrUpdate(title, subtitle, opts.micActive === true);
  } catch {
    // ネイティブ側の例外で JS のスペース画面を壊さない。
  }
}

/** どの画面(ロック・アカウント切替など)からでも安全に Android FGS を停止する。 */
export function stopAndroidSpaceService(): void {
  syncAndroidSpaceService({ active: false });
}

/**
 * 話者がマイクをオンにする直前(アプリがフォアグラウンドにある間)に呼び出す。
 * Android では RECORD_AUDIO 権限を確認・要求したうえで、Foreground Service を
 * MEDIA_PLAYBACK | MICROPHONE に昇格させてから getUserMedia に進める。
 * Android アプリ以外では常に true を返す。
 */
export function prepareAndroidSpaceMicrophone(opts?: {
  title?: string;
  hostName?: string;
  timeoutMs?: number;
}): Promise<boolean> {
  const bridge = getNativeBridge();
  if (!bridge) return Promise.resolve(true);
  const requestId = nextMicRequestId++;
  const timeoutMs = opts?.timeoutMs ?? 60_000;
  const { title, subtitle } = buildNotificationText({
    title: opts?.title,
    hostName: opts?.hostName,
    micActive: true,
  });

  return new Promise<boolean>((resolve) => {
    let settled = false;
    const finish = (granted: boolean) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      window.removeEventListener(ANDROID_MIC_PERMISSION_EVENT, onResult);
      resolve(granted);
    };
    const onResult = (event: Event) => {
      const detail = (event as CustomEvent<{ requestId?: number; granted?: boolean }>).detail;
      if (!detail || detail.requestId !== requestId) return;
      finish(detail.granted === true);
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    window.addEventListener(ANDROID_MIC_PERMISSION_EVENT, onResult);
    try {
      bridge.prepareMicrophone(requestId, title, subtitle);
    } catch {
      finish(false);
    }
  });
}

/** Android の常駐通知アクション(「ミュート」「退出」)を購読する。 */
export function subscribeAndroidSpaceActions(handlers: {
  onMute: () => void;
  onLeave: () => void;
}): () => void {
  if (typeof window === "undefined") return () => {};
  const onAction = (event: Event) => {
    const detail = (event as CustomEvent<{ action?: string }>).detail;
    if (detail?.action === "mute") {
      handlers.onMute();
    } else if (detail?.action === "leave") {
      handlers.onLeave();
    }
  };
  window.addEventListener(ANDROID_SPACE_ACTION_EVENT, onAction);
  return () => window.removeEventListener(ANDROID_SPACE_ACTION_EVENT, onAction);
}
