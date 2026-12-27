// 音声スペースをバックグラウンド(別アプリ・カメラ起動中)でも維持するための補助。
//
// 受信音声が無い時間帯でもブラウザ/OS に「再生中のメディア」として認識させる
// 極小振幅のループ WAV を生成する。Android Chrome のメディア通知・バックグラウンド
// 再生サービス昇格条件(5 秒以上の連続再生)を確実に満たすよう 10 秒長にする。
// あわせて対応ブラウザでは Screen Wake Lock と Worker タイマーを使って、
// 非表示中も音声と状態ポーリング(鍵更新・役割変更・終了)を維持しやすくする。

import BackgroundTimerWorker from "./spaceBackgroundTimer.worker?worker";

let cachedKeepAliveUrl: string | null = null;

/** Android Chrome の MediaSession / バックグラウンド再生維持に必要な長さ(10 秒)。 */
export const KEEP_ALIVE_AUDIO_SECONDS = 10;

function writeAscii(view: DataView, offset: number, text: string): void {
  for (let i = 0; i < text.length; i += 1) {
    view.setUint8(offset + i, text.charCodeAt(i));
  }
}

/**
 * バックグラウンド維持用の極小振幅(16bit PCM の 0/1 LSB = 聴覚上は無音)ループ WAV の
 * data URL。完全な無音や極端に短い音声より Android Chrome のバックグラウンドメディア
 * 再生として扱われやすい。生成結果はキャッシュする。
 */
export function backgroundKeepAliveAudioUrl(): string {
  if (cachedKeepAliveUrl) return cachedKeepAliveUrl;
  const sampleRate = 8000;
  const seconds = KEEP_ALIVE_AUDIO_SECONDS;
  const sampleCount = Math.floor(sampleRate * seconds);
  const dataSize = sampleCount * 2; // 16-bit mono
  const buffer = new ArrayBuffer(44 + dataSize);
  const view = new DataView(buffer);
  writeAscii(view, 0, "RIFF");
  view.setUint32(4, 36 + dataSize, true);
  writeAscii(view, 8, "WAVE");
  writeAscii(view, 12, "fmt ");
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true); // PCM
  view.setUint16(22, 1, true); // mono
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, sampleRate * 2, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  writeAscii(view, 36, "data");
  view.setUint32(40, dataSize, true);
  for (let i = 0; i < sampleCount; i += 1) {
    // 0 と 1 LSB を交互に置く(-90dB 相当)。直流にならず、聴覚上は無音。
    view.setInt16(44 + i * 2, i % 2, true);
  }
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x4000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x4000));
  }
  cachedKeepAliveUrl = `data:audio/wav;base64,${btoa(binary)}`;
  return cachedKeepAliveUrl;
}

export interface ScreenWakeLockSentinelLike {
  readonly released?: boolean;
  release(): Promise<void>;
  addEventListener?(type: "release", listener: () => void): void;
}

export interface ScreenWakeLockApiLike {
  request(type: "screen"): Promise<ScreenWakeLockSentinelLike>;
}

/** 対応ブラウザなら Screen Wake Lock API を返す。 */
export function screenWakeLockApi(): ScreenWakeLockApiLike | null {
  if (typeof navigator === "undefined") return null;
  const nav = navigator as Navigator & { wakeLock?: ScreenWakeLockApiLike };
  return nav.wakeLock ?? null;
}

export interface BackgroundScheduler {
  schedule(fn: () => void, delayMs: number): () => void;
  dispose(): void;
}

/**
 * バックグラウンドタブでのタイマー間引きを抑えるタイマー。
 * Dedicated Worker を使える環境では Worker 側で setTimeout を回し、
 * Worker が使えない・失敗した場合は通常の setTimeout にフォールバックする。
 */
export function createBackgroundScheduler(): BackgroundScheduler {
  let disposed = false;
  let nextId = 1;
  let worker: Worker | null = null;
  const callbacks = new Map<number, { fn: () => void; dueAt: number }>();
  const fallbackTimers = new Map<number, ReturnType<typeof setTimeout>>();

  const cancelById = (id: number) => {
    const hadWorkerCb = callbacks.delete(id);
    if (hadWorkerCb && worker) {
      try {
        worker.postMessage({ type: "cancel", id });
      } catch {
        // 破棄済みなら無視
      }
    }
    const cur = fallbackTimers.get(id);
    if (cur !== undefined) {
      clearTimeout(cur);
      fallbackTimers.delete(id);
    }
  };

  const fallbackAll = () => {
    if (worker) {
      try {
        worker.terminate();
      } catch {
        // 終了済みなら無視
      }
      worker = null;
    }
    if (disposed) {
      callbacks.clear();
      return;
    }
    // Worker が途中で死んだ場合、待機中のコールバックを残余時間で通常タイマーへ逃がす。
    const now = Date.now();
    for (const [id, entry] of callbacks.entries()) {
      callbacks.delete(id);
      const remaining = Math.max(0, entry.dueAt - now);
      const t = setTimeout(() => {
        fallbackTimers.delete(id);
        if (!disposed) entry.fn();
      }, remaining);
      fallbackTimers.set(id, t);
    }
  };

  if (typeof Worker !== "undefined") {
    try {
      const w = new BackgroundTimerWorker();
      w.onmessage = (event: MessageEvent<{ type?: string; id?: number }>) => {
        if (disposed) return;
        const msg = event.data;
        if (msg?.type !== "fire" || typeof msg.id !== "number") return;
        const entry = callbacks.get(msg.id);
        if (!entry) return;
        callbacks.delete(msg.id);
        entry.fn();
      };
      w.onerror = () => fallbackAll();
      worker = w;
    } catch {
      worker = null;
    }
  }

  return {
    schedule(fn: () => void, delayMs: number): () => void {
      if (disposed) return () => {};
      const id = nextId++;
      const safeDelay = Math.max(0, Number(delayMs) || 0);
      if (worker) {
        callbacks.set(id, { fn, dueAt: Date.now() + safeDelay });
        try {
          worker.postMessage({ type: "schedule", id, delayMs: safeDelay });
          return () => cancelById(id);
        } catch {
          callbacks.delete(id);
          fallbackAll();
        }
      }
      const t = setTimeout(() => {
        fallbackTimers.delete(id);
        if (!disposed) fn();
      }, safeDelay);
      fallbackTimers.set(id, t);
      return () => cancelById(id);
    },
    dispose(): void {
      if (disposed) return;
      disposed = true;
      callbacks.clear();
      for (const t of fallbackTimers.values()) clearTimeout(t);
      fallbackTimers.clear();
      if (worker) {
        try {
          worker.terminate();
        } catch {
          // 無視
        }
        worker = null;
      }
    },
  };
}
