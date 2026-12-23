// 音声スペースをバックグラウンド(別アプリ・カメラ起動中)でも維持するための補助。
//
// 受信音声が無い時間帯でもブラウザ/OS に「再生中のメディア」として認識させる
// 極小振幅のループ WAV を生成する。あわせて対応ブラウザでは Screen Wake Lock を
// 使って、スペース表示中に画面がスリープしないようにする。

let cachedKeepAliveUrl: string | null = null;

function writeAscii(view: DataView, offset: number, text: string): void {
  for (let i = 0; i < text.length; i += 1) {
    view.setUint8(offset + i, text.charCodeAt(i));
  }
}

/**
 * バックグラウンド維持用の極小振幅(16bit PCM の 0/1 LSB = 聴覚上は無音)ループ WAV の
 * data URL。完全な無音より再生中のメディアとして扱われやすい。生成結果はキャッシュする。
 */
export function backgroundKeepAliveAudioUrl(): string {
  if (cachedKeepAliveUrl) return cachedKeepAliveUrl;
  const sampleRate = 8000;
  const seconds = 0.5;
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
