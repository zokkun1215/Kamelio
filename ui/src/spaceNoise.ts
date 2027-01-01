// 音声スペースのノイズキャンセル設定と、端末内の追加ノイズ抑制処理。
//
// 標準: ブラウザの noiseSuppression(＋エコーキャンセル・自動ゲイン)。
// 強め: ブラウザのノイズ抑制(対応ブラウザでは voiceIsolation も)に加え、
//       マイク入力を AudioWorklet でハイパス + 適応ノイズゲート + 高域の緩い低減。
// オフ: ノイズ抑制を切る(エコーキャンセル・自動ゲインは残す)。
// 設定は端末ローカルの localStorage に保存する(秘密情報ではない)。

// スペースの「強め」ノイズキャンセル用 AudioWorklet プロセッサ。
// Blob URL は CSP(script-src 'self')で遮断されるため、Vite の ?url&no-inline で
// 同一オリジンの静的アセットとして配信する。
import workletUrl from "./spaceNoiseWorklet.js?url&no-inline";

export type SpaceNoiseMode = "standard" | "strong" | "off";

const NOISE_STORAGE_KEY = "kamelio.spaces.noiseMode.v1";
let fallbackMode: SpaceNoiseMode | null = null;

function isNoiseMode(value: unknown): value is SpaceNoiseMode {
  return value === "standard" || value === "strong" || value === "off";
}

export function readSpaceNoiseMode(): SpaceNoiseMode {
  if (fallbackMode) return fallbackMode;
  try {
    const raw = typeof localStorage !== "undefined" ? localStorage.getItem(NOISE_STORAGE_KEY) : null;
    return isNoiseMode(raw) ? raw : "standard";
  } catch {
    return "standard";
  }
}

export function writeSpaceNoiseMode(mode: SpaceNoiseMode): void {
  if (!isNoiseMode(mode)) return;
  fallbackMode = mode;
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(NOISE_STORAGE_KEY, mode);
    }
  } catch {
    // localStorage が使えなくても同じタブ内では fallbackMode を使う。
  }
}

export const SPACE_NOISE_WORKLET_NAME = "kamelio-space-noise-gate";

interface SpaceNoiseProcessorOptions {
  audioContext: AudioContext;
  track: MediaStreamTrack;
}

/** 同じ AudioContext に同じ Worklet を二重登録しない(再登録は失敗しうる)。 */
const workletLoads = new WeakMap<AudioContext, Promise<void>>();

function ensureWorkletLoaded(ctx: AudioContext): Promise<void> {
  const existing = workletLoads.get(ctx);
  if (existing) return existing;
  const load = ctx.audioWorklet.addModule(workletUrl);
  workletLoads.set(ctx, load);
  load.catch(() => {
    if (workletLoads.get(ctx) === load) workletLoads.delete(ctx);
  });
  return load;
}

/**
 * LiveKit の TrackProcessor として使う AudioWorklet プロセッサ。
 * LocalAudioTrack.setProcessor が audioContext を用意して init/restart/destroy を呼ぶ。
 */
export class SpaceNoiseSuppressor {
  name = "kamelio-space-noise-suppressor";
  processedTrack?: MediaStreamTrack;
  /** 処理前の元マイクトラック。OS による中断・ミュート監視に使う。 */
  sourceTrack?: MediaStreamTrack;
  private source?: MediaStreamAudioSourceNode;
  private worklet?: AudioWorkletNode;
  private sink?: MediaStreamAudioDestinationNode;

  async init(opts: SpaceNoiseProcessorOptions): Promise<void> {
    const ctx = opts.audioContext;
    if (!ctx.audioWorklet || typeof AudioWorkletNode === "undefined") {
      throw new Error("AudioWorklet に対応していません");
    }
    this.cleanup();
    await ensureWorkletLoaded(ctx);
    let source: MediaStreamAudioSourceNode | null = null;
    let worklet: AudioWorkletNode | null = null;
    let sink: MediaStreamAudioDestinationNode | null = null;
    try {
      source = ctx.createMediaStreamSource(new MediaStream([opts.track]));
      worklet = new AudioWorkletNode(ctx, SPACE_NOISE_WORKLET_NAME, {
        numberOfInputs: 1,
        numberOfOutputs: 1,
        outputChannelCount: [1],
        channelCount: 1,
        channelCountMode: "explicit",
        channelInterpretation: "speakers",
      });
      sink = ctx.createMediaStreamDestination();
      sink.channelCount = 1;
      sink.channelCountMode = "explicit";
      sink.channelInterpretation = "speakers";
      source.connect(worklet);
      worklet.connect(sink);
      const processed = sink.stream.getAudioTracks()[0];
      if (!processed) throw new Error("処理済み音声トラックを作成できませんでした");
      if (ctx.state === "suspended") {
        // ユーザー操作由来の呼び出しで止まっている場合は再開する(失敗しても致命ではない)。
        await ctx.resume().catch(() => undefined);
      }
      this.source = source;
      this.worklet = worklet;
      this.sink = sink;
      this.sourceTrack = opts.track;
      this.processedTrack = processed;
    } catch (e) {
      try {
        source?.disconnect();
        worklet?.disconnect();
        sink?.stream.getTracks().forEach((t) => t.stop());
      } catch {
        // 途中の後片付け失敗は元のエラーを優先する。
      }
      throw e;
    }
  }

  async restart(opts: SpaceNoiseProcessorOptions): Promise<void> {
    this.cleanup();
    await this.init(opts);
  }

  async destroy(): Promise<void> {
    this.cleanup();
  }

  private cleanup(): void {
    try {
      this.source?.disconnect();
      this.worklet?.disconnect();
      this.processedTrack?.stop();
      this.sink?.stream.getTracks().forEach((t) => {
        if (t !== this.processedTrack) t.stop();
      });
    } catch {
      // 既に停止済みなら無視する。
    }
    this.source = undefined;
    this.worklet = undefined;
    this.sink = undefined;
    this.sourceTrack = undefined;
    this.processedTrack = undefined;
  }
}
