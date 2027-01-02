import { describe, expect, it, vi } from "vitest";

vi.mock("livekit-client/e2ee-worker?worker", () => ({ default: class {} }));
vi.mock("livekit-client", () => {
  const Track = {
    Source: { Microphone: "microphone", Camera: "camera" },
    Kind: { Audio: "audio", Video: "video" },
  };
  const RoomEvent = new Proxy({}, { get: (_t, key) => String(key) });
  const ConnectionState = {
    Connected: "connected",
    Reconnecting: "reconnecting",
    SignalReconnecting: "signalReconnecting",
    Disconnected: "disconnected",
  };
  class ExternalE2EEKeyProvider {}
  class Room {}
  return {
    ConnectionState,
    Encryption_Type: { GCM: "GCM" },
    ExternalE2EEKeyProvider,
    Room,
    RoomEvent,
    Track,
    facingModeFromLocalTrack: () => ({ facingMode: "user" }),
  };
});
vi.mock("./spaceBackground", () => ({
  backgroundKeepAliveAudioUrl: () => "data:audio/wav;base64,",
}));
vi.mock("./spaceNoise", () => ({
  SpaceNoiseSuppressor: class {
    sourceTrack?: MediaStreamTrack;
    processedTrack?: MediaStreamTrack;
  },
  readSpaceNoiseMode: () => "standard",
}));

import { SpaceAudioSession } from "./spaceAudio";

interface FakeTrack {
  kind: string;
  readyState: "live" | "ended";
  muted: boolean;
  listeners: Map<string, Set<() => void>>;
  addEventListener(type: string, fn: () => void): void;
  removeEventListener(type: string, fn: () => void): void;
  stop(): void;
  emit(type: string): void;
}

function makeTrack(kind: string): FakeTrack {
  const listeners = new Map<string, Set<() => void>>();
  const track: FakeTrack = {
    kind,
    readyState: "live",
    muted: false,
    listeners,
    addEventListener(type, fn) {
      let set = listeners.get(type);
      if (!set) {
        set = new Set();
        listeners.set(type, set);
      }
      set.add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
    stop() {
      track.readyState = "ended";
    },
    emit(type) {
      for (const fn of [...(listeners.get(type) ?? [])]) fn();
    },
  };
  return track;
}

interface FakeAudioTrack {
  mediaStreamTrack: MediaStreamTrack;
  setProcessor: (proc: { sourceTrack?: MediaStreamTrack; processedTrack?: MediaStreamTrack }) => Promise<void>;
}

interface FakePublication {
  isMuted: boolean;
  audioTrack: FakeAudioTrack;
}

describe("SpaceAudioSession mic source monitoring", () => {
  it("強めのノイズ抑制でミュート→解除しても現在の生トラックを監視し、処理済みトラックを生トラックとして扱わない", async () => {
    const rawTracks: FakeTrack[] = [];
    const processedTracks: FakeTrack[] = [];
    let pub: FakePublication | null = null;
    const localParticipant = {
      identity: "me",
      name: "Me",
      metadata: "",
      isSpeaking: false,
      audioTrackPublications: new Map(),
      videoTrackPublications: new Map(),
      getTrackPublication(source: string) {
        return source === "microphone" ? pub : undefined;
      },
      async setMicrophoneEnabled(enabled: boolean) {
        if (!enabled) {
          if (pub) pub.isMuted = true;
          return;
        }
        if (!pub) {
          const raw = makeTrack("raw");
          rawTracks.push(raw);
          const publication: FakePublication = {
            isMuted: false,
            audioTrack: {
              mediaStreamTrack: raw as unknown as MediaStreamTrack,
              async setProcessor(proc) {
                const processed = makeTrack("processed");
                processedTracks.push(processed);
                proc.sourceTrack = raw as unknown as MediaStreamTrack;
                proc.processedTrack = processed as unknown as MediaStreamTrack;
                publication.audioTrack.mediaStreamTrack = processed as unknown as MediaStreamTrack;
              },
            },
          };
          pub = publication;
          return;
        }
        // 既存パブリケーションを再利用する LiveKit の挙動: 古い処理済みトラックを止める。
        (pub.audioTrack.mediaStreamTrack as unknown as FakeTrack).stop();
        pub.isMuted = false;
      },
      async unpublishTrack() {
        pub = null;
      },
    };
    const room = {
      state: "connected",
      isE2EEEnabled: true,
      localParticipant,
      remoteParticipants: new Map(),
      async dispose() {},
    };
    const session = new SpaceAudioSession({
      roomId: "room",
      role: "speaker",
      identity: "me",
      name: "Me",
      noiseMode: "strong",
      callbacks: {
        onParticipants: vi.fn(),
        onConnection: vi.fn(),
        onAudioBlocked: vi.fn(),
        onE2ee: vi.fn(),
        onEncryptionError: vi.fn(),
        onKeyMismatch: vi.fn(),
        onChat: vi.fn(),
        onReaction: vi.fn(),
        onHostMuted: vi.fn(),
      },
    });
    (session as unknown as { room: typeof room }).room = room;

    await session.setMicrophoneEnabled(true);
    const internals = session as unknown as {
      micSourceTrack: MediaStreamTrack | null;
      appliedMicMode: string | null;
      pendingLocalMediaRecovery: boolean;
      cancelLocalMediaRecovery: () => void;
    };
    expect(rawTracks).toHaveLength(1);
    expect(internals.micSourceTrack).toBe(rawTracks[0] as unknown as MediaStreamTrack);
    expect(rawTracks[0].listeners.get("ended")?.size).toBe(1);

    await session.setMicrophoneEnabled(false);
    expect(internals.micSourceTrack).toBeNull();
    expect(internals.appliedMicMode).toBeNull();
    expect(rawTracks[0].listeners.get("ended")?.size ?? 0).toBe(0);

    await session.setMicrophoneEnabled(true);
    // 作り直されて新しい生トラックが監視対象になり、古い処理済みトラックではない。
    expect(rawTracks).toHaveLength(2);
    expect(processedTracks.length).toBeGreaterThanOrEqual(2);
    const currentRaw = rawTracks[1];
    expect(currentRaw.readyState).toBe("live");
    expect(internals.micSourceTrack).toBe(currentRaw as unknown as MediaStreamTrack);
    expect(internals.micSourceTrack).not.toBe(processedTracks[0] as unknown as MediaStreamTrack);
    expect(currentRaw.listeners.get("ended")?.size).toBe(1);
    expect(currentRaw.listeners.get("mute")?.size).toBe(1);
    const latestProcessed = processedTracks[processedTracks.length - 1];
    expect(latestProcessed.listeners.get("ended")?.size ?? 0).toBe(0);

    // 生トラックの中断イベントが監視に届く。
    currentRaw.muted = true;
    currentRaw.emit("mute");
    expect(internals.pendingLocalMediaRecovery).toBe(true);
    internals.cancelLocalMediaRecovery();
  });

  it("abortStaleMicrophone の待機中に新しいマイク状態へ代わったら古い後始末で消さない", async () => {
    let resolveOff: (() => void) | null = null;
    const offStarted = new Promise<void>((resolve) => {
      resolveOff = resolve;
    });
    const setMicrophoneEnabled = vi.fn(
      (enabled: boolean) =>
        new Promise<void>((resolve) => {
          if (!enabled) resolveOff?.();
          // 実際の stopping が完了するまで待たせる。
          resolveOff = () => resolve();
        }),
    );
    const room = {
      state: "connected",
      isE2EEEnabled: true,
      localParticipant: {
        identity: "me",
        name: "Me",
        metadata: "",
        isSpeaking: false,
        audioTrackPublications: new Map(),
        videoTrackPublications: new Map(),
        getTrackPublication: () => undefined,
        setMicrophoneEnabled,
      },
      remoteParticipants: new Map(),
      async dispose() {},
    };
    const session = new SpaceAudioSession({
      roomId: "room",
      role: "speaker",
      identity: "me",
      name: "Me",
      noiseMode: "strong",
      callbacks: {
        onParticipants: vi.fn(),
        onConnection: vi.fn(),
        onAudioBlocked: vi.fn(),
        onE2ee: vi.fn(),
        onEncryptionError: vi.fn(),
        onKeyMismatch: vi.fn(),
        onChat: vi.fn(),
        onReaction: vi.fn(),
        onHostMuted: vi.fn(),
      },
    });
    const internals = session as unknown as {
      room: typeof room | null;
      micSourceTrack: MediaStreamTrack | null;
      appliedMicMode: string | null;
      micOpSeq: number;
      abortStaleMicrophone: (r: typeof room) => Promise<void>;
    };
    internals.room = room;
    const oldTrack = makeTrack("old");
    const newTrack = makeTrack("new");
    internals.micSourceTrack = oldTrack as unknown as MediaStreamTrack;
    internals.appliedMicMode = "strong";
    internals.micOpSeq = 2;

    // setMicrophoneEnabled(false) を待っている間に、新しい操作が始まった状況。
    const pending = internals.abortStaleMicrophone(room);
    expect(setMicrophoneEnabled).toHaveBeenCalledWith(false);
    await offStarted;
    internals.micSourceTrack = newTrack as unknown as MediaStreamTrack;
    internals.appliedMicMode = "standard";
    internals.micOpSeq = 3;
    resolveOff!();
    await pending;

    // 古い中断処理は新しいマイク状態を消さない。
    expect(internals.micSourceTrack).toBe(newTrack as unknown as MediaStreamTrack);
    expect(internals.appliedMicMode).toBe("standard");
  });
});

describe("SpaceAudioSession setNoiseMode", () => {
  it("連続したノイズ設定変更で先の再構築が失敗しても、新しい選択を巻き戻さない", async () => {
    const micCalls: Array<{ enabled: boolean; options?: Record<string, unknown> }> = [];
    let failNextEnable = true;
    let pub: FakePublication | null = {
      isMuted: false,
      audioTrack: {
        mediaStreamTrack: makeTrack("initial") as unknown as MediaStreamTrack,
        async setProcessor() {},
      },
    };
    const localParticipant = {
      identity: "me",
      name: "Me",
      metadata: "",
      isSpeaking: false,
      audioTrackPublications: new Map(),
      videoTrackPublications: new Map(),
      getTrackPublication(source: string) {
        return source === "microphone" ? pub : undefined;
      },
      async setMicrophoneEnabled(enabled: boolean, options?: Record<string, unknown>) {
        micCalls.push({ enabled, options });
        if (enabled && failNextEnable) {
          failNextEnable = false;
          throw new Error("mic rebuild failed");
        }
        if (!enabled) {
          if (pub) pub.isMuted = true;
          return;
        }
        pub = {
          isMuted: false,
          audioTrack: {
            mediaStreamTrack: makeTrack("raw") as unknown as MediaStreamTrack,
            async setProcessor() {},
          },
        };
      },
      async unpublishTrack() {
        pub = null;
      },
    };
    const room = {
      state: "connected",
      isE2EEEnabled: true,
      localParticipant,
      remoteParticipants: new Map(),
      async dispose() {},
    };
    const session = new SpaceAudioSession({
      roomId: "room",
      role: "speaker",
      identity: "me",
      name: "Me",
      noiseMode: "standard",
      callbacks: {
        onParticipants: vi.fn(),
        onConnection: vi.fn(),
        onAudioBlocked: vi.fn(),
        onE2ee: vi.fn(),
        onEncryptionError: vi.fn(),
        onKeyMismatch: vi.fn(),
        onChat: vi.fn(),
        onReaction: vi.fn(),
        onHostMuted: vi.fn(),
      },
    });
    (session as unknown as { room: typeof room }).room = room;

    const first = session.setNoiseMode("strong");
    const second = session.setNoiseMode("off");
    await expect(first).rejects.toThrow("mic rebuild failed");
    await second;

    const internals = session as unknown as { noiseMode: string };
    expect(internals.noiseMode).toBe("off");
    // 失敗後の旧設定復帰と後続の再構築の両方が、最新の "off" 設定を使う。
    expect(micCalls.length).toBeGreaterThanOrEqual(2);
    for (const call of micCalls.slice(1)) {
      expect(call.options).toMatchObject({
        noiseSuppression: false,
        voiceIsolation: false,
      });
    }
  });
});
