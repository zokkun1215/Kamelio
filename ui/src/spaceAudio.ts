// LiveKit を使った音声スペースの音声セッション(Web版オンリー)。
//
// E2EE は LiveKit の Insertable Streams 実装(RTCRtpScriptTransform / Worker)を
// 使い、ルーム鍵は必ず ExternalE2EEKeyProvider に ArrayBuffer で渡す。
// E2EE を有効にしないまま接続することはない(設定失敗・非対応ブラウザでは
// 接続前に中断する)。切断時は Worker ごと破棄する。

import {
  ConnectionState,
  ExternalE2EEKeyProvider,
  Room,
  RoomEvent,
  Track,
  type Participant,
  type RemoteTrack,
} from "livekit-client";
import E2EEWorker from "livekit-client/e2ee-worker?worker";
import { roomKeyBytes, type SpaceRole } from "./spaces";

export type SpaceConnectionUiState =
  | "connecting"
  | "connected"
  | "reconnecting"
  | "disconnected";

export interface SpaceAudioParticipant {
  identity: string;
  name: string;
  role: SpaceRole;
  isLocal: boolean;
  isSpeaking: boolean;
  micEnabled: boolean;
  hasAudio: boolean;
}

export interface SpaceAudioCallbacks {
  onParticipants: (participants: SpaceAudioParticipant[]) => void;
  onConnection: (state: SpaceConnectionUiState) => void;
  onAudioBlocked: (blocked: boolean) => void;
  onE2ee: (enabled: boolean) => void;
  onEncryptionError: (message: string) => void;
  /** 鍵世代の切り替え中に起きる復号失敗。状態をすぐ確認しにいくための合図。 */
  onKeyMismatch: () => void;
}

function parseRole(metadata: string | undefined): SpaceRole {
  if (!metadata) return "listener";
  try {
    const v: unknown = JSON.parse(metadata);
    if (v && typeof v === "object") {
      const role = (v as { role?: unknown }).role;
      if (role === "host" || role === "speaker" || role === "listener") return role;
    }
  } catch {
    // 未知の metadata はリスナー扱い(発言権限は LiveKit トークン側で制御済み)。
  }
  return "listener";
}

function participantView(p: Participant, localRole: SpaceRole, isLocal: boolean): SpaceAudioParticipant {
  let micEnabled = false;
  let hasAudio = false;
  try {
    for (const pub of p.audioTrackPublications.values()) {
      hasAudio = true;
      if (!pub.isMuted) micEnabled = true;
    }
  } catch {
    // 内部状態の過渡期は「マイクなし」として扱う。
  }
  const role = isLocal ? localRole : parseRole(p.metadata);
  return {
    identity: p.identity,
    name: p.name?.trim() || p.identity,
    role,
    isLocal,
    isSpeaking: p.isSpeaking,
    micEnabled,
    hasAudio,
  };
}

function connectionUiState(state: ConnectionState): SpaceConnectionUiState {
  switch (state) {
    case ConnectionState.Connected:
      return "connected";
    case ConnectionState.Reconnecting:
    case ConnectionState.SignalReconnecting:
      return "reconnecting";
    case ConnectionState.Disconnected:
      return "disconnected";
    default:
      return "connecting";
  }
}

export class SpaceAudioSession {
  private room: Room | null = null;
  private keyProvider: ExternalE2EEKeyProvider | null = null;
  private audioRoot: HTMLDivElement | null = null;
  private readonly callbacks: SpaceAudioCallbacks;
  private readonly localRole: SpaceRole;
  private readonly localIdentity: string;
  private localName: string;
  private disposed = false;
  private currentKeyHex = "";
  /** 鍵更新直後は旧世代のフレームが届くため、その間の復号失敗は通知しない。 */
  private keyGraceUntil = 0;

  constructor(opts: {
    role: SpaceRole;
    identity: string;
    name: string;
    callbacks: SpaceAudioCallbacks;
  }) {
    this.callbacks = opts.callbacks;
    this.localRole = opts.role;
    this.localIdentity = opts.identity;
    this.localName = opts.name;
  }

  private emitParticipants(): void {
    const room = this.room;
    if (!room) {
      this.callbacks.onParticipants([]);
      return;
    }
    const out: SpaceAudioParticipant[] = [];
    const local = participantView(room.localParticipant, this.localRole, true);
    // ローカルはトークンで決まる役割・名前を正とする。
    out.push({ ...local, identity: this.localIdentity, name: this.localName, role: this.localRole });
    for (const p of room.remoteParticipants.values()) {
      out.push(participantView(p, this.localRole, false));
    }
    out.sort((a, b) => {
      const rank = (r: SpaceRole) => (r === "host" ? 0 : r === "speaker" ? 1 : 2);
      const d = rank(a.role) - rank(b.role);
      if (d !== 0) return d;
      if (a.isSpeaking !== b.isSpeaking) return a.isSpeaking ? -1 : 1;
      return a.name.localeCompare(b.name, "ja");
    });
    this.callbacks.onParticipants(out);
  }

  /** ルーム鍵を設定した E2EE ルームへ接続する。E2EE なしでは接続しない。 */
  async connect(wsUrl: string, token: string, keyHex: string): Promise<void> {
    if (this.room) throw new Error("すでに接続しています");
    this.currentKeyHex = keyHex;
    const keyProvider = new ExternalE2EEKeyProvider();
    const worker = new E2EEWorker();
    this.keyProvider = keyProvider;
    this.audioRoot = document.createElement("div");
    this.audioRoot.setAttribute("data-kamelio-space-audio", "");
    this.audioRoot.style.display = "none";
    document.body.appendChild(this.audioRoot);

    const room = new Room({
      encryption: { keyProvider, worker },
      adaptiveStream: false,
      dynacast: false,
      stopLocalTrackOnUnpublish: true,
    });
    this.room = room;

    room.on(RoomEvent.ConnectionStateChanged, (state) => {
      this.callbacks.onConnection(connectionUiState(state));
      this.emitParticipants();
    });
    room.on(RoomEvent.Connected, () => {
      this.callbacks.onConnection("connected");
      this.callbacks.onE2ee(room.isE2EEEnabled);
      this.emitParticipants();
      // 自動再生ポリシーで止まった場合は UI の「音声を有効にする」で再開する。
      void room
        .startAudio()
        .then(() => this.callbacks.onAudioBlocked(!room.canPlaybackAudio))
        .catch(() => this.callbacks.onAudioBlocked(true));
    });
    room.on(RoomEvent.ParticipantEncryptionStatusChanged, (enabled, participant) => {
      if (participant === room.localParticipant) this.callbacks.onE2ee(enabled);
    });
    room.on(RoomEvent.Reconnecting, () => this.callbacks.onConnection("reconnecting"));
    room.on(RoomEvent.Reconnected, () => {
      this.callbacks.onConnection("connected");
      this.emitParticipants();
    });
    room.on(RoomEvent.Disconnected, () => {
      this.callbacks.onConnection("disconnected");
      this.emitParticipants();
    });
    room.on(RoomEvent.ParticipantConnected, () => this.emitParticipants());
    room.on(RoomEvent.ParticipantDisconnected, () => this.emitParticipants());
    room.on(RoomEvent.ActiveSpeakersChanged, () => this.emitParticipants());
    room.on(RoomEvent.TrackMuted, () => this.emitParticipants());
    room.on(RoomEvent.TrackUnmuted, () => this.emitParticipants());
    room.on(RoomEvent.LocalTrackPublished, () => this.emitParticipants());
    room.on(RoomEvent.LocalTrackUnpublished, () => this.emitParticipants());
    room.on(RoomEvent.ParticipantMetadataChanged, () => this.emitParticipants());
    room.on(RoomEvent.ParticipantNameChanged, () => this.emitParticipants());
    room.on(RoomEvent.TrackSubscribed, (track: RemoteTrack) => {
      if (track.kind === Track.Kind.Audio) {
        try {
          const el = track.attach();
          el.autoplay = true;
          el.setAttribute("playsinline", "true");
          this.audioRoot?.appendChild(el);
        } catch {
          this.callbacks.onEncryptionError("音声トラックを再生できませんでした");
        }
      }
      this.emitParticipants();
    });
    room.on(RoomEvent.TrackUnsubscribed, (track: RemoteTrack) => {
      try {
        track.detach();
      } catch {
        // すでに外れている場合は無視。
      }
      this.emitParticipants();
    });
    room.on(RoomEvent.EncryptionError, (err: Error) => {
      const detail = `${err?.name ?? ""} ${err?.message ?? ""}`;
      if (/decrypt|invalidkey|operationerror/i.test(detail)) {
        if (Date.now() < this.keyGraceUntil) return;
        // 旧鍵のフレームや鍵更新の途中。生の英語エラーは見せず、状態確認を促す。
        this.callbacks.onKeyMismatch();
        return;
      }
      // 暗号化処理そのものの異常。平文で送り続ける事故を防ぐためマイクを止める。
      this.callbacks.onEncryptionError("音声の暗号化処理でエラーが発生しました");
      if (this.room?.localParticipant.isMicrophoneEnabled) {
        void this.setMicrophoneEnabled(false).catch(() => undefined);
      }
    });

    this.callbacks.onConnection("connecting");
    try {
      // 公式手順: 鍵を設定 → E2EE を有効化 → 接続。
      await keyProvider.setKey(roomKeyBytes(keyHex));
      await room.setE2EEEnabled(true);
      await room.connect(wsUrl, token);
      if (this.disposed) {
        await room.dispose();
        return;
      }
      this.callbacks.onE2ee(room.isE2EEEnabled);
      this.emitParticipants();
    } catch (e) {
      this.callbacks.onE2ee(false);
      await this.disconnect();
      throw e;
    }
  }

  /** 世代更新で新しいルーム鍵へ切り替える。 */
  async updateKey(keyHex: string): Promise<void> {
    if (!this.room || !this.keyProvider) throw new Error("接続していません");
    if (keyHex === this.currentKeyHex) return;
    await this.keyProvider.setKey(roomKeyBytes(keyHex));
    this.currentKeyHex = keyHex;
    this.keyGraceUntil = Date.now() + 6000;
    this.callbacks.onEncryptionError("");
  }

  /** 話者・ホストのみ: マイクのオン/オフ。E2EE が有効でなければマイクを公開しない。 */
  async setMicrophoneEnabled(enabled: boolean): Promise<void> {
    if (!this.room) throw new Error("接続していません");
    if (enabled && !this.room.isE2EEEnabled) {
      throw new Error("E2EE が有効になるまでマイクを使用できません");
    }
    await this.room.localParticipant.setMicrophoneEnabled(enabled, {
      echoCancellation: true,
      noiseSuppression: true,
      autoGainControl: true,
    });
    this.emitParticipants();
  }

  /** ブラウザの自動再生制限を解除する(利用者操作の中で呼ぶ)。 */
  async startAudio(): Promise<void> {
    if (!this.room) return;
    await this.room.startAudio();
    this.callbacks.onAudioBlocked(!this.room.canPlaybackAudio);
  }

  async disconnect(): Promise<void> {
    if (this.disposed && !this.room) return;
    this.disposed = true;
    const room = this.room;
    this.room = null;
    this.keyProvider = null;
    this.currentKeyHex = "";
    this.keyGraceUntil = 0;
    if (room) {
      try {
        await room.dispose();
      } catch {
        // 切断時の後片付け失敗は無視(鍵・Worker は破棄済み)。
      }
    }
    this.audioRoot?.remove();
    this.audioRoot = null;
    this.callbacks.onParticipants([]);
    this.callbacks.onAudioBlocked(false);
  }
}
