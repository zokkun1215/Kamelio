// LiveKit を使った音声スペースの音声セッション(Web版オンリー)。
//
// E2EE は LiveKit の Insertable Streams 実装(RTCRtpScriptTransform / Worker)を
// 使い、ルーム鍵は必ず ExternalE2EEKeyProvider に ArrayBuffer で渡す。
// E2EE を有効にしないまま接続することはない(設定失敗・非対応ブラウザでは
// 接続前に中断する)。切断時は Worker ごと破棄する。
//
// スペース内チャット・リアクション・ホストのミュート指示も同じ E2EE の
// データストリーム(テキストストリーム)で送る。受信側は暗号化種別が GCM の
// ストリームだけを受け付け、平文で届いたものは表示しない。

import {
  ConnectionState,
  Encryption_Type,
  ExternalE2EEKeyProvider,
  Room,
  RoomEvent,
  Track,
  facingModeFromLocalTrack,
  type Participant,
  type RemoteTrack,
} from "livekit-client";
import E2EEWorker from "livekit-client/e2ee-worker?worker";
import { roomKeyBytes, type SpaceRole } from "./spaces";
import { backgroundKeepAliveAudioUrl } from "./spaceBackground";
import {
  SpaceNoiseSuppressor,
  readSpaceNoiseMode,
  type SpaceNoiseMode,
} from "./spaceNoise";
import {
  SPACE_CHAT_TOPIC,
  SPACE_CONTROL_TOPIC,
  SPACE_REACTION_TOPIC,
  encodeSpaceControlMessage,
  normalizeSpaceChatText,
  normalizeSpaceReaction,
  parseSpaceControlMessage,
  readBoundedSealedEnvelope,
  validateIncomingSpaceChat,
  type SpaceChatMessage,
  type SpaceReactionEvent,
} from "./spaceChat";

export type SpaceConnectionUiState =
  | "connecting"
  | "connected"
  | "reconnecting"
  | "disconnected";

/**
 * 画面復帰直後などに OS が一時的に止めただけのローカルトラックを、すぐ
 * discard/再取得しないための猶予。再取得(release+recapture)は Android Chrome で
 * 再生音量のストリーム(通話/メディア)がずれる既知の不具合を起こすことがある。
 */
const TRACK_UNMUTE_GRACE_MS = 1500;

/** カメラの向き。内カメラ(自分向き)=user、外カメラ(周囲向き)=environment。 */
export type SpaceCameraFacing = "user" | "environment";

export interface SpaceAudioParticipant {
  identity: string;
  name: string;
  role: SpaceRole;
  /** 参加者のアカウント ID(metadata 由来。不明なら空)。 */
  account: string;
  /** プロフィールのアバター参照(metadata 由来。未設定なら空)。 */
  avatar: string;
  isLocal: boolean;
  isSpeaking: boolean;
  micEnabled: boolean;
  hasAudio: boolean;
  /** カメラ映像が有効なときの映像トラック(端末内プレビュー/受信用)。 */
  videoTrack?: MediaStreamTrack;
  /** ローカル端末のカメラの向き(実トラックから判定、不明なら選択中の向き)。 */
  cameraFacing?: SpaceCameraFacing;
}

/** ローカル映像トラックの実際のカメラ向きを推定する(判定不能なら内カメラとして扱う)。 */
function cameraFacingOf(track: MediaStreamTrack | undefined, fallback: SpaceCameraFacing): SpaceCameraFacing {
  if (!track) return fallback;
  try {
    // 判定不能時に要求した向きをそのまま採用すると、外カメラ非対応の端末で
    // 内カメラへフォールバックしても外カメラとして扱ってしまう。既定の内カメラに倒す。
    const result = facingModeFromLocalTrack(track);
    return result.facingMode === "environment" ? "environment" : "user";
  } catch {
    return "user";
  }
}

/** LiveKit participant metadata から役割・アカウント・アバター参照・共同ホストを読む。 */
function parseMetadata(metadata: string | undefined): {
  role: SpaceRole;
  account: string;
  avatar: string;
  cohost: boolean;
} {
  const fallback = { role: "listener" as SpaceRole, account: "", avatar: "", cohost: false };
  if (!metadata) return fallback;
  try {
    const v: unknown = JSON.parse(metadata);
    if (!v || typeof v !== "object") return fallback;
    const raw = v as { role?: unknown; account?: unknown; avatar?: unknown; cohost?: unknown };
    const role =
      raw.role === "host" || raw.role === "speaker" || raw.role === "listener"
        ? raw.role
        : "listener";
    const account =
      typeof raw.account === "string" && /^[0-9a-f]{64}$/i.test(raw.account)
        ? raw.account.toLowerCase()
        : "";
    const avatar =
      typeof raw.avatar === "string" &&
      raw.avatar.length <= 400 &&
      raw.avatar.startsWith("km1|image/")
        ? raw.avatar
        : "";
    return { role, account, avatar, cohost: raw.cohost === true };
  } catch {
    // 未知の metadata はリスナー扱い(発言権限は LiveKit トークン側で制御済み)。
    return fallback;
  }
}

function participantView(
  p: Participant,
  localRole: SpaceRole,
  isLocal: boolean,
  localAccount: string,
  localAvatar: string,
): SpaceAudioParticipant {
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
  let videoTrack: MediaStreamTrack | undefined;
  try {
    for (const pub of p.videoTrackPublications.values()) {
      if (pub.source !== Track.Source.Camera || pub.isMuted) continue;
      const track = pub.videoTrack?.mediaStreamTrack;
      if (track && track.readyState === "live") {
        videoTrack = track;
        break;
      }
    }
  } catch {
    // 過渡期の映像状態は「カメラなし」として扱う。
  }
  const meta = parseMetadata(p.metadata);
  return {
    identity: p.identity,
    name: p.name?.trim() || p.identity,
    role: isLocal ? localRole : meta.role,
    account: isLocal ? localAccount : meta.account,
    avatar: isLocal ? localAvatar : meta.avatar,
    isLocal,
    isSpeaking: p.isSpeaking,
    micEnabled,
    hasAudio,
    ...(videoTrack ? { videoTrack } : {}),
  };
}

export interface SpaceAudioCallbacks {
  onParticipants: (participants: SpaceAudioParticipant[]) => void;
  onConnection: (state: SpaceConnectionUiState) => void;
  onAudioBlocked: (blocked: boolean) => void;
  onE2ee: (enabled: boolean) => void;
  onEncryptionError: (message: string) => void;
  /** 鍵世代の切り替え中に起きる復号失敗。状態をすぐ確認しにいくための合図。 */
  onKeyMismatch: () => void;
  /** 接続中のスペース内チャット(自分が送ったものも含む)。 */
  onChat: (message: SpaceChatMessage) => void;
  /** 接続中のスペース内リアクション。 */
  onReaction: (reaction: SpaceReactionEvent) => void;
  /** ホストからミュート指示を受けてマイクを切った。 */
  onHostMuted: () => void;
  /** 強めの追加ノイズ抑制を開始できず、ブラウザ標準の抑制で継続する。 */
  onNoiseFallback?: () => void;
  /** バックグラウンド復帰後、OS に止められていたマイク/カメラを再取得できなかった。 */
  onLocalMediaError?: (kind: "mic" | "camera", error: unknown) => void;
  /** ローカルのマイク公開状態(オン/オフ)が変わった。Android FGS のマイク権限昇格・降格に使う。 */
  onLocalMicActiveChange?: (active: boolean) => void;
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

/** データストリームで受ける最大ペイロード。チャット上限 + 圧縮前後の余裕。 */
const DATA_STREAM_MAX_PAYLOAD_BYTES = 16 * 1024;
const DATA_STREAM_MAX_OPEN_STREAMS = 16;
const SEEN_STREAM_LIMIT = 512;
/** ルーム鍵からデータ用サブ鍵を導出するドメイン分離ラベル。 */
const DATA_KEY_DOMAIN = "kamelio-space-data-v1";

function bytesToB64u(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uToBytes(text: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return null;
  try {
    const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
    const binary = atob(padded);
    const buf = new ArrayBuffer(binary.length);
    const out = new Uint8Array(buf);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export class SpaceAudioSession {
  private room: Room | null = null;
  private keyProvider: ExternalE2EEKeyProvider | null = null;
  private audioRoot: HTMLDivElement | null = null;
  private readonly callbacks: SpaceAudioCallbacks;
  private readonly roomId: string;
  private localRole: SpaceRole;
  /** 共同ホスト権限(ミュート指示の送信許可)。 */
  private localCohost: boolean;
  private readonly localIdentity: string;
  private localName: string;
  private readonly localAccount: string;
  private readonly localAvatar: string;
  private disposed = false;
  private currentKeyHex = "";
  /** 接続・再接続・切断の世代。古い非同期処理が切断後に接続を復活させないために使う。 */
  private opSeq = 0;
  /** トークン再接続の多重実行防止。 */
  private switching = false;
  /** 鍵更新直後は旧世代のフレームが届くため、その間の復号失敗は通知しない。 */
  private keyGraceUntil = 0;
  /** 受信音声のローカル出力を一時停止しているか(接続・マイクは維持する)。 */
  private outputPaused = false;
  /** 同じ配信ストリームの重複表示を防ぐ(送信者 ID + ストリーム ID)。 */
  private readonly seenStreams = new Set<string>();
  /** 現在世代のルーム鍵から導出したデータ用 AES-GCM 鍵(用途別)。 */
  private dataKeys: { keyHex: string; keys: Map<string, CryptoKey> } | null = null;
  /** ノイズキャンセル設定(端末ローカル)。 */
  private noiseMode: SpaceNoiseMode;
  /** ノイズ設定の変更要求世代。古い要求の失敗で新しい選択を巻き戻さないために使う。 */
  private noiseModeSeq = 0;
  /** 現在公開中のマイクトラックを作ったときのノイズ設定(未作成なら null)。 */
  private appliedMicMode: SpaceNoiseMode | null = null;
  /** ノイズ抑制プロセッサ使用時も OS の中断を検知できるよう、処理前の生マイクトラックを保持する。 */
  private micSourceTrack: MediaStreamTrack | null = null;
  /** 利用者がマイク/カメラをオンにしている意図(バックグラウンド復帰時の再取得判定)。 */
  private wantMicrophone = false;
  private wantCamera = false;
  /** マイク/カメラ操作の世代。ホストミュート・OFF・切断で進め、進行中の古い処理を無効化する。 */
  private micOpSeq = 0;
  private cameraOpSeq = 0;
  /** 進行中(待機中含む)のマイク有効化の数。ホストミュート通知の判定に使う。 */
  private micEnabling = 0;
  private micQueue: Promise<void> = Promise.resolve();
  private cameraQueue: Promise<void> = Promise.resolve();
  /** 受信音声が無い間もバックグラウンド再生を維持する極小振幅ループ音声。 */
  private keepAliveAudio: HTMLAudioElement | null = null;
  private keepAliveCleanup: (() => void) | null = null;
  private keepAlivePauseRetries = 0;
  private lastKeepAliveResumeAt = 0;
  private lastEmittedMicActive = false;
  /** OS に停止されたローカルトラックの復帰待ち状態。 */
  private pendingLocalMediaRecovery = false;
  private localMediaRecoveryTimer: ReturnType<typeof setTimeout> | undefined;
  private localMediaRecoveryInFlight = false;
  private micTrackWatchCleanup: (() => void) | null = null;
  private cameraTrackWatchCleanup: (() => void) | null = null;
  /** 現在選択中のカメラの向き(既定は内カメラ)。 */
  private cameraFacing: SpaceCameraFacing = "user";
  /** カメラ映像の公開設定。スペースは音声中心なので低解像度・低ビットレートに絞る。 */
  private cameraCaptureOptions() {
    return {
      resolution: { width: 640, height: 360, frameRate: 15 },
      facingMode: this.cameraFacing,
    };
  }
  private readonly cameraPublishOptions = {
    videoCodec: "vp8" as const,
    videoEncoding: { maxBitrate: 300_000, maxFramerate: 15 },
    simulcast: false,
    backupCodec: false as const,
  };

  constructor(opts: {
    roomId: string;
    role: SpaceRole;
    identity: string;
    name: string;
    account?: string;
    avatar?: string;
    noiseMode?: SpaceNoiseMode;
    cohost?: boolean;
    callbacks: SpaceAudioCallbacks;
  }) {
    this.callbacks = opts.callbacks;
    this.roomId = opts.roomId;
    this.localRole = opts.role;
    this.localCohost = opts.cohost === true;
    this.localIdentity = opts.identity;
    this.localName = opts.name;
    this.localAccount = opts.account ?? "";
    this.localAvatar = opts.avatar ?? "";
    this.noiseMode = opts.noiseMode ?? readSpaceNoiseMode();
  }

  private dataAad(usage: string): Uint8Array<ArrayBuffer> {
    const encoded = new TextEncoder().encode(`${DATA_KEY_DOMAIN}|${this.roomId}|${usage}`);
    const buf = new ArrayBuffer(encoded.length);
    const out = new Uint8Array(buf);
    out.set(encoded);
    return out;
  }

  private async dataKeyFor(keyHex: string, usage: string): Promise<CryptoKey> {
    if (!this.dataKeys || this.dataKeys.keyHex !== keyHex) {
      this.dataKeys = { keyHex, keys: new Map() };
    }
    const cached = this.dataKeys.keys.get(usage);
    if (cached) return cached;
    const enc = new TextEncoder();
    // ルーム鍵を HKDF の入力鍵にし、用途(チャット/リアクション/制御)ごとに別鍵を導出する。
    const base = await crypto.subtle.importKey("raw", roomKeyBytes(keyHex), "HKDF", false, [
      "deriveKey",
    ]);
    const key = await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: enc.encode(`${DATA_KEY_DOMAIN}:${this.roomId}`),
        info: enc.encode(usage),
      },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    if (this.dataKeys?.keyHex === keyHex) this.dataKeys.keys.set(usage, key);
    return key;
  }

  /**
   * データストリームのペイロードをルーム鍵由来のサブ鍵で AEAD 包みする。
   * livekit-client 2.26.3 は送信側 EncryptedPacket に encryptionType を設定せず、
   * 受信 info.encryptionType だけでは暗号化判定が不確実なため、アプリ層でも
   * 認証付き暗号化して平文注入を拒否する(外側も LiveKit E2EE で暗号化される)。
   */
  private async sealData(usage: string, keyHex: string, plaintext: string): Promise<string> {
    const key = await this.dataKeyFor(keyHex, usage);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: this.dataAad(usage) },
      key,
      new TextEncoder().encode(plaintext),
    );
    return JSON.stringify({
      v: 1,
      n: bytesToB64u(iv),
      c: bytesToB64u(new Uint8Array(ct)),
    });
  }

  private async openData(usage: string, keyHex: string, raw: string): Promise<string | null> {
    if (raw.length > DATA_STREAM_MAX_PAYLOAD_BYTES) return null;
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return null;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const env = parsed as { v?: unknown; n?: unknown; c?: unknown };
    if (env.v !== 1 || typeof env.n !== "string" || typeof env.c !== "string") return null;
    const iv = b64uToBytes(env.n);
    const ct = b64uToBytes(env.c);
    if (!iv || iv.length !== 12 || !ct || ct.length < 16 || ct.length > DATA_STREAM_MAX_PAYLOAD_BYTES) {
      return null;
    }
    try {
      const key = await this.dataKeyFor(keyHex, usage);
      const plain = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: this.dataAad(usage) },
        key,
        ct,
      );
      return new TextDecoder("utf-8", { fatal: true }).decode(plain);
    } catch {
      return null;
    }
  }

  private isActive(room: Room): boolean {
    return !this.disposed && this.room === room;
  }

  /** 同じ種別の操作を直列化する(途中の世代交代で古い処理が新しい状態を上書きしない)。 */
  private withMicLock<T>(task: () => Promise<T>): Promise<T> {
    const run = this.micQueue.then(task, task);
    this.micQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private withCameraLock<T>(task: () => Promise<T>): Promise<T> {
    const run = this.cameraQueue.then(task, task);
    this.cameraQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private micOperationCurrent(room: Room, op: number): boolean {
    return this.isActive(room) && this.micOpSeq === op;
  }

  private cameraOperationCurrent(room: Room, op: number): boolean {
    return this.isActive(room) && this.cameraOpSeq === op;
  }

  private async abortStaleMicrophone(room: Room): Promise<void> {
    // 待機中に新しいルーム/マイク操作が始まりうるので世代を覚えておく。
    const micOp = this.micOpSeq;
    const roomOp = this.opSeq;
    try {
      await room.localParticipant.setMicrophoneEnabled(false);
    } catch {
      // 切断・停止済みなら無視。
    }
    if (!this.isActive(room) || this.opSeq !== roomOp || this.micOpSeq !== micOp) {
      // 新しいルーム・新しいマイク操作の状態を古い後始末で消さない。
      return;
    }
    // 中断した操作の処理済みトラックを生トラック監視として残さない。
    this.micSourceTrack = null;
    this.appliedMicMode = null;
  }

  private async abortStaleCamera(room: Room): Promise<void> {
    try {
      await room.localParticipant.setCameraEnabled(false);
    } catch {
      // 切断・停止済みなら無視。
    }
  }

  private markStreamSeen(from: string, id: string): boolean {
    const key = `${from}:${id}`;
    if (this.seenStreams.has(key)) return false;
    this.seenStreams.add(key);
    if (this.seenStreams.size > SEEN_STREAM_LIMIT) {
      const oldest = this.seenStreams.values().next().value;
      if (typeof oldest === "string") this.seenStreams.delete(oldest);
    }
    return true;
  }

  private emitParticipants(): void {
    const room = this.room;
    if (!room) {
      this.callbacks.onParticipants([]);
      return;
    }
    const out: SpaceAudioParticipant[] = [];
    const local = participantView(
      room.localParticipant,
      this.localRole,
      true,
      this.localAccount,
      this.localAvatar,
    );
    if (!this.switching && local.micEnabled !== this.lastEmittedMicActive) {
      this.lastEmittedMicActive = local.micEnabled;
      this.callbacks.onLocalMicActiveChange?.(local.micEnabled);
    }
    // ローカルはトークンで決まる役割・名前を正とする。
    out.push({
      ...local,
      identity: this.localIdentity,
      name: this.localName,
      role: this.localRole,
      account: this.localAccount,
      avatar: this.localAvatar,
      cameraFacing: cameraFacingOf(local.videoTrack, this.cameraFacing),
    });
    for (const p of room.remoteParticipants.values()) {
      out.push(participantView(p, this.localRole, false, "", ""));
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

  private registerDataStreamHandlers(room: Room): void {
    const readAndDecrypt = (
      reader: AsyncIterable<string>,
      usage: string,
    ): Promise<string | null> => {
      return (async () => {
        const raw = await readBoundedSealedEnvelope(reader, DATA_STREAM_MAX_PAYLOAD_BYTES);
        if (raw === null || !this.isActive(room)) return null;
        const keyHex = this.currentKeyHex;
        if (!keyHex) return null;
        const plain = await this.openData(usage, keyHex, raw);
        if (plain === null || !this.isActive(room)) return null;
        return plain;
      })();
    };

    room.registerTextStreamHandler(SPACE_CHAT_TOPIC, (reader, participant) => {
      void readAndDecrypt(reader, SPACE_CHAT_TOPIC)
        .then((plain) => {
          if (plain === null || !this.isActive(room)) return;
          const body = validateIncomingSpaceChat(plain);
          if (body === null) return;
          if (!this.markStreamSeen(participant.identity, reader.info.id)) return;
          const sender = room.getParticipantByIdentity(participant.identity);
          const meta = parseMetadata(sender?.metadata);
          this.callbacks.onChat({
            id: reader.info.id,
            from: participant.identity,
            role: meta.role,
            body,
            at: Date.now(),
            name: sender?.name?.trim().slice(0, 80) || participant.identity,
            account: meta.account,
            avatar: meta.avatar,
          });
        })
        .catch(() => undefined);
    });

    room.registerTextStreamHandler(SPACE_REACTION_TOPIC, (reader, participant) => {
      void readAndDecrypt(reader, SPACE_REACTION_TOPIC)
        .then((plain) => {
          if (plain === null || !this.isActive(room)) return;
          const emoji = normalizeSpaceReaction(plain);
          if (!emoji) return;
          if (!this.markStreamSeen(participant.identity, reader.info.id)) return;
          this.callbacks.onReaction({
            id: reader.info.id,
            from: participant.identity,
            emoji,
            at: Date.now(),
          });
        })
        .catch(() => undefined);
    });

    room.registerTextStreamHandler(SPACE_CONTROL_TOPIC, (reader, participant) => {
      void readAndDecrypt(reader, SPACE_CONTROL_TOPIC)
        .then((plain) => {
          if (plain === null || !this.isActive(room)) return;
          const control = parseSpaceControlMessage(plain);
          if (!control) return;
          // 制御メッセージの送信者がホストであることを LiveKit の署名済みトークン由来の
          // role メタデータで確かめる(参加者 identity は SFU が付ける)。
          const sender = room.getParticipantByIdentity(participant.identity);
          const senderMeta = parseMetadata(sender?.metadata);
          if (senderMeta.role !== "host" && !senderMeta.cohost) return;
          if (control.t === "mute" && this.localRole !== "host") {
            // 進行中のマイク有効化も世代で無効化してから必ずミュートする
            // (公開がまだ終わっていない window で isMicrophoneEnabled を見て
            // 無視すると、enable 完了後に live なマイクが残る)。
            // 有効化の途中でも「操作した」とみなし、ホストミュートを必ず伝える
            // (オフのままのリスナーには出さない)。
            const micEngaged =
              room.localParticipant.isMicrophoneEnabled || this.wantMicrophone || this.micEnabling > 0;
            void this.setMicrophoneEnabled(false).then(
              () => {
                if (micEngaged && this.isActive(room)) this.callbacks.onHostMuted();
              },
              () => {
                // 停止に失敗してもホストによるミュートは事実として伝える
                // (「マイクをもう一度オンにする」案内を誤って出さない)。
                if (micEngaged && this.isActive(room)) this.callbacks.onHostMuted();
              },
            );
          }
        })
        .catch(() => undefined);
    });
  }

  private async openRoom(
    wsUrl: string,
    token: string,
    keyHex: string,
    op: number,
  ): Promise<void> {
    if (this.disposed || this.opSeq !== op) throw new Error("切断されました");
    this.clearLocalTrackWatch("mic");
    this.clearLocalTrackWatch("camera");
    this.cancelLocalMediaRecovery();
    this.localMediaRecoveryInFlight = false;
    this.micOpSeq += 1;
    this.cameraOpSeq += 1;
    this.wantMicrophone = false;
    this.wantCamera = false;
    // 前のルームで待機中の操作(許可ダイアログ待ちなど)が新しいルームの操作を
    // ブロックしないよう、直列化キューを新しい世代へ切り替える。古いタスクは
    // room 世代の検査で無効化される。
    this.micQueue = Promise.resolve();
    this.cameraQueue = Promise.resolve();
    this.micEnabling = 0;
    this.micSourceTrack = null;
    this.appliedMicMode = null;
    const keyProvider = new ExternalE2EEKeyProvider();
    const worker = new E2EEWorker();
    this.keyProvider = keyProvider;
    this.audioRoot = document.createElement("div");
    this.audioRoot.setAttribute("data-kamelio-space-audio", "");
    this.audioRoot.setAttribute("aria-hidden", "true");
    // display:none ではなく画面外に置き、モバイルのバックグラウンド再生で
    // メディア要素が休止・破棄されにくくする。
    this.audioRoot.style.cssText =
      "position:fixed;left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden;opacity:0;pointer-events:none;";
    document.body.appendChild(this.audioRoot);
    const audioRoot = this.audioRoot;

    const room = new Room({
      encryption: { keyProvider, worker },
      adaptiveStream: false,
      dynacast: false,
      // ページ離脱時の LiveKit 既定の自動切断は `freeze`(タブの凍結)でも走り、
      // バックグラウンドから戻ったときに部屋が切断されたままになる。SPA の画面移動は
      // SpaceRoom の後片付けで disconnect し、タブ終了・再読み込みは WebSocket の
      // 切断でサーバーが検知するため、ここでは自動切断に任せない。
      disconnectOnPageLeave: false,
      stopLocalTrackOnUnpublish: true,
      // ミュート中もマイク端末のキャプチャを続けると、ブラウザ/OS の録音インジケータが
      // 点いたままになり他アプリもマイクを使えない。ミュート時は端末を解放し、解除時に再取得する。
      publishDefaults: { stopMicTrackOnMute: true },
      dataStream: {
        maxPayloadByteLength: DATA_STREAM_MAX_PAYLOAD_BYTES,
        maxOpenStreamsPerParticipant: DATA_STREAM_MAX_OPEN_STREAMS,
      },
    });
    this.room = room;
    this.clearKeepAlive();
    this.keepAliveAudio = this.createKeepAliveAudio(audioRoot, room);
    this.registerDataStreamHandlers(room);

    room.on(RoomEvent.ConnectionStateChanged, (state) => {
      if (!this.isActive(room)) return;
      this.callbacks.onConnection(connectionUiState(state));
      this.emitParticipants();
    });
    room.on(RoomEvent.Connected, () => {
      if (!this.isActive(room)) return;
      this.callbacks.onConnection("connected");
      this.callbacks.onE2ee(room.isE2EEEnabled);
      this.emitParticipants();
      if (this.pendingLocalMediaRecovery) void this.runLocalMediaRecovery();
      // 自動再生ポリシーで止まった場合は UI の「音声を有効にする」で再開する。
      // room.canPlaybackAudio は楽観的に true のままのことがあるため、実際の audio 要素の
      // 再生状態で判定する(下の emitAudioBlocked)。
      void room
        .startAudio()
        .then(() => {
          if (!this.isActive(room)) return;
          if (this.outputPaused) this.pauseAudioElements();
          this.playKeepAlive();
          this.emitAudioBlocked(room);
        })
        .catch(() => {
          if (this.isActive(room)) this.emitAudioBlocked(room);
        });
    });
    room.on(RoomEvent.AudioPlaybackStatusChanged, () => {
      if (!this.isActive(room)) return;
      if (this.outputPaused) {
        this.pauseAudioElements();
        this.callbacks.onAudioBlocked(false);
        return;
      }
      this.emitAudioBlocked(room);
    });
    room.on(RoomEvent.ParticipantEncryptionStatusChanged, (enabled, participant) => {
      if (!this.isActive(room)) return;
      if (participant === room.localParticipant) this.callbacks.onE2ee(enabled);
    });
    room.on(RoomEvent.Reconnecting, () => {
      if (!this.isActive(room)) return;
      this.callbacks.onConnection("reconnecting");
    });
    room.on(RoomEvent.Reconnected, () => {
      if (!this.isActive(room)) return;
      this.callbacks.onConnection("connected");
      this.emitParticipants();
      this.playKeepAlive();
      void this.ensureAudioPlayback().catch(() => undefined);
      if (this.pendingLocalMediaRecovery) void this.runLocalMediaRecovery();
    });
    room.on(RoomEvent.Disconnected, () => {
      if (!this.isActive(room)) return;
      this.stopKeepAlive();
      this.callbacks.onConnection("disconnected");
      this.emitParticipants();
    });
    room.on(RoomEvent.ParticipantConnected, () => {
      if (this.isActive(room)) this.emitParticipants();
    });
    room.on(RoomEvent.TrackPublished, () => {
      if (this.isActive(room)) this.emitParticipants();
    });
    room.on(RoomEvent.TrackUnpublished, () => {
      if (this.isActive(room)) this.emitParticipants();
    });
    room.on(RoomEvent.ParticipantDisconnected, () => {
      if (this.isActive(room)) this.emitParticipants();
    });
    room.on(RoomEvent.ActiveSpeakersChanged, () => {
      if (this.isActive(room)) this.emitParticipants();
    });
    room.on(RoomEvent.TrackMuted, () => {
      if (this.isActive(room)) this.emitParticipants();
    });
    room.on(RoomEvent.TrackUnmuted, () => {
      if (this.isActive(room)) this.emitParticipants();
    });
    room.on(RoomEvent.LocalTrackPublished, () => {
      if (this.isActive(room)) this.emitParticipants();
    });
    room.on(RoomEvent.LocalTrackUnpublished, () => {
      if (this.isActive(room)) this.emitParticipants();
    });
    room.on(RoomEvent.ParticipantMetadataChanged, () => {
      if (this.isActive(room)) this.emitParticipants();
    });
    room.on(RoomEvent.ParticipantNameChanged, () => {
      if (this.isActive(room)) this.emitParticipants();
    });
    room.on(RoomEvent.TrackSubscribed, (track: RemoteTrack) => {
      if (!this.isActive(room)) return;
      if (track.kind === Track.Kind.Audio) {
        try {
          const el = track.attach();
          el.autoplay = !this.outputPaused;
          el.setAttribute("playsinline", "true");
          // 再生の開始・停止に合わせて表示を追従させる(room.startAudio の完了や
          // AudioPlaybackStatusChanged の順序に依存して表示が消えないようにする)。
          el.onplaying = () => this.emitAudioBlocked(room);
          el.onpause = () => this.emitAudioBlocked(room);
          // LiveKit 内部の startAudio(AudioStreamAcquired 等)で再生されても、
          // 利用者が一時停止中なら音を出さない(outputPaused を要素側でも強制する)。
          const pauseIfPaused = () => {
            if (!this.isActive(room) || !this.outputPaused) return;
            try {
              el.pause();
            } catch {
              // すでに停止している場合等
            }
          };
          el.addEventListener("play", pauseIfPaused);
          el.addEventListener("playing", pauseIfPaused);
          audioRoot.appendChild(el);
          if (this.outputPaused) {
            try {
              el.pause();
            } catch {
              // 再生開始前の pause 失敗は無視(要素は DOM に残して後で再開する)。
            }
          } else {
            this.playRemoteAudioElement(room, el);
          }
        } catch {
          this.callbacks.onEncryptionError("音声を再生できませんでした");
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
      // LiveKit が先に内部で detach している場合があるため、DOM に残った空の
      // audio 要素もここで取り除く(放置すると再生状態の判定やメモリを圧迫する)。
      this.pruneDetachedAudioElements();
      if (this.isActive(room)) {
        this.emitParticipants();
        this.emitAudioBlocked(room);
      }
    });
    room.on(RoomEvent.EncryptionError, (err: Error) => {
      if (!this.isActive(room)) return;
      const detail = `${err?.name ?? ""} ${err?.message ?? ""}`;
      if (/decrypt|invalidkey|operationerror/i.test(detail)) {
        if (Date.now() < this.keyGraceUntil) return;
        // 旧鍵のフレームや鍵更新の途中。生の英語エラーは見せず、状態確認を促す。
        this.callbacks.onKeyMismatch();
        return;
      }
      // 暗号化処理そのものの異常。平文で送り続ける事故を防ぐためマイク・カメラを
      // 無条件に止める(取得中・公開中の状態に関わらず止め、希望状態もクリアする)。
      this.callbacks.onEncryptionError("音声・映像の暗号化処理でエラーが発生しました");
      this.wantMicrophone = false;
      this.wantCamera = false;
      this.micOpSeq += 1;
      this.cameraOpSeq += 1;
      void this.setMicrophoneEnabled(false).catch(() => undefined);
      void this.setCameraEnabled(false).catch(() => undefined);
    });

    this.callbacks.onConnection("connecting");
    try {
      // 公式手順: 鍵を設定 → E2EE を有効化 → 接続。
      await keyProvider.setKey(roomKeyBytes(keyHex));
      await room.setE2EEEnabled(true);
      await room.connect(wsUrl, token);
      if (this.disposed || this.opSeq !== op || this.room !== room) {
        await room.dispose();
        return;
      }
      this.callbacks.onE2ee(room.isE2EEEnabled);
      this.playKeepAlive();
      this.emitParticipants();
    } catch (e) {
      if (this.room === room) {
        this.room = null;
        this.keyProvider = null;
        if (this.audioRoot === audioRoot) {
          this.clearKeepAlive();
          audioRoot.remove();
          this.audioRoot = null;
        }
        this.clearLocalTrackWatch("mic");
        this.clearLocalTrackWatch("camera");
        this.cancelLocalMediaRecovery();
        this.callbacks.onE2ee(false);
      }
      try {
        await room.dispose();
      } catch {
        // 失敗した接続の後片付け。
      }
      throw e;
    }
  }

  /** ルーム鍵を設定した E2EE ルームへ接続する。E2EE なしでは接続しない。 */
  async connect(wsUrl: string, token: string, keyHex: string): Promise<void> {
    if (this.room) throw new Error("すでに接続しています");
    const op = ++this.opSeq;
    this.disposed = false;
    this.currentKeyHex = keyHex;
    try {
      await this.openRoom(wsUrl, token, keyHex, op);
    } catch (e) {
      if (this.opSeq === op) {
        this.disposed = true;
        this.currentKeyHex = "";
        this.keyProvider = null;
      }
      throw e;
    }
  }

  /**
   * 役割(リスナー⇔スピーカー)が変わったときに、同じルーム鍵のまま新しい
   * LiveKit トークンで接続し直す。古いルームのイベントは無視する。
   */
  async reconnectWithToken(
    wsUrl: string,
    token: string,
    role: SpaceRole,
    cohost?: boolean,
  ): Promise<void> {
    if (this.switching) throw new Error("役割を切り替え中です");
    const old = this.room;
    const keyHex = this.currentKeyHex;
    const previousRole = this.localRole;
    const previousCohost = this.localCohost;
    const nextCohost = cohost ?? this.localCohost;
    if (!keyHex) throw new Error("接続していません");
    if (this.disposed) throw new Error("切断されました");
    this.switching = true;
    const op = ++this.opSeq;
    const wasMicOn = this.wantMicrophone;
    const wasCameraOn = this.wantCamera;
    this.clearLocalTrackWatch("mic");
    this.clearLocalTrackWatch("camera");
    this.cancelLocalMediaRecovery();
    this.room = null;
    this.keyProvider = null;
    this.seenStreams.clear();
    this.keyGraceUntil = 0;
    try {
      if (old) {
        this.stopCameraTrack(old);
        try {
          await old.dispose();
        } catch {
          // 古い接続の後片付け失敗は無視(鍵・Worker は破棄済み)。
        }
      }
      // 古い切断の待機中に画面離脱・切断されたら再接続を復活させない。
      if (this.disposed || this.opSeq !== op) throw new Error("切断されました");
      this.clearKeepAlive();
      this.audioRoot?.remove();
      this.audioRoot = null;
      this.localRole = role;
      this.localCohost = nextCohost;
      try {
        await this.openRoom(wsUrl, token, keyHex, op);
      } catch (e) {
        // 再接続に失敗しても、次のポーリングで同じ鍵を使って再試行できるようにする。
        if (this.opSeq === op) {
          this.disposed = false;
          this.currentKeyHex = keyHex;
          this.localRole = previousRole;
          this.localCohost = previousCohost;
          // openRoom が先頭でリセットしたオン状態を戻し、次の再試行で復元できるようにする。
          this.wantMicrophone = wasMicOn;
          this.wantCamera = wasCameraOn;
        }
        throw e;
      }
      if (this.disposed || this.opSeq !== op) return;
      // 話者・ホストのまま再接続した場合(共同ホスト変更など)は、オンにしていた
      // マイク・カメラを新しい接続でも公開し直す。
      if (role !== "listener") {
        if (wasMicOn) {
          try {
            await this.setMicrophoneEnabled(true);
          } catch (e) {
            if (this.opSeq === op) this.callbacks.onLocalMediaError?.("mic", e);
          }
        }
        if (this.disposed || this.opSeq !== op) return;
        if (wasCameraOn) {
          try {
            await this.setCameraEnabled(true);
          } catch (e) {
            if (this.opSeq === op) this.callbacks.onLocalMediaError?.("camera", e);
          }
        }
      }
    } finally {
      this.switching = false;
      if (!this.disposed && this.room) this.emitParticipants();
    }
  }

  /** 世代更新で新しいルーム鍵へ切り替える。 */
  async updateKey(keyHex: string): Promise<void> {
    const room = this.room;
    const keyProvider = this.keyProvider;
    if (!room || !keyProvider) throw new Error("接続していません");
    if (keyHex === this.currentKeyHex) return;
    const op = this.opSeq;
    await keyProvider.setKey(roomKeyBytes(keyHex));
    if (
      this.disposed ||
      this.opSeq !== op ||
      this.room !== room ||
      this.keyProvider !== keyProvider
    ) {
      throw new Error("切断されました");
    }
    this.currentKeyHex = keyHex;
    this.keyGraceUntil = Date.now() + 6000;
    this.callbacks.onEncryptionError("");
  }

  private requireDataRoom(what: string): Room {
    const room = this.room;
    if (!room) throw new Error("接続していません");
    if (room.state !== ConnectionState.Connected) {
      throw new Error("接続が完了してからもう一度お試しください");
    }
    if (!room.isE2EEEnabled) {
      throw new Error(`E2EE が有効になるまで${what}はできません`);
    }
    return room;
  }

  /** スペース内チャットを E2EE データストリームで全参加者へ送る。 */
  async sendChat(body: string): Promise<void> {
    const normalized = normalizeSpaceChatText(body);
    if (!normalized.ok) throw new Error(normalized.error);
    const room = this.requireDataRoom("チャット");
    const keyHex = this.currentKeyHex;
    if (!keyHex) throw new Error("ルーム鍵がありません");
    const sealed = await this.sealData(SPACE_CHAT_TOPIC, keyHex, normalized.text);
    if (!this.isActive(room) || this.currentKeyHex !== keyHex) {
      throw new Error("ルーム鍵が更新されました。もう一度送信してください");
    }
    const info = await room.localParticipant.sendText(sealed, {
      topic: SPACE_CHAT_TOPIC,
      compress: false,
    });
    if (info.encryptionType !== Encryption_Type.GCM) {
      throw new Error("E2EE が有効なときのみチャットを送信できます");
    }
    if (!this.isActive(room)) return;
    if (!this.markStreamSeen(this.localIdentity, info.id)) return;
    this.callbacks.onChat({
      id: info.id,
      from: this.localIdentity,
      role: this.localRole,
      body: normalized.text,
      at: Date.now(),
      name: this.localName,
      account: this.localAccount,
      avatar: this.localAvatar,
    });
  }

  /** スペース内リアクションを E2EE データストリームで全参加者へ送る。 */
  async sendReaction(emoji: string): Promise<void> {
    const value = normalizeSpaceReaction(emoji);
    if (!value) throw new Error("このリアクションは送信できません");
    const room = this.requireDataRoom("リアクション");
    const keyHex = this.currentKeyHex;
    if (!keyHex) throw new Error("ルーム鍵がありません");
    const sealed = await this.sealData(SPACE_REACTION_TOPIC, keyHex, value);
    if (!this.isActive(room) || this.currentKeyHex !== keyHex) {
      throw new Error("ルーム鍵が更新されました。もう一度送信してください");
    }
    const info = await room.localParticipant.sendText(sealed, {
      topic: SPACE_REACTION_TOPIC,
      compress: false,
    });
    if (info.encryptionType !== Encryption_Type.GCM) {
      throw new Error("E2EE が有効なときのみリアクションを送信できます");
    }
    if (!this.isActive(room)) return;
    if (!this.markStreamSeen(this.localIdentity, info.id)) return;
    this.callbacks.onReaction({
      id: info.id,
      from: this.localIdentity,
      emoji: value,
      at: Date.now(),
    });
  }

  /** ホスト/共同ホスト: 指定したスピーカーへミュート指示を送る(E2EE 制御メッセージ)。 */
  async muteSpeakerByHost(identity: string): Promise<void> {
    if (this.localRole !== "host" && !this.localCohost) {
      throw new Error("ホストまたは共同ホストのみ操作できます");
    }
    if (identity === this.localIdentity) return;
    const room = this.requireDataRoom("ミュート操作");
    const keyHex = this.currentKeyHex;
    if (!keyHex) throw new Error("ルーム鍵がありません");
    const sealed = await this.sealData(
      SPACE_CONTROL_TOPIC,
      keyHex,
      encodeSpaceControlMessage({ v: 1, t: "mute" }),
    );
    if (!this.isActive(room) || this.currentKeyHex !== keyHex) {
      throw new Error("ルーム鍵が更新されました。もう一度お試しください");
    }
    const info = await room.localParticipant.sendText(sealed, {
      topic: SPACE_CONTROL_TOPIC,
      destinationIdentities: [identity],
      compress: false,
    });
    if (info.encryptionType !== Encryption_Type.GCM) {
      throw new Error("E2EE が有効なときのみミュート操作ができます");
    }
  }

  /** 現在の設定のマイク取得オプション。voiceIsolation は標準では明示的に切る。 */
  private captureOptions() {
    const mode = this.noiseMode;
    return {
      echoCancellation: true,
      autoGainControl: true,
      noiseSuppression: mode !== "off",
      voiceIsolation: mode === "strong",
    };
  }

  /** バックグラウンド維持用のローカルトラック監視を外す。 */
  private clearLocalTrackWatch(kind: "mic" | "camera"): void {
    if (kind === "mic") {
      const cleanup = this.micTrackWatchCleanup;
      this.micTrackWatchCleanup = null;
      cleanup?.();
    } else {
      const cleanup = this.cameraTrackWatchCleanup;
      this.cameraTrackWatchCleanup = null;
      cleanup?.();
    }
  }

  /** ローカルトラックの終了・ミュートを監視し、復帰できるよう記録する。 */
  private watchLocalTrack(kind: "mic" | "camera", track: MediaStreamTrack | undefined): void {
    this.clearLocalTrackWatch(kind);
    if (!track) return;
    const onInterrupted = () => {
      if (kind === "mic" && !this.wantMicrophone) return;
      if (kind === "camera" && !this.wantCamera) return;
      const room = this.room;
      if (!room || !this.isActive(room)) return;
      this.pendingLocalMediaRecovery = true;
      this.emitParticipants();
      // 非表示中は OS にカメラ/マイクを奪われていることが多いので、復帰時に再取得する。
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      if (this.localMediaRecoveryTimer !== undefined) return;
      this.localMediaRecoveryTimer = setTimeout(() => {
        this.localMediaRecoveryTimer = undefined;
        void this.runLocalMediaRecovery();
      }, kind === "mic" ? 700 : 1000);
    };
    track.addEventListener("ended", onInterrupted);
    track.addEventListener("mute", onInterrupted);
    const cleanup = () => {
      track.removeEventListener("ended", onInterrupted);
      track.removeEventListener("mute", onInterrupted);
    };
    if (kind === "mic") this.micTrackWatchCleanup = cleanup;
    else this.cameraTrackWatchCleanup = cleanup;
  }

  private cancelLocalMediaRecovery(): void {
    this.pendingLocalMediaRecovery = false;
    if (this.localMediaRecoveryTimer !== undefined) {
      clearTimeout(this.localMediaRecoveryTimer);
      this.localMediaRecoveryTimer = undefined;
    }
  }

  private async runLocalMediaRecovery(): Promise<void> {
    if (this.disposed || this.localMediaRecoveryInFlight) return;
    const room = this.room;
    if (!room || !this.isActive(room)) return;
    if (
      (typeof document !== "undefined" && document.visibilityState === "hidden") ||
      room.state !== ConnectionState.Connected
    ) {
      this.pendingLocalMediaRecovery = true;
      return;
    }
    this.pendingLocalMediaRecovery = false;
    this.localMediaRecoveryInFlight = true;
    try {
      await this.recoverInterruptedLocalMedia(room);
    } finally {
      this.localMediaRecoveryInFlight = false;
    }
  }

  /** 既存のマイクトラックを停止・非公開にする(設定変更時の作り直しに使う)。 */
  private async discardMicrophone(room: Room): Promise<void> {
    this.clearLocalTrackWatch("mic");
    this.micSourceTrack = null;
    const pub = room.localParticipant.getTrackPublication(Track.Source.Microphone);
    const track = pub?.audioTrack;
    this.appliedMicMode = null;
    if (!track) return;
    try {
      await room.localParticipant.unpublishTrack(track, true);
    } catch {
      try {
        track.stop();
      } catch {
        // 既に停止済みなら無視する。
      }
    }
  }

  /** マイクを取得・公開する。強めでは公開直後に端末内の追加抑制を接続する。 */
  private async createAndEnableMicrophone(room: Room, op?: number): Promise<boolean> {
    const current = () => op === undefined || this.micOperationCurrent(room, op);
    const mode = this.noiseMode;
    try {
      await room.localParticipant.setMicrophoneEnabled(true, this.captureOptions());
      if (!current()) return false;
      this.appliedMicMode = mode;
    } catch (e) {
      this.appliedMicMode = null;
      throw e;
    }
    if (!this.isActive(room) || !current()) return false;
    const micTrack = room.localParticipant.getTrackPublication(Track.Source.Microphone)?.audioTrack;
    // setProcessor 後は mediaStreamTrack が合成トラックになるため、処理前の生トラックを
    // 中断監視・復帰判定用に先に確保する。
    const rawBeforeProcessor = micTrack?.mediaStreamTrack;
    let rawSourceTrack = rawBeforeProcessor;
    if (mode === "strong" && current()) {
      if (micTrack) {
        const suppressor = new SpaceNoiseSuppressor();
        try {
          await micTrack.setProcessor(suppressor);
          rawSourceTrack = suppressor.sourceTrack ?? rawBeforeProcessor;
          if (!current()) return false;
        } catch {
          // AudioWorklet が使えない等。ブラウザ標準の抑制で継続する。
          if (current()) this.callbacks.onNoiseFallback?.();
        }
      }
    }
    if (current()) {
      this.micSourceTrack = rawSourceTrack ?? null;
      this.watchLocalTrack("mic", this.micSourceTrack ?? undefined);
      this.emitParticipants();
    }
    return current();
  }

  /** 話者・ホストのみ: マイクのオン/オフ。E2EE が有効でなければマイクを公開しない。 */
  async setMicrophoneEnabled(enabled: boolean): Promise<void> {
    const room = this.room;
    if (!room) throw new Error("接続していません");
    if (enabled && !room.isE2EEEnabled) {
      throw new Error("E2EE が有効になるまでマイクを使用できません");
    }
    const op = ++this.micOpSeq;
    if (enabled) this.micEnabling += 1;
    return this.withMicLock(async () => {
      try {
      if (!this.micOperationCurrent(room, op)) return;
      if (!enabled) {
        const previousWant = this.wantMicrophone;
        this.wantMicrophone = false;
        this.clearLocalTrackWatch("mic");
        try {
          await room.localParticipant.setMicrophoneEnabled(false);
        } catch (e) {
          if (this.micOperationCurrent(room, op)) {
            this.wantMicrophone = previousWant;
            if (previousWant) {
              this.watchLocalTrack("mic", this.micSourceTrack ?? undefined);
            }
          }
          throw e;
        }
        if (!this.micOperationCurrent(room, op)) return;
        this.micSourceTrack = null;
        // ミュート時に公開トラックは止まる。次回のオンでは同じ設定でも作り直し、
        // 強めの処理済みトラックを生トラック監視(micSourceTrack)に使わない。
        this.appliedMicMode = null;
        this.emitParticipants();
        return;
      }
      const existingPub = room.localParticipant.getTrackPublication(Track.Source.Microphone);
      const existing = existingPub?.audioTrack;
      // 強めのプロセッサ使用時は mediaStreamTrack が処理済みトラックになる。
      // 生トラックの監視 micSourceTrack が無い間は再利用せず作り直す。
      const existingRaw =
        this.micSourceTrack ??
        (this.appliedMicMode === "strong" ? undefined : existing?.mediaStreamTrack);
      const interrupted =
        !!existing &&
        ((this.appliedMicMode === "strong" && !this.micSourceTrack) ||
          existingRaw?.readyState === "ended" ||
          existingRaw?.muted === true);
      if (existing && !interrupted && this.appliedMicMode === this.noiseMode) {
        // 同じ設定のトラックを再開する(プロセッサと制約はそのまま)。
        await room.localParticipant.setMicrophoneEnabled(true, this.captureOptions());
        if (!this.micOperationCurrent(room, op)) {
          if (this.isActive(room)) await this.abortStaleMicrophone(room);
          return;
        }
        this.wantMicrophone = true;
        this.micSourceTrack = this.micSourceTrack ?? existingRaw ?? null;
        this.watchLocalTrack("mic", this.micSourceTrack ?? undefined);
        this.emitParticipants();
        return;
      }
      if (existingPub) await this.discardMicrophone(room);
      if (!this.micOperationCurrent(room, op)) {
        if (this.isActive(room) && this.micOpSeq !== op) await this.abortStaleMicrophone(room);
        return;
      }
      const ready = await this.createAndEnableMicrophone(room, op);
      if (!ready || !this.micOperationCurrent(room, op)) {
        // 待っている間にホストミュート・OFF・切断された。公開したトラックが
        // 残っていれば止め、want も立てない。
        if (this.isActive(room) && this.micOpSeq !== op) {
          await this.abortStaleMicrophone(room);
        }
        return;
      }
      this.wantMicrophone = true;
      } finally {
        if (enabled && this.room === room) {
          this.micEnabling = Math.max(0, this.micEnabling - 1);
        }
      }
    });
  }

  /**
   * 話者・ホストのみ: カメラ映像のオン/オフ。E2EE が有効でなければ公開しない。
   * 実際に開いたカメラの向き(端末が外カメラを提供しない場合は内カメラへ
   * フォールバックした結果)を返す。
   */
  async setCameraEnabled(enabled: boolean): Promise<SpaceCameraFacing> {
    const room = this.room;
    if (!room) throw new Error("接続していません");
    if (enabled && !room.isE2EEEnabled) {
      throw new Error("E2EE が有効になるまでカメラを使用できません");
    }
    if (enabled && this.localRole === "listener") {
      throw new Error("話者のみカメラを使用できます");
    }
    const op = ++this.cameraOpSeq;
    return this.withCameraLock(async () => {
      if (!this.cameraOperationCurrent(room, op)) return this.cameraFacing;
      if (!enabled) {
        const previousWant = this.wantCamera;
        this.wantCamera = false;
        this.clearLocalTrackWatch("camera");
        try {
          await room.localParticipant.setCameraEnabled(false);
        } catch (e) {
          if (this.cameraOperationCurrent(room, op)) {
            this.wantCamera = previousWant;
            if (previousWant) {
              this.watchLocalTrack(
                "camera",
                room.localParticipant.getTrackPublication(Track.Source.Camera)?.videoTrack
                  ?.mediaStreamTrack,
              );
            }
          }
          throw e;
        }
        if (!this.cameraOperationCurrent(room, op)) return this.cameraFacing;
        this.emitParticipants();
        return this.cameraFacing;
      }
      const existingPub = room.localParticipant.getTrackPublication(Track.Source.Camera);
      const existingTrack = existingPub?.videoTrack?.mediaStreamTrack;
      if (
        existingPub &&
        (!existingTrack ||
          existingTrack.readyState === "ended" ||
          existingTrack.muted === true ||
          existingPub.isMuted)
      ) {
        await this.discardCameraTrack(room);
        if (!this.cameraOperationCurrent(room, op)) {
          if (this.isActive(room) && this.cameraOpSeq !== op) await this.abortStaleCamera(room);
          return this.cameraFacing;
        }
      }
      await this.publishCamera(room, op);
      return this.cameraFacing;
    });
  }

  /** 現在のカメラ向き・画質設定でカメラを公開し直す。 */
  private async publishCamera(room: Room, op: number): Promise<boolean> {
    await room.localParticipant.setCameraEnabled(
      true,
      this.cameraCaptureOptions(),
      this.cameraPublishOptions,
    );
    if (!this.isActive(room)) return false;
    if (this.cameraOpSeq !== op) {
      // 待っている間にカメラ OFF・別操作へ切り替わった。
      await this.abortStaleCamera(room);
      return false;
    }
    const track =
      room.localParticipant.getTrackPublication(Track.Source.Camera)?.videoTrack?.mediaStreamTrack;
    this.cameraFacing = cameraFacingOf(track, this.cameraFacing);
    this.wantCamera = true;
    this.watchLocalTrack("camera", track);
    this.emitParticipants();
    return true;
  }

  /** 既存のカメラトラックを停止・非公開にする(カメラ向きの切り替えに使う)。 */
  private async discardCameraTrack(room: Room): Promise<void> {
    this.clearLocalTrackWatch("camera");
    const pub = room.localParticipant.getTrackPublication(Track.Source.Camera);
    const track = pub?.videoTrack;
    if (!track) return;
    try {
      await room.localParticipant.unpublishTrack(track, true);
    } catch {
      try {
        track.stop();
      } catch {
        // すでに停止済みなら無視する。
      }
    }
  }

  /**
   * 話者・ホストのみ: カメラの向きを切り替える。
   * カメラ公開中は既存トラックを止めて新しい向きで公開し直す。オフ中は
   * 次回オン時に使う向きだけ変更する(ミュート中の旧トラックは破棄する)。
   * 実際に開いたカメラの向き(フォールバック適用後)を返す。
   */
  async setCameraFacing(facing: SpaceCameraFacing): Promise<SpaceCameraFacing> {
    if (facing !== "user" && facing !== "environment") {
      throw new Error("カメラの向きが正しくありません");
    }
    const room = this.room;
    if (!room) throw new Error("接続していません");
    if (this.localRole === "listener") {
      throw new Error("話者のみカメラを使用できます");
    }
    if (this.cameraFacing === facing) {
      const track =
        this.room?.localParticipant.getTrackPublication(Track.Source.Camera)
          ?.videoTrack?.mediaStreamTrack;
      this.cameraFacing = cameraFacingOf(track, this.cameraFacing);
      return this.cameraFacing;
    }
    const previous = this.cameraFacing;
    // 向きの切り替えはカメラをオフにしない設定変更なので世代を進めない
    // (進めると進行中のカメラ有効化を無効化して中止させてしまう)。並びは
    // withCameraLock が直列化し、自処理が古くなったかは現在の世代との比較で判定する。
    const op = this.cameraOpSeq;
    return this.withCameraLock(async () => {
      if (!this.cameraOperationCurrent(room, op)) return this.cameraFacing;
      const pub = room.localParticipant.getTrackPublication(Track.Source.Camera);
      const active = !!pub?.videoTrack && !pub.isMuted;
      this.cameraFacing = facing;
      try {
        if (active) {
          await this.discardCameraTrack(room);
          if (!this.cameraOperationCurrent(room, op)) {
            if (this.isActive(room) && this.cameraOpSeq !== op) await this.abortStaleCamera(room);
            return this.cameraFacing;
          }
          await this.publishCamera(room, op);
        } else if (pub?.videoTrack) {
          await this.discardCameraTrack(room);
        }
      } catch (e) {
        if (this.cameraOpSeq === op) {
          this.cameraFacing = previous;
          if (active && this.cameraOperationCurrent(room, op)) {
            try {
              await this.publishCamera(room, op);
            } catch {
              // 旧カメラへ戻せなくても選択状態だけ戻し、利用者が再度オンにできるようにする。
            }
          }
        }
        throw e;
      }
      if (this.cameraOperationCurrent(room, op)) this.emitParticipants();
      return active && this.cameraOperationCurrent(room, op) ? this.cameraFacing : facing;
    });
  }

  /** ルーム切断・再接続時にカメラ端末を確実に解放する。 */
  private stopCameraTrack(room: Room): void {
    this.clearLocalTrackWatch("camera");
    try {
      room.localParticipant.getTrackPublication(Track.Source.Camera)?.videoTrack?.stop();
    } catch {
      // すでに停止済みなら無視する。
    }
  }

  /**
   * ノイズキャンセル設定を切り替える。マイク公開中なら新しい設定でトラックを作り直す。
   * ミュート中・未作成なら次のマイクオン時に新しい設定が使われる。
   */
  async setNoiseMode(mode: SpaceNoiseMode): Promise<void> {
    if (mode === this.noiseMode) return;
    const previous = this.noiseMode;
    this.noiseMode = mode;
    const noiseSeq = ++this.noiseModeSeq;
    const room = this.room;
    if (!room) return;
    // ノイズ設定の変更はマイクをオフにする操作ではないので世代を進めない
    // (進めると進行中のマイク有効化を無効化して中止させ、設定変更後にオフのまま
    // 残る)。並びは withMicLock が直列化し、自処理が古くなったかは現在の世代との
    // 比較で判定する。オフへの変更(世代を進める)は末尾で検出して中断する。
    const op = this.micOpSeq;
    await this.withMicLock(async () => {
      if (!this.micOperationCurrent(room, op)) return;
      const pub = room.localParticipant.getTrackPublication(Track.Source.Microphone);
      const track = pub?.audioTrack;
      if (!track || pub?.isMuted) return;
      try {
        await this.discardMicrophone(room);
        if (!this.micOperationCurrent(room, op)) {
          if (this.isActive(room) && this.micOpSeq !== op) await this.abortStaleMicrophone(room);
          return;
        }
        const ready = await this.createAndEnableMicrophone(room, op);
        if (!ready || !this.micOperationCurrent(room, op)) {
          if (this.isActive(room) && this.micOpSeq !== op) await this.abortStaleMicrophone(room);
          return;
        }
        this.wantMicrophone = true;
      } catch (e) {
        if (this.micOpSeq === op && this.noiseModeSeq === noiseSeq) this.noiseMode = previous;
        if (this.micOperationCurrent(room, op)) {
          try {
            // 新設定での作り直しに失敗しても、旧設定のマイクへ戻せるなら戻す。
            const ready = await this.createAndEnableMicrophone(room, op);
            if (!ready && this.micOperationCurrent(room, op)) {
              this.wantMicrophone = false;
              this.emitParticipants();
            }
          } catch {
            if (this.micOperationCurrent(room, op)) {
              // 戻せない場合は録音中ではないことを記録し、後の復帰処理で勝手に
              // マイクが再取得されないようにする(UI は公開トラックからオフ表示になる)。
              this.wantMicrophone = false;
              this.emitParticipants();
            }
          }
        } else {
          if (this.isActive(room) && this.micOpSeq !== op) await this.abortStaleMicrophone(room);
          return;
        }
        throw e;
      }
    });
  }

  private clearKeepAlive(): void {
    const cleanup = this.keepAliveCleanup;
    this.keepAliveCleanup = null;
    cleanup?.();
    const el = this.keepAliveAudio;
    if (el) {
      try {
        el.pause();
      } catch {
        // すでに停止している場合は無視。
      }
      try {
        el.removeAttribute("src");
        el.load();
        el.remove();
      } catch {
        // DOM から外れていても再利用しない。
      }
    }
    this.keepAliveAudio = null;
    this.keepAlivePauseRetries = 0;
  }

  private createKeepAliveAudio(root: HTMLDivElement, room: Room): HTMLAudioElement | null {
    try {
      const el = document.createElement("audio");
      el.setAttribute("data-kamelio-space-keepalive", "1");
      el.setAttribute("aria-hidden", "true");
      el.setAttribute("playsinline", "true");
      el.loop = true;
      el.volume = 1;
      el.preload = "auto";
      el.autoplay = true;
      el.src = backgroundKeepAliveAudioUrl();
      const onPlaying = () => {
        this.keepAlivePauseRetries = 0;
      };
      const onUnexpectedPause = () => {
        if (!this.isActive(room) || room.state === ConnectionState.Disconnected || this.outputPaused) {
          return;
        }
        // OS の通話・他アプリのメディア再生で意図的に止められた場合にフォーカスを
        // 奪い続けないよう自動再開は 1 回までに制限し、以後は画面復帰・操作時に再開する。
        if (this.keepAlivePauseRetries >= 1) return;
        const now = Date.now();
        if (now - this.lastKeepAliveResumeAt < 1000) return;
        this.lastKeepAliveResumeAt = now;
        this.keepAlivePauseRetries += 1;
        this.playKeepAlive();
      };
      el.addEventListener("playing", onPlaying);
      el.addEventListener("pause", onUnexpectedPause);
      el.addEventListener("ended", onUnexpectedPause);
      this.keepAliveCleanup = () => {
        el.removeEventListener("playing", onPlaying);
        el.removeEventListener("pause", onUnexpectedPause);
        el.removeEventListener("ended", onUnexpectedPause);
      };
      root.appendChild(el);
      return el;
    } catch {
      return null;
    }
  }

  /**
   * 画面内のユーザー操作(タップ/クリック/キー入力)から呼ぶ。
   * 入室直後に自動再生制限で止まっていた無音ループやリモート音声を
   * 早めに解放し、別アプリへ切り替えたときにバックグラウンド再生が維持されるようにする。
   */
  unlockAudioFromGesture(): void {
    const room = this.room;
    if (!room || this.disposed) return;
    if (this.keepAliveAudio?.paused) {
      this.playKeepAlive();
    }
    if (this.outputPaused) return;
    const hasPausedRemote = this.remoteAudioElements().some((el) => el.paused);
    if (!room.canPlaybackAudio || hasPausedRemote) {
      void this.ensureAudioPlayback().catch(() => undefined);
    }
  }

  private playKeepAlive(): void {
    const el = this.keepAliveAudio;
    if (!el) return;
    try {
      void el.play().catch(() => undefined);
    } catch {
      // 自動再生制限などで再生できなくても、ユーザー操作後の startAudio で再試行する。
    }
  }

  private stopKeepAlive(): void {
    const el = this.keepAliveAudio;
    if (!el) return;
    try {
      el.pause();
    } catch {
      // すでに停止している場合は無視。
    }
  }

  private audioElements(): HTMLAudioElement[] {
    const root = this.audioRoot;
    if (!root) return [];
    return Array.from(root.querySelectorAll("audio"));
  }

  private hasLiveAudioStream(el: HTMLAudioElement): boolean {
    const stream = el.srcObject as MediaStream | null;
    return (
      !!stream &&
      typeof stream.getAudioTracks === "function" &&
      stream.getAudioTracks().length > 0
    );
  }

  /** 受信音声の要素だけを返す(無音ループや切断済みの空要素は含めない)。 */
  private remoteAudioElements(): HTMLAudioElement[] {
    const out: HTMLAudioElement[] = [];
    for (const el of this.audioElements()) {
      if (el.hasAttribute("data-kamelio-space-keepalive")) continue;
      if (!this.hasLiveAudioStream(el)) continue;
      out.push(el);
    }
    return out;
  }

  /** 切断されたトラックの空の audio 要素を DOM から取り除く。 */
  private pruneDetachedAudioElements(): void {
    for (const el of this.audioElements()) {
      if (el.hasAttribute("data-kamelio-space-keepalive") || this.hasLiveAudioStream(el)) {
        continue;
      }
      el.onplaying = null;
      el.onpause = null;
      el.remove();
    }
  }

  /**
   * リモート音声が実際に再生されているかで「音声が有効になっていない」表示を更新する。
   * LiveKit の canPlaybackAudio は楽観的に true のままのことがあり、また Connected や
   * AudioPlaybackStatusChanged の通知順序で再生失敗の表示が消えることがあるため、
   * 最終的な判定は audio 要素の paused に置く。
   */
  private emitAudioBlocked(room: Room): void {
    if (!this.isActive(room)) return;
    if (this.outputPaused) {
      this.callbacks.onAudioBlocked(false);
      return;
    }
    const blocked = this.remoteAudioElements().some((el) => el.paused);
    this.callbacks.onAudioBlocked(blocked);
  }

  /**
   * リモート音声要素の再生を試み、失敗した場合は少し待って一度だけ再試行する。
   * play() の Promise が拒否されない環境でも、実際に paused のままなら表示を更新する。
   */
  private playRemoteAudioElement(room: Room, el: HTMLAudioElement, retriesLeft = 1): void {
    if (!this.isActive(room) || this.outputPaused || !el.isConnected) return;
    let playback: Promise<void> | undefined;
    try {
      playback = el.play();
    } catch {
      playback = undefined;
    }
    if (!playback || typeof playback.then !== "function") {
      setTimeout(() => {
        if (this.isActive(room) && !this.outputPaused && el.isConnected && el.paused) {
          this.emitAudioBlocked(room);
        }
      }, 250);
      return;
    }
    playback.then(
      () => {
        if (this.isActive(room) && !this.outputPaused) this.emitAudioBlocked(room);
      },
      () => {
        if (!this.isActive(room) || this.outputPaused) return;
        // 自動再生制限などで拒否された。表示は即時に更新し、短い再試行も行う。
        this.emitAudioBlocked(room);
        if (retriesLeft <= 0) return;
        setTimeout(() => {
          if (!this.isActive(room) || this.outputPaused) return;
          if (!el.isConnected || !el.paused) {
            this.emitAudioBlocked(room);
            return;
          }
          this.playRemoteAudioElement(room, el, retriesLeft - 1);
        }, 400);
      },
    );
    // play() の Promise が未解決のまま止まる環境でも、実際に paused なら表示を出す。
    setTimeout(() => {
      if (this.isActive(room) && !this.outputPaused && el.isConnected && el.paused) {
        this.emitAudioBlocked(room);
      }
    }, 800);
  }

  private pauseAudioElements(): void {
    // バックグラウンド維持用の無音ループは出力一時停止中も継続する。
    for (const el of this.remoteAudioElements()) {
      try {
        el.pause();
      } catch {
        // すでに停止している場合などは無視。
      }
    }
  }

  private playAudioElements(): void {
    for (const el of this.remoteAudioElements()) {
      try {
        void el.play().catch(() => undefined);
      } catch {
        // 自動再生制限で失敗した場合は onAudioBlocked で「音声を有効にする」を出す。
      }
    }
    this.playKeepAlive();
  }

  /**
   * 受信音声のローカル出力だけを一時停止/再開する(接続・マイク・E2EE は維持)。
   * OS のメディア通知の再生/一時停止から呼ばれる。
   */
  async setOutputPaused(paused: boolean): Promise<void> {
    this.outputPaused = paused;
    if (paused) {
      this.pauseAudioElements();
      // 音声一時停止の案内を出すので、自動再生ブロックの案内は消す。
      this.callbacks.onAudioBlocked(false);
      // 一時停止中も接続維持のためバックグラウンドの無音ループは続ける。
      this.playKeepAlive();
      return;
    }
    await this.ensureAudioPlayback();
  }

  /** 画面復帰時などに、利用者が一時停止していなければ音声出力を再開する。 */
  async ensureAudioPlayback(): Promise<void> {
    const room = this.room;
    if (!room || this.outputPaused) return;
    this.playKeepAlive();
    try {
      await room.startAudio();
    } catch {
      if (this.isActive(room) && !this.outputPaused) this.emitAudioBlocked(room);
      return;
    }
    if (!this.isActive(room) || this.outputPaused) return;
    this.playAudioElements();
    this.emitAudioBlocked(room);
  }

  /** ブラウザの自動再生制限を解除する(利用者操作の中で呼ぶ)。 */
  async startAudio(): Promise<void> {
    const room = this.room;
    if (!room) return;
    this.outputPaused = false;
    await room.startAudio();
    if (!this.isActive(room)) return;
    this.playAudioElements();
    this.emitAudioBlocked(room);
  }

  /**
   * バックグラウンドから復帰したとき: 音声出力を再開し、OS に停止されたマイク/カメラを
   * 利用者がオンにしていた場合だけ作り直す。
   */
  async resumeAfterBackground(): Promise<void> {
    const room = this.room;
    if (!room || this.disposed) return;
    this.playKeepAlive();
    if (!this.outputPaused) {
      await this.ensureAudioPlayback();
    }
    if (!this.isActive(room)) return;
    this.pendingLocalMediaRecovery = true;
    // 再接続中なら Reconnected / Connected のハンドラで再取得する。
    if (room.state !== ConnectionState.Connected) return;
    await this.runLocalMediaRecovery();
  }

  /** ソース側トラックの一時的な mute が解除されるのを猶予付きで待つ(解除で true)。 */
  private waitForTrackUnmute(track: MediaStreamTrack, timeoutMs: number): Promise<boolean> {
    if (track.readyState !== "live") return Promise.resolve(false);
    if (!track.muted) return Promise.resolve(true);
    return new Promise((resolve) => {
      let settled = false;
      function onUnmute() {
        finish(track.readyState === "live" && !track.muted);
      }
      function onEnded() {
        finish(false);
      }
      const timer = setTimeout(
        () => finish(track.readyState === "live" && !track.muted),
        timeoutMs,
      );
      function finish(resumed: boolean) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        track.removeEventListener("unmute", onUnmute);
        track.removeEventListener("ended", onEnded);
        resolve(resumed);
      }
      track.addEventListener("unmute", onUnmute);
      track.addEventListener("ended", onEnded);
    });
  }

  private async recoverInterruptedLocalMedia(room: Room): Promise<void> {
    let failed = false;
    if (this.wantMicrophone) {
      const pub = room.localParticipant.getTrackPublication(Track.Source.Microphone);
      const track = this.micSourceTrack ?? pub?.audioTrack?.mediaStreamTrack;
      let interrupted =
        !pub ||
        !track ||
        track.readyState === "ended" ||
        pub.isMuted;
      if (!interrupted && track?.muted === true) {
        // 画面復帰・再接続直後は、OS が一時的に止めただけで自動で unmute される
        // トラックをすぐ破棄して再取得しない。再取得は Android Chrome で再生音量が
        // 最小側の音量ストリームに固定される既知の不具合を誘発するため待つ。
        const resumed = await this.waitForTrackUnmute(track, TRACK_UNMUTE_GRACE_MS);
        if (!this.isActive(room) || !this.wantMicrophone) {
          interrupted = false;
        } else if (!resumed) {
          interrupted = true;
        } else {
          const pubNow = room.localParticipant.getTrackPublication(Track.Source.Microphone);
          const trackNow = this.micSourceTrack ?? pubNow?.audioTrack?.mediaStreamTrack;
          interrupted =
            !pubNow ||
            pubNow.isMuted ||
            !trackNow ||
            trackNow.readyState === "ended" ||
            trackNow.muted === true;
        }
      }
      if (interrupted) {
        this.clearLocalTrackWatch("mic");
        try {
          await this.setMicrophoneEnabled(true);
        } catch (e) {
          failed = true;
          if (this.isActive(room)) this.callbacks.onLocalMediaError?.("mic", e);
        }
      }
    }
    if (!this.isActive(room)) return;
    if (this.wantCamera && this.localRole !== "listener") {
      const pub = room.localParticipant.getTrackPublication(Track.Source.Camera);
      const track = pub?.videoTrack?.mediaStreamTrack;
      const interrupted =
        !pub ||
        !track ||
        track.readyState === "ended" ||
        track.muted === true ||
        pub.isMuted;
      if (interrupted) {
        this.clearLocalTrackWatch("camera");
        const op = ++this.cameraOpSeq;
        try {
          await this.withCameraLock(async () => {
            if (!this.cameraOperationCurrent(room, op)) return;
            if (!this.wantCamera || this.localRole === "listener") return;
            // ロック待ちの間にユーザーが OFF にした・向きを変えた可能性があるので
            // 現在のトラック状態と希望をもう一度確かめる。
            const pubNow = room.localParticipant.getTrackPublication(Track.Source.Camera);
            const trackNow = pubNow?.videoTrack?.mediaStreamTrack;
            const stillInterrupted =
              !pubNow ||
              !trackNow ||
              trackNow.readyState === "ended" ||
              trackNow.muted === true ||
              pubNow.isMuted;
            if (stillInterrupted) await this.discardCameraTrack(room);
            if (!this.cameraOperationCurrent(room, op)) return;
            if (!this.wantCamera) return;
            await this.publishCamera(room, op);
          });
        } catch (e) {
          if (this.cameraOperationCurrent(room, op)) {
            failed = true;
            this.callbacks.onLocalMediaError?.("camera", e);
          }
        }
      }
    }
    if (failed) this.pendingLocalMediaRecovery = true;
  }

  async disconnect(): Promise<void> {
    if (this.disposed && !this.room) return;
    this.opSeq += 1;
    this.disposed = true;
    const room = this.room;
    this.room = null;
    this.keyProvider = null;
    this.currentKeyHex = "";
    this.keyGraceUntil = 0;
    this.outputPaused = false;
    this.micOpSeq += 1;
    this.cameraOpSeq += 1;
    this.wantMicrophone = false;
    this.wantCamera = false;
    this.micQueue = Promise.resolve();
    this.cameraQueue = Promise.resolve();
    this.micEnabling = 0;
    this.micSourceTrack = null;
    this.appliedMicMode = null;
    this.clearLocalTrackWatch("mic");
    this.clearLocalTrackWatch("camera");
    this.cancelLocalMediaRecovery();
    this.localMediaRecoveryInFlight = false;
    this.seenStreams.clear();
    this.dataKeys = null;
    if (room) {
      this.stopCameraTrack(room);
      try {
        await room.dispose();
      } catch {
        // 切断時の後片付け失敗は無視(鍵・Worker は破棄済み)。
      }
    }
    this.clearKeepAlive();
    this.audioRoot?.remove();
    this.audioRoot = null;
    if (this.lastEmittedMicActive) {
      this.lastEmittedMicActive = false;
      this.callbacks.onLocalMicActiveChange?.(false);
    }
    this.callbacks.onParticipants([]);
    this.callbacks.onAudioBlocked(false);
  }
}
