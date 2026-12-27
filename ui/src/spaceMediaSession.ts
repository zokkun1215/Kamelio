// 音声スペースのバックグラウンド再生用 Media Session 設定。
//
// スマホで別アプリ・別タブを開いている間も音声を続けるため、OS のメディア通知と
// ロック画面にスペース名・再生/一時停止だけを表示する。一時停止はローカル出力だけを
// 止め、ルーム接続・マイク・E2EE の鍵は維持する。

type MediaSessionLike = Pick<
  MediaSession,
  "metadata" | "playbackState" | "setActionHandler"
>;

type MediaMetadataCtor = new (init?: MediaMetadataInit) => MediaMetadata;

export interface SpaceMediaSessionEnv {
  mediaSession?: MediaSessionLike | null;
  mediaMetadata?: MediaMetadataCtor | null;
  iconUrl?: (file: "icon-256.png" | "icon-512.png") => string;
}

export interface SpaceMediaSessionInfo {
  title: string;
  artist?: string;
  album?: string;
}

export interface SpaceMediaSessionHandlers {
  onPlay: () => void;
  onPause: () => void;
}

export type SpaceMediaSessionPlaybackState = "none" | "paused" | "playing";

function defaultIconUrl(file: "icon-256.png" | "icon-512.png"): string {
  try {
    if (typeof document !== "undefined") {
      return new URL(`./icons/${file}`, document.baseURI).href;
    }
  } catch {
    // document.baseURI が読めない環境ではルート相対に落とす。
  }
  return `/icons/${file}`;
}

function getMediaSession(env?: SpaceMediaSessionEnv): MediaSessionLike | null {
  if (env && "mediaSession" in env) return env.mediaSession ?? null;
  if (typeof navigator === "undefined") return null;
  const nav = navigator as Navigator & { mediaSession?: MediaSessionLike };
  return nav.mediaSession ?? null;
}

function getMediaMetadataCtor(env?: SpaceMediaSessionEnv): MediaMetadataCtor | null {
  if (env && "mediaMetadata" in env) return env.mediaMetadata ?? null;
  if (typeof MediaMetadata === "undefined") return null;
  return MediaMetadata;
}

function safeSetActionHandler(
  ms: MediaSessionLike,
  action: MediaSessionAction,
  handler: MediaSessionActionHandler | null,
): void {
  try {
    ms.setActionHandler(action, handler);
  } catch {
    // 未対応のアクションは無視する(再生自体は止めない)。
  }
}

function artworkFor(env?: SpaceMediaSessionEnv): MediaImage[] {
  const iconUrl = env?.iconUrl ?? defaultIconUrl;
  return [
    { src: iconUrl("icon-256.png"), sizes: "256x256", type: "image/png" },
    { src: iconUrl("icon-512.png"), sizes: "512x512", type: "image/png" },
  ];
}

/** OS のメディア通知・ロック画面に表示するスペース情報と再生/一時停止操作を登録する。 */
export function setSpaceMediaSession(
  info: SpaceMediaSessionInfo,
  handlers: SpaceMediaSessionHandlers,
  env?: SpaceMediaSessionEnv,
): boolean {
  const ms = getMediaSession(env);
  if (!ms) return false;
  const title = info.title.trim() || "音声スペース";
  const artist = (info.artist ?? "").trim() || "kamelio スペース";
  const album = (info.album ?? "").trim() || "kamelio";
  const MetadataCtor = getMediaMetadataCtor(env);
  if (MetadataCtor) {
    try {
      ms.metadata = new MetadataCtor({
        title,
        artist,
        album,
        artwork: artworkFor(env),
      });
    } catch {
      // metadata の生成に失敗しても音声再生は続ける。
    }
  }
  safeSetActionHandler(ms, "play", () => {
    try {
      handlers.onPlay();
    } catch {
      // 操作ハンドラの失敗でブラウザ側の通知処理を壊さない。
    }
  });
  safeSetActionHandler(ms, "pause", () => {
    try {
      handlers.onPause();
    } catch {
      // 同上。
    }
  });
  safeSetActionHandler(ms, "stop", () => {
    try {
      handlers.onPause();
    } catch {
      // 同上。
    }
  });
  // ライブ音声スペースなのでシーク・トラック移動ボタンは通知に出さない。
  for (const action of [
    "seekbackward",
    "seekforward",
    "seekto",
    "previoustrack",
    "nexttrack",
  ] as const) {
    safeSetActionHandler(ms, action, null);
  }
  return true;
}

/** メディア通知の再生状態を更新する。 */
export function setSpaceMediaSessionPlaybackState(
  state: SpaceMediaSessionPlaybackState,
  env?: SpaceMediaSessionEnv,
): void {
  const ms = getMediaSession(env);
  if (!ms) return;
  try {
    ms.playbackState = state;
  } catch {
    // 未対応環境は無視する。
  }
}

/** スペース退出時にメディア通知と操作ハンドラを消す。 */
export function clearSpaceMediaSession(env?: SpaceMediaSessionEnv): void {
  const ms = getMediaSession(env);
  if (!ms) return;
  try {
    ms.metadata = null;
  } catch {
    // 無視。
  }
  try {
    ms.playbackState = "none";
  } catch {
    // 無視。
  }
  safeSetActionHandler(ms, "play", null);
  safeSetActionHandler(ms, "pause", null);
  safeSetActionHandler(ms, "stop", null);
}
