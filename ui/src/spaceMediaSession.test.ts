import { describe, expect, it, vi } from "vitest";
import {
  clearSpaceMediaSession,
  setSpaceMediaSession,
  setSpaceMediaSessionPlaybackState,
  type SpaceMediaSessionEnv,
} from "./spaceMediaSession";

function fakeEnv() {
  const handlers = new Map<string, MediaSessionActionHandler | null>();
  let metadata: MediaMetadata | null = null;
  const metadataHistory: Array<MediaMetadata | null> = [];
  const ms = {
    get metadata() {
      return metadata;
    },
    set metadata(value: MediaMetadata | null) {
      metadata = value;
      metadataHistory.push(value);
    },
    playbackState: "none" as MediaSession["playbackState"],
    setActionHandler(action: MediaSessionAction, handler: MediaSessionActionHandler | null) {
      handlers.set(action, handler);
    },
  };
  class FakeMetadata {
    title: string;
    artist: string;
    album: string;
    artwork: MediaImage[];
    constructor(init?: MediaMetadataInit) {
      this.title = init?.title ?? "";
      this.artist = init?.artist ?? "";
      this.album = init?.album ?? "";
      this.artwork = init?.artwork ? [...init.artwork] : [];
    }
  }
  const env: SpaceMediaSessionEnv = {
    mediaSession: ms as unknown as SpaceMediaSessionEnv["mediaSession"],
    mediaMetadata: FakeMetadata as unknown as SpaceMediaSessionEnv["mediaMetadata"],
    iconUrl: (file) => `https://example.test/icons/${file}`,
  };
  return { env, ms, handlers, metadataHistory };
}

describe("spaceMediaSession", () => {
  it("sets metadata, artwork and play/pause handlers", () => {
    const { env, ms, handlers, metadataHistory } = fakeEnv();
    const onPlay = vi.fn();
    const onPause = vi.fn();

    expect(
      setSpaceMediaSession(
        { title: " テストスペース ", artist: "ホスト名" },
        { onPlay, onPause },
        env,
      ),
    ).toBe(true);
    expect(ms.metadata).toMatchObject({
      title: "テストスペース",
      artist: "ホスト名",
      album: "kamelio",
    });
    expect(ms.metadata?.artwork).toEqual([
      {
        src: "https://example.test/icons/icon-256.png",
        sizes: "256x256",
        type: "image/png",
      },
      {
        src: "https://example.test/icons/icon-512.png",
        sizes: "512x512",
        type: "image/png",
      },
    ]);
    expect(metadataHistory).toHaveLength(1);
    handlers.get("play")?.({ action: "play" } as MediaSessionActionDetails);
    handlers.get("pause")?.({ action: "pause" } as MediaSessionActionDetails);
    expect(onPlay).toHaveBeenCalledTimes(1);
    expect(onPause).toHaveBeenCalledTimes(1);
  });

  it("falls back to generic labels", () => {
    const { env, ms } = fakeEnv();
    setSpaceMediaSession({ title: "  ", artist: "" }, { onPlay: () => {}, onPause: () => {} }, env);
    expect(ms.metadata?.title).toBe("音声スペース");
    expect(ms.metadata?.artist).toBe("kamelio スペース");
  });

  it("updates playback state and clears handlers on exit", () => {
    const { env, ms, handlers } = fakeEnv();
    setSpaceMediaSession(
      { title: "スペース", artist: "ホスト" },
      { onPlay: () => {}, onPause: () => {} },
      env,
    );
    setSpaceMediaSessionPlaybackState("playing", env);
    expect(ms.playbackState).toBe("playing");
    setSpaceMediaSessionPlaybackState("paused", env);
    expect(ms.playbackState).toBe("paused");
    clearSpaceMediaSession(env);
    expect(ms.metadata).toBeNull();
    expect(ms.playbackState).toBe("none");
    expect(handlers.get("play")).toBeNull();
    expect(handlers.get("pause")).toBeNull();
  });

  it("does nothing when Media Session API is unavailable", () => {
    const env: SpaceMediaSessionEnv = { mediaSession: null };
    expect(
      setSpaceMediaSession({ title: "x" }, { onPlay: () => {}, onPause: () => {} }, env),
    ).toBe(false);
    expect(() => setSpaceMediaSessionPlaybackState("playing", env)).not.toThrow();
    expect(() => clearSpaceMediaSession(env)).not.toThrow();
  });

  it("ignores unsupported action registration", () => {
    const { env, ms } = fakeEnv();
    ms.setActionHandler = () => {
      throw new TypeError("unsupported");
    };
    expect(
      setSpaceMediaSession({ title: "x" }, { onPlay: () => {}, onPause: () => {} }, env),
    ).toBe(true);
    expect(() => clearSpaceMediaSession(env)).not.toThrow();
  });
});
