import { describe, expect, it, vi } from "vitest";
import {
  KEEP_ALIVE_AUDIO_SECONDS,
  backgroundKeepAliveAudioUrl,
  createBackgroundScheduler,
} from "./spaceBackground";

describe("spaceBackground", () => {
  it("builds a cached 10s loopable near-silent PCM WAV data URL for Android MediaSession", () => {
    const url = backgroundKeepAliveAudioUrl();
    expect(url.startsWith("data:audio/wav;base64,")).toBe(true);
    expect(backgroundKeepAliveAudioUrl()).toBe(url);
    const binary = atob(url.slice("data:audio/wav;base64,".length));
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    const ascii = (start: number, len: number) =>
      String.fromCharCode(...bytes.slice(start, start + len));
    expect(ascii(0, 4)).toBe("RIFF");
    expect(ascii(8, 4)).toBe("WAVE");
    expect(ascii(12, 4)).toBe("fmt ");
    expect(ascii(36, 4)).toBe("data");
    const view = new DataView(bytes.buffer);
    expect(view.getUint32(4, true)).toBe(bytes.length - 8);
    expect(view.getUint16(20, true)).toBe(1);
    expect(view.getUint16(22, true)).toBe(1);
    expect(view.getUint32(24, true)).toBe(8000);
    expect(view.getUint16(34, true)).toBe(16);
    const dataSize = view.getUint32(40, true);
    expect(dataSize).toBe(bytes.length - 44);
    expect(KEEP_ALIVE_AUDIO_SECONDS).toBeGreaterThanOrEqual(5);
    expect(dataSize).toBe(8000 * KEEP_ALIVE_AUDIO_SECONDS * 2);
    expect(view.getInt16(44, true)).toBe(0);
    expect(view.getInt16(46, true)).toBe(1);
    expect(view.getInt16(48, true)).toBe(0);
  });

  it("schedules and cancels callbacks via fallback timers when Worker is unavailable", async () => {
    vi.useFakeTimers();
    try {
      const scheduler = createBackgroundScheduler();
      const fired = vi.fn();
      const cancelled = vi.fn();
      scheduler.schedule(fired, 500);
      const cancel = scheduler.schedule(cancelled, 500);
      cancel();
      await vi.advanceTimersByTimeAsync(500);
      expect(fired).toHaveBeenCalledTimes(1);
      expect(cancelled).not.toHaveBeenCalled();

      const afterDispose = vi.fn();
      scheduler.schedule(afterDispose, 200);
      scheduler.dispose();
      await vi.advanceTimersByTimeAsync(300);
      expect(afterDispose).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });
});
