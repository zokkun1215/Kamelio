import { describe, expect, it } from "vitest";
import { backgroundKeepAliveAudioUrl } from "./spaceBackground";

describe("spaceBackground", () => {
  it("builds a cached loopable near-silent PCM WAV data URL", () => {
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
    expect(view.getInt16(44, true)).toBe(0);
    expect(view.getInt16(46, true)).toBe(1);
    expect(view.getInt16(48, true)).toBe(0);
  });
});
