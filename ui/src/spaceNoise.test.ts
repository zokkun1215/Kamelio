import { beforeEach, describe, expect, it, vi } from "vitest";
import workletSource from "./spaceNoiseWorklet.js?raw";

class MemoryStorage {
  private map = new Map<string, string>();
  failWrites = false;
  getItem(key: string): string | null {
    return this.map.has(key) ? (this.map.get(key) as string) : null;
  }
  setItem(key: string, value: string): void {
    if (this.failWrites) throw new Error("QuotaExceededError");
    this.map.set(key, value);
  }
}

function installStorage(value: unknown): void {
  Object.defineProperty(globalThis, "localStorage", {
    value,
    configurable: true,
    writable: true,
  });
}

interface FakeProcessor {
  name: string;
  process: (inputs: Float32Array[][], outputs: Float32Array[][]) => boolean;
}

function makeProcessor(sampleRate: number): FakeProcessor {
  type Ctor = new () => {
    process: (inputs: Float32Array[][], outputs: Float32Array[][]) => boolean;
  };
  const holder: { name: string; ctor: Ctor | null } = { name: "", ctor: null };
  class FakeWorkletProcessor {}
  const registerProcessor = (name: string, ctor: Ctor) => {
    holder.name = name;
    holder.ctor = ctor;
  };
  const factory = new Function(
    "AudioWorkletProcessor",
    "registerProcessor",
    "sampleRate",
    workletSource,
  ) as (
    base: typeof FakeWorkletProcessor,
    register: typeof registerProcessor,
    rate: number,
  ) => void;
  factory(FakeWorkletProcessor, registerProcessor, sampleRate);
  if (!holder.ctor) throw new Error("processor was not registered");
  const instance = new holder.ctor();
  return {
    name: holder.name,
    process: (inputs, outputs) => instance.process(inputs, outputs),
  };
}

function runSignal(sampleRate: number, input: Float32Array): Float32Array {
  const proc = makeProcessor(sampleRate).process;
  const block = 128;
  const output = new Float32Array(input.length);
  for (let offset = 0; offset < input.length; offset += block) {
    const inp = new Float32Array(block);
    const count = Math.min(block, input.length - offset);
    inp.set(input.subarray(offset, offset + count));
    const out = new Float32Array(block);
    proc([[inp]], [[out]]);
    output.set(out.subarray(0, count), offset);
  }
  return output;
}

function tone(sampleRate: number, seconds: number, freq: number, amp: number): Float32Array {
  const out = new Float32Array(Math.floor(sampleRate * seconds));
  for (let i = 0; i < out.length; i++) {
    out[i] = Math.sin((2 * Math.PI * freq * i) / sampleRate) * amp;
  }
  return out;
}

function rms(samples: Float32Array, from: number, to: number): number {
  let sum = 0;
  for (let i = from; i < to; i++) sum += samples[i] * samples[i];
  return Math.sqrt(sum / Math.max(1, to - from));
}

describe("spaceNoise settings", () => {
  beforeEach(() => {
    vi.resetModules();
    vi.useRealTimers();
  });

  it("defaults to standard and validates stored values", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    let noise = await import("./spaceNoise");
    expect(noise.readSpaceNoiseMode()).toBe("standard");
    storage.setItem("kamelio.spaces.noiseMode.v1", "strong");
    vi.resetModules();
    noise = await import("./spaceNoise");
    expect(noise.readSpaceNoiseMode()).toBe("strong");
    storage.setItem("kamelio.spaces.noiseMode.v1", "invalid");
    vi.resetModules();
    noise = await import("./spaceNoise");
    expect(noise.readSpaceNoiseMode()).toBe("standard");
  });

  it("round-trips modes and keeps a memory fallback when localStorage fails", async () => {
    const storage = new MemoryStorage();
    installStorage(storage);
    let noise = await import("./spaceNoise");
    noise.writeSpaceNoiseMode("off");
    expect(storage.getItem("kamelio.spaces.noiseMode.v1")).toBe("off");
    vi.resetModules();
    noise = await import("./spaceNoise");
    expect(noise.readSpaceNoiseMode()).toBe("off");

    storage.failWrites = true;
    noise.writeSpaceNoiseMode("strong");
    expect(noise.readSpaceNoiseMode()).toBe("strong");
    noise.writeSpaceNoiseMode("bogus" as never);
    expect(noise.readSpaceNoiseMode()).toBe("strong");
  });

  it("registers the worklet with the expected name and syntax", async () => {
    const noise = await import("./spaceNoise");
    const proc = makeProcessor(48_000);
    expect(proc.name).toBe(noise.SPACE_NOISE_WORKLET_NAME);
  });

  it("attenuates steady low-level noise after warm-up", () => {
    const sampleRate = 48_000;
    const noise = tone(sampleRate, 1.0, 800, 0.006);
    const out = runSignal(sampleRate, noise);
    const from = Math.floor(0.5 * sampleRate);
    const ratio = rms(out, from, out.length) / rms(noise, from, noise.length);
    expect(ratio).toBeLessThan(0.3);
  });

  it("opens for a loud speech-like burst after noise warm-up", () => {
    const sampleRate = 48_000;
    const quiet = tone(sampleRate, 0.5, 800, 0.006);
    const loud = tone(sampleRate, 0.4, 500, 0.25);
    const input = new Float32Array(quiet.length + loud.length);
    input.set(quiet);
    input.set(loud, quiet.length);
    const out = runSignal(sampleRate, input);
    const from = quiet.length + Math.floor(0.15 * sampleRate);
    const to = input.length;
    const ratio = rms(out, from, to) / rms(input, from, to);
    expect(ratio).toBeGreaterThan(0.6);
  });
});
