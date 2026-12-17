import { describe, expect, it } from "vitest";
import { torBlocksUpdate } from "./updateGate";

describe("torBlocksUpdate", () => {
  it("blocks desktop updates while Tor is enabled", async () => {
    expect(await torBlocksUpdate("desktop", async () => true)).toBe(true);
    expect(await torBlocksUpdate("desktop", async () => false)).toBe(false);
  });

  it("fails closed when the Tor setting cannot be read", async () => {
    expect(
      await torBlocksUpdate("desktop", async () => {
        throw new Error("ipc failed");
      }),
    ).toBe(true);
  });

  it("does not block platforms without Tor mode and does not read the setting", async () => {
    let called = 0;
    const read = async () => {
      called += 1;
      return true;
    };
    for (const rt of ["android", "web", "mock"] as const) {
      expect(await torBlocksUpdate(rt, read)).toBe(false);
    }
    expect(called).toBe(0);
  });
});
