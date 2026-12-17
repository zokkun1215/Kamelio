import { describe, expect, it } from "vitest";
import { canAutoInstallBundle } from "./updateBundle";

describe("canAutoInstallBundle", () => {
  it("auto-updates only when latest.json has a matching artifact", () => {
    expect(canAutoInstallBundle("nsis")).toBe(true);
    expect(canAutoInstallBundle("appimage")).toBe(true);
  });

  it("keeps Linux package-managed formats and unknown bundles manual-only", () => {
    for (const kind of ["deb", "rpm", "pacman", "msi", "app", null, undefined, ""]) {
      expect(canAutoInstallBundle(kind), String(kind)).toBe(false);
    }
  });
});
