import { describe, expect, it } from "vitest";
import { canAutoInstallBundle } from "./updateBundle";

describe("canAutoInstallBundle", () => {
  it("auto-updates formats with a dedicated latest.json entry", () => {
    expect(canAutoInstallBundle("nsis")).toBe(true);
    expect(canAutoInstallBundle("appimage")).toBe(true);
    expect(canAutoInstallBundle("deb")).toBe(true);
    expect(canAutoInstallBundle("rpm")).toBe(true);
  });

  it("keeps formats without a dedicated updater entry and unknown bundles manual-only", () => {
    for (const kind of ["flatpak", "pacman", "msi", "app", null, undefined, ""]) {
      expect(canAutoInstallBundle(kind), String(kind)).toBe(false);
    }
  });
});
