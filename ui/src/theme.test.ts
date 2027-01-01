import { describe, expect, it } from "vitest";
import {
  DEFAULT_THEME_MODE,
  THEME_STORAGE_KEY,
  getThemeMode,
  parseThemeMode,
  readThemeMode,
  resolveTheme,
  setThemeMode,
  subscribeTheme,
} from "./theme";

describe("theme", () => {
  it("parses only the supported modes and falls back to dark", () => {
    expect(parseThemeMode("dark")).toBe("dark");
    expect(parseThemeMode("light")).toBe("light");
    expect(parseThemeMode("system")).toBe("system");
    expect(parseThemeMode(null)).toBe(DEFAULT_THEME_MODE);
    expect(parseThemeMode("")).toBe("dark");
    expect(parseThemeMode("sepia")).toBe("dark");
  });

  it("resolves system mode from the OS preference", () => {
    expect(resolveTheme("dark", true)).toBe("dark");
    expect(resolveTheme("dark", false)).toBe("dark");
    expect(resolveTheme("light", false)).toBe("light");
    expect(resolveTheme("light", true)).toBe("light");
    expect(resolveTheme("system", true)).toBe("light");
    expect(resolveTheme("system", false)).toBe("dark");
  });

  it("reads the saved mode from local storage", () => {
    let value: string | null = "light";
    const storage = {
      getItem(key: string) {
        return key === THEME_STORAGE_KEY ? value : null;
      },
    };
    expect(readThemeMode(storage)).toBe("light");
    value = "system";
    expect(readThemeMode(storage)).toBe("system");
    value = "bogus";
    expect(readThemeMode(storage)).toBe("dark");
  });

  it("falls back to dark when storage is unavailable or throws", () => {
    expect(readThemeMode(null)).toBe("dark");
    const broken = {
      getItem() {
        throw new Error("blocked");
      },
    };
    expect(readThemeMode(broken)).toBe("dark");
  });

  it("notifies subscribers when the mode changes", () => {
    setThemeMode("dark");
    let calls = 0;
    const unsubscribe = subscribeTheme(() => {
      calls += 1;
    });
    setThemeMode("light");
    expect(getThemeMode()).toBe("light");
    expect(calls).toBe(1);
    setThemeMode("light");
    expect(calls).toBe(2);
    unsubscribe();
    setThemeMode("dark");
    expect(calls).toBe(2);
    expect(getThemeMode()).toBe("dark");
  });
});
