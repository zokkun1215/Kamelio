import { afterEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import {
  THEME_STORAGE_KEY,
  applyTheme,
  getThemeMode,
  initTheme,
  setThemeMode,
} from "./theme";

interface FakeMeta {
  content: string;
  setAttribute(name: string, value: string): void;
}

interface FakeRoot {
  dataset: Record<string, string>;
  style: Record<string, string>;
}

function makeMeta(): FakeMeta {
  return {
    content: "",
    setAttribute(name, value) {
      if (name === "content") this.content = value;
    },
  };
}

function makeDocument() {
  const root: FakeRoot = { dataset: {}, style: {} };
  const themeColor = makeMeta();
  const statusBar = makeMeta();
  const document = {
    documentElement: root,
    querySelector(selector: string) {
      if (selector.includes("theme-color")) return themeColor;
      if (selector.includes("apple-mobile-web-app-status-bar-style")) return statusBar;
      return null;
    },
  };
  return { document, root, themeColor, statusBar };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("theme DOM application", () => {
  it("applies theme attributes, color scheme, and meta values", () => {
    const fake = makeDocument();
    vi.stubGlobal("document", fake.document as unknown as Document);

    applyTheme("light");
    expect(fake.root.dataset.theme).toBe("light");
    expect(fake.root.style.colorScheme).toBe("light");
    expect(fake.themeColor.content).toBe("#ffffff");
    expect(fake.statusBar.content).toBe("default");

    applyTheme("dark");
    expect(fake.root.dataset.theme).toBe("dark");
    expect(fake.root.style.colorScheme).toBe("dark");
    expect(fake.themeColor.content).toBe("#000000");
    expect(fake.statusBar.content).toBe("black-translucent");
  });

  it("initializes from storage, follows OS changes in system mode, and handles storage events", () => {
    const fake = makeDocument();
    const storageValues = new Map<string, string>([[THEME_STORAGE_KEY, "system"]]);
    let prefersLight = false;
    let mediaChange: () => void = () => {};
    let mediaRegistered = false;
    const storageListeners: ((event: StorageEvent) => void)[] = [];
    const fakeWindow = {
      matchMedia() {
        return {
          get matches() {
            return prefersLight;
          },
          addEventListener(type: string, listener: () => void) {
            if (type === "change") {
              mediaChange = listener;
              mediaRegistered = true;
            }
          },
        };
      },
      addEventListener(type: string, listener: EventListener) {
        if (type === "storage") storageListeners.push(listener as (event: StorageEvent) => void);
      },
    };
    const fakeStorage = {
      getItem(key: string) {
        return storageValues.get(key) ?? null;
      },
      setItem(key: string, value: string) {
        storageValues.set(key, value);
      },
    };
    vi.stubGlobal("document", fake.document as unknown as Document);
    vi.stubGlobal("window", fakeWindow as unknown as Window);
    vi.stubGlobal("localStorage", fakeStorage as unknown as Storage);

    initTheme();
    expect(getThemeMode()).toBe("system");
    expect(fake.root.dataset.theme).toBe("dark");
    expect(mediaRegistered).toBe(true);
    prefersLight = true;
    mediaChange();
    expect(fake.root.dataset.theme).toBe("light");
    expect(fake.themeColor.content).toBe("#ffffff");

    expect(storageListeners.length).toBe(1);
    storageListeners[0]({ key: THEME_STORAGE_KEY, newValue: "dark" } as StorageEvent);
    expect(getThemeMode()).toBe("dark");
    expect(fake.root.dataset.theme).toBe("dark");
    // localStorage.clear() の storage イベント(key === null)でも既定へ戻す。
    storageListeners[0]({ key: null, newValue: null } as StorageEvent);
    expect(getThemeMode()).toBe("dark");

    setThemeMode("light");
    expect(getThemeMode()).toBe("light");
    expect(storageValues.get(THEME_STORAGE_KEY)).toBe("light");
    expect(fake.root.dataset.theme).toBe("light");
  });
});

describe("theme-init.js", () => {
  const source = readFileSync(new URL("../public/theme-init.js", import.meta.url), "utf8");

  function runInit(stored: string | null, prefersLight: boolean) {
    const fake = makeDocument();
    const fakeWindow = {
      localStorage: {
        getItem(key: string) {
          if (key !== THEME_STORAGE_KEY) throw new Error("unexpected storage key");
          return stored;
        },
      },
      matchMedia() {
        return { matches: prefersLight };
      },
    };
    runInNewContext(source, { window: fakeWindow, document: fake.document });
    return fake;
  }

  it("uses the same storage key and applies the saved/system theme before paint", () => {
    const light = runInit("light", false);
    expect(light.root.dataset.theme).toBe("light");
    expect(light.themeColor.content).toBe("#ffffff");
    expect(light.statusBar.content).toBe("default");

    const systemLight = runInit("system", true);
    expect(systemLight.root.dataset.theme).toBe("light");
    const systemDark = runInit("system", false);
    expect(systemDark.root.dataset.theme).toBe("dark");
    expect(systemDark.themeColor.content).toBe("#000000");
    expect(systemDark.statusBar.content).toBe("black-translucent");

    const fallback = runInit("unexpected", true);
    expect(fallback.root.dataset.theme).toBe("dark");
  });
});
