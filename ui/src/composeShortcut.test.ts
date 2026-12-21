import { describe, expect, it } from "vitest";
import {
  isEditableEventTarget,
  shouldOpenCompose,
  type ComposeShortcutEvent,
  type ComposeShortcutOptions,
} from "./composeShortcut";

const closed: ComposeShortcutOptions = {
  targetEditable: false,
  composeOpen: false,
  modalOpen: false,
};

function key(overrides: Partial<ComposeShortcutEvent> = {}): ComposeShortcutEvent {
  return { key: "n", ...overrides };
}

describe("composeShortcut", () => {
  it("opens compose on unmodified n", () => {
    expect(shouldOpenCompose(key(), closed)).toBe(true);
    // CapsLock で大文字になっても開く。
    expect(shouldOpenCompose(key({ key: "N" }), closed)).toBe(true);
  });

  it("ignores other keys and modified n", () => {
    expect(shouldOpenCompose(key({ key: "m" }), closed)).toBe(false);
    expect(shouldOpenCompose(key({ ctrlKey: true }), closed)).toBe(false);
    expect(shouldOpenCompose(key({ metaKey: true }), closed)).toBe(false);
    expect(shouldOpenCompose(key({ altKey: true }), closed)).toBe(false);
    expect(shouldOpenCompose(key({ shiftKey: true }), closed)).toBe(false);
    expect(shouldOpenCompose(key({ key: "N", shiftKey: true }), closed)).toBe(false);
  });

  it("ignores repeat, IME and already handled events", () => {
    expect(shouldOpenCompose(key({ repeat: true }), closed)).toBe(false);
    expect(shouldOpenCompose(key({ isComposing: true }), closed)).toBe(false);
    expect(shouldOpenCompose(key({ keyCode: 229 }), closed)).toBe(false);
    expect(shouldOpenCompose(key({ defaultPrevented: true }), closed)).toBe(false);
  });

  it("does not open while typing or while another surface is open", () => {
    expect(shouldOpenCompose(key(), { ...closed, targetEditable: true })).toBe(false);
    expect(shouldOpenCompose(key(), { ...closed, composeOpen: true })).toBe(false);
    expect(shouldOpenCompose(key(), { ...closed, modalOpen: true })).toBe(false);
  });

  it("detects editable event targets", () => {
    expect(isEditableEventTarget(null)).toBe(false);
    expect(isEditableEventTarget({})).toBe(false);
    expect(isEditableEventTarget({ tagName: "DIV" })).toBe(false);
    expect(isEditableEventTarget({ tagName: "INPUT" })).toBe(true);
    expect(isEditableEventTarget({ tagName: "textarea" })).toBe(true);
    expect(isEditableEventTarget({ tagName: "SELECT" })).toBe(true);
    expect(isEditableEventTarget({ tagName: "DIV", isContentEditable: true })).toBe(true);
  });
});
