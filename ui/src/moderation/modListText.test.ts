import { describe, expect, it } from "vitest";
import {
  MOD_LIST_IMPORT_MAX_TARGETS,
  formatModListText,
  parseModListText,
} from "./modListText";

const A = "A".repeat(64);
const B = "b".repeat(64);
const C = "c".repeat(64);

describe("modListText", () => {
  it("parses account/post/pdq entries, ignores comments and normalizes hex", () => {
    const parsed = parseModListText(
      [
        "# comment",
        "",
        `account ${A}`,
        `pdq, ${B}`,
        `post:${C}`,
        `account ${A}`,
        "invalid line",
        `unknown ${A}`,
        `pdq ${"z".repeat(64)}`,
      ].join("\r\n"),
    );
    expect(parsed.targets).toEqual([
      { kind: "account", id: A.toLowerCase() },
      { kind: "pdq", id: B },
      { kind: "post", id: C },
    ]);
    expect(parsed.invalidLines).toEqual([7, 8, 9]);
    expect(parsed.duplicates).toBe(1);
    expect(parsed.overLimit).toBe(false);
  });

  it("rejects input with more unique entries than the list capacity", () => {
    const lines: string[] = [];
    for (let i = 0; i <= MOD_LIST_IMPORT_MAX_TARGETS; i += 1) {
      const id = i.toString(16).padStart(64, "0");
      lines.push(`pdq ${id}`);
    }
    const parsed = parseModListText(lines.join("\n"));
    expect(parsed.targets).toHaveLength(MOD_LIST_IMPORT_MAX_TARGETS);
    expect(parsed.overLimit).toBe(true);
  });

  it("round-trips through formatModListText", () => {
    const targets = [
      { kind: "account" as const, id: A.toLowerCase() },
      { kind: "post" as const, id: B },
      { kind: "pdq" as const, id: C },
    ];
    const formatted = formatModListText(targets);
    expect(formatted.startsWith("#")).toBe(true);
    const parsed = parseModListText(formatted);
    expect(parsed.targets).toEqual(targets);
    expect(parsed.invalidLines).toEqual([]);
  });
});
