import { describe, expect, it } from "vitest";
import {
  MOD_CATEGORY_CSAM,
  MOD_CATEGORY_NCII,
  MOD_REPORT_CATEGORIES,
  isUrgentModCategory,
  modCategoryDescription,
  modCategoryLabel,
} from "./categories";

describe("moderation categories", () => {
  it("includes urgent illegal content categories in the report options", () => {
    const values = MOD_REPORT_CATEGORIES.map((c) => c.value);
    expect(values).toContain(MOD_CATEGORY_CSAM);
    expect(values).toContain(MOD_CATEGORY_NCII);
    expect(new Set(values).size).toBe(values.length);
  });

  it("labels and describes urgent categories and falls back for unknown values", () => {
    expect(modCategoryLabel(MOD_CATEGORY_CSAM)).toBe("児童の性的虐待・搾取");
    expect(modCategoryLabel(MOD_CATEGORY_NCII)).toBe("同意のない性的画像");
    expect(modCategoryDescription(MOD_CATEGORY_CSAM)).toContain("公的機関");
    expect(modCategoryLabel(99)).toBe("その他");
    expect(modCategoryDescription(99)).toBe("");
  });

  it("marks only categories 6 and 7 as urgent", () => {
    expect(isUrgentModCategory(MOD_CATEGORY_CSAM)).toBe(true);
    expect(isUrgentModCategory(MOD_CATEGORY_NCII)).toBe(true);
    for (const c of MOD_REPORT_CATEGORIES.filter(
      (x) => x.value !== MOD_CATEGORY_CSAM && x.value !== MOD_CATEGORY_NCII,
    )) {
      expect(isUrgentModCategory(c.value)).toBe(false);
      expect(c.urgent).toBe(false);
    }
  });
});
