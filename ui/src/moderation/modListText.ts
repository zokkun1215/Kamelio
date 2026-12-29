// 自分の共有ブロックリスト(ModList)の対象をテキストファイルで入出力する。
// 形式は 1 行に `<kind> <64桁16進>`。`#` で始まる行はコメントとして無視する。

export type ModListTargetKind = "account" | "post" | "pdq";

export interface ModListTextTarget {
  kind: ModListTargetKind;
  id: string;
}

export const MOD_LIST_IMPORT_MAX_TARGETS = 4096;

export interface ParsedModListText {
  targets: ModListTextTarget[];
  /** 形式が不正だった行番号(1 始まり)。 */
  invalidLines: number[];
  /** 同じ kind+id の重複行数。 */
  duplicates: number;
  /** 上限を超える有効な行があった(その分は targets に含めない)。 */
  overLimit: boolean;
}

export function parseModListText(text: string): ParsedModListText {
  const targets: ModListTextTarget[] = [];
  const invalidLines: number[] = [];
  const seen = new Set<string>();
  let duplicates = 0;
  let overLimit = false;
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith("#")) continue;
    const m = /^(account|post|pdq)[\s,:]+([0-9a-fA-F]{64})$/.exec(line);
    if (!m) {
      invalidLines.push(i + 1);
      continue;
    }
    const kind = m[1] as ModListTargetKind;
    const id = m[2].toLowerCase();
    const key = `${kind}:${id}`;
    if (seen.has(key)) {
      duplicates += 1;
      continue;
    }
    if (targets.length >= MOD_LIST_IMPORT_MAX_TARGETS) {
      overLimit = true;
      continue;
    }
    seen.add(key);
    targets.push({ kind, id });
  }
  return { targets, invalidLines, duplicates, overLimit };
}

export function formatModListText(targets: readonly ModListTextTarget[]): string {
  const lines = [
    "# kamelio shared block list v1",
    "# 形式: <account|post|pdq> <64桁16進>",
  ];
  for (const t of targets) {
    lines.push(`${t.kind} ${t.id.toLowerCase()}`);
  }
  return `${lines.join("\n")}\n`;
}
