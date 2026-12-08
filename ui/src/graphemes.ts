/** 書記素(grapheme cluster)数えの共通実装。利用者が「1 文字」と認識する単位に合わせる。 */
const segmenter: Intl.Segmenter | null =
  typeof Intl !== "undefined" && "Segmenter" in Intl
    ? new Intl.Segmenter("ja", { granularity: "grapheme" })
    : null;

export function countGraphemes(text: string): number {
  if (!segmenter) return [...text].length;
  return Array.from(segmenter.segment(text)).length;
}

/** DM・グループメッセージの本文の上限(利用者に見せる文字数)。 */
export const MESSAGE_MAX_GRAPHEMES = 1000;
