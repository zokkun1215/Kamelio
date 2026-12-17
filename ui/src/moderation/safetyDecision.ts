// 同梱 ONNX モデルの出力(NSFL / NSFW / SFW)からセンシティブ判定を決める。
// 画面や Canvas に依存しない純粋なロジックなので単体テストできる。

export interface SafetyScores {
  nsfl: number;
  nsfw: number;
  sfw: number;
}

export type SafetyHit = { reason: "nsfl" | "nsfw"; score: number };

/** グロテスク・衝撃的な画像のしきい値。 */
export const NSFL_THRESHOLD = 0.5;
/**
 * 性的な画像のしきい値。
 * 小型モデルはアニメ調の人物や肌色の多い健全な画像を NSFW と誤判定することがあるため、
 * 性的判定は十分に確度が高い場合だけ採用する。肌色の面積などの単純な色判定は使わない。
 */
export const NSFW_THRESHOLD = 0.85;

export function decideSafetyHit(
  scores: SafetyScores,
  check: { checkNsfl: boolean; checkNsfw: boolean },
): SafetyHit | null {
  if (check.checkNsfl && scores.nsfl >= NSFL_THRESHOLD) {
    return { reason: "nsfl", score: scores.nsfl };
  }
  if (check.checkNsfw && scores.nsfw >= NSFW_THRESHOLD) {
    return { reason: "nsfw", score: scores.nsfw };
  }
  return null;
}
