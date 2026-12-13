import { hasCachedMedia, useInView, useMedia, useScreenedImage } from "./Media";

// DESIGN.md §4 Avatar: 完全な円、40px 基準
// アバター画像は暗号化添付(プロフィールの avatar_ref)。無い・読み込めない・
// 自動モデレーションで非表示のときはアカウント ID から決定的に色を決めたイニシャルを出す。
export function Avatar({
  name,
  seed,
  size = 40,
  src,
  avatarRef,
}: {
  name: string;
  seed?: string;
  size?: number;
  /** 表示済みのデータ URL(編集中のプレビューなど)。 */
  src?: string;
  /** プロフィールのアバター参照。 */
  avatarRef?: string;
}) {
  const { ref, inView } = useInView(!avatarRef || !!src || hasCachedMedia(avatarRef));
  const { url } = useMedia(src || !inView ? null : avatarRef || null);
  const { checking, verdict } = useScreenedImage(avatarRef, url, !src && !!avatarRef);
  const image = src || (!checking && verdict.action === "allow" ? url : null);
  if (image) {
    return (
      <img
        ref={ref}
        src={image}
        alt=""
        aria-hidden="true"
        style={{
          width: size,
          height: size,
          borderRadius: "var(--radius-pill)",
          objectFit: "cover",
          flexShrink: 0,
          display: "block",
        }}
      />
    );
  }
  // seed(アカウント ID 等)から決定的に色を選ぶ
  const key = seed ?? name;
  let hash = 0;
  for (let i = 0; i < key.length; i++) {
    hash = (hash * 31 + key.charCodeAt(i)) >>> 0;
  }
  const color = ["#1d9bf0", "#00ba7c", "#f91880", "#c7a500", "#7856ff", "#e0653f"][hash % 6];
  const initial = [...name.trim()][0] || "?";
  return (
    <div
      ref={ref}
      aria-hidden="true"
      style={{
        width: size,
        height: size,
        borderRadius: "var(--radius-pill)",
        backgroundColor: color,
        color: "#fff",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        fontWeight: 700,
        fontSize: size * 0.45,
        flexShrink: 0,
        userSelect: "none",
      }}
    >
      {initial}
    </div>
  );
}
