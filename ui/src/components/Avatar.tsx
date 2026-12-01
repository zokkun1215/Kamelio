import React from "react";

// DESIGN.md §4 Avatar: 完全な円、40px 基準
// kamelio ではアバター画像は添付配布だが、スキャフォールドでは
// アカウント ID から決定的に色を生成したイニシャルアバターを使う
export function Avatar({
  name,
  seed,
  size = 40,
  src,
}: {
  name: string;
  seed?: string;
  size?: number;
  src?: string;
}) {
  if (src) {
    return (
      <img
        src={src}
        alt={name}
        style={{
          width: size,
          height: size,
          borderRadius: "var(--radius-pill)",
          objectFit: "cover",
          flexShrink: 0,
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
  const initial = name.trim().charAt(0) || "?";
  return (
    <div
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
