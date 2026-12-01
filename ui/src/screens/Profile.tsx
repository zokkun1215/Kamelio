import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { Button } from "../components/Button";
import { PostCard } from "../components/PostCard";
import { me, posts } from "../mock/data";

// DESIGN.md: バナー 200px + 134px アバターオーバーラップのプロフィールヘッダ
export function ProfileScreen() {
  return (
    <div>
      <ScreenHeader title={me.displayName} subtitle="128 件の投稿" showBack />
      {/* バナー(スキャフォールドでは単色。実装では添付画像) */}
      <div style={{ height: 200, backgroundColor: "#1a2633" }} />
      <div style={{ padding: "0 16px", borderBottom: "1px solid var(--border)" }}>
        <div style={{ display: "flex", justifyContent: "space-between" }}>
          <div style={{ marginTop: -67, borderRadius: "var(--radius-pill)", border: "4px solid var(--black)", width: "fit-content" }}>
            <Avatar name={me.displayName} seed={me.accountId} size={126} />
          </div>
          <div style={{ paddingTop: 12 }}>
            <Button variant="secondary">プロフィールを編集</Button>
          </div>
        </div>
        <div style={{ marginTop: 8, fontSize: 20, fontWeight: 800, display: "flex", alignItems: "center", gap: 4 }}>
          {me.displayName}
        </div>
        <div style={{ color: "var(--text-secondary)", fontSize: 15 }}>@{me.handle}</div>
        <div style={{ fontSize: 15, marginTop: 8 }}>{me.bio}</div>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 4,
            color: "var(--text-secondary)",
            fontSize: 13,
            marginTop: 8,
          }}
        >
          <Icon name="key" size={14} />
          アカウント ID: {me.accountId.slice(0, 16)}…
        </div>
        <div style={{ display: "flex", gap: 16, margin: "12px 0" }}>
          <span style={{ fontSize: 15 }}>
            <strong>{me.followingCount}</strong>{" "}
            <span style={{ color: "var(--text-secondary)" }}>フォロー中</span>
          </span>
          <span style={{ fontSize: 15 }}>
            <strong>{me.followerCount}</strong>{" "}
            <span style={{ color: "var(--text-secondary)" }}>フォロワー</span>
          </span>
        </div>
      </div>
      {/* タブ: 投稿/返信/メディア/いいね(X 準拠) */}
      <div style={{ display: "flex", borderBottom: "1px solid var(--border)" }}>
        {["投稿", "返信", "メディア", "いいね"].map((label, i) => (
          <button
            key={label}
            style={{
              flex: 1,
              background: "none",
              border: "none",
              padding: "16px 0",
              fontSize: 15,
              fontWeight: i === 0 ? 700 : 500,
              color: i === 0 ? "var(--text-primary)" : "var(--text-secondary)",
              cursor: "pointer",
            }}
          >
            {label}
          </button>
        ))}
      </div>
      {posts.map((post) => (
        <PostCard key={post.id} post={post} />
      ))}
    </div>
  );
}
