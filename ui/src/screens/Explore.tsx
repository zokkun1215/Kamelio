import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { Icon } from "../components/Icon";
import { PostCard } from "../components/PostCard";
import { posts } from "../mock/data";

export function ExploreScreen() {
  const [query, setQuery] = React.useState("");
  return (
    <div>
      <ScreenHeader title="検索" />
      <div style={{ padding: "12px 16px", borderBottom: "1px solid var(--border)" }}>
        <div
          style={{
            backgroundColor: "var(--search-bg)",
            borderRadius: "var(--radius-pill)",
            padding: "12px 16px",
            display: "flex",
            alignItems: "center",
            gap: 12,
            color: "var(--text-secondary)",
          }}
        >
          <Icon name="search" size={18} />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="アカウント ID・投稿を検索"
            style={{
              background: "none",
              border: "none",
              outline: "none",
              color: "var(--text-primary)",
              fontSize: 15,
              width: "100%",
            }}
          />
        </div>
        <div style={{ color: "var(--text-secondary)", fontSize: 13, marginTop: 8 }}>
          kamelio では中央の検索インデックスは存在しません。フォロー先の連鎖と
          ノードに分散した公開オブジェクトから検索します。
        </div>
      </div>
      {posts.map((post) => (
        <PostCard key={post.id} post={post} />
      ))}
    </div>
  );
}
