import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { PostCard } from "../components/PostCard";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { posts } from "../mock/data";
import { useUiStore } from "../store";

export function HomeScreen() {
  const setComposeOpen = useUiStore((s) => s.setComposeOpen);
  // タブ(DESIGN.md §4 Tabs): おすすめ / フォロー中
  const [tab, setTab] = React.useState<"foryou" | "following">("following");

  return (
    <div>
      <ScreenHeader title="ホーム" />
      <div style={{ display: "flex", borderBottom: "1px solid var(--border)" }}>
        {(
          [
            ["foryou", "おすすめ"],
            ["following", "フォロー中"],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            onClick={() => setTab(key)}
            style={{
              flex: 1,
              background: "none",
              border: "none",
              padding: "16px 0",
              fontSize: 15,
              fontWeight: tab === key ? 700 : 500,
              color: tab === key ? "var(--text-primary)" : "var(--text-secondary)",
              cursor: "pointer",
              position: "relative",
            }}
          >
            {label}
            {tab === key && (
              <div
                style={{
                  position: "absolute",
                  bottom: 0,
                  left: "50%",
                  transform: "translateX(-50%)",
                  width: 56,
                  height: 4,
                  borderRadius: 2,
                  backgroundColor: "var(--blue)",
                }}
              />
            )}
          </button>
        ))}
      </div>

      {/* インラインコンポーザ(DESIGN.md §5: What's happening?) */}
      <div
        onClick={() => setComposeOpen(true)}
        style={{
          display: "flex",
          gap: 12,
          padding: "12px 16px",
          borderBottom: "1px solid var(--border)",
          cursor: "pointer",
          alignItems: "center",
        }}
      >
        <Avatar name="自分" seed="me" size={40} />
        <span style={{ color: "var(--text-secondary)", fontSize: 20 }}>
          いまどうしてる?
        </span>
      </div>

      {posts.map((post) => (
        <PostCard key={post.id} post={post} />
      ))}

      {/* E2EE であることの注記(UX の信頼構築) */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          gap: 6,
          padding: 24,
          color: "var(--text-secondary)",
          fontSize: 13,
        }}
      >
        <Icon name="lock" size={14} />
        投稿は署名検証され、ダイレクトメッセージはすべてエンドツーエンド暗号化されています
      </div>
    </div>
  );
}
