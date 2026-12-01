import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { PostCard } from "../components/PostCard";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { me } from "../mock/data";
import { useUiStore } from "../store";
import { useNavigate } from "react-router-dom";
import { useViewportWidth } from "../components/AppLayout";

// kamelio には中央のおすすめアルゴリズムがないため、タイムラインは
// フォロー中のアカウントの署名済み投稿だけを時系列で表示する。
export function HomeScreen() {
  const setComposeOpen = useUiStore((s) => s.setComposeOpen);
  const posts = useUiStore((s) => s.posts);
  const navigate = useNavigate();
  const mobile = useViewportWidth() < 688;

  return (
    <div>
      <ScreenHeader
        title="ホーム"
        subtitle="フォロー中のアカウントの投稿(新しい順)"
        leading={
          mobile ? (
            <button
              onClick={() => navigate("/profile")}
              aria-label="プロフィール"
              style={{ background: "none", border: "none", padding: 0, cursor: "pointer", display: "flex" }}
            >
              <Avatar name={me.displayName} seed={me.accountId} size={32} />
            </button>
          ) : undefined
        }
      />

      {/* インラインコンポーザ(DESIGN.md §5: What's happening?) */}
      <button
        onClick={() => setComposeOpen(true)}
        className="row-hover"
        style={{
          display: "flex",
          gap: 12,
          padding: "12px 16px",
          cursor: "pointer",
          alignItems: "center",
          width: "100%",
          background: "none",
          border: "none",
          borderBottom: "1px solid var(--border)",
          textAlign: "left",
        }}
      >
        <Avatar name={me.displayName} seed={me.accountId} size={40} />
        <span style={{ color: "var(--text-secondary)", fontSize: 20 }}>いまどうしてる?</span>
      </button>

      {posts.length === 0 ? (
        <div className="empty-state">
          <strong>まだ投稿がありません</strong>
          アカウントをフォローすると、ここに投稿が表示されます。
        </div>
      ) : (
        posts.map((post) => <PostCard key={post.id} post={post} />)
      )}

      {/* E2EE であることの注記(UX の信頼構築) */}
      <p
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          gap: 6,
          padding: "24px 16px",
          margin: 0,
          color: "var(--text-secondary)",
          fontSize: 13,
          textAlign: "center",
        }}
      >
        <Icon name="lock" size={14} />
        投稿は署名で本人確認され、メッセージはエンドツーエンドで暗号化されます
      </p>
    </div>
  );
}
