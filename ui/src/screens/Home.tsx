import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { PostCard } from "../components/PostCard";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { me } from "../mock/data";
import { useUiStore } from "../store";
import { useNavigate } from "react-router-dom";
import { useViewportWidth } from "../components/AppLayout";
import { fetchTimeline, type PostInfo } from "../backend";
import { fullDateTime, messageTime } from "../format";

// kamelio には中央のおすすめアルゴリズムがないため、タイムラインは
// フォロー中のアカウントの署名済み投稿だけを時系列で表示する。
export function HomeScreen() {
  const setComposeOpen = useUiStore((s) => s.setComposeOpen);
  const posts = useUiStore((s) => s.posts);
  const navigate = useNavigate();
  const mobile = useViewportWidth() < 688;

  // 実タイムライン(Tauri 実行時)。自分と連絡先の検証済み投稿。
  const [realPosts, setRealPosts] = React.useState<PostInfo[]>([]);
  React.useEffect(() => {
    let alive = true;
    const load = () => {
      fetchTimeline()
        .then((t) => {
          if (alive) setRealPosts(t);
        })
        .catch(() => {});
    };
    load();
    // 公開投稿はポーリングで追随する(30 秒間隔)。
    const t = setInterval(load, 30000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [posts.length]);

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
        <>
        {realPosts.map((p) => (
          <article key={p.id} style={{ padding: "12px 16px", borderBottom: "1px solid var(--border)", display: "flex", gap: 12 }}>
            <Avatar name={p.author_name} seed={p.author} size={44} />
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                <span style={{ fontWeight: 700, fontSize: 15 }}>{p.author_name}</span>
                <span style={{ color: "var(--text-secondary)", fontSize: 12 }} title={fullDateTime(p.at * 1000)}>
                  {messageTime(p.at * 1000)}
                </span>
                <Icon name="lock" size={12} />
              </div>
              <div style={{ fontSize: 15, lineHeight: "20px", whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{p.body}</div>
            </div>
          </article>
        ))}
        {posts.map((post) => <PostCard key={post.id} post={post} />)}
        </>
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
