import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { PostCard } from "../components/PostCard";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { useUiStore } from "../store";
import { useNavigate } from "react-router-dom";
import { useViewportWidth } from "../components/AppLayout";
import { fetchTimeline, type PostInfo } from "../backend";
import { friendlyError } from "../format";

// kamelio には中央のおすすめアルゴリズムがないため、タイムラインは
// フォロー中のアカウントと自分の署名済み投稿だけを時系列で表示する。
export function HomeScreen() {
  const openCompose = useUiStore((s) => s.openCompose);
  const me = useUiStore((s) => s.me);
  const feedVersion = useUiStore((s) => s.feedVersion);
  const navigate = useNavigate();
  const mobile = useViewportWidth() < 688;
  const [posts, setPosts] = React.useState<PostInfo[] | null>(null);
  const [error, setError] = React.useState("");

  const load = React.useCallback(() => {
    fetchTimeline()
      .then((t) => {
        setPosts(t);
        setError("");
      })
      .catch((e) => {
        setPosts((p) => p ?? []);
        setError(friendlyError(e));
      });
  }, []);

  React.useEffect(() => {
    load();
    // 公開投稿はポーリングで追随する(30 秒間隔)。
    const t = setInterval(load, 30000);
    return () => clearInterval(t);
  }, [load, feedVersion]);

  const myName = me?.name || "あなた";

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
              <Avatar name={myName} seed={me?.account} avatarRef={me?.avatar} size={32} />
            </button>
          ) : undefined
        }
      />

      {/* インラインコンポーザ(DESIGN.md §5: What's happening?) */}
      <button
        onClick={() => openCompose()}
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
        <Avatar name={myName} seed={me?.account} avatarRef={me?.avatar} size={40} />
        <span style={{ color: "var(--text-secondary)", fontSize: 20 }}>いまどうしてる?</span>
      </button>

      {error && (
        <div role="alert" style={{ padding: "8px 16px", color: "var(--text-secondary)", fontSize: 13, borderBottom: "1px solid var(--border)" }}>
          新着を取得できませんでした({error})。手元に保存済みの投稿を表示しています。
        </div>
      )}

      {posts === null ? (
        <div style={{ padding: 16 }}>
          {[0, 1, 2].map((i) => (
            <div key={i} className="skeleton" style={{ height: 72, marginBottom: 12 }} />
          ))}
        </div>
      ) : posts.length === 0 ? (
        <div className="empty-state">
          <strong>まだ投稿がありません</strong>
          アカウントをフォローすると、ここに投稿が表示されます。相手のアカウント ID か招待リンクを
          検索欄に貼り付けてください。
        </div>
      ) : (
        posts.map((p) => <PostCard key={p.id} post={p} onChanged={load} />)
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
