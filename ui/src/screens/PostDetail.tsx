import React from "react";
import { useParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { PostCard } from "../components/PostCard";
import { Avatar } from "../components/Avatar";
import { useUiStore } from "../store";
import { getPost, getReplies, type PostInfo } from "../backend";

// 投稿の詳細: 返信先(あれば)・投稿・返信の一覧。
// 返信が見えるのは、フォロー中のアカウントと自分のもの(中央の索引が無いため)。
export function PostDetailScreen() {
  const { key: raw } = useParams();
  const key = raw ? decodeURIComponent(raw) : "";
  const openCompose = useUiStore((s) => s.openCompose);
  const me = useUiStore((s) => s.me);
  const feedVersion = useUiStore((s) => s.feedVersion);
  const [post, setPost] = React.useState<PostInfo | null | undefined>(undefined);
  const [parent, setParent] = React.useState<PostInfo | null>(null);
  const [replies, setReplies] = React.useState<PostInfo[]>([]);

  const load = React.useCallback(() => {
    if (!key) {
      setPost(null);
      return;
    }
    getPost(key)
      .then((p) => {
        setPost(p);
        if (p?.reply_to) {
          getPost(p.reply_to).then(setParent).catch(() => setParent(null));
        } else {
          setParent(null);
        }
      })
      .catch(() => setPost(null));
    getReplies(key).then(setReplies).catch(() => {});
  }, [key]);

  React.useEffect(load, [load, feedVersion]);

  return (
    <div>
      <ScreenHeader title="投稿" showBack />
      {post === undefined && (
        <div style={{ padding: 16 }}>
          <div className="skeleton" style={{ height: 96 }} />
        </div>
      )}
      {post === null && (
        <div className="empty-state">
          <strong>投稿を表示できません</strong>
          期限切れで消えたか、接続できるノードに見つかりませんでした。
        </div>
      )}
      {post && (
        <>
          {parent && <PostCard post={parent} onChanged={load} />}
          <div style={{ borderLeft: parent ? "3px solid var(--border)" : "none" }}>
            <PostCard post={post} onChanged={load} />
          </div>
          <button
            type="button"
            onClick={() => openCompose(post)}
            className="row-hover"
            style={{
              display: "flex",
              gap: 12,
              alignItems: "center",
              padding: "12px 16px",
              width: "100%",
              background: "none",
              border: "none",
              borderBottom: "1px solid var(--border)",
              cursor: "pointer",
              textAlign: "left",
            }}
          >
            <Avatar name={me?.name || "あなた"} seed={me?.account} avatarRef={me?.avatar} size={40} />
            <span style={{ color: "var(--text-secondary)", fontSize: 17 }}>返信を書く</span>
          </button>
          {replies.length === 0 ? (
            <div style={{ padding: "16px", color: "var(--text-secondary)", fontSize: 13, textAlign: "center" }}>
              返信はまだありません(表示されるのは、あなたとフォロー中のアカウントの返信です)
            </div>
          ) : (
            replies.map((r) => <PostCard key={r.id} post={r} onChanged={load} />)
          )}
        </>
      )}
    </div>
  );
}
