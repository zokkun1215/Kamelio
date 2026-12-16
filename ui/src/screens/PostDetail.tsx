import React from "react";
import { useParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { PostCard } from "../components/PostCard";
import { Avatar } from "../components/Avatar";
import { useUiStore } from "../store";
import { getPost, getReplies, patchNodeCountsAsync, type PostInfo } from "../backend";
import { fallbackOnError, logFailure, reportQuiet } from "../format";

/** さかのぼって表示する返信先の数。 */
const MAX_ANCESTORS = 8;

// 投稿の詳細: 返信先(スレッドをさかのぼって)・投稿・返信の一覧。
// 返信が見えるのは、フォロー中のアカウント・自分・「みんなの投稿」に載ったもの、それに
// あなたの投稿へ返信した人のアプリが知らせてきたもの(中央の索引が無いため)。
// 投稿者自身の続き(スレッド)は返信の先頭に出る。
export function PostDetailScreen() {
  const { key: raw } = useParams();
  // React Router v6 の useParams はデコード済み。
  const key = raw ?? "";
  const openCompose = useUiStore((s) => s.openCompose);
  const me = useUiStore((s) => s.me);
  const feedVersion = useUiStore((s) => s.feedVersion);
  const [post, setPost] = React.useState<PostInfo | null | undefined>(undefined);
  const [ancestors, setAncestors] = React.useState<PostInfo[]>([]);
  const [replies, setReplies] = React.useState<PostInfo[]>([]);
  const reqRef = React.useRef(0);

  const load = React.useCallback(() => {
    const req = ++reqRef.current;
    const alive = () => reqRef.current === req;
    if (!key) {
      setPost(null);
      setAncestors([]);
      setReplies([]);
      return () => {
        reqRef.current += 1;
      };
    }
    getPost(key)
      .then(async (p) => {
        if (!alive()) return;
        setPost(p);
        if (p) {
          patchNodeCountsAsync([p], alive, (updater) =>
            setPost((cur) => (cur ? (updater([cur])[0] ?? cur) : cur)),
          );
        }
        // 返信先を順にさかのぼる(見つからないところ・循環で止める)。
        const chain: PostInfo[] = [];
        const seen = new Set<string>(p ? [p.key] : []);
        let next = p?.reply_to ?? null;
        while (next && chain.length < MAX_ANCESTORS && !seen.has(next)) {
          seen.add(next);
          const a = await getPost(next).catch(fallbackOnError("getPost", null));
          if (!a || !alive()) break;
          chain.unshift(a);
          next = a.reply_to;
        }
        if (alive()) {
          setAncestors(chain);
          if (chain.length > 0) patchNodeCountsAsync(chain, alive, setAncestors);
        }
      })
      .catch((e) => {
        reportQuiet("getPost", e);
        if (alive()) {
          setPost(null);
          setAncestors([]);
        }
      });
    getReplies(key)
      .then((r) => {
        if (!alive()) return;
        setReplies(r);
        patchNodeCountsAsync(r, alive, setReplies);
      })
      .catch((e) => {
        logFailure("getReplies")(e);
      });
    return () => {
      reqRef.current += 1;
    };
  }, [key]);

  React.useEffect(() => {
    setPost(undefined);
    setAncestors([]);
    setReplies([]);
  }, [key]);

  React.useEffect(load, [load, feedVersion]);
  const reload = React.useCallback(() => void load(), [load]);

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
          {ancestors.map((a) => (
            <PostCard key={a.key} post={a} onChanged={reload} threadLine />
          ))}
          <PostCard key={post.key} post={post} onChanged={reload} />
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
              返信はまだありません(この端末に届いた返信のみ表示されます)
            </div>
          ) : (
            replies.map((r) => <PostCard key={r.key} post={r} onChanged={reload} />)
          )}
        </>
      )}
    </div>
  );
}
