import React from "react";
import { useNavigate } from "react-router-dom";
import { Avatar } from "./Avatar";
import { Icon } from "./Icon";
import { MediaGrid } from "./Media";
import { useUiStore } from "../store";
import { friendlyError, fullDateTime, reltime } from "../format";
import { getPost, reactPost, toggleBookmark, type PostInfo } from "../backend";

// DESIGN.md §4 Post Card + Action Icons 準拠

/** 投稿キーから著者のアカウント ID を取り出す。 */
export function keyAuthor(key: string): string {
  return key.split(".")[0] ?? "";
}

export function postPath(key: string): string {
  return `/post/${encodeURIComponent(key)}`;
}

// リポスト元・返信先の投稿は画面をまたいで使い回す(同じ投稿を何度も取りに行かない)。
const postCache = new Map<string, Promise<PostInfo | null>>();
export function usePost(key: string | null | undefined): PostInfo | null | undefined {
  const [p, setP] = React.useState<PostInfo | null | undefined>(undefined);
  React.useEffect(() => {
    if (!key) {
      setP(null);
      return;
    }
    let alive = true;
    let pr = postCache.get(key);
    if (!pr) {
      pr = getPost(key).catch(() => null);
      postCache.set(key, pr);
      pr.then((v) => {
        if (v === null) postCache.delete(key); // 見つからなかったものは次回取り直す
      });
    }
    pr.then((v) => alive && setP(v));
    return () => {
      alive = false;
    };
  }, [key]);
  return p;
}

function ActionButton({
  icon,
  count,
  color,
  active,
  label,
  onClick,
}: {
  icon: "reply" | "repost" | "like" | "like-filled" | "bookmark" | "share";
  count?: number;
  color: string;
  active?: boolean;
  label: string;
  onClick?: () => void;
}) {
  const [hover, setHover] = React.useState(false);
  return (
    <button
      type="button"
      aria-label={label}
      aria-pressed={active === undefined ? undefined : active}
      title={label}
      onClick={(e) => {
        e.stopPropagation();
        onClick?.();
      }}
      onMouseEnter={() => setHover(true)}
      onMouseLeave={() => setHover(false)}
      style={{
        display: "flex",
        alignItems: "center",
        gap: 4,
        background: "none",
        border: "none",
        padding: 0,
        cursor: "pointer",
        color: active || hover ? color : "var(--text-secondary)",
        fontSize: 13,
        transition: "color 0.2s",
        minWidth: 0,
      }}
    >
      <span
        style={{
          width: 34.75,
          height: 34.75,
          borderRadius: "var(--radius-pill)",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          backgroundColor: hover ? `${color}1a` : "transparent",
          transition: "background-color 0.2s",
          flexShrink: 0,
        }}
      >
        <Icon name={icon} size={18} />
      </span>
      {count !== undefined && count > 0 && <span>{count}</span>}
    </button>
  );
}

/** 引用・リポスト元を小さく出すカード。 */
function EmbeddedPost({ postKey }: { postKey: string }) {
  const p = usePost(postKey);
  const navigate = useNavigate();
  if (p === undefined) {
    return <div className="skeleton" style={{ height: 64, marginTop: 12, borderRadius: 16 }} />;
  }
  if (p === null) {
    return (
      <div style={{ marginTop: 12, padding: 12, border: "1px solid var(--border)", borderRadius: 16, color: "var(--text-secondary)", fontSize: 14 }}>
        元の投稿を表示できません(期限切れか、ノードに見つかりません)
      </div>
    );
  }
  return (
    <div
      role="link"
      tabIndex={0}
      onClick={(e) => {
        e.stopPropagation();
        navigate(postPath(p.key));
      }}
      onKeyDown={(e) => e.key === "Enter" && navigate(postPath(p.key))}
      style={{ marginTop: 12, padding: 12, border: "1px solid var(--border)", borderRadius: 16, cursor: "pointer" }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
        <Avatar name={p.author_name} seed={p.author} avatarRef={p.author_avatar} size={20} />
        <span className="truncate" style={{ fontWeight: 700, fontSize: 14 }}>{p.author_name}</span>
        <span style={{ color: "var(--text-secondary)", fontSize: 14, flexShrink: 0 }}>· {reltime(p.at)}</span>
      </div>
      {p.body && (
        <div style={{ fontSize: 15, lineHeight: "20px", whiteSpace: "pre-wrap", overflowWrap: "anywhere", marginTop: 4 }}>{p.body}</div>
      )}
      <MediaGrid atts={p.atts} maxHeight={200} />
    </div>
  );
}

export function PostCard({ post, onChanged }: { post: PostInfo; onChanged?: () => void }) {
  // 本文の無いリポストは「◯◯さんがリポスト」と元の投稿を出す。
  if (post.repost_of && !post.body.trim() && post.atts.length === 0) {
    return <RepostItem post={post} onChanged={onChanged} />;
  }
  return <PostBody post={post} onChanged={onChanged} />;
}

function RepostItem({ post, onChanged }: { post: PostInfo; onChanged?: () => void }) {
  const original = usePost(post.repost_of);
  const navigate = useNavigate();
  return (
    <div style={{ borderBottom: "1px solid var(--border)" }}>
      <div
        style={{ display: "flex", alignItems: "center", gap: 8, padding: "8px 16px 0 44px", color: "var(--text-secondary)", fontSize: 13, fontWeight: 700 }}
      >
        <Icon name="repost" size={14} />
        <button
          type="button"
          onClick={() => navigate(`/u/${post.author}`)}
          style={{ background: "none", border: "none", padding: 0, color: "inherit", font: "inherit", cursor: "pointer" }}
        >
          {post.from_me ? "あなた" : `${post.author_name} さん`}がリポストしました
        </button>
      </div>
      {original === undefined ? (
        <div className="skeleton" style={{ height: 72, margin: "8px 16px 12px" }} />
      ) : original === null ? (
        <div style={{ padding: "8px 16px 12px 60px", color: "var(--text-secondary)", fontSize: 14 }}>
          元の投稿を表示できません(期限切れか、ノードに見つかりません)
        </div>
      ) : (
        <PostBody post={original} onChanged={onChanged} borderless />
      )}
    </div>
  );
}

function PostBody({ post, onChanged, borderless }: { post: PostInfo; onChanged?: () => void; borderless?: boolean }) {
  const showToast = useUiStore((s) => s.showToast);
  const openCompose = useUiStore((s) => s.openCompose);
  const bumpFeed = useUiStore((s) => s.bumpFeed);
  const navigate = useNavigate();
  // 押した直後に反映し、失敗したら戻す。
  const [state, setState] = React.useState(post);
  React.useEffect(() => setState(post), [post]);

  const toggle = async (kind: "like" | "repost") => {
    const on = kind === "like" ? !state.liked : !state.reposted;
    const prev = state;
    setState((s) =>
      kind === "like"
        ? { ...s, liked: on, like_count: Math.max(0, s.like_count + (on ? 1 : -1)) }
        : { ...s, reposted: on, repost_count: Math.max(0, s.repost_count + (on ? 1 : -1)) },
    );
    try {
      await reactPost(state.key, kind === "like" ? (on ? "like" : "unlike") : on ? "repost" : "unrepost");
      if (kind === "repost") {
        showToast(on ? "リポストしました" : "リポストを取り消しました");
        bumpFeed();
      }
      onChanged?.();
    } catch (e) {
      setState(prev);
      showToast(friendlyError(e));
    }
  };

  const bookmark = async () => {
    try {
      const on = await toggleBookmark(state.key);
      setState((s) => ({ ...s, bookmarked: on }));
      showToast(on ? "ブックマークに追加しました" : "ブックマークから外しました");
    } catch (e) {
      showToast(friendlyError(e));
    }
  };

  const share = async () => {
    try {
      await navigator.clipboard.writeText(state.body);
      showToast("投稿の本文をコピーしました");
    } catch {
      showToast("コピーできませんでした");
    }
  };

  const toUser = (e: React.MouseEvent) => {
    e.stopPropagation();
    navigate(`/u/${state.author}`);
  };

  const quote = state.repost_of && (state.body.trim() || state.atts.length > 0) ? state.repost_of : null;

  return (
    <article
      className="row-hover"
      onClick={() => navigate(postPath(state.key))}
      style={{
        borderBottom: borderless ? "none" : "1px solid var(--border)",
        padding: "12px 16px",
        display: "flex",
        gap: 12,
        cursor: "pointer",
      }}
    >
      <button type="button" onClick={toUser} aria-label={`${state.author_name} のプロフィール`} style={{ background: "none", border: "none", padding: 0, cursor: "pointer", alignSelf: "flex-start" }}>
        <Avatar name={state.author_name} seed={state.author} avatarRef={state.author_avatar} size={40} />
      </button>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 4, minWidth: 0 }}>
          <button
            type="button"
            onClick={toUser}
            className="truncate"
            style={{ fontWeight: 700, fontSize: 15, flexShrink: 1, minWidth: 0, background: "none", border: "none", padding: 0, color: "inherit", cursor: "pointer", textAlign: "left" }}
          >
            {state.author_name}
          </button>
          {state.verified && (
            <span style={{ color: "var(--blue)", display: "inline-flex", flexShrink: 0 }} title="相互検証済み" aria-label="相互検証済み">
              <Icon name="verified" size={18} />
            </span>
          )}
          <span className="truncate" style={{ color: "var(--text-secondary)", fontSize: 15, flexShrink: 2, minWidth: 0 }}>
            @{state.author.slice(0, 8)}
          </span>
          <span style={{ color: "var(--text-secondary)", fontSize: 15, flexShrink: 0 }}>·</span>
          <time
            dateTime={new Date(state.at * 1000).toISOString()}
            title={fullDateTime(state.at)}
            style={{ color: "var(--text-secondary)", fontSize: 15, flexShrink: 0, whiteSpace: "nowrap" }}
          >
            {reltime(state.at)}
          </time>
        </div>
        {state.reply_to && (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              navigate(postPath(state.reply_to!));
            }}
            style={{ background: "none", border: "none", padding: 0, color: "var(--text-secondary)", fontSize: 14, cursor: "pointer" }}
          >
            返信先: <span style={{ color: "var(--blue)" }}>@{keyAuthor(state.reply_to).slice(0, 8)} の投稿</span>
          </button>
        )}
        {state.body && (
          <div style={{ fontSize: 15, lineHeight: "20px", whiteSpace: "pre-wrap", wordBreak: "break-word", overflowWrap: "anywhere", marginTop: 2 }}>
            {state.body}
          </div>
        )}
        <MediaGrid atts={state.atts} />
        {quote && <EmbeddedPost postKey={quote} />}
        <div style={{ display: "flex", justifyContent: "space-between", maxWidth: 425, marginTop: 8, marginLeft: -8 }}>
          <ActionButton icon="reply" count={state.reply_count} color="#1d9bf0" label="返信" onClick={() => openCompose(state)} />
          <ActionButton
            icon="repost"
            count={state.repost_count}
            color="#00ba7c"
            active={state.reposted}
            label={state.reposted ? "リポストを取り消す" : "リポスト"}
            onClick={() => void toggle("repost")}
          />
          <ActionButton
            icon={state.liked ? "like-filled" : "like"}
            count={state.like_count}
            color="#f91880"
            active={state.liked}
            label={state.liked ? "いいねを取り消す" : "いいね"}
            onClick={() => void toggle("like")}
          />
          <ActionButton
            icon="bookmark"
            color="#1d9bf0"
            active={state.bookmarked}
            label={state.bookmarked ? "ブックマークを外す" : "ブックマーク"}
            onClick={() => void bookmark()}
          />
          <ActionButton icon="share" color="#1d9bf0" label="本文をコピー" onClick={() => void share()} />
        </div>
      </div>
    </article>
  );
}
