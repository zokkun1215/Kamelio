import React from "react";
import type { Post } from "../types";
import { Avatar } from "./Avatar";
import { Icon } from "./Icon";
import { useUiStore } from "../store";
import { fullDateTime, reltime } from "../format";

// DESIGN.md §4 Post Card + Action Icons 準拠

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
      aria-label={label}
      aria-pressed={active === undefined ? undefined : active}
      title={label}
      onClick={onClick}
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

export function PostCard({ post }: { post: Post }) {
  const toggleReaction = useUiStore((s) => s.toggleReaction);
  const showToast = useUiStore((s) => s.showToast);

  const share = async () => {
    try {
      await navigator.clipboard.writeText(post.body);
      showToast("投稿の本文をコピーしました");
    } catch {
      showToast("コピーできませんでした");
    }
  };

  return (
    <article
      className="row-hover"
      style={{
        borderBottom: "1px solid var(--border)",
        padding: "12px 16px",
        display: "flex",
        gap: 12,
      }}
    >
      <Avatar name={post.author.displayName} seed={post.author.accountId} size={40} />
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 4, minWidth: 0 }}>
          <span className="truncate" style={{ fontWeight: 700, fontSize: 15, flexShrink: 1, minWidth: 0 }}>
            {post.author.displayName}
          </span>
          {post.author.verified && (
            <span
              style={{ color: "var(--blue)", display: "inline-flex", flexShrink: 0 }}
              title="検証コードで相互検証済み"
              aria-label="相互検証済み"
            >
              <Icon name="verified" size={18} />
            </span>
          )}
          <span
            className="truncate"
            style={{ color: "var(--text-secondary)", fontSize: 15, flexShrink: 2, minWidth: 0 }}
          >
            @{post.author.handle}
          </span>
          <span style={{ color: "var(--text-secondary)", fontSize: 15, flexShrink: 0 }}>·</span>
          <time
            dateTime={new Date(post.createdAt * 1000).toISOString()}
            title={fullDateTime(post.createdAt)}
            style={{ color: "var(--text-secondary)", fontSize: 15, flexShrink: 0, whiteSpace: "nowrap" }}
          >
            {reltime(post.createdAt)}
          </time>
        </div>
        <div
          style={{
            fontSize: 15,
            lineHeight: "20px",
            whiteSpace: "pre-wrap",
            wordBreak: "break-word",
            overflowWrap: "anywhere",
            marginTop: 2,
          }}
        >
          {post.body}
        </div>
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            maxWidth: 425,
            marginTop: 8,
            marginLeft: -8,
          }}
        >
          <ActionButton
            icon="reply"
            count={post.replyCount}
            color="#1d9bf0"
            label="返信"
            onClick={() => showToast("返信はまだ準備中です")}
          />
          <ActionButton
            icon="repost"
            count={post.repostCount}
            color="#00ba7c"
            active={!!post.reposted}
            label={post.reposted ? "リポストを取り消す" : "リポスト"}
            onClick={() => toggleReaction(post.id, "reposted")}
          />
          <ActionButton
            icon={post.liked ? "like-filled" : "like"}
            count={post.likeCount}
            color="#f91880"
            active={!!post.liked}
            label={post.liked ? "いいねを取り消す" : "いいね"}
            onClick={() => toggleReaction(post.id, "liked")}
          />
          <ActionButton
            icon="bookmark"
            color="#1d9bf0"
            active={!!post.bookmarked}
            label={post.bookmarked ? "ブックマークを外す" : "ブックマーク"}
            onClick={() => toggleReaction(post.id, "bookmarked")}
          />
          <ActionButton icon="share" color="#1d9bf0" label="本文をコピー" onClick={share} />
        </div>
      </div>
    </article>
  );
}
