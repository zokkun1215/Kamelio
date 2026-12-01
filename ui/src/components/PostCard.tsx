import React from "react";
import type { Post } from "../types";
import { Avatar } from "./Avatar";
import { Icon } from "./Icon";

// DESIGN.md §4 Post Card + Action Icons 準拠
function reltime(epochSecs: number): string {
  const diff = Math.max(1, Math.floor(Date.now() / 1000) - epochSecs);
  if (diff < 60) return `${diff}秒`;
  if (diff < 3600) return `${Math.floor(diff / 60)}分`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}時間`;
  return `${Math.floor(diff / 86400)}日`;
}

function ActionButton({
  icon,
  count,
  color,
  active,
  label,
}: {
  icon: "reply" | "repost" | "like" | "like-filled" | "bookmark" | "share";
  count?: number;
  color: string;
  active?: boolean;
  label: string;
}) {
  const [hover, setHover] = React.useState(false);
  return (
    <button
      aria-label={label}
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
        color: active ? color : hover ? color : "var(--text-secondary)",
        fontSize: 13,
        transition: "color 0.2s",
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
        }}
      >
        <Icon name={icon} size={18} />
      </span>
      {count !== undefined && count > 0 && <span>{count}</span>}
    </button>
  );
}

export function PostCard({ post, onClick }: { post: Post; onClick?: () => void }) {
  const [hover, setHover] = React.useState(false);
  return (
    <article
      onClick={onClick}
      onMouseEnter={() => setHover(true)}
      onMouseLeave={() => setHover(false)}
      style={{
        borderBottom: "1px solid var(--border)",
        padding: "12px 16px",
        display: "flex",
        gap: 12,
        cursor: "pointer",
        backgroundColor: hover ? "rgba(255,255,255,0.03)" : "transparent",
        transition: "background-color 0.2s",
      }}
    >
      <Avatar
        name={post.author.displayName}
        seed={post.author.accountId}
        size={40}
      />
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
          <span style={{ fontWeight: 700, fontSize: 15 }}>{post.author.displayName}</span>
          {post.author.verified && (
            <span style={{ color: "var(--blue)", display: "inline-flex" }} title="相互検証済み">
              <Icon name="verified" size={18} />
            </span>
          )}
          <span style={{ color: "var(--text-secondary)", fontSize: 15 }}>
            @{post.author.handle} · {reltime(post.createdAt)}
          </span>
        </div>
        <div
          style={{
            fontSize: 15,
            lineHeight: "20px",
            whiteSpace: "pre-wrap",
            wordBreak: "break-word",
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
          }}
          onClick={(e) => e.stopPropagation()}
        >
          <ActionButton icon="reply" count={post.replyCount} color="#1d9bf0" label="返信" />
          <ActionButton
            icon="repost"
            count={post.repostCount}
            color="#00ba7c"
            active={post.reposted}
            label="リポスト"
          />
          <ActionButton
            icon={post.liked ? "like-filled" : "like"}
            count={post.likeCount}
            color="#f91880"
            active={post.liked}
            label="いいね"
          />
          <ActionButton icon="bookmark" color="#1d9bf0" active={post.bookmarked} label="ブックマーク" />
          <ActionButton icon="share" color="#1d9bf0" label="共有" />
        </div>
      </div>
    </article>
  );
}
