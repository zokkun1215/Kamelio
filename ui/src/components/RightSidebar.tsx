import React from "react";
import { useNavigate } from "react-router-dom";
import { Icon } from "./Icon";
import { Avatar } from "./Avatar";
import { Button } from "./Button";
import { users } from "../mock/data";
import { useUiStore } from "../store";

// DESIGN.md §5 Right Sidebar: 検索・知り合いかもしれないユーザー
export function RightSidebar() {
  const navigate = useNavigate();
  const [q, setQ] = React.useState("");
  const following = useUiStore((s) => s.following);
  const toggleFollow = useUiStore((s) => s.toggleFollow);

  return (
    <div style={{ width: "var(--rightbar-width)", padding: "12px 24px", flexShrink: 0 }}>
      <form
        role="search"
        onSubmit={(e) => {
          e.preventDefault();
          navigate(`/explore?q=${encodeURIComponent(q.trim())}`);
        }}
        style={{
          backgroundColor: "var(--search-bg)",
          borderRadius: "var(--radius-pill)",
          padding: "12px 16px",
          display: "flex",
          alignItems: "center",
          gap: 12,
          color: "var(--text-secondary)",
          position: "sticky",
          top: 12,
        }}
      >
        <Icon name="search" size={18} />
        <input
          aria-label="検索"
          placeholder="検索"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => {
            // IME の変換確定の Enter でフォームを送信しない(WebKit では確定後に keydown が届く)。
            if (e.key === "Enter" && (e.nativeEvent.isComposing || e.keyCode === 229)) e.preventDefault();
          }}
          style={{
            background: "none",
            border: "none",
            outline: "none",
            color: "var(--text-primary)",
            fontSize: 15,
            width: "100%",
          }}
        />
      </form>

      <section
        style={{
          backgroundColor: "var(--surface)",
          borderRadius: "var(--radius-card)",
          marginTop: 16,
          padding: "12px 16px",
        }}
      >
        <h2 style={{ fontSize: 20, fontWeight: 800, margin: "4px 0 4px" }}>アカウントを見つける</h2>
        <p style={{ color: "var(--text-secondary)", fontSize: 13, margin: "0 0 8px", lineHeight: "18px" }}>
          ノードに公開されているアカウントです。おすすめのアルゴリズムはありません。
        </p>
        {users.map((u) => {
          const on = !!following[u.accountId];
          return (
            <div key={u.accountId} style={{ display: "flex", alignItems: "center", gap: 12, padding: "8px 0" }}>
              <Avatar name={u.displayName} seed={u.accountId} size={40} />
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontWeight: 700, fontSize: 15, display: "flex", alignItems: "center", gap: 2, minWidth: 0 }}>
                  <span className="truncate">{u.displayName}</span>
                  {u.verified && (
                    <span style={{ color: "var(--blue)", display: "inline-flex", flexShrink: 0 }} aria-label="相互検証済み">
                      <Icon name="verified" size={16} />
                    </span>
                  )}
                </div>
                <div className="truncate" style={{ color: "var(--text-secondary)", fontSize: 15 }}>
                  @{u.handle}
                </div>
              </div>
              <Button
                variant={on ? "secondary" : "primary"}
                onClick={() => toggleFollow(u.accountId)}
                style={{ height: 32, fontSize: 14, flexShrink: 0, minWidth: 96 }}
              >
                {on ? "フォロー中" : "フォロー"}
              </Button>
            </div>
          );
        })}
      </section>

      <p style={{ color: "var(--text-secondary)", fontSize: 13, margin: "16px 0 0", padding: "0 16px", lineHeight: "18px" }}>
        kamelio · 分散型のエンドツーエンド暗号化 SNS
      </p>
    </div>
  );
}
