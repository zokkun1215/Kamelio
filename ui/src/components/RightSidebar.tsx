import React from "react";
import { useNavigate } from "react-router-dom";
import { Icon } from "./Icon";
import { Avatar } from "./Avatar";
import { listContacts, type ContactInfo } from "../backend";
import { shortId, useUiStore } from "../store";

const ACCOUNT_HEX = /^[0-9a-f]{64}$/;

// DESIGN.md §5 Right Sidebar: 検索・フォロー中のアカウント。
// kamelio にはおすすめのアルゴリズムも中央の索引もないので、「見つける」は
// アカウント ID・招待リンクで直接たどる。
export function RightSidebar() {
  const navigate = useNavigate();
  const [q, setQ] = React.useState("");
  const [contacts, setContacts] = React.useState<ContactInfo[]>([]);
  const feedVersion = useUiStore((s) => s.feedVersion);

  React.useEffect(() => {
    listContacts().then(setContacts).catch(() => {});
  }, [feedVersion]);

  const submit = () => {
    const v = q.trim();
    if (!v) return;
    // アカウント ID・招待リンクはユーザーページへ、それ以外は手元の検索へ。
    if (ACCOUNT_HEX.test(v.toLowerCase())) {
      navigate(`/u/${v.toLowerCase()}`);
    } else if (v.startsWith("kamelio://add?")) {
      navigate(`/u/${encodeURIComponent(v)}`);
    } else {
      navigate(`/explore?q=${encodeURIComponent(v)}`);
    }
    setQ("");
  };

  const following = contacts.filter((c) => c.following);

  return (
    <div style={{ width: "var(--rightbar-width)", padding: "12px 24px", flexShrink: 0 }}>
      <form
        role="search"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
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
          placeholder="検索・アカウント ID・招待リンク"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => {
            // IME の変換確定の Enter でフォームを送信しない(WebKit では確定後に keydown が届く)。
            if (e.key === "Enter" && (e.nativeEvent.isComposing || e.keyCode === 229)) e.preventDefault();
          }}
          style={{ background: "none", border: "none", outline: "none", color: "var(--text-primary)", fontSize: 15, width: "100%" }}
        />
      </form>

      <section style={{ backgroundColor: "var(--surface)", borderRadius: "var(--radius-card)", marginTop: 16, padding: "12px 16px" }}>
        <h2 style={{ fontSize: 20, fontWeight: 800, margin: "4px 0 4px" }}>フォロー中</h2>
        {following.length === 0 ? (
          <p style={{ color: "var(--text-secondary)", fontSize: 13, margin: "0 0 8px", lineHeight: "18px" }}>
            まだ誰もフォローしていません。相手のアカウント ID か招待リンクを上の欄に貼り付けると、
            プロフィールを開いてフォローできます。おすすめのアルゴリズムはありません。
          </p>
        ) : (
          following.slice(0, 8).map((c) => (
            <button
              key={c.account}
              type="button"
              onClick={() => navigate(`/u/${c.account}`)}
              className="row-hover"
              style={{ display: "flex", alignItems: "center", gap: 12, padding: "8px 0", width: "100%", background: "none", border: "none", color: "inherit", cursor: "pointer", textAlign: "left" }}
            >
              <Avatar name={c.name} seed={c.account} avatarRef={c.avatar} size={40} />
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontWeight: 700, fontSize: 15, display: "flex", alignItems: "center", gap: 2, minWidth: 0 }}>
                  <span className="truncate">{c.name}</span>
                  {c.verified && (
                    <span style={{ color: "var(--blue)", display: "inline-flex", flexShrink: 0 }} aria-label="相互検証済み">
                      <Icon name="verified" size={16} />
                    </span>
                  )}
                </div>
                <div className="truncate" style={{ color: "var(--text-secondary)", fontSize: 15 }}>
                  @{shortId(c.account)}
                </div>
              </div>
            </button>
          ))
        )}
      </section>

      <p style={{ color: "var(--text-secondary)", fontSize: 13, margin: "16px 0 0", padding: "0 16px", lineHeight: "18px" }}>
        kamelio · 分散型のエンドツーエンド暗号化 SNS
      </p>
    </div>
  );
}
