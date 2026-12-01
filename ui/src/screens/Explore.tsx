import React from "react";
import { useSearchParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Icon } from "../components/Icon";
import { PostCard } from "../components/PostCard";
import { useUiStore } from "../store";

export function ExploreScreen() {
  const [params, setParams] = useSearchParams();
  const query = params.get("q") ?? "";
  const posts = useUiStore((s) => s.posts);

  const q = query.trim().toLowerCase();
  // 表示用の短縮形(@a1b2…8f90)を貼り付けても探せるよう、先頭と末尾で照合する。
  const idQuery = q.replace(/^@/, "");
  const [idHead, idTail] = idQuery.includes("…") ? idQuery.split("…") : [idQuery, ""];
  const matchesId = (id: string) =>
    idHead.length > 0 && id.startsWith(idHead) && (idTail === "" || id.endsWith(idTail));
  const results = q
    ? posts.filter(
        (p) =>
          p.body.toLowerCase().includes(q) ||
          p.author.displayName.toLowerCase().includes(q) ||
          matchesId(p.author.accountId.toLowerCase()),
      )
    : posts;

  return (
    <div>
      <ScreenHeader title="検索" />
      <div style={{ padding: "12px 16px", borderBottom: "1px solid var(--border)" }}>
        <div
          role="search"
          style={{
            backgroundColor: "var(--search-bg)",
            borderRadius: "var(--radius-pill)",
            padding: "12px 16px",
            display: "flex",
            alignItems: "center",
            gap: 12,
            color: "var(--text-secondary)",
          }}
        >
          <Icon name="search" size={18} />
          <input
            aria-label="アカウント ID・名前・投稿を検索"
            value={query}
            onChange={(e) => setParams(e.target.value ? { q: e.target.value } : {}, { replace: true })}
            placeholder="アカウント ID・名前・投稿を検索"
            style={{
              background: "none",
              border: "none",
              outline: "none",
              color: "var(--text-primary)",
              fontSize: 15,
              width: "100%",
              minWidth: 0,
            }}
          />
        </div>
        <p style={{ color: "var(--text-secondary)", fontSize: 13, margin: "8px 4px 0", lineHeight: "18px" }}>
          kamelio には中央の検索サーバーがありません。フォロー中のアカウントと、ノードに公開された投稿の中から検索します。
        </p>
      </div>
      {results.length === 0 ? (
        <div className="empty-state">
          <strong>「{query}」に一致する投稿はありません</strong>
          別のキーワードか、アカウント ID の先頭部分で検索してみてください。
        </div>
      ) : (
        results.map((post) => <PostCard key={post.id} post={post} />)
      )}
    </div>
  );
}
