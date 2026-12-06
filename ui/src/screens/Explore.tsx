import React from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { PostCard } from "../components/PostCard";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { shortId } from "../store";
import { search, type SearchResult } from "../backend";

// kamelio には中央の検索サーバーがない。名前・本文は手元に届いている投稿と連絡先から探し、
// アカウント ID・招待リンクはノードに直接問い合わせてユーザーページを開く。
export function ExploreScreen() {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const query = params.get("q") ?? "";
  const [result, setResult] = React.useState<SearchResult>({ users: [], posts: [], account: null });

  React.useEffect(() => {
    let alive = true;
    const t = setTimeout(() => {
      search(query)
        .then((r) => alive && setResult(r))
        .catch(() => {});
    }, 200);
    return () => {
      alive = false;
      clearTimeout(t);
    };
  }, [query]);

  const isInvite = query.trim().startsWith("kamelio://add?");
  const target = result.account;

  return (
    <div>
      <ScreenHeader title="検索" />
      <div style={{ padding: "12px 16px", borderBottom: "1px solid var(--border)" }}>
        <div style={{ backgroundColor: "var(--search-bg)", borderRadius: "var(--radius-pill)", padding: "12px 16px", display: "flex", alignItems: "center", gap: 12, color: "var(--text-secondary)" }}>
          <Icon name="search" size={18} />
          <input
            aria-label="名前・投稿・アカウント ID・招待リンクを検索"
            value={query}
            onChange={(e) => setParams(e.target.value ? { q: e.target.value } : {}, { replace: true })}
            placeholder="名前・投稿・アカウント ID・招待リンク"
            autoFocus
            style={{ background: "none", border: "none", outline: "none", color: "var(--text-primary)", fontSize: 15, width: "100%", minWidth: 0 }}
          />
        </div>
        <p style={{ color: "var(--text-secondary)", fontSize: 13, margin: "8px 4px 0", lineHeight: "18px" }}>
          kamelio には中央の検索サーバーがありません。名前と本文は、手元に届いている投稿(あなたとフォロー中のアカウント)と
          連絡先から探します。知らない相手は、アカウント ID か招待リンクを貼り付けるとノードから直接見つけられます。
        </p>
      </div>

      {target && (
        <button
          type="button"
          onClick={() => navigate(`/u/${isInvite ? encodeURIComponent(query.trim()) : target}`)}
          className="row-hover"
          style={{ display: "flex", alignItems: "center", gap: 12, padding: "12px 16px", width: "100%", background: "none", border: "none", borderBottom: "1px solid var(--border)", color: "inherit", cursor: "pointer", textAlign: "left" }}
        >
          <Avatar name={target} seed={target} size={40} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ fontWeight: 700 }}>アカウント @{shortId(target)} を表示</div>
            <div style={{ color: "var(--text-secondary)", fontSize: 13 }}>ノードからプロフィールと投稿を取得します</div>
          </div>
        </button>
      )}

      {result.users.length > 0 && (
        <section style={{ borderBottom: "1px solid var(--border)" }}>
          <h2 style={{ fontSize: 15, fontWeight: 700, margin: 0, padding: "12px 16px 4px", color: "var(--text-secondary)" }}>連絡先</h2>
          {result.users.map((u) => (
            <button
              key={u.account}
              type="button"
              onClick={() => navigate(`/u/${u.account}`)}
              className="row-hover"
              style={{ display: "flex", alignItems: "center", gap: 12, padding: "8px 16px", width: "100%", background: "none", border: "none", color: "inherit", cursor: "pointer", textAlign: "left" }}
            >
              <Avatar name={u.name} seed={u.account} avatarRef={u.avatar} size={40} />
              <div style={{ flex: 1, minWidth: 0 }}>
                <div className="truncate" style={{ fontWeight: 700 }}>{u.name}</div>
                <div className="truncate" style={{ color: "var(--text-secondary)", fontSize: 14 }}>
                  @{shortId(u.account)}
                  {u.following ? " · フォロー中" : ""}
                </div>
              </div>
            </button>
          ))}
        </section>
      )}

      {query.trim() && !target && result.users.length === 0 && result.posts.length === 0 ? (
        <div className="empty-state">
          <strong>「{query}」に一致するものはありません</strong>
          別のキーワードか、相手のアカウント ID・招待リンクで探してみてください。
        </div>
      ) : (
        result.posts.map((p) => <PostCard key={p.id} post={p} />)
      )}
      {!query.trim() && (
        <div className="empty-state">
          <strong>何を探しますか?</strong>
          名前・投稿の言葉、または相手のアカウント ID・招待リンクを入力してください。
        </div>
      )}
    </div>
  );
}
