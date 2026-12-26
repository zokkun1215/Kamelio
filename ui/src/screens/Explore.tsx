import React from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { PostCard } from "../components/PostCard";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { OperatorBadge } from "../components/OperatorBadge";
import { shortId } from "../store";
import { isInviteLink, patchNodeCountsAsync, search, searchPublic, type PostInfo, type SearchResult } from "../backend";
import { extractModListAccount, friendlyError, logFailure } from "../format";

// kamelio には中央の検索サーバーがない。名前・本文は手元に届いている投稿と連絡先から探し、
// 「みんなの投稿」(ノードが受け取った掲載希望の投稿)はノードに本文で絞り込んでもらう。
// アカウント ID・招待リンクはノードに直接問い合わせてユーザーページを開く。
/** 「みんなの投稿」をノードに問い合わせる入力か(アカウント ID・招待リンク・ModList リンクでは聞かない)。 */
function asksNode(query: string): boolean {
  const q = query.trim();
  return !!q && !/^[0-9a-f]{64}$/i.test(q) && !isInviteLink(q) && !extractModListAccount(q);
}

export function ExploreScreen() {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const query = params.get("q") ?? "";
  const [result, setResult] = React.useState<SearchResult>({ users: [], posts: [], account: null });
  const [searching, setSearching] = React.useState(false);
  const [localError, setLocalError] = React.useState<string | null>(null);
  // ノードの「みんなの投稿」からの結果(null は検索中、supported=false は対応していないノード、
  // error は問い合わせの失敗 — 「見つからない」とは区別して表示する)。
  const [pub, setPub] = React.useState<{ posts: PostInfo[]; supported: boolean; error?: string; modOmitted?: boolean } | null>(null);

  React.useEffect(() => {
    const ml = extractModListAccount(query);
    if (ml) {
      navigate(`/settings?tab=moderation&modlist=${ml}`, { replace: true });
    }
  }, [query, navigate]);

  React.useEffect(() => {
    let alive = true;
    const isAlive = () => alive;
    const q = query.trim();
    if (!q) {
      setResult({ users: [], posts: [], account: null });
      setSearching(false);
      setLocalError(null);
      setPub({ posts: [], supported: true, modOmitted: false });
      return;
    }
    // 前のクエリの結果を新しいクエリの結果として見せない(失敗時も空から始める)。
    setResult({ users: [], posts: [], account: null });
    setLocalError(null);
    setSearching(true);
    const t = setTimeout(() => {
      search(query)
        .then((r) => {
          if (!alive) return;
          setResult(r);
          setSearching(false);
          patchNodeCountsAsync(r.posts, isAlive, (updater) =>
            setResult((cur) => ({ ...cur, posts: updater(cur.posts) })),
          );
        })
        .catch((e) => {
          logFailure("search")(e);
          if (alive) {
            setSearching(false);
            setLocalError(friendlyError(e, "検索できませんでした"));
          }
        });
    }, 200);
    // ノードへの問い合わせは入力が落ち着いてから。アカウント ID・招待リンクでは聞かない
    // (聞かないときは「みんなの投稿」の結果を空として扱う — 読み込み中のまま残さない)。
    const askNode = asksNode(query);
    setPub(askNode ? null : { posts: [], supported: true });
    const t2 =
      askNode
        ? setTimeout(() => {
            searchPublic(q)
              .then((r) => {
                if (!alive) return;
                setPub({ supported: r.supported, posts: r.posts, modOmitted: r.moderation_omitted > 0 });
                patchNodeCountsAsync(r.posts, isAlive, (updater) =>
                  setPub((cur) => (cur ? { ...cur, posts: updater(cur.posts) } : cur)),
                );
              })
              .catch((e) => alive && setPub({ posts: [], supported: true, error: friendlyError(e), modOmitted: false }));
          }, 500)
        : undefined;
    return () => {
      alive = false;
      clearTimeout(t);
      if (t2) clearTimeout(t2);
    };
  }, [query]);
  const localKeys = new Set(result.posts.map((p) => p.key));
  const publicOnly = (pub?.posts ?? []).filter((p) => !localKeys.has(p.key));

  const isInvite = isInviteLink(query);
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
            placeholder="名前・投稿・#タグ・アカウント ID・招待リンク"
            autoFocus
            style={{ background: "none", border: "none", outline: "none", color: "var(--text-primary)", fontSize: 15, width: "100%", minWidth: 0 }}
          />
        </div>
        <p style={{ color: "var(--text-secondary)", fontSize: 13, margin: "8px 4px 0", lineHeight: 1.55 }}>
          中央の検索サーバーはありません。手元の投稿・連絡先と、接続中のノードの「みんなの投稿」から探します。
          相手のアカウント ID や招待リンクを貼り付けると、その人を直接開けます。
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

      {localError && (
        <p role="alert" style={{ color: "var(--red)", fontSize: 13, padding: "8px 16px" }}>
          {localError}
        </p>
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
                <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                  <span className="truncate" style={{ fontWeight: 700 }}>{u.name}</span>
                  <OperatorBadge account={u.account} />
                </div>
                <div className="truncate" style={{ color: "var(--text-secondary)", fontSize: 14 }}>
                  @{shortId(u.account)}
                  {u.following ? " · フォロー中" : ""}
                </div>
              </div>
            </button>
          ))}
        </section>
      )}

      {query.trim() && !searching && !localError && !target && result.users.length === 0 && result.posts.length === 0 && pub !== null && !pub.error && publicOnly.length === 0 ? (
        <div className="empty-state">
          <strong>「{query}」に一致するものはありません</strong>
          別のキーワードか、相手のアカウント ID・招待リンクで探してみてください。
        </div>
      ) : (
        <>
          {result.posts.map((p) => (
            <PostCard
              key={p.key}
              post={p}
              onUpdated={(next) =>
                setResult((cur) => ({
                  ...cur,
                  posts: cur.posts.map((x) => (x.key === next.key ? next : x)),
                }))
              }
            />
          ))}
          {asksNode(query) && !target && (
            <section>
              <h2 style={{ fontSize: 15, fontWeight: 700, margin: 0, padding: "12px 16px 4px", color: "var(--text-secondary)", borderBottom: "1px solid var(--border)" }}>
                みんなの投稿から
              </h2>
              {pub === null ? (
                <div style={{ padding: 16 }}>
                  <div className="skeleton" style={{ height: 56 }} />
                </div>
              ) : pub.error ? (
                <p role="alert" style={{ color: "var(--text-secondary)", fontSize: 13, padding: "8px 16px" }} title={pub.error}>
                  「みんなの投稿」を検索できませんでした。
                </p>
              ) : !pub.supported ? (
                <p style={{ color: "var(--text-secondary)", fontSize: 13, padding: "8px 16px" }}>
                  つながっているノードは「みんなの投稿」の検索に対応していません。
                </p>
              ) : publicOnly.length === 0 ? (
                <p style={{ color: "var(--text-secondary)", fontSize: 13, padding: "8px 16px" }}>見つかりませんでした。</p>
              ) : (
                publicOnly.map((p) => (
                  <PostCard
                    key={p.key}
                    post={p}
                    onUpdated={(next) =>
                      setPub((cur) =>
                        cur ? { ...cur, posts: cur.posts.map((x) => (x.key === next.key ? next : x)) } : cur,
                      )
                    }
                  />
                ))
              )}
              {!pub?.error && pub?.modOmitted && (
                <p style={{ color: "var(--text-secondary)", fontSize: 13, padding: "8px 16px" }}>
                  モデレーション設定により非表示になっている検索結果があります。
                </p>
              )}
            </section>
          )}
        </>
      )}
      {!query.trim() && (
        <div className="empty-state">
          <strong>何を探しますか？</strong>
          名前・投稿のキーワード・#タグ、または相手のアカウント ID・招待リンクを入力してください。
        </div>
      )}
    </div>
  );
}
