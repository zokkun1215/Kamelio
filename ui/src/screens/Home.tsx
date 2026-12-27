import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { PostCard, seedPostCache } from "../components/PostCard";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { Button } from "../components/Button";
import { useUiStore } from "../store";
import { useScreenNavigate } from "../components/ScreenNavigation";
import { useViewportWidth } from "../components/AppLayout";
import {
  fetchPublicTimeline,
  fetchTimeline,
  getCachedTimeline,
  getPublicHideReplies,
  setPublicHideReplies,
  patchNodeCountsAsync,
  type PostInfo,
} from "../backend";
import { friendlyError, logFailure } from "../format";
import { warmUpImageSafety } from "../moderation/imageSafety";
import { mergeExtendedPosts, reconcilePosts } from "../postReconcile";

/** 初回にカードを作る件数。残りは画面内に入ったら段階的に増やす。 */
const INITIAL_RENDER_COUNT = 30;
const RENDER_STEP = 30;

// kamelio には中央のおすすめアルゴリズムがないため、「フォロー中」はフォロー中の
// アカウントと自分の署名済み投稿だけを時系列で表示する。「みんな」はつながっている
// ノードが受け取った、投稿者が掲載を選んだ投稿(ノードごとの一覧)。
export function HomeScreen({
  embedded = false,
  onBackToSpace,
  spaceTitle,
}: {
  /** スペース画面の中に埋め込んで表示する(音声スペースに参加したままタイムラインを見る)。 */
  embedded?: boolean;
  /** embedded のとき「スペースに戻る」ボタンから呼ばれる。 */
  onBackToSpace?: () => void;
  /** embedded のとき見出しに出すスペース名。 */
  spaceTitle?: string;
} = {}) {
  const openCompose = useUiStore((s) => s.openCompose);
  const me = useUiStore((s) => s.me);
  const feedVersion = useUiStore((s) => s.feedVersion);
  const setCachedTimeline = useUiStore((s) => s.setCachedTimeline);
  const setCachedPublic = useUiStore((s) => s.setCachedPublic);
  const navigate = useScreenNavigate();
  const mobile = useViewportWidth() < 688;
  const tab = useUiStore((s) => s.homeTab);
  const setTab = useUiStore((s) => s.setHomeTab);
  const [posts, setPosts] = React.useState<PostInfo[] | null>(() => {
    const ui = useUiStore.getState();
    return tab === "following" ? ui.cachedTimeline : (ui.cachedPublic?.posts ?? null);
  });
  const [error, setError] = React.useState("");
  // 「みんな」のページング・対応状況。
  const [next, setNext] = React.useState<string | null>(() =>
    tab === "public" ? (useUiStore.getState().cachedPublic?.next ?? null) : null,
  );
  const [supported, setSupported] = React.useState(() =>
    tab === "public" ? (useUiStore.getState().cachedPublic?.supported ?? true) : true,
  );
  const [modOmitted, setModOmitted] = React.useState(() =>
    tab === "public" ? (useUiStore.getState().cachedPublic?.moderation_omitted ?? 0) > 0 : false,
  );
  const [moreBusy, setMoreBusy] = React.useState(false);
  const [hidePublicReplies, setHidePublicRepliesState] = React.useState(false);
  const [filterOpen, setFilterOpen] = React.useState(false);
  const [filterQuery, setFilterQuery] = React.useState("");
  const [renderLimit, setRenderLimit] = React.useState(INITIAL_RENDER_COUNT);
  // タブを切り替えた後や遅れた応答で新しい結果を上書きしない。
  const tabRef = React.useRef(tab);
  tabRef.current = tab;
  const reqIdRef = React.useRef(0);
  const feedVerRef = React.useRef(feedVersion);
  feedVerRef.current = feedVersion;
  // 「さらに読み込む」で続きを足した後は、定期の取り直しで先頭ページに戻さない
  // (新着だけを先頭に足し、読み込んだ続きと位置は保つ)。
  const extendedRef = React.useRef(false);
  // 同じタブ・同じフィード版の読み込みが進行中なら、定期巡回や連打で重ねて
  // Worker に積まない(遅延した古い応答を捨てるためだけに同期を二重実行しない)。
  const inFlightRef = React.useRef<{ key: string; promise: Promise<void> } | null>(null);
  const lastLoadedAtRef = React.useRef(0);
  const warmStartedRef = React.useRef(false);

  const load = React.useCallback(
    (opts?: { poll?: boolean; manual?: boolean }): Promise<void> => {
      const want = tab;
      const key = `${want}|${feedVersion}`;
      const existing = inFlightRef.current;
      if (existing && existing.key === key) return existing.promise;

      const reqId = ++reqIdRef.current;
      const isLatest = () => reqIdRef.current === reqId && tabRef.current === want;
      // フォロー中は手元キャッシュを先に出すため、初回同期も背景優先度にして
      // 画面内の画像復号や操作を待たせない。「みんな」は初回だけ画面が空なので
      // 通常優先度、定期更新は背景優先度にする。
      const priority =
        want === "following"
          ? opts?.manual
            ? "normal"
            : "background"
          : opts?.poll
            ? "background"
            : "high";
      const req =
        want === "following"
          ? fetchTimeline({ priority }).then((t) => ({
              posts: t,
              next: null as string | null,
              supported: true,
              moderation_omitted: 0,
            }))
          : fetchPublicTimeline(undefined, { priority });

      const entry: { key: string; promise: Promise<void> } = {
        key,
        promise: Promise.resolve(),
      };
      entry.promise = req
        .then((r) => {
          if (!isLatest()) return;
          lastLoadedAtRef.current = Date.now();
          seedPostCache(r.posts);
          if (want === "public" && extendedRef.current) {
            setPosts((p) => mergeExtendedPosts(p, r.posts));
          } else {
            // 内容が変わっていない投稿は前のオブジェクトを再利用し、
            // 定期取得のたびに全カードを再描画しないようにする。
            setPosts((p) => reconcilePosts(p, r.posts));
            if (want === "following") {
              setCachedTimeline(
                reconcilePosts(useUiStore.getState().cachedTimeline, r.posts),
              );
            } else {
              setNext(r.next);
              const cached = useUiStore.getState().cachedPublic;
              setCachedPublic({
                ...r,
                posts: reconcilePosts(cached?.posts ?? null, r.posts),
              });
            }
          }
          setSupported(r.supported);
          setModOmitted((cur) => (want === "public" && extendedRef.current ? cur || r.moderation_omitted > 0 : r.moderation_omitted > 0));
          setError("");
          // 反応数は裏で取得して差分だけ反映する(投稿の描画を止めない)。
          patchNodeCountsAsync(r.posts, isLatest, (updater) => {
            setPosts((cur) => (cur ? updater(cur) : cur));
            if (want === "following") {
              useUiStore.setState((s) =>
                s.cachedTimeline ? { cachedTimeline: updater(s.cachedTimeline) } : s,
              );
            } else {
              useUiStore.setState((s) =>
                s.cachedPublic ? { cachedPublic: { ...s.cachedPublic, posts: updater(s.cachedPublic.posts) } } : s,
              );
            }
          });
        })
        .catch((e) => {
          if (!isLatest()) return;
          lastLoadedAtRef.current = Date.now();
          setPosts((p) => p ?? []);
          setError(friendlyError(e));
        })
        .finally(() => {
          if (inFlightRef.current === entry) inFlightRef.current = null;
        });
      inFlightRef.current = entry;
      return entry.promise;
    },
    [tab, feedVersion, setCachedTimeline, setCachedPublic],
  );

  // 手動の更新。読み込み中はアイコンが回る(連打は無視)。
  const [refreshing, setRefreshing] = React.useState(false);
  const refresh = () => {
    if (refreshing) return;
    setRefreshing(true);
    void load({ manual: true }).finally(() => setRefreshing(false));
  };

  React.useEffect(() => {
    extendedRef.current = false;
    setRefreshing(false);
    setError("");
    setRenderLimit(INITIAL_RENDER_COUNT);
    if (tab === "following") {
      const cached = useUiStore.getState().cachedTimeline;
      setPosts(cached);
      setNext(null);
      setSupported(true);
      if (cached === null) {
        // 初回表示: ネットワーク同期を待たずに手元の Vault キャッシュを即座に出す。
        let alive = true;
        getCachedTimeline()
          .then((t) => {
            if (!alive || tabRef.current !== "following") return;
            setPosts((cur) => cur ?? t);
            if (useUiStore.getState().cachedTimeline === null) setCachedTimeline(t);
          })
          .catch(logFailure("getCachedTimeline", "debug"));
        return () => {
          alive = false;
        };
      }
    } else {
      const cached = useUiStore.getState().cachedPublic;
      setPosts(cached ? cached.posts : null);
      setNext(cached ? cached.next : null);
      setSupported(cached ? cached.supported : true);
      setModOmitted((cached?.moderation_omitted ?? 0) > 0);
    }
  }, [tab, setCachedTimeline]);

  // ミュート・ブロックなど手元の変更(feedVersion)の後は、読み込んだ続きも含めて先頭から取り直す
  // (足し込むだけだと、ミュートした相手の投稿が続きの部分に残る)。
  React.useEffect(() => {
    extendedRef.current = false;
    setModOmitted(false);
  }, [feedVersion]);

  React.useEffect(() => {
    const warmAfterFirstLoad = () => {
      if (warmStartedRef.current) return;
      warmStartedRef.current = true;
      // 判定系の初期化(ワーカー・モデルとランタイム)は初回同期の後ろへ回し、
      // 起動直後の通信と CPU をタイムライン表示に使う。
      window.setTimeout(() => warmUpImageSafety(), 250);
    };
    void load().finally(warmAfterFirstLoad);
    // 公開投稿はポーリングで追随する(フォロー中は 30 秒、みんなは 60 秒間隔)。
    const intervalMs = tab === "following" ? 30000 : 60000;
    let t: ReturnType<typeof setInterval> | undefined;
    const stop = () => {
      if (t !== undefined) {
        clearInterval(t);
        t = undefined;
      }
    };
    const start = () => {
      if (t !== undefined) return;
      t = setInterval(() => {
        if (document.visibilityState === "hidden") return;
        void load({ poll: true });
      }, intervalMs);
    };
    // 非表示の間はタイマーを止め、戻ったときに古ければすぐ取り直す。
    const onVisibility = () => {
      if (document.visibilityState === "hidden") {
        stop();
        return;
      }
      if (Date.now() - lastLoadedAtRef.current >= intervalMs) void load({ poll: true });
      start();
    };
    if (document.visibilityState !== "hidden") start();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", onVisibility);
      // ロック・アカウント切り替え・離脱後に進行中レスポンスでキャッシュを汚染しない。
      // 同じキーの読み込みを再利用する参照も外し、次のマウントで無効化済みの
      // リクエストを待ち続けないようにする(開発時の StrictMode 再マウント対策)。
      reqIdRef.current += 1;
      inFlightRef.current = null;
    };
  }, [load, tab]);

  const loadMore = async () => {
    if (!next || moreBusy) return;
    const startVer = feedVerRef.current;
    const startReq = reqIdRef.current;
    const stillActive = () => tabRef.current === "public" && feedVerRef.current === startVer && reqIdRef.current === startReq;
    setMoreBusy(true);
    try {
      const r = await fetchPublicTimeline(next, { priority: "high" });
      if (!stillActive()) return;
      seedPostCache(r.posts);
      extendedRef.current = true;
      setPosts((p) => {
        const have = new Set((p ?? []).map((x) => x.key));
        return [...(p ?? []), ...r.posts.filter((x) => !have.has(x.key))];
      });
      setNext(r.next);
      setModOmitted((cur) => cur || r.moderation_omitted > 0);
      patchNodeCountsAsync(
        r.posts,
        stillActive,
        (updater) => setPosts((cur) => (cur ? updater(cur) : cur)),
      );
    } catch (e) {
      if (stillActive()) setError(friendlyError(e));
    } finally {
      setMoreBusy(false);
    }
  };

  React.useEffect(() => {
    let alive = true;
    getPublicHideReplies()
      .then((v) => alive && setHidePublicRepliesState(v))
      .catch(logFailure("getPublicHideReplies", "debug"));
    return () => {
      alive = false;
    };
  }, []);

  const togglePublicReplies = (hide: boolean) => {
    setHidePublicRepliesState(hide);
    setPublicHideReplies(hide).catch((e) => {
      setHidePublicRepliesState(!hide);
      logFailure("setPublicHideReplies")(e);
    });
  };

  // タイムライン内のハッシュタグ候補(出現頻度順・最大 8 件)を抽出する。
  const recentTags = React.useMemo(() => {
    if (!posts || posts.length === 0) return [];
    const counts = new Map<string, number>();
    const tagRe = /#[\p{L}\p{N}_]+/gu;
    const digitsOnly = /^#\p{N}+$/u;
    for (const p of posts) {
      const seen = new Set<string>();
      for (const m of p.body.matchAll(tagRe)) {
        const tag = m[0];
        if (digitsOnly.test(tag)) continue;
        const lower = tag.toLowerCase();
        if (seen.has(lower)) continue;
        seen.add(lower);
        counts.set(tag, (counts.get(tag) ?? 0) + 1);
      }
    }
    return [...counts.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 8)
      .map(([tag]) => tag);
  }, [posts]);

  const trimmedQuery = filterQuery.trim();
  const shownPosts = React.useMemo(() => {
    if (!posts) return posts;
    let list = tab === "public" && hidePublicReplies ? posts.filter((p) => !p.reply_to) : posts;
    if (trimmedQuery) {
      const q = trimmedQuery.toLowerCase();
      list = list.filter(
        (p) =>
          p.body.toLowerCase().includes(q) ||
          p.author_name.toLowerCase().includes(q) ||
          (p.moderation?.text ? p.moderation.text.toLowerCase().includes(q) : false),
      );
    }
    return list;
  }, [posts, tab, hidePublicReplies, trimmedQuery]);
  // 全件(最大 200+読み込み分)を一度に描画すると初回表示が重いので、
  // まずは先頭 30 件だけ出し、末尾が画面に近づいたら段階的に増やす。
  const visiblePosts = React.useMemo(
    () => (shownPosts ? shownPosts.slice(0, renderLimit) : shownPosts),
    [shownPosts, renderLimit],
  );
  const hiddenPostCount = shownPosts ? Math.max(0, shownPosts.length - renderLimit) : 0;
  const hasHiddenPosts = hiddenPostCount > 0;
  const sentinelRef = React.useRef<HTMLDivElement | null>(null);
  React.useEffect(() => {
    const node = sentinelRef.current;
    if (!node || !hasHiddenPosts || typeof IntersectionObserver === "undefined") return;
    const obs = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setRenderLimit((n) => n + RENDER_STEP);
        }
      },
      { rootMargin: "600px 0px" },
    );
    obs.observe(node);
    return () => obs.disconnect();
  }, [hasHiddenPosts, tab, renderLimit]);
  const myName = me?.name || "あなた";
  const tabSubtitle = tab === "following" ? "フォロー中の人の新着投稿" : "「みんな」に掲載された投稿";

  return (
    <div>
      <ScreenHeader
        title={embedded ? "タイムライン" : "ホーム"}
        subtitle={
          embedded
            ? `${spaceTitle || "音声スペース"} に参加中`
            : tabSubtitle
        }
        leading={
          embedded ? (
            <button
              type="button"
              onClick={onBackToSpace}
              aria-label="スペースに戻る"
              title="スペースに戻る"
              className="icon-button"
              style={{ marginLeft: -8, color: "var(--text-primary)" }}
            >
              <Icon name="back" size={20} />
            </button>
          ) : mobile ? (
            <button
              onClick={() => navigate("/profile")}
              aria-label="プロフィール"
              style={{ background: "none", border: "none", padding: 0, cursor: "pointer", display: "flex" }}
            >
              <Avatar name={myName} seed={me?.account} avatarRef={me?.avatar} size={32} />
            </button>
          ) : undefined
        }
      >
        <div style={{ display: "flex", alignItems: "center", gap: 2 }}>
          <button
            type="button"
            onClick={() => setFilterOpen((o) => !o)}
            aria-label="タイムライン内を絞り込み"
            aria-pressed={filterOpen || !!trimmedQuery}
            title="タイムライン内を絞り込み"
            className="icon-button"
            style={{ color: filterOpen || trimmedQuery ? "var(--blue)" : undefined }}
          >
            <Icon name="search" size={20} />
          </button>
          <button
            onClick={refresh}
            disabled={refreshing}
            aria-label="新着を確認"
            title="新着を確認"
            className="icon-button"
            style={{ marginRight: -8 }}
          >
            <span className={refreshing ? "spinning" : undefined} style={{ display: "flex" }}>
              <Icon name="refresh" size={20} />
            </span>
          </button>
        </div>
      </ScreenHeader>

      <div role="tablist" className="tabs">
        {(
          [
            ["following", "フォロー中"],
            ["public", "みんな"],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            role="tab"
            aria-selected={tab === key}
            onClick={() => setTab(key)}
            className="tab"
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "public" && (
        <div style={{ display: "flex", justifyContent: "flex-end", padding: "8px 16px", borderBottom: "1px solid var(--border)" }}>
          <div role="group" aria-label="返信の表示" className="segmented">
            {(
              [
                [false, "すべて"],
                [true, "返信を除く"],
              ] as const
            ).map(([hide, label]) => (
              <button
                key={label}
                type="button"
                aria-pressed={hidePublicReplies === hide}
                onClick={() => togglePublicReplies(hide)}
                className="segmented-option"
              >
                {label}
              </button>
            ))}
          </div>
        </div>
      )}

      {(filterOpen || trimmedQuery) && (
        <div style={{ padding: "10px 16px", borderBottom: "1px solid var(--border)", display: "grid", gap: 8 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <input
              type="search"
              aria-label="タイムライン内を絞り込み"
              value={filterQuery}
              onChange={(e) => setFilterQuery(e.target.value)}
              placeholder="キーワードや #タグ でタイムラインを絞り込み…"
              style={{
                flex: 1,
                padding: "8px 12px",
                borderRadius: "var(--radius-pill)",
                border: "1px solid var(--border)",
                background: "var(--surface)",
                color: "var(--text-primary)",
                fontSize: 14,
                outline: "none",
              }}
            />
            {trimmedQuery && (
              <button
                type="button"
                className="btn-outline"
                style={{ fontSize: 12, padding: "6px 10px" }}
                onClick={() => setFilterQuery("")}
              >
                クリア
              </button>
            )}
          </div>
          {recentTags.length > 0 && (
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
              {recentTags.map((tag) => {
                const active = trimmedQuery.toLowerCase() === tag.toLowerCase();
                return (
                  <button
                    key={tag}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setFilterQuery(active ? "" : tag)}
                    style={{
                      padding: "3px 10px",
                      borderRadius: "var(--radius-pill)",
                      border: `1px solid ${active ? "var(--blue)" : "var(--border)"}`,
                      background: active ? "rgba(29, 155, 240, 0.14)" : "none",
                      color: active ? "var(--blue)" : "var(--text-secondary)",
                      fontSize: 12,
                      cursor: "pointer",
                    }}
                  >
                    {tag}
                  </button>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* インラインコンポーザ */}
      <button
        onClick={() => openCompose()}
        className="row-hover"
        style={{
          display: "flex",
          gap: 12,
          padding: "12px 16px",
          cursor: "pointer",
          alignItems: "center",
          width: "100%",
          background: "none",
          border: "none",
          borderBottom: "1px solid var(--border)",
          textAlign: "left",
        }}
      >
        <Avatar name={myName} seed={me?.account} avatarRef={me?.avatar} size={40} />
        <span style={{ color: "var(--text-secondary)", fontSize: 15, fontWeight: 500 }}>投稿を書く…</span>
      </button>

      {tab === "public" && modOmitted && (
        <div className="inline-notice">
          モデレーション設定により非表示になっている投稿があります。
        </div>
      )}

      {error && (
        <div role="alert" className="inline-notice" title={error}>
          {tab === "following"
            ? "新着を取得できませんでした。保存済みの投稿を表示しています。"
            : "投稿を取得できませんでした。"}
        </div>
      )}

      {posts === null ? (
        <div style={{ padding: 16 }}>
          {[0, 1, 2].map((i) => (
            <div key={i} className="skeleton" style={{ height: 72, marginBottom: 12 }} />
          ))}
        </div>
      ) : tab === "public" && !supported ? (
        <div className="empty-state">
          <strong>「みんな」に対応したノードにつながっていません</strong>
          接続中のノードが古いため一覧を取得できません。「フォロー中」はそのまま使えます。
        </div>
      ) : posts.length === 0 ? (
        tab === "following" ? (
          <div className="empty-state">
            <strong>まだ投稿がありません</strong>
            フォローした人の投稿がここに表示されます。
            <div style={{ display: "flex", gap: 8, justifyContent: "center", marginTop: 12, flexWrap: "wrap" }}>
              <Button variant="secondary" onClick={() => setTab("public")}>
                「みんな」を見る
              </Button>
              <Button onClick={() => navigate("/explore")}>
                検索画面で探す
              </Button>
            </div>
          </div>
        ) : (
          <div className="empty-state">
            <strong>まだ投稿がありません</strong>
            「みんな」に掲載された投稿がここに表示されます。
          </div>
        )
      ) : (
        <>
          {shownPosts?.length === 0 && trimmedQuery ? (
            <div className="empty-state">
              <strong>「{trimmedQuery}」に一致する投稿がありません</strong>
              <div style={{ display: "flex", gap: 8, justifyContent: "center", marginTop: 12 }}>
                <Button variant="secondary" onClick={() => setFilterQuery("")}>
                  絞り込みを解除
                </Button>
                <Button onClick={() => navigate(`/explore?q=${encodeURIComponent(trimmedQuery)}`)}>
                  検索画面で探す
                </Button>
              </div>
            </div>
          ) : shownPosts?.length === 0 && tab === "public" && hidePublicReplies ? (
            <div className="empty-state">
              <strong>返信を除くと表示できる投稿がありません</strong>
              「さらに読み込む」で過去の投稿を探せます。
            </div>
          ) : (
            visiblePosts?.map((p) => (
              <PostCard
                key={p.key}
                post={p}
                onUpdated={(next) =>
                  setPosts((cur) => (cur ? cur.map((x) => (x.key === next.key ? next : x)) : cur))
                }
              />
            ))
          )}
          {hasHiddenPosts && (
            <div ref={sentinelRef} style={{ display: "flex", justifyContent: "center", padding: "12px 16px" }}>
              <Button variant="secondary" onClick={() => setRenderLimit((n) => n + RENDER_STEP)}>
                さらに表示（残り {hiddenPostCount} 件）
              </Button>
            </div>
          )}
          {tab === "public" && next && (
            <div style={{ display: "flex", justifyContent: "center", padding: 16 }}>
              <Button variant="secondary" disabled={moreBusy} onClick={() => void loadMore()}>
                {moreBusy ? "読み込み中…" : "さらに読み込む"}
              </Button>
            </div>
          )}
        </>
      )}

      {/* E2EE であることの注記(UX の信頼構築) */}
      <p
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          gap: 6,
          padding: "24px 16px",
          margin: 0,
          color: "var(--text-secondary)",
          fontSize: 13,
          textAlign: "center",
        }}
      >
        <Icon name="lock" size={14} />
        投稿は署名で本人確認され、メッセージはエンドツーエンドで暗号化されます。
      </p>
    </div>
  );
}
