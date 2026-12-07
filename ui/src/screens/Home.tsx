import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { PostCard } from "../components/PostCard";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { Button } from "../components/Button";
import { useUiStore } from "../store";
import { useNavigate } from "react-router-dom";
import { useViewportWidth } from "../components/AppLayout";
import { fetchPublicTimeline, fetchTimeline, withNodeCounts, type PostInfo } from "../backend";
import { friendlyError } from "../format";

type Tab = "following" | "public";

// kamelio には中央のおすすめアルゴリズムがないため、「フォロー中」はフォロー中の
// アカウントと自分の署名済み投稿だけを時系列で表示する。「みんな」はつながっている
// ノードが受け取った、投稿者が掲載を選んだ投稿(ノードごとの一覧)。
export function HomeScreen() {
  const openCompose = useUiStore((s) => s.openCompose);
  const me = useUiStore((s) => s.me);
  const feedVersion = useUiStore((s) => s.feedVersion);
  const navigate = useNavigate();
  const mobile = useViewportWidth() < 688;
  const [tab, setTab] = React.useState<Tab>("following");
  const [posts, setPosts] = React.useState<PostInfo[] | null>(null);
  const [error, setError] = React.useState("");
  // 「みんな」のページング・対応状況。
  const [next, setNext] = React.useState<string | null>(null);
  const [supported, setSupported] = React.useState(true);
  const [moreBusy, setMoreBusy] = React.useState(false);
  // タブを切り替えた後に、前のタブの遅れた応答で上書きしない。
  const tabRef = React.useRef(tab);
  tabRef.current = tab;
  // 「さらに読み込む」で続きを足した後は、定期の取り直しで先頭ページに戻さない
  // (新着だけを先頭に足し、読み込んだ続きと位置は保つ)。
  const extendedRef = React.useRef(false);

  const load = React.useCallback(() => {
    const want = tab;
    const req =
      want === "following"
        ? fetchTimeline().then((t) => ({ posts: t, next: null as string | null, supported: true }))
        : fetchPublicTimeline();
    req
      .then(async (r) => ({ ...r, posts: await withNodeCounts(r.posts) }))
      .then((r) => {
        if (tabRef.current !== want) return;
        if (want === "public" && extendedRef.current) {
          setPosts((p) => {
            const have = new Set((p ?? []).map((x) => x.key));
            return [...r.posts.filter((x) => !have.has(x.key)), ...(p ?? [])];
          });
        } else {
          setPosts(r.posts);
          setNext(r.next);
        }
        setSupported(r.supported);
        setError("");
      })
      .catch((e) => {
        if (tabRef.current !== want) return;
        setPosts((p) => p ?? []);
        setError(friendlyError(e));
      });
  }, [tab]);

  React.useEffect(() => {
    extendedRef.current = false;
    setPosts(null);
    setNext(null);
    setSupported(true);
    setError("");
  }, [tab]);

  // ミュート・ブロックなど手元の変更(feedVersion)の後は、読み込んだ続きも含めて先頭から取り直す
  // (足し込むだけだと、ミュートした相手の投稿が続きの部分に残る)。
  React.useEffect(() => {
    extendedRef.current = false;
  }, [feedVersion]);

  React.useEffect(() => {
    load();
    // 公開投稿はポーリングで追随する(フォロー中は 30 秒、みんなは 60 秒間隔)。
    const t = setInterval(load, tab === "following" ? 30000 : 60000);
    return () => clearInterval(t);
  }, [load, feedVersion, tab]);

  const loadMore = async () => {
    if (!next || moreBusy) return;
    setMoreBusy(true);
    try {
      const r = await fetchPublicTimeline(next);
      if (tabRef.current !== "public") return;
      extendedRef.current = true;
      setPosts((p) => {
        const have = new Set((p ?? []).map((x) => x.key));
        return [...(p ?? []), ...r.posts.filter((x) => !have.has(x.key))];
      });
      setNext(r.next);
    } catch (e) {
      if (tabRef.current === "public") setError(friendlyError(e));
    } finally {
      setMoreBusy(false);
    }
  };

  const myName = me?.name || "あなた";

  return (
    <div>
      <ScreenHeader
        title="ホーム"
        subtitle={tab === "following" ? "フォロー中のアカウントの投稿(新しい順)" : "掲載を選んだ人の投稿(つながっているノードが受け取ったもの)"}
        leading={
          mobile ? (
            <button
              onClick={() => navigate("/profile")}
              aria-label="プロフィール"
              style={{ background: "none", border: "none", padding: 0, cursor: "pointer", display: "flex" }}
            >
              <Avatar name={myName} seed={me?.account} avatarRef={me?.avatar} size={32} />
            </button>
          ) : undefined
        }
      />

      <div role="tablist" style={{ display: "flex", borderBottom: "1px solid var(--border)" }}>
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
            className="row-hover"
            style={{
              flex: 1,
              background: "none",
              border: "none",
              padding: "16px 0",
              fontSize: 15,
              fontWeight: tab === key ? 700 : 500,
              color: tab === key ? "var(--text-primary)" : "var(--text-secondary)",
              cursor: "pointer",
              position: "relative",
            }}
          >
            {label}
            {tab === key && (
              <span style={{ position: "absolute", bottom: 0, left: "50%", transform: "translateX(-50%)", width: 56, height: 4, borderRadius: 2, backgroundColor: "var(--blue)" }} />
            )}
          </button>
        ))}
      </div>

      {/* インラインコンポーザ(DESIGN.md §5: What's happening?) */}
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
        <span style={{ color: "var(--text-secondary)", fontSize: 20 }}>いまどうしてる?</span>
      </button>

      {error && (
        <div role="alert" style={{ padding: "8px 16px", color: "var(--text-secondary)", fontSize: 13, borderBottom: "1px solid var(--border)" }}>
          {tab === "following"
            ? `新着を取得できませんでした(${error})。手元に保存済みの投稿を表示しています。`
            : `投稿を取得できませんでした(${error})。`}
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
          つながっているノードが古い版のため、一覧を取得できません。フォロー中のタブは使えます。
        </div>
      ) : posts.length === 0 ? (
        tab === "following" ? (
          <div className="empty-state">
            <strong>まだ投稿がありません</strong>
            アカウントをフォローすると、ここに投稿が表示されます。相手のアカウント ID か招待リンクを
            検索欄に貼り付けるか、「みんな」のタブから探してください。
          </div>
        ) : (
          <div className="empty-state">
            <strong>まだ投稿がありません</strong>
            掲載を選んだ人の新しい投稿が、ここに表示されます。
          </div>
        )
      ) : (
        <>
          {posts.map((p) => (
            <PostCard key={p.key} post={p} onChanged={load} />
          ))}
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
        投稿は署名で本人確認され、メッセージはエンドツーエンドで暗号化されます
      </p>
    </div>
  );
}
