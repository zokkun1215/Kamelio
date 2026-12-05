import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { Button } from "../components/Button";
import { PostCard } from "../components/PostCard";
import { me } from "../mock/data";
import { useUiStore } from "../store";
import { fetchTimeline, getAccountId, getInviteLink, type PostInfo } from "../backend";
import { fullDateTime, messageTime } from "../format";

type Tab = "posts" | "likes";

// DESIGN.md: バナー 200px + 134px アバターオーバーラップのプロフィールヘッダ
export function ProfileScreen() {
  const allPosts = useUiStore((s) => s.posts);
  const showToast = useUiStore((s) => s.showToast);
  const [tab, setTab] = React.useState<Tab>("posts");
  // 実アプリではホストから本物のアカウント ID を取得する(モックの値を見せない)。
  const [accountId, setAccountId] = React.useState<string | null>(null);
  const [idState, setIdState] = React.useState<"loading" | "ok" | "error">("loading");
  const [idAttempt, setIdAttempt] = React.useState(0);
  React.useEffect(() => {
    let alive = true;
    setIdState("loading");
    getAccountId(me.accountId).then((id) => {
      if (!alive) return;
      setAccountId(id);
      setIdState(id ? "ok" : "error");
    });
    return () => {
      alive = false;
    };
  }, [idAttempt]);

  const myPosts = allPosts.filter((p) => p.author.accountId === me.accountId);
  const liked = allPosts.filter((p) => p.liked);
  const list = tab === "posts" ? myPosts : liked;

  // 実投稿(Tauri 実行時)。自分の検証済み投稿だけ。
  const [realPosts, setRealPosts] = React.useState<PostInfo[]>([]);
  React.useEffect(() => {
    let alive = true;
    fetchTimeline()
      .then((t) => {
        if (alive) setRealPosts(t.filter((x) => x.from_me));
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);

  // 招待リンク: アカウント ID に、自分が公開しているノードを添えたもの。
  // 相手はこれを貼り付けるだけで、ノードの設定なしにあなたを見つけられる。
  const copyInvite = async () => {
    try {
      const link = await getInviteLink(me.accountId);
      await navigator.clipboard.writeText(link);
      showToast("招待リンクをコピーしました。相手に送って、連絡先の追加に貼り付けてもらってください");
    } catch {
      showToast("招待リンクを用意できませんでした");
    }
  };

  const copyId = async () => {
    if (!accountId) return;
    try {
      await navigator.clipboard.writeText(accountId);
      showToast("アカウント ID をコピーしました");
    } catch {
      showToast("コピーできませんでした");
    }
  };

  return (
    <div>
      <ScreenHeader title={me.displayName} subtitle={`${myPosts.length} 件の投稿`} />
      {/* バナー(スキャフォールドでは単色。実装では添付画像) */}
      <div style={{ height: 200, backgroundColor: "#1a2633" }} />
      <div style={{ padding: "0 16px", borderBottom: "1px solid var(--border)" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 8 }}>
          <div
            style={{
              marginTop: -67,
              borderRadius: "var(--radius-pill)",
              border: "4px solid var(--black)",
              width: "fit-content",
              flexShrink: 0,
            }}
          >
            <Avatar name={me.displayName} seed={me.accountId} size={126} />
          </div>
          <div style={{ paddingTop: 12 }}>
            <Button variant="secondary" onClick={() => showToast("プロフィールの編集はまだ準備中です")}>
              プロフィールを編集
            </Button>
          </div>
        </div>
        <div style={{ marginTop: 8, fontSize: 20, fontWeight: 800 }}>{me.displayName}</div>
        <div style={{ color: "var(--text-secondary)", fontSize: 15 }}>@{me.handle}</div>
        {me.bio && <div style={{ fontSize: 15, marginTop: 12, lineHeight: "20px" }}>{me.bio}</div>}

        <div
          style={{
            marginTop: 12,
            padding: 12,
            borderRadius: 12,
            backgroundColor: "var(--surface)",
            fontSize: 13,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 6, color: "var(--text-secondary)" }}>
            <Icon name="key" size={14} />
            アカウント ID(相手に伝えると、あなたを見つけて検証できます)
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 6 }}>
            <code
              style={{
                flex: 1,
                minWidth: 0,
                fontSize: 12,
                overflowWrap: "anywhere",
                color: "var(--text-primary)",
                lineHeight: "16px",
              }}
            >
              {idState === "ok" ? accountId : idState === "loading" ? "読み込み中…" : "読み込めませんでした"}
            </code>
            {idState === "error" ? (
              <Button
                variant="secondary"
                onClick={() => setIdAttempt((n) => n + 1)}
                style={{ height: 32, fontSize: 13, flexShrink: 0 }}
              >
                再試行
              </Button>
            ) : (
              <Button
                variant="secondary"
                onClick={copyId}
                disabled={idState !== "ok"}
                style={{ height: 32, fontSize: 13, flexShrink: 0 }}
              >
                コピー
              </Button>
            )}
          </div>
          {idState === "ok" && (
            <Button
              variant="secondary"
              onClick={() => void copyInvite()}
              style={{ height: 32, fontSize: 13, marginTop: 8 }}
            >
              招待リンクをコピー
            </Button>
          )}
        </div>

        <div style={{ display: "flex", gap: 16, margin: "12px 0" }}>
          <span style={{ fontSize: 15 }}>
            <strong>{me.followingCount}</strong>{" "}
            <span style={{ color: "var(--text-secondary)" }}>フォロー中</span>
          </span>
          <span style={{ fontSize: 15 }}>
            <strong>{me.followerCount}</strong>{" "}
            <span style={{ color: "var(--text-secondary)" }}>フォロワー</span>
          </span>
        </div>
      </div>
      <div role="tablist" style={{ display: "flex", borderBottom: "1px solid var(--border)" }}>
        {(
          [
            ["posts", "投稿"],
            ["likes", "いいね"],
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
              <span
                style={{
                  position: "absolute",
                  bottom: 0,
                  left: "50%",
                  transform: "translateX(-50%)",
                  width: 56,
                  height: 4,
                  borderRadius: 2,
                  backgroundColor: "var(--blue)",
                }}
              />
            )}
          </button>
        ))}
      </div>
      {list.length === 0 ? (
        <div className="empty-state">
          {tab === "posts" ? (
            <>
              <strong>まだ投稿がありません</strong>
              投稿は署名され、フォロワーが本人のものだと検証できます。
            </>
          ) : (
            <>
              <strong>いいねした投稿はありません</strong>
              ハートをタップすると、ここに表示されます。
            </>
          )}
        </div>
      ) : (
        <>{tab === "posts" && realPosts.map((p) => (
          <article key={p.id} style={{ padding: "12px 16px", borderBottom: "1px solid var(--border)", display: "flex", gap: 12 }}>
            <Avatar name={me.displayName} seed={me.accountId} size={44} />
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                <span style={{ fontWeight: 700, fontSize: 15 }}>{me.displayName}</span>
                <span style={{ color: "var(--text-secondary)", fontSize: 12 }} title={fullDateTime(p.at * 1000)}>
                  {messageTime(p.at * 1000)}
                </span>
              </div>
              <div style={{ fontSize: 15, lineHeight: "20px", whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{p.body}</div>
            </div>
          </article>
        ))}
        {list.map((post) => <PostCard key={post.id} post={post} />)}</>
      )}
    </div>
  );
}
