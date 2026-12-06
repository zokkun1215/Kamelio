import React from "react";
import { useNavigate, useParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Button } from "../components/Button";
import { Icon } from "../components/Icon";
import { PostCard } from "../components/PostCard";
import { shortId, useUiStore } from "../store";
import { friendlyError } from "../format";
import { blockAccount, fetchUser, followAccount, unblockAccount, unfollowAccount, type UserView } from "../backend";

// 他のアカウントのページ。プロフィールと最近の投稿をノードから直接取る
// (連絡先でなくても見られる)。フォローすると連絡先に入り、DM もできる。
export function UserScreen() {
  const { id: raw } = useParams();
  const input = raw ? decodeURIComponent(raw) : "";
  const navigate = useNavigate();
  const showToast = useUiStore((s) => s.showToast);
  const bumpFeed = useUiStore((s) => s.bumpFeed);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const [user, setUser] = React.useState<UserView | null>(null);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [confirmBlock, setConfirmBlock] = React.useState(false);

  const load = React.useCallback(() => {
    setError("");
    fetchUser(input)
      .then(setUser)
      .catch((e) => setError(friendlyError(e)));
  }, [input]);
  React.useEffect(load, [load]);

  // 自分のページはプロフィール画面へ。
  React.useEffect(() => {
    if (user?.is_self) navigate("/profile", { replace: true });
  }, [user, navigate]);

  const follow = async (on: boolean) => {
    if (!user || busy) return;
    setBusy(true);
    try {
      if (on) {
        // 招待リンクで開いたときは、リンクのノードを使って探せるようリンクごと渡す。
        await followAccount(input.startsWith("kamelio://") ? input : user.account);
        showToast("フォローしました。投稿がホームに表示されます");
      } else {
        await unfollowAccount(user.account);
        showToast("フォローを外しました(連絡先には残ります)");
      }
      bumpFeed();
      void refreshMe();
      load();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const toggleBlock = async () => {
    if (!user) return;
    try {
      if (user.blocked) {
        await unblockAccount(user.account);
        showToast("ブロックを解除しました");
      } else {
        await blockAccount(user.account);
        showToast("ブロックしました。この相手のメッセージと投稿は表示されません");
      }
      setConfirmBlock(false);
      bumpFeed();
      load();
    } catch (e) {
      showToast(friendlyError(e));
    }
  };

  const copyId = async () => {
    if (!user) return;
    try {
      await navigator.clipboard.writeText(user.account);
      showToast("アカウント ID をコピーしました");
    } catch {
      showToast("コピーできませんでした");
    }
  };

  if (error) {
    return (
      <div>
        <ScreenHeader title="アカウント" showBack />
        <div className="empty-state">
          <strong>表示できません</strong>
          {error}
        </div>
      </div>
    );
  }
  if (!user) {
    return (
      <div>
        <ScreenHeader title="アカウント" showBack />
        <div style={{ padding: 16 }}>
          <div className="skeleton" style={{ height: 160 }} />
          <p style={{ color: "var(--text-secondary)", fontSize: 13, textAlign: "center" }}>
            ノードからプロフィールと投稿を取得しています…
          </p>
        </div>
      </div>
    );
  }

  return (
    <div>
      <ScreenHeader title={user.name} subtitle={`${user.posts.length} 件の投稿`} showBack />
      <div style={{ height: 150, backgroundColor: "#1a2633" }} />
      <div style={{ padding: "0 16px", borderBottom: "1px solid var(--border)" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 8 }}>
          <div style={{ marginTop: -56, borderRadius: "var(--radius-pill)", border: "4px solid var(--black)", width: "fit-content", flexShrink: 0 }}>
            <Avatar name={user.name} seed={user.account} avatarRef={user.avatar} size={104} />
          </div>
          <div style={{ paddingTop: 12, display: "flex", gap: 8, flexWrap: "wrap", justifyContent: "flex-end" }}>
            {user.is_contact && !user.blocked && (
              <Button variant="secondary" onClick={() => navigate(`/messages/${user.account}`)} style={{ height: 36 }}>
                メッセージ
              </Button>
            )}
            {!user.blocked && (
              <Button
                variant={user.following ? "secondary" : "primary"}
                disabled={busy || !user.found}
                onClick={() => void follow(!user.following)}
                style={{ height: 36, minWidth: 104 }}
              >
                {busy ? "確認中…" : user.following ? "フォロー中" : "フォロー"}
              </Button>
            )}
          </div>
        </div>
        <div style={{ marginTop: 8, fontSize: 20, fontWeight: 800, display: "flex", alignItems: "center", gap: 4 }}>
          {user.name}
          {user.verified && (
            <span style={{ color: "var(--blue)", display: "inline-flex" }} title="相互検証済み" aria-label="相互検証済み">
              <Icon name="verified" size={20} />
            </span>
          )}
        </div>
        <button
          type="button"
          onClick={() => void copyId()}
          title="アカウント ID をコピー"
          style={{ background: "none", border: "none", padding: 0, color: "var(--text-secondary)", fontSize: 15, cursor: "pointer" }}
        >
          @{shortId(user.account)}
        </button>
        {user.bio && <div style={{ fontSize: 15, marginTop: 12, lineHeight: "20px", whiteSpace: "pre-wrap" }}>{user.bio}</div>}
        {!user.found && (
          <p role="alert" style={{ color: "var(--text-secondary)", fontSize: 13, margin: "12px 0 0" }}>
            接続できるノードにこのアカウントの公開情報が見つかりません。相手がまだ公開していないか、
            別のノードを使っています(招待リンクを使うと見つかることがあります)。
          </p>
        )}
        <div style={{ display: "flex", gap: 16, margin: "12px 0", alignItems: "center", flexWrap: "wrap" }}>
          {user.is_contact && (
            <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>
              <Icon name="lock" size={12} /> 連絡先に登録済み{user.verified ? "・相互検証済み" : ""}
            </span>
          )}
          <span style={{ flex: 1 }} />
          {confirmBlock ? (
            <span style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 13 }}>
              ブロックしますか?
              <button type="button" onClick={() => setConfirmBlock(false)} style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer" }}>
                キャンセル
              </button>
              <button type="button" onClick={() => void toggleBlock()} style={{ background: "none", border: "none", color: "var(--red)", fontWeight: 700, cursor: "pointer" }}>
                ブロック
              </button>
            </span>
          ) : (
            <button
              type="button"
              onClick={() => (user.blocked ? void toggleBlock() : setConfirmBlock(true))}
              style={{ background: "none", border: "none", color: user.blocked ? "var(--blue)" : "var(--red)", fontSize: 13, fontWeight: 700, cursor: "pointer" }}
            >
              {user.blocked ? "ブロックを解除" : "ブロック"}
            </button>
          )}
        </div>
      </div>
      {user.blocked ? (
        <div className="empty-state">
          <strong>ブロック中のアカウントです</strong>
          投稿とメッセージは表示されません。
        </div>
      ) : user.posts.length === 0 ? (
        <div className="empty-state">
          <strong>投稿はまだありません</strong>
          {user.found ? "このアカウントの公開投稿はノードに見つかりませんでした。" : ""}
        </div>
      ) : (
        user.posts.map((p) => <PostCard key={p.id} post={p} onChanged={load} />)
      )}
    </div>
  );
}
