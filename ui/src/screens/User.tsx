import React from "react";
import { useNavigate, useParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Button } from "../components/Button";
import { Icon } from "../components/Icon";
import { PostCard, usePost } from "../components/PostCard";
import { ProfileBanner } from "../components/Media";
import { shortId, useUiStore } from "../store";
import { friendlyError } from "../format";
import {
  blockAccount,
  fetchUser,
  followAccount,
  getLists,
  muteAccount,
  setListMember,
  unblockAccount,
  unfollowAccount,
  withNodeCounts,
  type ListInfo,
  type UserView,
} from "../backend";

/** アカウントをリストに足す・外す。 */
function ListPicker({ account, onClose }: { account: string; onClose: () => void }) {
  const showToast = useUiStore((s) => s.showToast);
  const navigate = useNavigate();
  const [lists, setLists] = React.useState<ListInfo[] | null>(null);
  const load = React.useCallback(() => {
    getLists()
      .then(setLists)
      .catch((e) => {
        setLists([]);
        showToast(friendlyError(e));
      });
  }, [showToast]);
  React.useEffect(load, [load]);
  const toggle = async (l: ListInfo, on: boolean) => {
    try {
      await setListMember(l.id, account, on);
      showToast(on ? `「${l.name}」に追加しました` : `「${l.name}」から外しました`);
      load();
    } catch (e) {
      showToast(friendlyError(e));
    }
  };
  return (
    <div style={{ marginTop: 8, border: "1px solid var(--border)", borderRadius: 12, overflow: "hidden" }}>
      <div style={{ display: "flex", alignItems: "center", padding: "8px 12px", borderBottom: "1px solid var(--border)", fontWeight: 700, fontSize: 15 }}>
        <span style={{ flex: 1 }}>リストに追加</span>
        <button type="button" aria-label="閉じる" onClick={onClose} style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer", display: "flex" }}>
          <Icon name="close" size={16} />
        </button>
      </div>
      {lists === null ? (
        <div className="skeleton" style={{ height: 40, margin: 12 }} />
      ) : lists.length === 0 ? (
        <div style={{ padding: 12, fontSize: 14, color: "var(--text-secondary)" }}>
          リストがありません。{" "}
          <button type="button" onClick={() => navigate("/lists")} style={{ background: "none", border: "none", padding: 0, color: "var(--blue)", cursor: "pointer", font: "inherit" }}>
            リストを作る
          </button>
        </div>
      ) : (
        lists.map((l) => {
          const on = l.members.some((m) => m.account === account);
          return (
            <label key={l.id} className="row-hover" style={{ display: "flex", alignItems: "center", gap: 10, padding: "10px 12px", cursor: "pointer" }}>
              <input type="checkbox" checked={on} onChange={(e) => void toggle(l, e.target.checked)} />
              <span className="truncate" style={{ fontWeight: 700 }}>{l.name}</span>
              <span style={{ color: "var(--text-secondary)", fontSize: 13 }}>{l.members.length} 人</span>
            </label>
          );
        })
      )}
    </div>
  );
}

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
  const [listing, setListing] = React.useState(false);

  const load = React.useCallback(() => {
    let alive = true;
    setError("");
    fetchUser(input)
      .then(async (u) => ({ ...u, posts: await withNodeCounts(u.posts) }))
      .then((u) => alive && setUser(u))
      .catch((e) => alive && setError(friendlyError(e)));
    return () => {
      alive = false;
    };
  }, [input]);
  // 別のアカウントへ移ったら前の相手の表示を残さない(古い応答も捨てる)。
  React.useEffect(() => {
    setUser(null);
    return load();
  }, [load]);
  const pinned = usePost(user?.pinned || null);

  const toggleMute = async () => {
    if (!user) return;
    try {
      await muteAccount(user.account, !user.muted);
      showToast(user.muted ? "ミュートを解除しました" : "ミュートしました。投稿と通知を表示しません");
      bumpFeed();
      load();
    } catch (e) {
      showToast(friendlyError(e));
    }
  };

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
      <ProfileBanner headerRef={user.header} />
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
        {user.follows_you && (
          <span style={{ marginLeft: 8, padding: "2px 6px", borderRadius: 4, backgroundColor: "var(--surface)", color: "var(--text-secondary)", fontSize: 12 }}>
            フォローされています
          </span>
        )}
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
          {!user.blocked && (
            <>
              <button
                type="button"
                onClick={() => setListing((v) => !v)}
                style={{ background: "none", border: "none", color: "var(--blue)", fontSize: 13, fontWeight: 700, cursor: "pointer" }}
              >
                リストに追加
              </button>
              <button
                type="button"
                onClick={() => void toggleMute()}
                style={{ background: "none", border: "none", color: user.muted ? "var(--blue)" : "var(--text-secondary)", fontSize: 13, fontWeight: 700, cursor: "pointer" }}
              >
                {user.muted ? "ミュートを解除" : "ミュート"}
              </button>
            </>
          )}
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
        {listing && (
          <div style={{ marginBottom: 12 }}>
            <ListPicker account={user.account} onClose={() => setListing(false)} />
          </div>
        )}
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
        <>
          {pinned && <PostCard post={pinned} onChanged={load} pinned />}
          {user.posts.filter((p) => p.key !== pinned?.key).map((p) => (
            <PostCard key={p.id} post={p} onChanged={load} />
          ))}
        </>
      )}
    </div>
  );
}
