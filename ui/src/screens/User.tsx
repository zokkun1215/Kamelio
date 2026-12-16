import React from "react";
import { useNavigate, useParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Button } from "../components/Button";
import { Icon } from "../components/Icon";
import { OperatorBadge } from "../components/OperatorBadge";
import { PostCard, usePost } from "../components/PostCard";
import { ProfileBanner } from "../components/Media";
import { invalidateAutoModerationCache } from "../moderation/imageSafety";
import { shortId, useUiStore } from "../store";
import { friendlyError, logFailure } from "../format";
import {
  addNode,
  blockAccount,
  fetchUser,
  followAccount,
  getLists,
  getNodes,
  getOwnModList,
  isInviteLink,
  listModListSubscriptions,
  modListAddTarget,
  modListRemoveTarget,
  muteAccount,
  onModListSubChanged,
  patchNodeCountsAsync,
  publishModFlag,
  setListMember,
  subscribeModList,
  syncModListsNow,
  unblockAccount,
  unfollowAccount,
  unsubscribeModList,
  type ListInfo,
  type OperatorNodeStatus,
  type UserView,
} from "../backend";

/** アカウントをリストに足す・外す。 */
function ListPicker({ account, onClose }: { account: string; onClose: () => void }) {
  const showToast = useUiStore((s) => s.showToast);
  const navigate = useNavigate();
  const [lists, setLists] = React.useState<ListInfo[] | null>(null);
  const reqRef = React.useRef(0);
  const load = React.useCallback(() => {
    const req = ++reqRef.current;
    getLists()
      .then((xs) => {
        if (reqRef.current === req) setLists(xs);
      })
      .catch((e) => {
        if (reqRef.current !== req) return;
        setLists([]);
        showToast(friendlyError(e));
      });
    return () => {
      reqRef.current += 1;
    };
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
  // React Router v6 の useParams はデコード済みのため、二重デコードで URIError を起こさない。
  const input = raw ?? "";
  const navigate = useNavigate();
  const showToast = useUiStore((s) => s.showToast);
  const bumpFeed = useUiStore((s) => s.bumpFeed);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const [user, setUser] = React.useState<UserView | null>(null);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [confirmBlock, setConfirmBlock] = React.useState(false);
  const [listing, setListing] = React.useState(false);
  const [modSubscribed, setModSubscribed] = React.useState(false);
  const [inOwnModList, setInOwnModList] = React.useState(false);
  const [flagging, setFlagging] = React.useState(false);
  const [flagCategory, setFlagCategory] = React.useState(1);
  const [flagComment, setFlagComment] = React.useState("");
  const [modBusy, setModBusy] = React.useState(false);
  const [connectedNodes, setConnectedNodes] = React.useState<string[]>([]);
  const [connectedNodesReady, setConnectedNodesReady] = React.useState(false);
  const [connectBusy, setConnectBusy] = React.useState<string | null>(null);
  const [connectFeedback, setConnectFeedback] = React.useState<{ address: string; added: boolean } | null>(null);
  const categoryName = (n: number) => ({ 1: "スパム", 2: "違法", 3: "センシティブな内容", 4: "ハラスメント", 5: "その他" })[n] ?? "その他";

  const userAccount = user?.account;
  const userIsSelf = user?.is_self;
  const userAccountRef = React.useRef<string | undefined>(userAccount);
  userAccountRef.current = userAccount;
  React.useEffect(() => {
    let alive = true;
    setConnectedNodesReady(false);
    setConnectFeedback(null);
    getNodes()
      .then((list) => {
        if (alive) setConnectedNodes(list);
      })
      .catch(logFailure("getNodes", "debug"))
      .finally(() => {
        if (alive) setConnectedNodesReady(true);
      });
    return () => {
      alive = false;
    };
  }, [userAccount]);
  const connectOperatorNode = async (address: string) => {
    if (connectBusy) return;
    const targetAcc = userAccount;
    setConnectBusy(address);
    try {
      const added = await addNode(address);
      try {
        const list = await getNodes();
        if (userAccountRef.current === targetAcc) {
          setConnectedNodes(
            list.includes(address) ? list : added ? [...list, address] : list,
          );
        }
      } catch {
        if (added && userAccountRef.current === targetAcc) {
          setConnectedNodes((cur) => (cur.includes(address) ? cur : [...cur, address]));
        }
      }
      if (userAccountRef.current === targetAcc) {
        setConnectFeedback({ address, added });
      }
      showToast(added ? `接続先ノードに ${address} を追加しました` : "すでに接続先ノードに登録済みです");
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setConnectBusy(null);
    }
  };
  React.useEffect(() => {
    if (!userAccount || userIsSelf) return;
    let alive = true;
    void Promise.all([listModListSubscriptions(), getOwnModList()])
      .then(([subs, own]) => {
        if (!alive) return;
        setModSubscribed(subs.some((s) => s.account === userAccount));
        setInOwnModList(own.targets.some((t) => t.kind === "account" && t.id === userAccount));
      })
      .catch(logFailure("userModLists", "debug"));
    const unsub = onModListSubChanged((acc, subscribed) => {
      if (alive && acc === userAccount.toLowerCase()) {
        setModSubscribed(subscribed);
      }
    });
    return () => {
      alive = false;
      unsub();
    };
  }, [userAccount, userIsSelf]);

  const toggleModSubscribe = async () => {
    if (!user || modBusy) return;
    const targetAccount = user.account;
    setModBusy(true);
    try {
      if (modSubscribed) {
        await unsubscribeModList(targetAccount);
        setModSubscribed(false);
        invalidateAutoModerationCache();
        showToast("共有ブロックリストの使用を解除しました");
      } else {
        await subscribeModList(targetAccount);
        setModSubscribed(true);
        void syncModListsNow()
          .then(() => {
            invalidateAutoModerationCache();
            return listModListSubscriptions();
          })
          .then((subs) => {
            const count = subs.find((s) => s.account === targetAccount)?.target_count;
            if (count !== undefined) {
              setUser((u) => (u && u.account === targetAccount ? { ...u, mod_list_count: count } : u));
            }
          })
          .catch(logFailure("syncModListsNow", "debug"));
        showToast("この人の共有ブロックリストを使い始めました");
      }
      bumpFeed();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setModBusy(false);
    }
  };

  const toggleOwnModList = async () => {
    if (!user || modBusy) return;
    setModBusy(true);
    try {
      if (inOwnModList) {
        await modListRemoveTarget("account", user.account);
        setInOwnModList(false);
        showToast("自分の共有ブロックリストから削除しました");
      } else {
        await modListAddTarget("account", user.account);
        setInOwnModList(true);
        showToast("自分の共有ブロックリストに追加しました");
      }
      bumpFeed();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setModBusy(false);
    }
  };

  const sendAccountFlag = async () => {
    if (!user || modBusy) return;
    setModBusy(true);
    try {
      await publishModFlag("account", user.account, flagCategory, flagComment.trim());
      setFlagging(false);
      setFlagComment("");
      showToast("アカウントにフラグを公開しました");
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setModBusy(false);
    }
  };
  const [tab, setTab] = React.useState<"posts" | "replies" | "following" | "followers">("posts");
  const reqRef = React.useRef(0);

  const load = React.useCallback(() => {
    const req = ++reqRef.current;
    const alive = () => reqRef.current === req;
    setError("");
    fetchUser(input)
      .then((u) => {
        if (!alive()) return;
        setUser(u);
        patchNodeCountsAsync(u.posts, alive, (updater) =>
          setUser((cur) => (cur ? { ...cur, posts: updater(cur.posts) } : cur)),
        );
      })
      .catch((e) => alive() && setError(friendlyError(e)));
    return () => {
      reqRef.current += 1;
    };
  }, [input]);
  // 別のアカウントへ移ったら前の相手の表示とモーダルを残さない(古い応答も捨てる)。
  React.useEffect(() => {
    setUser(null);
    setTab("posts");
    setConfirmBlock(false);
    setListing(false);
    setConnectFeedback(null);
    return load();
  }, [load]);
  const shownPosts = React.useMemo(
    () => (user ? user.posts.filter((p) => (tab === "posts" ? !p.reply_to : p.reply_to !== null)) : []),
    [user, tab],
  );
  const pinnedInPosts = user?.pinned && tab === "posts" ? user.posts.find((p) => p.key === user.pinned) : undefined;
  const pinnedFallback = usePost(user?.pinned && tab === "posts" && !pinnedInPosts ? user.pinned : null);
  const pinned = pinnedInPosts ?? pinnedFallback;

  const toggleMute = async () => {
    if (!user) return;
    const target = user.account;
    const nextMuted = !user.muted;
    try {
      await muteAccount(target, nextMuted);
      setUser((u) => (u && u.account === target ? { ...u, muted: nextMuted } : u));
      showToast(nextMuted ? "ミュートしました。投稿と通知を表示しません" : "ミュートを解除しました");
      bumpFeed();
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
    const target = user.account;
    setBusy(true);
    try {
      if (on) {
        // 招待リンク(kamelio:// / https://)で開いたときは、リンクのノードを使って探せるようリンクごと渡す。
        await followAccount(isInviteLink(input) ? input : target);
        setUser((u) => (u && u.account === target ? { ...u, following: true, is_contact: true } : u));
        showToast("フォローしました。投稿がホームに表示されます");
      } else {
        await unfollowAccount(target);
        setUser((u) => (u && u.account === target ? { ...u, following: false } : u));
        showToast("フォローを外しました(連絡先には残ります)");
      }
      bumpFeed();
      void refreshMe();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const toggleBlock = async () => {
    if (!user) return;
    const target = user.account;
    const nextBlocked = !user.blocked;
    try {
      if (user.blocked) {
        await unblockAccount(target);
        showToast("ブロックを解除しました");
      } else {
        await blockAccount(target);
        showToast("ブロックしました。この相手のメッセージと投稿は表示されません");
      }
      setConfirmBlock(false);
      let matched = false;
      setUser((u) => {
        if (!u || u.account !== target) return u;
        matched = true;
        return { ...u, blocked: nextBlocked };
      });
      bumpFeed();
      if (!nextBlocked && matched) load();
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

  const declaredOperatorNodes = user?.operator_nodes ?? [];
  const operatorStatuses = user?.operator_statuses ?? [];
  const operatorItems: OperatorNodeStatus[] =
    operatorStatuses.length > 0
      ? operatorStatuses
      : declaredOperatorNodes.map((address) => ({
          address,
          verified: false,
          reachable: false,
          latency_ms: null,
          verified_at: 0,
          advertise: null,
          operator: null,
          operator_matches: false,
          advertise_matches: false,
        }));
  // 他人のページでは確認済みのノードだけを見せる(未確認のカードは出さない。自分は /profile へ遷移する)。
  const visibleOperatorNodes = operatorItems.filter((n) => n.verified);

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
        <div style={{ marginTop: 8, fontSize: 20, fontWeight: 800, display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          {user.name}
          {user.verified && (
            <span style={{ color: "var(--blue)", display: "inline-flex" }} title="相互検証済み" aria-label="相互検証済み">
              <Icon name="verified" size={20} />
            </span>
          )}
          <OperatorBadge
            account={user.account}
            verified={user.operator_verified}
            iconSize={18}
            fontSize={12}
          />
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
        {visibleOperatorNodes.length > 0 && (
          <div
            style={{
              marginTop: 10,
              padding: "10px 12px",
              borderRadius: 12,
              border: "1px solid var(--border)",
              backgroundColor: "var(--surface)",
              display: "flex",
              flexDirection: "column",
              gap: 8,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <div style={{ fontSize: 13, fontWeight: 700, color: "var(--text-secondary)" }}>
                稼働確認済みの運営ノード
              </div>
            </div>
            {visibleOperatorNodes.map((node) => {
              const connected = connectedNodes.includes(node.address);
              const busy = connectBusy === node.address;
              return (
                <div
                  key={node.address}
                  style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}
                >
                  <div style={{ flex: 1, minWidth: 160 }}>
                    <div style={{ fontSize: 12, color: "var(--text-secondary)", fontFamily: "ui-monospace, Consolas, monospace", overflowWrap: "anywhere" }}>
                      {node.address}
                    </div>
                  </div>
                  {node.verified && (
                    <Button
                      variant="secondary"
                      disabled={!connectedNodesReady || connected || busy}
                      style={{ height: 30, fontSize: 12 }}
                      onClick={() => void connectOperatorNode(node.address)}
                    >
                      {!connectedNodesReady ? "確認中…" : connected ? "接続済み" : busy ? "接続中…" : "この人のノードに接続"}
                    </Button>
                  )}
                </div>
              );
            })}
            {connectFeedback && (
              <div
                role="status"
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                  flexWrap: "wrap",
                  fontSize: 12,
                  color: "var(--text-secondary)",
                  borderTop: "1px solid var(--border)",
                  paddingTop: 8,
                }}
              >
                <span>
                  {connectFeedback.added
                    ? `${connectFeedback.address} を接続先ノードに追加しました。`
                    : `${connectFeedback.address} はすでに接続済みです。`}
                </span>
                <button
                  type="button"
                  onClick={() => navigate("/settings?tab=network")}
                  style={{ background: "none", border: "none", padding: 0, color: "var(--blue)", fontWeight: 700, cursor: "pointer", fontSize: 12 }}
                >
                  設定で確認
                </button>
              </div>
            )}
          </div>
        )}
        {(user.public_following !== null || user.public_followers !== null) && (
          <div style={{ display: "flex", gap: 16, marginTop: 10, fontSize: 14, flexWrap: "wrap" }}>
            {user.public_following !== null && (
              <button
                type="button"
                onClick={() => setTab("following")}
                style={{ background: "none", border: "none", padding: 0, cursor: "pointer", color: "var(--text-secondary)", font: "inherit" }}
              >
                <strong style={{ color: "var(--text-primary)" }}>{user.public_following.length}</strong> フォロー中
              </button>
            )}
            {user.public_followers !== null && (
              <button
                type="button"
                onClick={() => setTab("followers")}
                style={{ background: "none", border: "none", padding: 0, cursor: "pointer", color: "var(--text-secondary)", font: "inherit" }}
              >
                <strong style={{ color: "var(--text-primary)" }}>{user.public_followers.length}</strong> フォロワー
              </button>
            )}
          </div>
        )}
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
              <button
                type="button"
                disabled={modBusy}
                onClick={() => void toggleModSubscribe()}
                style={{ background: "none", border: "none", color: modSubscribed ? "var(--blue)" : "var(--text-secondary)", fontSize: 13, fontWeight: 700, cursor: "pointer" }}
              >
                {modSubscribed
                  ? `共有ブロックリスト使用中${user.mod_list_count ? ` (${user.mod_list_count}件)` : ""}`
                  : "この人の共有ブロックリストを使う"}
              </button>
              <button
                type="button"
                disabled={modBusy}
                onClick={() => void toggleOwnModList()}
                style={{ background: "none", border: "none", color: inOwnModList ? "var(--red)" : "var(--text-secondary)", fontSize: 13, fontWeight: 700, cursor: "pointer" }}
              >
                {inOwnModList ? "自分の共有ブロックリストから削除" : "自分の共有ブロックリストに追加"}
              </button>
              <button
                type="button"
                disabled={modBusy}
                onClick={() => setFlagging((v) => !v)}
                style={{ background: "none", border: "none", color: "var(--text-secondary)", fontSize: 13, fontWeight: 700, cursor: "pointer" }}
              >
                報告
              </button>
            </>
          )}
          {confirmBlock ? (
            <span style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 13 }}>
              ブロックしますか？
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
        {flagging && (
          <div style={{ marginBottom: 12, padding: 12, border: "1px solid var(--border)", borderRadius: 12 }}>
            <div style={{ fontWeight: 700, fontSize: 14 }}>このアカウントを報告する</div>
            <div style={{ color: "var(--text-secondary)", fontSize: 12, marginTop: 4 }}>
              報告内容は公開され、設定画面からあとで取り消すこともできます。
            </div>
            <select aria-label="報告の種類" value={flagCategory} disabled={modBusy} onChange={(e) => setFlagCategory(Number(e.target.value))} style={{ width: "100%", marginTop: 8, padding: 8, background: "var(--black)", color: "var(--text-primary)", border: "1px solid var(--border)", borderRadius: 8 }}>
              {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{categoryName(n)}</option>)}
            </select>
            <textarea aria-label="報告のコメント(任意)" value={flagComment} disabled={modBusy} onChange={(e) => setFlagComment(e.target.value.slice(0, 140))} placeholder="コメント（任意・140 文字まで）" rows={2} style={{ width: "100%", boxSizing: "border-box", marginTop: 8, padding: 8, background: "none", color: "var(--text-primary)", border: "1px solid var(--border)", borderRadius: 8, resize: "none", fontFamily: "inherit" }} />
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 8 }}>
              <Button variant="secondary" disabled={modBusy} style={{ height: 32, fontSize: 13 }} onClick={() => setFlagging(false)}>キャンセル</Button>
              <Button disabled={modBusy} style={{ height: 32, fontSize: 13 }} onClick={() => void sendAccountFlag()}>{modBusy ? "送信中…" : "公開する"}</Button>
            </div>
          </div>
        )}
      </div>
      {user.blocked ? (
        <div className="empty-state">
          <strong>ブロック中のアカウントです</strong>
          投稿とメッセージは表示されません。
        </div>
      ) : (
        <>
          <div role="tablist" style={{ display: "flex", borderBottom: "1px solid var(--border)" }}>
            {(
              [
                ["posts", "投稿"],
                ["replies", "返信"],
                ...(user.public_following !== null ? ([["following", "フォロー中"]] as const) : []),
                ...(user.public_followers !== null ? ([["followers", "フォロワー"]] as const) : []),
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
          {tab === "following" || tab === "followers" ? (
            (() => {
              const items = (tab === "following" ? user.public_following : user.public_followers) ?? [];
              if (items.length === 0) {
                return (
                  <div className="empty-state">
                    <strong>{tab === "following" ? "フォロー中のアカウントはありません" : "フォロワーはまだいません"}</strong>
                  </div>
                );
              }
              return (
                <div>
                  {items.map((item) => (
                    <button
                      key={item.account}
                      type="button"
                      className="row-hover"
                      onClick={() => navigate(`/u/${item.account}`)}
                      style={{
                        width: "100%",
                        display: "flex",
                        alignItems: "center",
                        gap: 12,
                        padding: "12px 16px",
                        background: "none",
                        border: "none",
                        borderBottom: "1px solid var(--border)",
                        textAlign: "left",
                        cursor: "pointer",
                        color: "var(--text-primary)",
                      }}
                    >
                      <Avatar name={item.name} seed={item.account} avatarRef={item.avatar} size={40} />
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div className="truncate" style={{ fontWeight: 700, fontSize: 15 }}>
                          {item.name}
                        </div>
                        <div style={{ color: "var(--text-secondary)", fontSize: 13 }}>@{shortId(item.account)}</div>
                      </div>
                      {item.following && (
                        <span style={{ fontSize: 12, color: "var(--text-secondary)", padding: "2px 8px", borderRadius: 999, border: "1px solid var(--border)" }}>
                          フォロー中
                        </span>
                      )}
                    </button>
                  ))}
                </div>
              );
            })()
          ) : shownPosts.length === 0 ? (
            <div className="empty-state">
              {tab === "posts" ? (
                <>
                  <strong>投稿はまだありません</strong>
                  {user.found ? "このアカウントの公開投稿はノードに見つかりませんでした。" : ""}
                </>
              ) : (
                <>
                  <strong>返信はありません</strong>
                  このアカウントの返信がここに表示されます。
                </>
              )}
            </div>
          ) : (
            <>
              {pinned && <PostCard key={pinned.key} post={pinned} onChanged={load} pinned />}
              {shownPosts.filter((p) => p.key !== pinned?.key).map((p) => (
                <PostCard key={p.key} post={p} onChanged={load} />
              ))}
            </>
          )}
        </>
      )}
    </div>
  );
}
