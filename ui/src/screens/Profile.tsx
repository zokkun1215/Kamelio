import React from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { OperatorBadge } from "../components/OperatorBadge";
import { Button } from "../components/Button";
import { PostCard, usePost } from "../components/PostCard";
import { ProfileBanner, prepareAvatar, prepareImage } from "../components/Media";
import { shortId, useUiStore } from "../store";
import { friendlyError, reportQuiet } from "../format";
import {
  getCachedMyPosts,
  getInviteLink,
  likedPosts,
  listBookmarks,
  myPosts,
  patchNodeCountsAsync,
  setProfileHeader,
  updateProfile,
  uploadMedia,
  type PostInfo,
} from "../backend";
import { reconcilePosts } from "../postReconcile";

type Tab = "posts" | "replies" | "likes" | "bookmarks";

const MAX_NAME = 50;
const MAX_BIO = 160;
/** 初回にカードを作る件数。残りは画面内に入ったら段階的に増やす。 */
const INITIAL_RENDER_COUNT = 30;
const RENDER_STEP = 30;

// DESIGN.md: バナー + アバターオーバーラップのプロフィールヘッダ
export function ProfileScreen() {
  const me = useUiStore((s) => s.me);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const showToast = useUiStore((s) => s.showToast);
  const feedVersion = useUiStore((s) => s.feedVersion);
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const [tab, setTab] = React.useState<Tab>("posts");
  const [list, setList] = React.useState<PostInfo[] | null>(null);
  const [renderLimit, setRenderLimit] = React.useState(INITIAL_RENDER_COUNT);
  const editing = params.get("edit") === "1";

  const reqRef = React.useRef(0);
  const filterForTab = React.useCallback(
    (l: PostInfo[]) => {
      if (tab === "posts") return l.filter((p) => !p.reply_to);
      if (tab === "replies") return l.filter((p) => p.reply_to !== null);
      return l;
    },
    [tab],
  );
  const load = React.useCallback(() => {
    // タブを素早く切り替えたとき、前のタブの遅れた応答で一覧を上書きしない。
    const req = ++reqRef.current;
    const alive = () => reqRef.current === req;
    let networkDone = false;
    // 投稿一覧は手元にある分を先に表示し、ノードからの過去投稿取得を待たない。
    // (取得結果が届いたら全体で置き換える。遅れて届いた手元の一覧で上書きしない)
    if (tab === "posts" || tab === "replies") {
      getCachedMyPosts()
        .then((cached) => {
          if (!alive() || networkDone) return;
          const filtered = filterForTab(cached);
          if (filtered.length > 0) {
            setList((cur) => cur ?? filtered);
          }
        })
        .catch((e) => reportQuiet("getCachedMyPosts", e, "debug"));
    }
    const f = tab === "posts" || tab === "replies" ? myPosts : tab === "likes" ? likedPosts : listBookmarks;
    f()
      .then((l) => {
        if (!alive()) return;
        networkDone = true;
        const filtered = filterForTab(l);
        setList((cur) => reconcilePosts(cur, filtered));
        patchNodeCountsAsync(filtered, alive, (updater) => setList((cur) => (cur ? updater(cur) : cur)));
      })
      .catch((e) => {
        reportQuiet("loadProfilePosts", e);
        if (!alive()) return;
        networkDone = true;
        setList((cur) => cur ?? []);
      });
    return () => {
      reqRef.current += 1;
    };
  }, [tab, filterForTab]);
  // タブ切り替え時だけスケルトンに戻し、同一タブの再読込(いいね・削除等)は位置を保つ。
  React.useEffect(() => {
    setList(null);
    setRenderLimit(INITIAL_RENDER_COUNT);
  }, [tab]);
  const pinnedKey = tab === "posts" && me?.pinned ? me.pinned : null;
  // 自分の投稿一覧に同じ投稿があるときはそちらを使う(一覧は反応数をノードの数でも補正する)。
  const pinnedInList = pinnedKey ? list?.find((p) => p.key === pinnedKey) : undefined;
  const pinnedFallback = usePost(pinnedKey && list !== null && !pinnedInList ? pinnedKey : null);
  const pinned = pinnedInList ?? pinnedFallback;
  const basePosts = React.useMemo(() => {
    if (!list) return list;
    return pinned ? list.filter((p) => p.key !== pinned.key) : list;
  }, [list, pinned]);
  const visiblePosts = React.useMemo(
    () => (basePosts ? basePosts.slice(0, renderLimit) : basePosts),
    [basePosts, renderLimit],
  );
  const hiddenPostCount = basePosts ? Math.max(0, basePosts.length - renderLimit) : 0;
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
  React.useEffect(load, [load, feedVersion]);
  React.useEffect(() => {
    void refreshMe();
  }, [refreshMe]);

  // 招待リンク: アカウント ID に、自分が公開しているノードを添えたもの。
  // 相手はこれを貼り付けるだけで、ノードの設定なしにあなたを見つけられる。
  const copyInvite = async () => {
    try {
      await navigator.clipboard.writeText(await getInviteLink());
      showToast("招待リンクをコピーしました。相手に送って、検索欄に貼り付けてもらってください");
    } catch {
      showToast("招待リンクを用意できませんでした");
    }
  };

  const copyId = async () => {
    if (!me) return;
    try {
      await navigator.clipboard.writeText(me.account);
      showToast("アカウント ID をコピーしました");
    } catch {
      showToast("コピーできませんでした");
    }
  };

  const name = me?.name || "プロフィール未設定";

  return (
    <div>
      <ScreenHeader title="プロフィール" subtitle={tab === "posts" && list ? `${list.length} 件の投稿` : undefined} />
      <ProfileBanner headerRef={me?.header} />
      <div style={{ padding: "0 16px", borderBottom: "1px solid var(--border)" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 8 }}>
          <div style={{ marginTop: -67, borderRadius: "var(--radius-pill)", border: "4px solid var(--black)", width: "fit-content", flexShrink: 0 }}>
            <Avatar name={name} seed={me?.account} avatarRef={me?.avatar} size={126} />
          </div>
          <div style={{ paddingTop: 12 }}>
            <Button variant="secondary" disabled={!me} onClick={() => setParams({ edit: "1" })}>
              プロフィールを編集
            </Button>
          </div>
        </div>
        <div style={{ marginTop: 12, fontSize: 23, fontWeight: 700, lineHeight: 1.3, display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          {name}
          <OperatorBadge account={me?.account} iconSize={18} fontSize={12} />
        </div>
        {me && <div style={{ color: "var(--text-secondary)", fontSize: 14, lineHeight: 1.4, marginTop: 2 }}>@{shortId(me.account)}</div>}
        {me?.bio && <div style={{ fontSize: 15, marginTop: 12, lineHeight: 1.6, whiteSpace: "pre-wrap" }}>{me.bio}</div>}
        {me && !me.published && (
          <p role="alert" className="notice">
            まだプロフィールを公開していません。「プロフィールを編集」から表示名を決めて公開すると、相手から見つけてもらえるようになります。
          </p>
        )}
        {me?.device_revoked && (
          <p role="alert" className="notice notice-danger">
            この端末は同じアカウントの別の端末からリンクを解除されました。投稿・送信・公開はできません。
          </p>
        )}

        <details className="disclosure" style={{ marginTop: 12 }}>
          <summary>
            アカウント情報
            <span className="disclosure-hint">ID・招待リンク</span>
          </summary>
          <div className="disclosure-body">
            <div style={{ color: "var(--text-secondary)", fontSize: 13, lineHeight: 1.5 }}>
              アカウント ID を伝えると、相手があなたを見つけて検証できます。
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <code style={{ flex: 1, minWidth: 0, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 12, overflowWrap: "anywhere", color: "var(--text-primary)", lineHeight: 1.6 }}>
                {me ? me.account : "読み込み中…"}
              </code>
              <Button variant="secondary" size="sm" onClick={() => void copyId()} disabled={!me}>
                コピー
              </Button>
            </div>
            <Button variant="secondary" size="sm" onClick={() => void copyInvite()} disabled={!me} style={{ justifySelf: "start" }}>
              招待リンクをコピー
            </Button>
          </div>
        </details>

        <div className="profile-stats">
          <button
            type="button"
            className="profile-stat"
            onClick={() => navigate("/follows?tab=following")}
          >
            <strong>{me?.following ?? 0}</strong>フォロー中
          </button>
          <button
            type="button"
            className="profile-stat"
            onClick={() => navigate("/follows?tab=followers")}
          >
            <strong>{me?.followers ?? 0}</strong>フォロワー
          </button>
          <button
            type="button"
            className="profile-stat profile-stat-accent"
            onClick={() => navigate("/lists")}
          >
            リスト
          </button>
        </div>
      </div>
      <div role="tablist" className="tabs">
        {(
          [
            ["posts", "投稿"],
            ["replies", "返信"],
            ["likes", "いいね"],
            ["bookmarks", "ブックマーク"],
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
      {list === null ? (
        <div style={{ padding: 16 }}>
          <div className="skeleton" style={{ height: 72 }} />
        </div>
      ) : list.length === 0 ? (
        <div className="empty-state">
          {tab === "posts" ? (
            <>
              <strong>まだ投稿がありません</strong>
              最初の投稿を書くと、ここに表示されます。
            </>
          ) : tab === "replies" ? (
            <>
              <strong>返信はありません</strong>
              投稿への返信がここに並びます。
            </>
          ) : tab === "likes" ? (
            <>
              <strong>いいねした投稿はありません</strong>
              気になる投稿にいいねすると、ここから見返せます。
            </>
          ) : (
            <>
              <strong>ブックマークした投稿はありません</strong>
              保存した投稿はこの端末にだけ残ります。
            </>
          )}
        </div>
      ) : (
        <>
          {pinned && <PostCard key={pinned.key} post={pinned} onChanged={load} pinned />}
          {visiblePosts?.map((p) => (
            <PostCard key={p.key} post={p} onChanged={load} />
          ))}
          {hasHiddenPosts && (
            <div ref={sentinelRef} style={{ display: "flex", justifyContent: "center", padding: "12px 16px" }}>
              <Button variant="secondary" onClick={() => setRenderLimit((n) => n + RENDER_STEP)}>
                さらに表示（残り {hiddenPostCount} 件）
              </Button>
            </div>
          )}
        </>
      )}
      {editing && me && <EditProfileModal onClose={() => setParams({})} />}
    </div>
  );
}

/** プロフィールの編集(表示名・自己紹介・アイコン)。保存でノードに公開する。 */
function EditProfileModal({ onClose }: { onClose: () => void }) {
  const me = useUiStore((s) => s.me);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const showToast = useUiStore((s) => s.showToast);
  const [name, setName] = React.useState(me?.name ?? "");
  const [bio, setBio] = React.useState(me?.bio ?? "");
  // 新しいアイコン(データ URL)。null は据え置き、"" は外す。
  const [avatar, setAvatar] = React.useState<string | null>(null);
  // 新しいヘッダー画像(同上)。
  const [header, setHeader] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);
  const busyRef = React.useRef(false);
  const fileRef = React.useRef<HTMLInputElement>(null);
  const headerRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy, onClose]);

  const nameLen = [...name.trim()].length;
  const bioLen = [...bio.trim()].length;
  const ok = nameLen > 0 && nameLen <= MAX_NAME && bioLen <= MAX_BIO && !busy;

  const save = async () => {
    if (!ok || busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    try {
      let avatarRef: string | undefined;
      if (avatar === "") avatarRef = "";
      else if (avatar) avatarRef = await uploadMedia(avatar);
      await updateProfile(name.trim(), bio.trim(), avatarRef);
      if (header === "") await setProfileHeader("");
      else if (header) await setProfileHeader(await uploadMedia(header));
      showToast("プロフィールを公開しました");
      onClose();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      busyRef.current = false;
      void refreshMe();
      setBusy(false);
    }
  };

  const pick = async (f: File | undefined) => {
    if (!f) return;
    try {
      setAvatar(await prepareAvatar(f));
    } catch (e) {
      showToast(friendlyError(e, "この画像は使えません"));
    }
  };

  const pickHeader = async (f: File | undefined) => {
    if (!f) return;
    try {
      setHeader(await prepareImage(f, 1500));
    } catch (e) {
      showToast(friendlyError(e, "この画像は使えません"));
    }
  };

  return (
    <div
      onClick={() => !busy && onClose()}
      style={{ position: "fixed", inset: 0, backgroundColor: "rgba(91,112,131,0.4)", display: "flex", alignItems: "flex-start", justifyContent: "center", padding: "5vh 16px 0", zIndex: 500 }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="プロフィールを編集"
        onClick={(e) => e.stopPropagation()}
        style={{ backgroundColor: "var(--black)", borderRadius: "var(--radius-card)", width: "100%", maxWidth: 520, padding: 16, boxShadow: "var(--shadow-overlay)", animation: "modal-enter 0.15s ease-out" }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 16, marginBottom: 16 }}>
          <button type="button" aria-label="閉じる" onClick={onClose} disabled={busy} className="nav-item" style={{ background: "none", border: "none", color: "var(--text-primary)", cursor: "pointer", padding: 8, display: "flex", borderRadius: "var(--radius-pill)" }}>
            <Icon name="close" size={20} />
          </button>
          <h2 style={{ fontSize: 20, fontWeight: 700, margin: 0, flex: 1 }}>プロフィールを編集</h2>
          <Button disabled={!ok} onClick={() => void save()}>
            {busy ? "公開中…" : "保存して公開"}
          </Button>
        </div>
        <div style={{ position: "relative", marginBottom: 12, borderRadius: "var(--radius-card)", overflow: "hidden" }}>
          <ProfileBanner headerRef={header === "" ? null : me?.header} src={header || null} />
          <div style={{ position: "absolute", right: 8, bottom: 8, display: "flex", gap: 8 }}>
            <input ref={headerRef} type="file" accept="image/png,image/jpeg,image/gif,image/webp" hidden onChange={(e) => {
              void pickHeader(e.target.files?.[0]);
              e.target.value = "";
            }} />
            <Button variant="secondary" size="sm" onClick={() => headerRef.current?.click()} disabled={busy}>
              ヘッダーを選ぶ
            </Button>
            {(me?.header || header) && header !== "" && (
              <Button variant="secondary" size="sm" onClick={() => setHeader("")} disabled={busy}>
                外す
              </Button>
            )}
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 16, marginBottom: 16 }}>
          {avatar ? (
            <Avatar name={name || "?"} src={avatar} size={88} />
          ) : (
            <Avatar name={name || "?"} seed={me?.account} avatarRef={avatar === "" ? undefined : me?.avatar} size={88} />
          )}
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <input ref={fileRef} type="file" accept="image/png,image/jpeg,image/gif,image/webp" hidden onChange={(e) => {
              void pick(e.target.files?.[0]);
              e.target.value = "";
            }} />
            <Button variant="secondary" size="sm" onClick={() => fileRef.current?.click()} disabled={busy}>
              アイコンを選ぶ
            </Button>
            {(me?.avatar || avatar) && avatar !== "" && (
              <Button variant="secondary" size="sm" onClick={() => setAvatar("")} disabled={busy}>
                アイコンを外す
              </Button>
            )}
          </div>
        </div>
        <label style={{ display: "block", marginBottom: 12 }}>
          <div style={{ color: "var(--text-secondary)", fontSize: 13, marginBottom: 4, display: "flex", justifyContent: "space-between" }}>
            <span>表示名</span>
            <span style={{ color: nameLen > MAX_NAME ? "var(--red)" : undefined }}>{nameLen} / {MAX_NAME}</span>
          </div>
          <input className="text-input" value={name} onChange={(e) => setName(e.target.value)} autoFocus />
        </label>
        <label style={{ display: "block", marginBottom: 12 }}>
          <div style={{ color: "var(--text-secondary)", fontSize: 13, marginBottom: 4, display: "flex", justifyContent: "space-between" }}>
            <span>自己紹介</span>
            <span style={{ color: bioLen > MAX_BIO ? "var(--red)" : undefined }}>{bioLen} / {MAX_BIO}</span>
          </div>
          <textarea className="text-input" rows={3} value={bio} onChange={(e) => setBio(e.target.value)} style={{ resize: "none" }} />
        </label>
        <p style={{ color: "var(--text-secondary)", fontSize: 13, lineHeight: 1.55, margin: 0 }}>
          表示名・自己紹介・アイコン・ヘッダーは公開情報です。アカウント ID を知っている人なら誰でも見られます。
        </p>
      </div>
    </div>
  );
}
