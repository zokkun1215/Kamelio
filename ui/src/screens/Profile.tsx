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

type Tab = "posts" | "replies" | "likes" | "bookmarks";

const MAX_NAME = 50;
const MAX_BIO = 160;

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
  const editing = params.get("edit") === "1";

  const reqRef = React.useRef(0);
  const load = React.useCallback(() => {
    // タブを素早く切り替えたとき、前のタブの遅れた応答で一覧を上書きしない。
    const req = ++reqRef.current;
    const alive = () => reqRef.current === req;
    const f = tab === "posts" || tab === "replies" ? myPosts : tab === "likes" ? likedPosts : listBookmarks;
    f()
      .then((l) => {
        if (!alive()) return;
        const filtered = tab === "posts" ? l.filter((p) => !p.reply_to) : tab === "replies" ? l.filter((p) => p.reply_to !== null) : l;
        setList(filtered);
        patchNodeCountsAsync(filtered, alive, (updater) => setList((cur) => (cur ? updater(cur) : cur)));
      })
      .catch((e) => {
        reportQuiet("loadProfilePosts", e);
        if (alive()) setList([]);
      });
    return () => {
      reqRef.current += 1;
    };
  }, [tab]);
  // タブ切り替え時だけスケルトンに戻し、同一タブの再読込(いいね・削除等)は位置を保つ。
  React.useEffect(() => {
    setList(null);
  }, [tab]);
  const pinnedKey = tab === "posts" && me?.pinned ? me.pinned : null;
  // 自分の投稿一覧に同じ投稿があるときはそちらを使う(一覧は反応数をノードの数でも補正する)。
  const pinnedInList = pinnedKey ? list?.find((p) => p.key === pinnedKey) : undefined;
  const pinnedFallback = usePost(pinnedKey && list !== null && !pinnedInList ? pinnedKey : null);
  const pinned = pinnedInList ?? pinnedFallback;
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
      <ScreenHeader title={name} subtitle={tab === "posts" && list ? `${list.length} 件の投稿` : undefined} />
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
        <div style={{ marginTop: 8, fontSize: 20, fontWeight: 800, display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          {name}
          <OperatorBadge account={me?.account} iconSize={18} fontSize={12} />
        </div>
        {me && <div style={{ color: "var(--text-secondary)", fontSize: 15 }}>@{shortId(me.account)}</div>}
        {me?.bio && <div style={{ fontSize: 15, marginTop: 12, lineHeight: "20px", whiteSpace: "pre-wrap" }}>{me.bio}</div>}
        {me && !me.published && (
          <p role="alert" style={{ marginTop: 12, padding: 12, borderRadius: 12, backgroundColor: "var(--surface)", fontSize: 13, color: "var(--text-secondary)" }}>
            まだプロフィールを公開していません。「プロフィールを編集」で表示名を決めて公開すると、相手があなたを見つけて
            メッセージを送れるようになります。
          </p>
        )}
        {me?.device_revoked && (
          <p role="alert" style={{ marginTop: 12, padding: 12, borderRadius: 12, backgroundColor: "var(--surface)", fontSize: 13, color: "var(--red)" }}>
            この端末は、同じアカウントの別の端末から解除されました。投稿・送信・公開はできません。
          </p>
        )}

        <div style={{ marginTop: 12, padding: 12, borderRadius: 12, backgroundColor: "var(--surface)", fontSize: 13 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6, color: "var(--text-secondary)" }}>
            <Icon name="key" size={14} />
            アカウント ID(相手に伝えると、あなたを見つけて検証できます)
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 6 }}>
            <code style={{ flex: 1, minWidth: 0, fontSize: 12, overflowWrap: "anywhere", color: "var(--text-primary)", lineHeight: "16px" }}>
              {me ? me.account : "読み込み中…"}
            </code>
            <Button variant="secondary" onClick={() => void copyId()} disabled={!me} style={{ height: 32, fontSize: 13, flexShrink: 0 }}>
              コピー
            </Button>
          </div>
          <Button variant="secondary" onClick={() => void copyInvite()} disabled={!me} style={{ height: 32, fontSize: 13, marginTop: 8 }}>
            招待リンクをコピー
          </Button>
        </div>

        <div style={{ display: "flex", gap: 16, margin: "12px 0" }}>
          <button
            type="button"
            onClick={() => navigate("/follows?tab=following")}
            style={{ background: "none", border: "none", padding: 0, color: "inherit", fontSize: 15, cursor: "pointer" }}
          >
            <strong>{me?.following ?? 0}</strong> <span style={{ color: "var(--text-secondary)" }}>フォロー中</span>
          </button>
          <button
            type="button"
            onClick={() => navigate("/follows?tab=followers")}
            style={{ background: "none", border: "none", padding: 0, color: "inherit", fontSize: 15, cursor: "pointer" }}
          >
            <strong>{me?.followers ?? 0}</strong> <span style={{ color: "var(--text-secondary)" }}>フォロワー</span>
          </button>
          <button
            type="button"
            onClick={() => navigate("/lists")}
            style={{ background: "none", border: "none", padding: 0, color: "var(--blue)", fontSize: 15, cursor: "pointer", marginLeft: "auto" }}
          >
            リスト
          </button>
        </div>
      </div>
      <div role="tablist" style={{ display: "flex", borderBottom: "1px solid var(--border)", overflowX: "auto" }}>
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
            className="row-hover"
            style={{
              flex: "1 0 auto",
              background: "none",
              border: "none",
              padding: "16px 10px",
              fontSize: 15,
              fontWeight: tab === key ? 700 : 500,
              color: tab === key ? "var(--text-primary)" : "var(--text-secondary)",
              cursor: "pointer",
              position: "relative",
              whiteSpace: "nowrap",
            }}
          >
            {label}
            {tab === key && (
              <span style={{ position: "absolute", bottom: 0, left: "50%", transform: "translateX(-50%)", width: 56, height: 4, borderRadius: 2, backgroundColor: "var(--blue)" }} />
            )}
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
              投稿には署名が付き、本人の投稿であることを誰でも確認できます。
            </>
          ) : tab === "replies" ? (
            <>
              <strong>返信はありません</strong>
              投稿への返信がここに表示されます。
            </>
          ) : tab === "likes" ? (
            <>
              <strong>いいねした投稿はありません</strong>
              ハートを押した投稿がここに表示されます。
            </>
          ) : (
            <>
              <strong>ブックマークはありません</strong>
              ブックマークはこの端末にだけ保存され、相手やノードには知られません。
            </>
          )}
        </div>
      ) : (
        <>
          {pinned && <PostCard key={pinned.key} post={pinned} onChanged={load} pinned />}
          {list.filter((p) => p.key !== pinned?.key).map((p) => (
            <PostCard key={p.key} post={p} onChanged={load} />
          ))}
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
    if (!ok) return;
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
        style={{ backgroundColor: "var(--black)", borderRadius: "var(--radius-card)", width: "100%", maxWidth: 520, padding: 16, boxShadow: "0 0 0 1px rgba(255,255,255,0.15)", animation: "modal-enter 0.15s ease-out" }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 16, marginBottom: 16 }}>
          <button type="button" aria-label="閉じる" onClick={onClose} disabled={busy} className="nav-item" style={{ background: "none", border: "none", color: "var(--text-primary)", cursor: "pointer", padding: 8, display: "flex", borderRadius: 999 }}>
            <Icon name="close" size={20} />
          </button>
          <h2 style={{ fontSize: 20, fontWeight: 700, margin: 0, flex: 1 }}>プロフィールを編集</h2>
          <Button disabled={!ok} onClick={() => void save()}>
            {busy ? "公開中…" : "保存して公開"}
          </Button>
        </div>
        <div style={{ position: "relative", marginBottom: 12, borderRadius: 12, overflow: "hidden" }}>
          <ProfileBanner headerRef={header === "" ? null : me?.header} src={header || null} />
          <div style={{ position: "absolute", right: 8, bottom: 8, display: "flex", gap: 8 }}>
            <input ref={headerRef} type="file" accept="image/png,image/jpeg,image/gif,image/webp" hidden onChange={(e) => {
              void pickHeader(e.target.files?.[0]);
              e.target.value = "";
            }} />
            <Button variant="secondary" style={{ height: 32, fontSize: 13 }} onClick={() => headerRef.current?.click()} disabled={busy}>
              ヘッダーを選ぶ
            </Button>
            {(me?.header || header) && header !== "" && (
              <Button variant="secondary" style={{ height: 32, fontSize: 13 }} onClick={() => setHeader("")} disabled={busy}>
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
            <Button variant="secondary" style={{ height: 32, fontSize: 13 }} onClick={() => fileRef.current?.click()} disabled={busy}>
              アイコンを選ぶ
            </Button>
            {(me?.avatar || avatar) && avatar !== "" && (
              <Button variant="secondary" style={{ height: 32, fontSize: 13 }} onClick={() => setAvatar("")} disabled={busy}>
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
        <p style={{ color: "var(--text-secondary)", fontSize: 13, lineHeight: "18px", margin: 0 }}>
          表示名・自己紹介・アイコン・ヘッダーはルート鍵で署名してノードに公開され、あなたのアカウント ID を知る人なら誰でも見られます。
          画像は暗号化して保存されますが、復号鍵もプロフィールに載るため公開情報です。
        </p>
      </div>
    </div>
  );
}
