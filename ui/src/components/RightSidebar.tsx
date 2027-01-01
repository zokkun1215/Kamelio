import React from "react";
import { useNavigate } from "react-router-dom";
import { Icon } from "./Icon";
import { Avatar } from "./Avatar";
import { Button } from "./Button";
import { OperatorBadge } from "./OperatorBadge";
import { followAccount, isInviteLink, listContacts, suggestAccounts, type ContactInfo, type UserHit } from "../backend";
import { friendlyError, logFailure } from "../format";
import { shortId, useUiStore } from "../store";

const ACCOUNT_HEX = /^[0-9a-f]{64}$/;

// DESIGN.md: 右カラムは検索と、手元の情報だけから作るおすすめ・フォロー中一覧。
// kamelio には中央の索引がないので、おすすめは手元の情報だけから作る(あなたのフォロワー、
// フォロー中の人が返信・引用・メンションした相手、「みんなの投稿」で見かけた相手)。
// おすすめのために誰かへ問い合わせることはない。
export function RightSidebar() {
  const navigate = useNavigate();
  const [q, setQ] = React.useState("");
  const [contacts, setContacts] = React.useState<ContactInfo[]>([]);
  const [suggested, setSuggested] = React.useState<UserHit[]>([]);
  const [followingSet, setFollowingSet] = React.useState<Set<string>>(() => new Set());
  const feedVersion = useUiStore((s) => s.feedVersion);
  const bumpFeed = useUiStore((s) => s.bumpFeed);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const showToast = useUiStore((s) => s.showToast);

  React.useEffect(() => {
    let alive = true;
    listContacts().then((xs) => alive && setContacts(xs)).catch(logFailure("listContacts"));
    suggestAccounts().then((xs) => alive && setSuggested(xs)).catch(logFailure("suggestAccounts"));
    return () => {
      alive = false;
    };
  }, [feedVersion]);

  const follow = async (u: UserHit) => {
    if (followingSet.has(u.account)) return;
    setFollowingSet((prev) => new Set(prev).add(u.account));
    try {
      await followAccount(u.account);
      // 再取得を待たずにおすすめ欄から外し、完了後に押し直せる状態へ戻さない。
      setSuggested((prev) => prev.filter((x) => x.account !== u.account));
      showToast(`${u.name} さんをフォローしました`);
      void refreshMe();
      bumpFeed();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setFollowingSet((prev) => {
        const next = new Set(prev);
        next.delete(u.account);
        return next;
      });
    }
  };

  const submit = () => {
    const v = q.trim();
    if (!v) return;
    // アカウント ID・招待リンク(kamelio:// / https://)はユーザーページへ、それ以外は検索へ。
    if (ACCOUNT_HEX.test(v.toLowerCase())) {
      navigate(`/u/${v.toLowerCase()}`);
    } else if (isInviteLink(v)) {
      navigate(`/u/${encodeURIComponent(v)}`);
    } else {
      navigate(`/explore?q=${encodeURIComponent(v)}`);
    }
    setQ("");
  };

  const followed = contacts.filter((c) => c.following);

  return (
    <div style={{ width: "var(--rightbar-width)", padding: "12px 24px", flexShrink: 0 }}>
      <form
        role="search"
        className="search-field"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <Icon name="search" size={18} />
        <input
          aria-label="検索"
          placeholder="検索・アカウント ID・招待リンク"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => {
            // IME の変換確定の Enter でフォームを送信しない(WebKit では確定後に keydown が届く)。
            if (e.key === "Enter" && (e.nativeEvent.isComposing || e.keyCode === 229)) e.preventDefault();
          }}
          style={{ background: "none", border: "none", outline: "none", color: "var(--text-primary)", fontSize: 15, width: "100%", minWidth: 0 }}
        />
      </form>

      {suggested.length > 0 && (
        <section className="card card-compact" style={{ marginTop: 16 }}>
          <h2 className="card-title">おすすめ</h2>
          {suggested.slice(0, 5).map((u) => (
            <div key={u.account} style={{ display: "flex", alignItems: "center", gap: 12, padding: "8px 0" }}>
              <button
                type="button"
                onClick={() => navigate(`/u/${u.account}`)}
                style={{ display: "flex", alignItems: "center", gap: 12, flex: 1, minWidth: 0, background: "none", border: "none", padding: 0, color: "inherit", cursor: "pointer", textAlign: "left" }}
              >
                <Avatar name={u.name} seed={u.account} avatarRef={u.avatar} size={40} />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                    <span className="truncate" style={{ fontWeight: 700, fontSize: 15 }}>{u.name}</span>
                    <OperatorBadge account={u.account} iconSize={13} fontSize={11} />
                  </div>
                  <div className="truncate" style={{ color: "var(--text-secondary)", fontSize: 13, lineHeight: 1.4 }}>@{shortId(u.account)}</div>
                </div>
              </button>
              <Button
                variant="secondary"
                size="sm"
                disabled={followingSet.has(u.account)}
                onClick={() => void follow(u)}
                style={{ flexShrink: 0, minWidth: 72 }}
              >
                {followingSet.has(u.account) ? "…" : "フォロー"}
              </Button>
            </div>
          ))}
        </section>
      )}

      <section className="card card-compact" style={{ marginTop: 16 }}>
        <h2 className="card-title">フォロー中</h2>
        {followed.length === 0 ? (
          <p style={{ color: "var(--text-secondary)", fontSize: 13, margin: "0 0 4px", lineHeight: 1.6 }}>
            まだ誰もフォローしていません。検索から気になる相手を見つけると、ここに並びます。
          </p>
        ) : (
          followed.slice(0, 8).map((c) => (
            <button
              key={c.account}
              type="button"
              onClick={() => navigate(`/u/${c.account}`)}
              className="row-hover"
              style={{ display: "flex", alignItems: "center", gap: 12, padding: "8px 0", width: "100%", background: "none", border: "none", color: "inherit", cursor: "pointer", textAlign: "left" }}
            >
              <Avatar name={c.name} seed={c.account} avatarRef={c.avatar} size={40} />
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontWeight: 700, fontSize: 15, display: "flex", alignItems: "center", gap: 4, minWidth: 0 }}>
                  <span className="truncate">{c.name}</span>
                  {c.verified && (
                    <span style={{ color: "var(--blue)", display: "inline-flex", flexShrink: 0 }} aria-label="相互検証済み">
                      <Icon name="verified" size={16} />
                    </span>
                  )}
                  <OperatorBadge account={c.account} iconSize={13} fontSize={11} />
                </div>
                <div className="truncate" style={{ color: "var(--text-secondary)", fontSize: 13, lineHeight: 1.4 }}>
                  @{shortId(c.account)}
                </div>
              </div>
            </button>
          ))
        )}
      </section>
    </div>
  );
}
