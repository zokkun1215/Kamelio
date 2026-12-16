import React from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { OperatorBadge } from "../components/OperatorBadge";
import { shortId, useUiStore } from "../store";
import { listFollowers, listFollowing, type UserHit } from "../backend";
import { friendlyError } from "../format";

type Tab = "followers" | "following";

// フォロワーは、フォローした相手のアプリが E2EE で知らせてきたものを、相手の端末リストで
// 確かめて手元に記録したもの(ノードには誰が誰をフォローしているかを置かない)。
// 知らせを出さない古いアプリのフォロワーは数に入らない。
export function FollowsScreen() {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const me = useUiStore((s) => s.me);
  const tab: Tab = params.get("tab") === "following" ? "following" : "followers";
  const [people, setPeople] = React.useState<UserHit[] | null>(null);
  const showToast = useUiStore((s) => s.showToast);

  React.useEffect(() => {
    let alive = true;
    setPeople(null);
    (tab === "followers" ? listFollowers() : listFollowing())
      .then((p) => alive && setPeople(p))
      .catch((e) => {
        if (!alive) return;
        setPeople([]);
        showToast(friendlyError(e));
      });
    return () => {
      alive = false;
    };
  }, [tab, showToast]);

  return (
    <div>
      <ScreenHeader title={me?.name || "フォロー"} showBack />
      <div role="tablist" style={{ display: "flex", borderBottom: "1px solid var(--border)" }}>
        {(
          [
            ["followers", "フォロワー"],
            ["following", "フォロー中"],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            role="tab"
            aria-selected={tab === key}
            onClick={() => setParams({ tab: key }, { replace: true })}
            className="row-hover"
            style={{ flex: 1, background: "none", border: "none", padding: "16px 0", fontSize: 15, fontWeight: tab === key ? 700 : 500, color: tab === key ? "var(--text-primary)" : "var(--text-secondary)", cursor: "pointer", position: "relative" }}
          >
            {label}
            {tab === key && (
              <span style={{ position: "absolute", bottom: 0, left: "50%", transform: "translateX(-50%)", width: 56, height: 4, borderRadius: 2, backgroundColor: "var(--blue)" }} />
            )}
          </button>
        ))}
      </div>
      {people === null ? (
        <div style={{ padding: 16 }}>
          <div className="skeleton" style={{ height: 56 }} />
        </div>
      ) : people.length === 0 ? (
        <div className="empty-state">
          {tab === "followers" ? (
            <>
              <strong>フォロワーはまだいません</strong>
              誰かがあなたをフォローすると、相手のアプリが暗号化して知らせてきます。
            </>
          ) : (
            <>
              <strong>まだ誰もフォローしていません</strong>
              「みんなの投稿」や招待リンクから相手を見つけてフォローできます。
            </>
          )}
        </div>
      ) : (
        people.map((u) => (
          <button
            key={u.account}
            type="button"
            className="row-hover"
            onClick={() => navigate(`/u/${u.account}`)}
            style={{ display: "flex", alignItems: "center", gap: 12, width: "100%", padding: "12px 16px", background: "none", border: "none", borderBottom: "1px solid var(--border)", color: "inherit", cursor: "pointer", textAlign: "left" }}
          >
            <Avatar name={u.name} seed={u.account} avatarRef={u.avatar} size={40} />
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                <span className="truncate" style={{ fontWeight: 700 }}>{u.name}</span>
                <OperatorBadge account={u.account} />
              </div>
              <div className="truncate" style={{ color: "var(--text-secondary)", fontSize: 14 }}>
                @{shortId(u.account)}
                {tab === "followers" && u.following ? " · 相互フォロー" : ""}
              </div>
            </div>
          </button>
        ))
      )}
    </div>
  );
}
