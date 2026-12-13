import React from "react";
import { useNavigate } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Icon, type IconName } from "../components/Icon";
import { ago, fullDateTime, logFailure, reportQuiet } from "../format";
import { postPath } from "../components/PostCard";
import { useUiStore } from "../store";
import { listNotifications, markNotificationsRead, type NotifInfo } from "../backend";

// 通知は手元で導出する(あなたの投稿へのいいね・返信・リポスト・引用、メンション、フォロー、
// グループの招待、端末のリンクなど)。反応した相手のアプリが E2EE で知らせ、届いた知らせは
// 相手の端末リストと投稿の署名で確かめる。ノードは通知の存在を知らない。

const KIND_META: Record<string, { icon: IconName; color: string }> = {
  like: { icon: "like-filled", color: "var(--pink)" },
  follow: { icon: "profile", color: "var(--blue)" },
  reply: { icon: "reply", color: "var(--blue)" },
  repost: { icon: "repost", color: "var(--green)" },
  quote: { icon: "quote", color: "var(--green)" },
  mention: { icon: "at", color: "var(--blue)" },
  group_invite: { icon: "groups", color: "var(--blue)" },
  dm: { icon: "messages", color: "var(--blue)" },
  dm_disappear: { icon: "messages", color: "var(--text-secondary)" },
  group_message: { icon: "groups", color: "var(--green)" },
  group_removed: { icon: "groups", color: "var(--text-secondary)" },
  device_linked: { icon: "devices", color: "var(--green)" },
  device_revoked: { icon: "devices", color: "var(--red)" },
};
const FALLBACK_META = { icon: "notifications" as IconName, color: "var(--text-secondary)" };

function describe(n: NotifInfo): React.ReactNode {
  const named = n.actor_name.trim();
  const who = named ? <><strong>{named}</strong> さん</> : null;
  switch (n.kind) {
    case "follow":
      return who ? <>{who}があなたをフォローしました</> : <>新しいフォロワーがいます</>;
    case "like":
      return who ? <>{who}があなたの投稿にいいねしました</> : <>あなたの投稿にいいねがつきました</>;
    case "reply":
      return who ? <>{who}があなたの投稿に返信しました</> : <>あなたの投稿に返信がありました</>;
    case "repost":
      return who ? <>{who}があなたの投稿をリポストしました</> : <>あなたの投稿がリポストされました</>;
    case "quote":
      return who ? <>{who}があなたの投稿を引用しました</> : <>あなたの投稿が引用されました</>;
    case "mention":
      return who ? <>{who}があなたをメンションしました</> : <>あなたへのメンションがあります</>;
    case "group_invite":
      return who ? <>{who}があなたをグループに招待しました</> : <>グループへの招待が届いています(未確認の相手)</>;
    case "dm":
      return who ? (
        <>{who}からメッセージが届いています{n.text ? `：「${n.text}」` : ""}</>
      ) : (
        <>新しいメッセージが届いています{n.text ? `：「${n.text}」` : ""}</>
      );
    case "dm_disappear": {
      const label = n.text === "86400" ? "24 時間" : n.text === "604800" ? "7 日" : n.text === "2592000" ? "30 日" : "";
      if (who) {
        const what = n.text === "0" ? "オフにしました" : label ? `${label}で自動消去に設定しました` : "変更しました";
        return <>{who}が消えるメッセージのタイマーを{what}</>;
      }
      const what = n.text === "0" ? "オフになりました" : label ? `${label}で自動消去に設定されました` : "変更されました";
      return <>消えるメッセージのタイマーが{what}</>;
    }
    case "group_message":
      return who ? (
        <>{who}からグループメッセージが届いています{n.text ? `：「${n.text}」` : ""}</>
      ) : (
        <>新しいグループメッセージが届いています{n.text ? `：「${n.text}」` : ""}</>
      );
    case "group_removed":
      return <>グループ {n.text.slice(0, 8)} のメンバーから外れました</>;
    case "device_linked":
      return <>新しい端末をリンクしました({n.text.slice(0, 8)})</>;
    case "device_revoked":
      return <>端末 {n.text.slice(0, 8)} のリンクを解除しました</>;
    default:
      return <>新しいお知らせがあります</>;
  }
}

export function NotificationsScreen() {
  const navigate = useNavigate();
  const refreshBadges = useUiStore((s) => s.refreshBadges);
  const setCachedNotifications = useUiStore((s) => s.setCachedNotifications);
  const [items, setItems] = React.useState<NotifInfo[] | null>(() => useUiStore.getState().cachedNotifications);

  React.useEffect(() => {
    let alive = true;
    const load = () =>
      listNotifications()
        .then((n) => {
          if (!alive) return;
          setItems(n);
          setCachedNotifications(n);
        })
        .catch((e) => {
          reportQuiet("listNotifications", e);
          if (alive) setItems((x) => x ?? []);
        });
    void load().then(() => {
      if (!alive) return;
      void markNotificationsRead().then(refreshBadges).catch(logFailure("markNotificationsRead"));
    });
    const t = setInterval(() => void load(), 30000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [refreshBadges, setCachedNotifications]);

  const open = (n: NotifInfo) => {
    if (n.post_key) navigate(postPath(n.post_key));
    else if (n.kind === "dm" || n.kind === "dm_disappear") navigate(n.actor ? `/messages/${n.actor}` : "/messages");
    else if (n.kind.startsWith("group")) navigate("/groups");
    else if (n.kind.startsWith("device")) navigate("/settings?tab=security");
    else if (n.actor) navigate(`/u/${n.actor}`);
  };

  return (
    <div>
      <ScreenHeader title="通知" />
      {items !== null && items.length === 0 && (
        <div className="empty-state">
          <strong>通知はまだありません</strong>
          新しいフォロワー、あなたの投稿へのいいね・返信・リポスト・引用、メンション、グループへの招待がここに表示されます。
        </div>
      )}
      {(items ?? []).map((n) => {
        const meta = KIND_META[n.kind] ?? FALLBACK_META;
        return (
          <button
            key={n.id}
            type="button"
            onClick={() => open(n)}
            className="row-hover"
            style={{
              display: "flex",
              gap: 12,
              padding: "12px 16px",
              width: "100%",
              background: n.unread ? "rgba(29,155,240,0.06)" : "none",
              border: "none",
              borderBottom: "1px solid var(--border)",
              color: "inherit",
              textAlign: "left",
              cursor: "pointer",
            }}
          >
            <div style={{ color: meta.color, width: 32, display: "flex", justifyContent: "flex-end", flexShrink: 0, paddingTop: 4 }}>
              <Icon name={meta.icon} size={24} />
            </div>
            <div style={{ flex: 1, minWidth: 0 }}>
              {n.actor && <Avatar name={n.actor_name || "?"} seed={n.actor} avatarRef={n.actor_avatar} size={32} />}
              <div style={{ marginTop: n.actor ? 8 : 0, fontSize: 15, lineHeight: "20px", overflowWrap: "anywhere" }}>{describe(n)}</div>
              {(n.kind === "reply" || n.kind === "quote" || n.kind === "mention") && n.text && (
                <div style={{ color: "var(--text-secondary)", fontSize: 15, marginTop: 4, overflowWrap: "anywhere" }}>{n.text}</div>
              )}
              <time
                dateTime={new Date(n.at * 1000).toISOString()}
                title={fullDateTime(n.at)}
                style={{ color: "var(--text-secondary)", fontSize: 13, marginTop: 2, display: "block" }}
              >
                {ago(n.at)}
              </time>
            </div>
          </button>
        );
      })}
    </div>
  );
}
