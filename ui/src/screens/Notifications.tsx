import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Icon, type IconName } from "../components/Icon";
import { notifications } from "../mock/data";
import type { Notification } from "../types";
import { ago, fullDateTime } from "../format";
import { inTauri } from "../backend";

const KIND_META: Record<Notification["kind"], { icon: IconName; color: string }> = {
  follow: { icon: "profile", color: "var(--blue)" },
  like: { icon: "like-filled", color: "var(--pink)" },
  reply: { icon: "reply", color: "var(--blue)" },
  mention: { icon: "messages", color: "var(--blue)" },
  verify: { icon: "shield", color: "var(--green)" },
};

// 通知文は種類と相手から組み立てる(主語の欠けた受け身の文を避ける)。
// 未知の種類(新しいクライアントからの通知など)でも画面全体を壊さない。
const FALLBACK_META = { icon: "notifications" as IconName, color: "var(--text-secondary)" };

function describe(n: Notification): React.ReactNode {
  const name = <strong>{n.actor.displayName}</strong>;
  switch (n.kind) {
    case "follow":
      return <>{name} さんがあなたをフォローしました</>;
    case "like":
      return <>{name} さんがあなたの投稿にいいねしました</>;
    case "reply":
      return <>{name} さんがあなたの投稿に返信しました</>;
    case "mention":
      return <>{name} さんがあなたについて投稿しました</>;
    case "verify":
      return <>{name} さんとの相互検証が完了しました</>;
    default:
      return <>{name} さんから新しいお知らせがあります</>;
  }
}

export function NotificationsScreen() {
  // 実機ではモックを表示しない(実在しない通知を本物に見せない)。
  const shownNotifications = inTauri() ? [] : notifications;
  return (
    <div>
      <ScreenHeader title="通知" />
      {shownNotifications.length === 0 && (
        <div className="empty-state">
          <strong>通知はまだありません</strong>
          フォローやいいね、相互検証の完了などがここに表示されます。
        </div>
      )}
      {shownNotifications.map((n) => {
        const meta = KIND_META[n.kind] ?? FALLBACK_META;
        return (
          <div
            key={n.id}
            className="row-hover"
            style={{ display: "flex", gap: 12, padding: "12px 16px", borderBottom: "1px solid var(--border)" }}
          >
            <div style={{ color: meta.color, width: 32, display: "flex", justifyContent: "flex-end", flexShrink: 0, paddingTop: 4 }}>
              <Icon name={meta.icon} size={24} />
            </div>
            <div style={{ flex: 1, minWidth: 0 }}>
              <Avatar name={n.actor.displayName} seed={n.actor.accountId} size={32} />
              <div style={{ marginTop: 8, fontSize: 15, lineHeight: "20px" }}>{describe(n)}</div>
              <time
                dateTime={new Date(n.createdAt * 1000).toISOString()}
                title={fullDateTime(n.createdAt)}
                style={{ color: "var(--text-secondary)", fontSize: 13, marginTop: 2, display: "block" }}
              >
                {ago(n.createdAt)}
              </time>
            </div>
          </div>
        );
      })}
    </div>
  );
}
