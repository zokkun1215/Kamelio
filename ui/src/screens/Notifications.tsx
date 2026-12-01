import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Icon, type IconName } from "../components/Icon";
import { notifications } from "../mock/data";

const KIND_ICON: Record<string, { icon: IconName; color: string }> = {
  follow: { icon: "profile", color: "var(--blue)" },
  like: { icon: "like-filled", color: "var(--pink)" },
  reply: { icon: "reply", color: "var(--blue)" },
  mention: { icon: "messages", color: "var(--blue)" },
  verify: { icon: "shield", color: "var(--green)" },
};

export function NotificationsScreen() {
  return (
    <div>
      <ScreenHeader title="通知" />
      {notifications.map((n) => {
        const meta = KIND_ICON[n.kind] ?? KIND_ICON.mention;
        return (
          <div
            key={n.id}
            style={{
              display: "flex",
              gap: 12,
              padding: "12px 16px",
              borderBottom: "1px solid var(--border)",
            }}
          >
            <div style={{ color: meta.color, width: 28, display: "flex", justifyContent: "center" }}>
              <Icon name={meta.icon} size={22} />
            </div>
            <div style={{ flex: 1 }}>
              <Avatar name={n.actor.displayName} seed={n.actor.accountId} size={32} />
              <div style={{ marginTop: 4, fontSize: 15 }}>{n.text}</div>
              <div style={{ color: "var(--text-secondary)", fontSize: 13, marginTop: 2 }}>
                {new Date(n.createdAt * 1000).toLocaleString("ja-JP")}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}
