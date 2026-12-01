import React from "react";
import { useNavigate } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { conversations } from "../mock/data";

export function MessagesScreen() {
  const navigate = useNavigate();
  return (
    <div>
      <ScreenHeader title="メッセージ" />
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 6,
          padding: "8px 16px",
          color: "var(--text-secondary)",
          fontSize: 13,
          borderBottom: "1px solid var(--border)",
        }}
      >
        <Icon name="lock" size={13} />
        すべてのメッセージはエンドツーエンド暗号化されています
      </div>
      {conversations.map((c) => (
        <div
          key={c.id}
          onClick={() => navigate(`/messages/${c.id}`)}
          style={{
            display: "flex",
            gap: 12,
            padding: "12px 16px",
            borderBottom: "1px solid var(--border)",
            cursor: "pointer",
            alignItems: "center",
          }}
        >
          <Avatar name={c.peer.displayName} seed={c.peer.accountId} size={48} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <span style={{ fontWeight: 700, fontSize: 15, display: "flex", alignItems: "center", gap: 2 }}>
                {c.peer.displayName}
                {c.peer.verified && (
                  <span style={{ color: "var(--blue)", display: "inline-flex" }}>
                    <Icon name="verified" size={16} />
                  </span>
                )}
              </span>
              <span style={{ color: "var(--text-secondary)", fontSize: 13 }}>
                {new Date(c.lastMessageAt * 1000).toLocaleTimeString("ja-JP", {
                  hour: "2-digit",
                  minute: "2-digit",
                })}
              </span>
            </div>
            <div
              style={{
                color: "var(--text-secondary)",
                fontSize: 15,
                whiteSpace: "nowrap",
                overflow: "hidden",
                textOverflow: "ellipsis",
              }}
            >
              {c.lastMessage}
            </div>
          </div>
          {c.unreadCount > 0 && (
            <span
              style={{
                backgroundColor: "var(--blue)",
                color: "#fff",
                borderRadius: "var(--radius-pill)",
                fontSize: 12,
                fontWeight: 700,
                minWidth: 20,
                height: 20,
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
              }}
            >
              {c.unreadCount}
            </span>
          )}
        </div>
      ))}
    </div>
  );
}
