import React from "react";
import { useNavigate } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { conversations } from "../mock/data";
import { useUiStore } from "../store";
import { fullDateTime, messageTime } from "../format";

export function MessagesScreen() {
  const navigate = useNavigate();
  const dms = useUiStore((s) => s.dms);

  // 最新メッセージは送信済みのローカル分も反映する。
  const rows = conversations
    .map((c) => {
      const own = dms.filter((m) => m.conversationId === c.id);
      const last = own[own.length - 1];
      return last && last.sentAt >= c.lastMessageAt
        ? { ...c, lastMessage: (last.fromMe ? "あなた: " : "") + last.body, lastMessageAt: last.sentAt }
        : c;
    })
    .sort((a, b) => b.lastMessageAt - a.lastMessageAt);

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
        メッセージはすべてエンドツーエンドで暗号化されています
      </div>
      {rows.length === 0 && (
        <div className="empty-state">
          <strong>メッセージはまだありません</strong>
          相手のプロフィールから、エンドツーエンド暗号化されたメッセージを送れます。
        </div>
      )}
      {rows.map((c) => (
        <button
          key={c.id}
          onClick={() => navigate(`/messages/${c.id}`)}
          className="row-hover"
          aria-label={`${c.peer.displayName} との会話${c.unreadCount > 0 ? `(未読 ${c.unreadCount} 件)` : ""}`}
          style={{
            display: "flex",
            gap: 12,
            padding: "12px 16px",
            width: "100%",
            background: "none",
            border: "none",
            borderBottom: "1px solid var(--border)",
            cursor: "pointer",
            alignItems: "center",
            textAlign: "left",
            color: "var(--text-primary)",
          }}
        >
          <Avatar name={c.peer.displayName} seed={c.peer.accountId} size={48} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
              <span style={{ fontWeight: 700, fontSize: 15, display: "flex", alignItems: "center", gap: 2, minWidth: 0 }}>
                <span className="truncate">{c.peer.displayName}</span>
                {c.peer.verified && (
                  <span style={{ color: "var(--blue)", display: "inline-flex", flexShrink: 0 }}>
                    <Icon name="verified" size={16} />
                  </span>
                )}
              </span>
              <time
                title={fullDateTime(c.lastMessageAt)}
                style={{ color: "var(--text-secondary)", fontSize: 13, flexShrink: 0 }}
              >
                {messageTime(c.lastMessageAt)}
              </time>
            </div>
            <div
              className="truncate"
              style={{
                color: c.unreadCount > 0 ? "var(--text-primary)" : "var(--text-secondary)",
                fontWeight: c.unreadCount > 0 ? 700 : 400,
                fontSize: 15,
              }}
            >
              {c.lastMessage}
            </div>
          </div>
          {c.unreadCount > 0 && (
            <span
              aria-hidden="true"
              style={{
                backgroundColor: "var(--blue)",
                color: "#fff",
                borderRadius: "var(--radius-pill)",
                fontSize: 12,
                fontWeight: 700,
                minWidth: 20,
                height: 20,
                padding: "0 6px",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                flexShrink: 0,
              }}
            >
              {c.unreadCount}
            </span>
          )}
        </button>
      ))}
    </div>
  );
}
