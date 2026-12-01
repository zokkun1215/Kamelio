import React from "react";
import { useParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Icon } from "../components/Icon";
import { conversations, directMessages } from "../mock/data";

export function ConversationScreen() {
  const { id } = useParams();
  const conv = conversations.find((c) => c.id === id);
  const msgs = directMessages.filter((m) => m.conversationId === id);
  const [draft, setDraft] = React.useState("");

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100vh" }}>
      <ScreenHeader
        title={conv?.peer.displayName ?? "メッセージ"}
        subtitle={conv?.peer.verified ? "相互検証済み" : "未検証 — 設定から検証コードで確認できます"}
        showBack
      />
      <div style={{ flex: 1, overflowY: "auto", padding: "12px 16px" }}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            gap: 6,
            color: "var(--text-secondary)",
            fontSize: 12,
            margin: "8px 0 16px",
          }}
        >
          <Icon name="lock" size={12} />
          この会話はエンドツーエンド暗号化されています
        </div>
        {msgs.map((m) => (
          <div
            key={m.id}
            style={{
              display: "flex",
              justifyContent: m.fromMe ? "flex-end" : "flex-start",
              marginBottom: 8,
            }}
          >
            <div
              style={{
                maxWidth: "70%",
                padding: "10px 14px",
                borderRadius: "var(--radius-card)",
                backgroundColor: m.fromMe ? "var(--blue)" : "var(--surface)",
                color: m.fromMe ? "#fff" : "var(--text-primary)",
                fontSize: 15,
                lineHeight: "20px",
              }}
            >
              {m.body}
              <div
                style={{
                  fontSize: 11,
                  opacity: 0.7,
                  marginTop: 2,
                  textAlign: "right",
                }}
              >
                {new Date(m.sentAt * 1000).toLocaleTimeString("ja-JP", {
                  hour: "2-digit",
                  minute: "2-digit",
                })}
              </div>
            </div>
          </div>
        ))}
      </div>
      <div
        style={{
          display: "flex",
          gap: 8,
          padding: "12px 16px",
          borderTop: "1px solid var(--border)",
          alignItems: "center",
        }}
      >
        <input
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder="メッセージを作成"
          style={{
            flex: 1,
            backgroundColor: "var(--search-bg)",
            border: "1px solid transparent",
            borderRadius: "var(--radius-pill)",
            padding: "10px 16px",
            color: "var(--text-primary)",
            fontSize: 15,
            outline: "none",
            fontFamily: "inherit",
          }}
        />
        <button
          aria-label="送信"
          disabled={draft.trim().length === 0}
          style={{
            backgroundColor: "var(--blue)",
            border: "none",
            borderRadius: "var(--radius-pill)",
            width: 38,
            height: 38,
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            color: "#fff",
            cursor: "pointer",
            opacity: draft.trim().length === 0 ? 0.5 : 1,
          }}
        >
          <Icon name="send" size={18} />
        </button>
      </div>
    </div>
  );
}
