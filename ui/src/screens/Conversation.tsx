import React from "react";
import { useParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Icon } from "../components/Icon";
import { conversations } from "../mock/data";
import { useUiStore } from "../store";
import { fullDateTime, messageTime } from "../format";

export function ConversationScreen() {
  const { id } = useParams();
  const conv = conversations.find((c) => c.id === id);
  const allDms = useUiStore((s) => s.dms);
  const sendDm = useUiStore((s) => s.sendDm);
  const msgs = allDms.filter((m) => m.conversationId === id);
  const [draft, setDraft] = React.useState("");
  const bottomRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    bottomRef.current?.scrollIntoView({ block: "end" });
  }, [msgs.length]);

  if (!conv || !id) {
    return (
      <div>
        <ScreenHeader title="メッセージ" showBack />
        <div className="empty-state">
          <strong>会話が見つかりません</strong>
          相手が端末を変更したか、会話が削除された可能性があります。
        </div>
      </div>
    );
  }

  const canSend = draft.trim().length > 0;
  const send = () => {
    if (!canSend) return;
    sendDm(id, draft.trim());
    setDraft("");
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: "100vh" }}>
      <ScreenHeader
        title={conv.peer.displayName}
        subtitle={
          conv.peer.verified
            ? "相互検証済み"
            : "未検証 ・ 設定の「相互検証」で本人確認できます"
        }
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
          この会話はエンドツーエンドで暗号化されています
        </div>
        {msgs.map((m) => (
          <div
            key={m.id}
            style={{ display: "flex", justifyContent: m.fromMe ? "flex-end" : "flex-start", marginBottom: 8 }}
          >
            <div
              style={{
                maxWidth: "75%",
                padding: "10px 14px",
                borderRadius: m.fromMe ? "20px 20px 4px 20px" : "20px 20px 20px 4px",
                backgroundColor: m.fromMe ? "var(--blue)" : "var(--surface)",
                color: m.fromMe ? "#fff" : "var(--text-primary)",
                fontSize: 15,
                lineHeight: "20px",
                whiteSpace: "pre-wrap",
                overflowWrap: "anywhere",
              }}
            >
              {m.body}
              <time
                title={fullDateTime(m.sentAt)}
                style={{ display: "block", fontSize: 11, opacity: 0.75, marginTop: 2, textAlign: "right" }}
              >
                {messageTime(m.sentAt)}
              </time>
            </div>
          </div>
        ))}
        <div ref={bottomRef} />
      </div>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          send();
        }}
        style={{
          display: "flex",
          gap: 8,
          padding: "12px 16px",
          borderTop: "1px solid var(--border)",
          alignItems: "center",
          position: "sticky",
          bottom: 0,
          backgroundColor: "var(--black)",
        }}
      >
        <input
          aria-label="メッセージ"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            // IME の変換確定の Enter でフォームを送信しない(WebKit では確定後に keydown が届く)。
            if (e.key === "Enter" && (e.nativeEvent.isComposing || e.keyCode === 229)) e.preventDefault();
          }}
          placeholder="メッセージを入力"
          style={{
            flex: 1,
            minWidth: 0,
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
          type="submit"
          aria-label="送信"
          disabled={!canSend}
          className="fab"
          style={{
            width: 38,
            height: 38,
            flexShrink: 0,
            boxShadow: "none",
            cursor: canSend ? "pointer" : "not-allowed",
            opacity: canSend ? 1 : 0.5,
          }}
        >
          <Icon name="send" size={18} />
        </button>
      </form>
    </div>
  );
}
