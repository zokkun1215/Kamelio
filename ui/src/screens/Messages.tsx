import React from "react";
import { useNavigate } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { conversations } from "../mock/data";
import { useUiStore } from "../store";
import { friendlyError, fullDateTime, messageTime } from "../format";
import { addContact, inTauri, listConversations, type ConversationSummary } from "../backend";
import { Button } from "../components/Button";

const ACCOUNT_HEX = /^[0-9a-f]{64}$/;

export function MessagesScreen() {
  const navigate = useNavigate();
  const dms = useUiStore((s) => s.dms);
  const readAt = useUiStore((s) => s.dmReadAt);
  const showToast = useUiStore((s) => s.showToast);

  // 実連絡先ベースの会話(Tauri 実行時)。
  const [realConvs, setRealConvs] = React.useState<ConversationSummary[]>([]);
  const [adding, setAdding] = React.useState(false);
  const [accountInput, setAccountInput] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const reload = React.useCallback(() => {
    listConversations().then(setRealConvs).catch(() => {});
  }, []);

  React.useEffect(reload, [reload]);

  const add = async () => {
    const raw = accountInput.trim();
    // アカウント ID か招待リンク(kamelio://add?...)を受け付ける。
    const v = raw.startsWith("kamelio://") ? raw : raw.toLowerCase();
    if ((!ACCOUNT_HEX.test(v) && !v.startsWith("kamelio://add?")) || busy) return;
    setBusy(true);
    try {
      await addContact(v);
      showToast("連絡先を追加しました");
      setAccountInput("");
      setAdding(false);
      reload();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  // 最新メッセージは送信済みのローカル分も反映する。未読数は、
  // 最後に会話を開いた時刻より後に相手から届いた分だけ表示する。
  // 実機ではモックの会話を表示しない。
  const shownConvs = inTauri() ? [] : conversations;
  const rows = shownConvs
    .map((c) => {
      const own = dms.filter((m) => m.conversationId === c.id);
      const last = own[own.length - 1];
      const merged =
        last && last.sentAt >= c.lastMessageAt
          ? { ...c, lastMessage: (last.fromMe ? "あなた: " : "") + last.body, lastMessageAt: last.sentAt }
          : c;
      const lastFromPeerAfterRead =
        !last?.fromMe && merged.lastMessageAt > (readAt[c.id] ?? 0);
      // 開いたことがない会話はモックの未読数をそのまま使う。
      const unreadCount =
        readAt[c.id] === undefined
          ? merged.unreadCount
          : lastFromPeerAfterRead
            ? merged.unreadCount
            : 0;
      return { ...merged, unreadCount };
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
      <div style={{ padding: "8px 16px", borderBottom: "1px solid var(--border)" }}>
        {adding ? (
          <div style={{ display: "flex", gap: 8 }}>
            <input
              className="text-input"
              aria-label="相手のアカウント ID"
              placeholder="相手のアカウント ID か招待リンク"
              value={accountInput}
              onChange={(e) => setAccountInput(e.target.value)}
              style={{ flex: 1, minWidth: 0, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 13 }}
            />
            <Button variant="secondary" disabled={busy || !(ACCOUNT_HEX.test(accountInput.trim().toLowerCase()) || accountInput.trim().startsWith("kamelio://add?"))} onClick={() => void add()}>
              {busy ? "検証中…" : "追加"}
            </Button>
            <Button variant="secondary" onClick={() => setAdding(false)}>
              キャンセル
            </Button>
          </div>
        ) : (
          <Button variant="secondary" onClick={() => setAdding(true)}>
            アカウント ID で連絡先を追加
          </Button>
        )}
      </div>
      {realConvs.map((c) => (
        <button
          key={c.peer}
          type="button"
          className="list-row"
          onClick={() => navigate(`/messages/${c.peer}`)}
        >
          <Avatar name={c.name} size={44} />
          <div style={{ flex: 1, minWidth: 0, textAlign: "left" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 8 }}>
              <span style={{ fontWeight: 700, fontSize: 15 }}>{c.name}</span>
              {c.last_at > 0 && (
                <span style={{ color: "var(--text-secondary)", fontSize: 12, flexShrink: 0 }} title={fullDateTime(c.last_at)}>
                  {messageTime(c.last_at)}
                </span>
              )}
            </div>
            <div style={{ color: "var(--text-secondary)", fontSize: 14, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {c.last_body || "まだメッセージはありません"}
            </div>
          </div>
        </button>
      ))}
      {realConvs.length === 0 && rows.length === 0 && (
        <div className="empty-state">
          <strong>メッセージはまだありません</strong>
          アカウント ID で連絡先を追加すると、エンドツーエンド暗号化されたメッセージを送れます。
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
