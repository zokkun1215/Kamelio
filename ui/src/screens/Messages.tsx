import React from "react";
import { useNavigate } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { Button } from "../components/Button";
import { useUiStore } from "../store";
import { friendlyError, fullDateTime, messageTime, reportQuiet } from "../format";
import { addContact, isInviteLink, listConversations, type ConversationSummary } from "../backend";

const ACCOUNT_HEX = /^[0-9a-f]{64}$/;

export function MessagesScreen() {
  const navigate = useNavigate();
  const showToast = useUiStore((s) => s.showToast);
  const bumpFeed = useUiStore((s) => s.bumpFeed);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const dmVersion = useUiStore((s) => s.dmVersion);
  const setCachedConversations = useUiStore((s) => s.setCachedConversations);
  const [convs, setConvs] = React.useState<ConversationSummary[] | null>(() => useUiStore.getState().cachedConversations);
  const [adding, setAdding] = React.useState(false);
  const [accountInput, setAccountInput] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const reqRef = React.useRef(0);

  const reload = React.useCallback(() => {
    const req = ++reqRef.current;
    listConversations()
      .then((xs) => {
        if (reqRef.current !== req) return;
        setConvs(xs);
        setCachedConversations(xs);
      })
      .catch((e) => {
        reportQuiet("listConversations", e);
        if (reqRef.current === req) setConvs((c) => c ?? []);
      });
  }, [setCachedConversations]);

  React.useEffect(() => {
    reload();
    const t = setInterval(reload, 15000);
    return () => {
      clearInterval(t);
      reqRef.current += 1;
    };
  }, [reload, dmVersion]);

  const raw = accountInput.trim();
  // アカウント ID か招待リンク(kamelio://add?... / https://.../#/add?...)を受け付ける。
  const invite = isInviteLink(raw);
  const candidate = invite ? raw : raw.toLowerCase();
  const valid = ACCOUNT_HEX.test(candidate) || invite;

  const add = async () => {
    if (!valid || busy) return;
    setBusy(true);
    try {
      await addContact(candidate);
      showToast("連絡先に追加しました(フォローも始まります)");
      setAccountInput("");
      setAdding(false);
      bumpFeed();
      void refreshMe();
      reload();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <ScreenHeader title="メッセージ" />
      <div style={{ display: "flex", alignItems: "center", gap: 6, padding: "8px 16px", color: "var(--text-secondary)", fontSize: 13, borderBottom: "1px solid var(--border)" }}>
        <Icon name="lock" size={13} />
        メッセージはすべてエンドツーエンドで暗号化されています
      </div>
      <div style={{ padding: "8px 16px", borderBottom: "1px solid var(--border)" }}>
        {adding ? (
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
            <input
              className="text-input"
              aria-label="相手のアカウント ID または招待リンク"
              placeholder="相手のアカウント ID か招待リンク"
              value={accountInput}
              onChange={(e) => setAccountInput(e.target.value)}
              onKeyDown={(e) => {
                // IME の変換確定の Enter では追加しない。
                if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) void add();
              }}
              autoFocus
              style={{ flex: "1 1 200px", minWidth: 0, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 13 }}
            />
            <Button variant="secondary" disabled={busy || !valid} onClick={() => void add()}>
              {busy ? "確認中…" : "追加"}
            </Button>
            <Button variant="secondary" onClick={() => setAdding(false)}>
              キャンセル
            </Button>
          </div>
        ) : (
          <Button variant="secondary" onClick={() => setAdding(true)}>
            連絡先を追加（ID・招待リンク）
          </Button>
        )}
      </div>
      {convs !== null && convs.length === 0 && (
        <div className="empty-state">
          <strong>メッセージはまだありません</strong>
          アカウント ID や招待リンクで連絡先を追加すると、エンドツーエンド暗号化されたメッセージを送れます。
        </div>
      )}
      {(convs ?? []).map((c) => (
        <button
          key={c.peer}
          type="button"
          className="row-hover"
          onClick={() => navigate(`/messages/${c.peer}`)}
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
          <Avatar name={c.name} seed={c.peer} avatarRef={c.avatar} size={48} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 8 }}>
              <span className="truncate" style={{ fontWeight: 700, fontSize: 15 }}>{c.name}</span>
              {c.last_at > 0 && (
                <span style={{ color: "var(--text-secondary)", fontSize: 13, flexShrink: 0 }} title={fullDateTime(c.last_at)}>
                  {messageTime(c.last_at)}
                </span>
              )}
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span className="truncate" style={{ flex: 1, color: "var(--text-secondary)", fontSize: 15 }}>
                {c.last_body || "まだメッセージはありません"}
              </span>
              {c.unread && (
                <span aria-label="未読" title="未読" style={{ width: 9, height: 9, borderRadius: "50%", backgroundColor: "var(--blue)", flexShrink: 0 }} />
              )}
            </div>
          </div>
        </button>
      ))}
    </div>
  );
}
