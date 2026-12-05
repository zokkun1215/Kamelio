import React from "react";
import { useNavigate, useParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Icon } from "../components/Icon";
import { conversations } from "../mock/data";
import { useUiStore } from "../store";
import { friendlyError, fullDateTime, messageTime } from "../format";
import { blockAccount, getConversation, pollMessages, sendDm as backendSendDm, verificationCode, type MessageInfo } from "../backend";

const ACCOUNT_HEX = /^[0-9a-f]{64}$/;

/** 実連絡先との会話画面(Tauri 実行時の実配線)。 */
function RealConversation({ account }: { account: string }) {
  const [msgs, setMsgs] = React.useState<MessageInfo[]>([]);
  const [draft, setDraft] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [sendErr, setSendErr] = React.useState<string | null>(null);
  const bottomRef = React.useRef<HTMLDivElement>(null);
  const showToast = useUiStore((s) => s.showToast);
  const navigate = useNavigate();

  // ブロック(確認を 1 段挟む。WebView によっては window.confirm が使えない)。
  const [confirmBlock, setConfirmBlock] = React.useState(false);
  const doBlock = async () => {
    try {
      await blockAccount(account);
      showToast("ブロックしました。この相手からのメッセージと投稿は表示されません");
      navigate("/messages");
    } catch (e) {
      showToast(friendlyError(e));
    }
  };

  // 相互検証コード(§14)。相手と読み上げて照合する。
  const [verifyOpen, setVerifyOpen] = React.useState(false);
  const [codeGroups, setCodeGroups] = React.useState<string[] | null>(null);
  const openVerify = async () => {
    try {
      const groups = await verificationCode(account);
      setCodeGroups(groups);
      setVerifyOpen(true);
    } catch (e) {
      showToast(friendlyError(e));
    }
  };

  const reload = React.useCallback(() => {
    getConversation(account).then(setMsgs).catch(() => {});
  }, [account]);

  // 初回 + 定期ポーリングで新着を受け取る。
  React.useEffect(() => {
    let alive = true;
    const poll = async () => {
      try {
        const r = await pollMessages();
        if (alive && r.received > 0) reload();
      } catch {
        // ノード未設定・オフライン等は静かに無視(表示は取得分だけ)。
      }
    };
    reload();
    void poll();
    const t = setInterval(() => void poll(), 15000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [reload]);

  React.useEffect(() => {
    bottomRef.current?.scrollIntoView({ block: "end" });
  }, [msgs.length]);

  const canSend = draft.trim().length > 0 && !sending;
  const send = async () => {
    if (!canSend) return;
    setSending(true);
    setSendErr(null);
    const body = draft.trim();
    try {
      await backendSendDm(account, body);
      setDraft("");
      reload();
    } catch (e) {
      setSendErr(friendlyError(e));
    } finally {
      setSending(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: "100vh" }}>
      <ScreenHeader
        title="暗号化された会話"
        subtitle="本人確認は「相互検証」で行えます"
        showBack
      >
        <button
          type="button"
          onClick={() => void openVerify()}
          aria-label="相互検証コードを表示"
          style={{ background: "none", border: "none", cursor: "pointer", color: "var(--blue)", display: "flex", alignItems: "center", gap: 4, fontSize: 13, fontWeight: 700 }}
        >
          <Icon name="key" size={16} />
          相互検証
        </button>
        <button
          type="button"
          onClick={() => setConfirmBlock(true)}
          aria-label="この相手をブロック"
          style={{ background: "none", border: "none", cursor: "pointer", color: "var(--red)", fontSize: 13, fontWeight: 700 }}
        >
          ブロック
        </button>
      </ScreenHeader>
      {confirmBlock && (
        <div
          role="alertdialog"
          aria-label="ブロックの確認"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
            padding: "12px 16px",
            borderBottom: "1px solid var(--border)",
            backgroundColor: "var(--surface)",
            fontSize: 14,
          }}
        >
          <span>この相手をブロックしますか?相手には通知されません。設定からいつでも解除できます。</span>
          <span style={{ display: "flex", gap: 8, flexShrink: 0 }}>
            <button type="button" className="text-button" onClick={() => setConfirmBlock(false)}
              style={{ background: "none", border: "none", cursor: "pointer", color: "var(--text-secondary)", fontSize: 14 }}>
              キャンセル
            </button>
            <button type="button" onClick={() => void doBlock()}
              style={{ background: "none", border: "none", cursor: "pointer", color: "var(--red)", fontSize: 14, fontWeight: 700 }}>
              ブロック
            </button>
          </span>
        </div>
      )}
      {verifyOpen && codeGroups && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="相互検証コード"
          style={{ position: "fixed", inset: 0, zIndex: 50, display: "flex", alignItems: "center", justifyContent: "center", backgroundColor: "rgba(91,112,131,0.4)", padding: 16 }}
          onClick={() => setVerifyOpen(false)}
        >
          <div
            style={{ backgroundColor: "var(--black)", borderRadius: 16, padding: 20, maxWidth: 400, width: "100%", border: "1px solid var(--border)" }}
            onClick={(e) => e.stopPropagation()}
          >
            <h2 style={{ fontSize: 18, fontWeight: 800, margin: "0 0 8px" }}>相互検証コード</h2>
            <p style={{ color: "var(--text-secondary)", fontSize: 13, lineHeight: "18px", margin: "0 0 12px" }}>
              相手と会うか通話しながら読み上げて照合します。12 組すべてが相手の画面と一致すれば、
              間に第三者がいないことが確認できます。一致しなければ連絡を止めてください。
            </p>
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(4, minmax(0, 1fr))",
                gap: "8px 12px",
                fontFamily: "ui-monospace, Consolas, monospace",
                fontSize: 19,
                fontWeight: 700,
                letterSpacing: 1,
                textAlign: "center",
              }}
            >
              {codeGroups.map((g, i) => (
                <span key={i}>{g}</span>
              ))}
            </div>
            <button
              type="button"
              onClick={() => setVerifyOpen(false)}
              style={{ marginTop: 16, width: "100%", padding: "10px 0", borderRadius: "var(--radius-pill)", border: "none", backgroundColor: "var(--blue)", color: "#fff", fontWeight: 700, fontSize: 15, cursor: "pointer" }}
            >
              閉じる
            </button>
          </div>
        </div>
      )}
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
        {msgs.length === 0 && (
          <div className="empty-state">
            <strong>まだメッセージはありません</strong>
            最初のメッセージを送ると、相手の全端末へ暗号化して届きます。
          </div>
        )}
        {msgs.map((m) => (
          <div
            key={m.id}
            style={{ display: "flex", justifyContent: m.from_me ? "flex-end" : "flex-start", marginBottom: 8 }}
          >
            <div
              style={{
                maxWidth: "75%",
                padding: "10px 14px",
                borderRadius: m.from_me ? "20px 20px 4px 20px" : "20px 20px 20px 4px",
                backgroundColor: m.from_me ? "var(--blue)" : "var(--surface)",
                color: m.from_me ? "#fff" : "var(--text-primary)",
                fontSize: 15,
                lineHeight: "20px",
                whiteSpace: "pre-wrap",
                overflowWrap: "anywhere",
              }}
            >
              {m.body}
              <time
                title={fullDateTime(m.at * 1000)}
                style={{ display: "block", fontSize: 11, opacity: 0.75, marginTop: 2, textAlign: "right" }}
              >
                {messageTime(m.at * 1000)}
              </time>
            </div>
          </div>
        ))}
        <div ref={bottomRef} />
      </div>
      {sendErr && (
        <div
          role="alert"
          style={{ padding: "6px 16px", color: "var(--red)", fontSize: 13 }}
          onClick={() => {
            showToast(sendErr);
            setSendErr(null);
          }}
        >
          {sendErr}
        </div>
      )}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void send();
        }}
        style={{
          display: "flex",
          gap: 8,
          padding: "8px 16px calc(8px + var(--sab, 0px))",
          borderTop: "1px solid var(--border)",
        }}
      >
        <input
          aria-label="メッセージ"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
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
          style={{ width: 40, height: 40, position: "static" }}
        >
          <Icon name="send" size={18} color="#fff" />
        </button>
      </form>
    </div>
  );
}

export function ConversationScreen() {
  const { id } = useParams();

  // アカウント ID 形式なら実連絡先の会話。
  if (id && ACCOUNT_HEX.test(id)) {
    return <RealConversation account={id} />;
  }

  const conv = conversations.find((c) => c.id === id);
  const allDms = useUiStore((s) => s.dms);
  const sendDm = useUiStore((s) => s.sendDm);
  const msgs = allDms.filter((m) => m.conversationId === id);
  const markRead = useUiStore((s) => s.markConversationRead);
  const [draft, setDraft] = React.useState("");
  const bottomRef = React.useRef<HTMLDivElement>(null);

  // 会話を開いた(または新着を読んだ)時点を既読として記録する。
  React.useEffect(() => {
    if (id) markRead(id);
  }, [id, msgs.length, markRead]);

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
