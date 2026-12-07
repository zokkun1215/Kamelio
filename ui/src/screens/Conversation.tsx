import React from "react";
import { useNavigate, useParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Icon } from "../components/Icon";
import { Avatar } from "../components/Avatar";
import { Button } from "../components/Button";
import { MediaGrid, MediaPreview, prepareMedia } from "../components/Media";
import { useUiStore } from "../store";
import { friendlyError, fullDateTime, logFailure, messageTime, reportQuiet } from "../format";
import {
  blockAccount,
  getConversation,
  listContacts,
  pollMessages,
  sendDm,
  setContactVerified,
  uploadMedia,
  verificationCode,
  type ContactInfo,
  type MessageInfo,
} from "../backend";

const ACCOUNT_HEX = /^[0-9a-f]{64}$/;
const MAX_IMAGES = 4;

export function ConversationScreen() {
  const { id } = useParams();
  if (!id || !ACCOUNT_HEX.test(id)) {
    return (
      <div>
        <ScreenHeader title="メッセージ" showBack />
        <div className="empty-state">
          <strong>会話が見つかりません</strong>
          連絡先から会話を開いてください。
        </div>
      </div>
    );
  }
  return <RealConversation key={id} account={id} />;
}

/** 連絡先との会話画面。 */
function RealConversation({ account }: { account: string }) {
  const [msgs, setMsgs] = React.useState<MessageInfo[]>([]);
  const [contact, setContact] = React.useState<ContactInfo | null>(null);
  const [draft, setDraft] = React.useState("");
  const [images, setImages] = React.useState<string[]>([]);
  const [sending, setSending] = React.useState(false);
  const [sendErr, setSendErr] = React.useState<string | null>(null);
  const bottomRef = React.useRef<HTMLDivElement>(null);
  const fileRef = React.useRef<HTMLInputElement>(null);
  const showToast = useUiStore((s) => s.showToast);
  const navigate = useNavigate();

  const loadContact = React.useCallback(() => {
    listContacts()
      .then((cs) => setContact(cs.find((c) => c.account === account) ?? null))
      .catch(logFailure("listContacts"));
  }, [account]);
  React.useEffect(loadContact, [loadContact]);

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

  // 相互検証コード(§14)。相手と読み上げて照合し、一致したら記録する。
  const [codeGroups, setCodeGroups] = React.useState<string[] | null>(null);
  const openVerify = async () => {
    try {
      setCodeGroups(await verificationCode(account));
    } catch (e) {
      showToast(friendlyError(e));
    }
  };
  const markVerified = async (v: boolean) => {
    try {
      await setContactVerified(account, v);
      showToast(v ? "相互検証済みとして記録しました" : "検証済みの記録を取り消しました");
      setCodeGroups(null);
      loadContact();
    } catch (e) {
      showToast(friendlyError(e));
    }
  };

  const reload = React.useCallback(() => {
    getConversation(account).then(setMsgs).catch(logFailure("getConversation"));
  }, [account]);

  // 初回 + 定期ポーリングで新着を受け取る。
  React.useEffect(() => {
    let alive = true;
    const poll = async () => {
      try {
        const r = await pollMessages();
        if (alive && r.received > 0) reload();
      } catch (e) {
        // ノード未設定・オフライン等。表示は取得分だけにし、繰り返すので debug で残す。
        reportQuiet("pollMessages", e, "debug");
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

  const addFiles = async (files: FileList | null) => {
    if (!files) return;
    for (const f of Array.from(files).slice(0, MAX_IMAGES - images.length)) {
      try {
        const url = await prepareMedia(f);
        setImages((xs) => (xs.length < MAX_IMAGES ? [...xs, url] : xs));
      } catch (e) {
        showToast(friendlyError(e, "この画像は添付できません"));
      }
    }
  };

  const canSend = (draft.trim().length > 0 || images.length > 0) && !sending;
  const send = async () => {
    if (!canSend) return;
    setSending(true);
    setSendErr(null);
    const body = draft.trim();
    try {
      // 画像は暗号化してノードに置き、復号鍵つきの参照だけをメッセージで送る。
      const refs: string[] = [];
      for (const img of images) refs.push(await uploadMedia(img));
      await sendDm(account, body, refs);
      // 送信中に書き足した分は消さない。
      setDraft((d) => (d.trim() === body ? "" : d));
      setImages([]);
      reload();
    } catch (e) {
      setSendErr(friendlyError(e));
      reload();
    } finally {
      setSending(false);
    }
  };

  const name = contact?.name ?? `${account.slice(0, 8)}…`;

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: "100vh" }}>
      <ScreenHeader
        title={name}
        subtitle={contact?.verified ? "相互検証済み ・ エンドツーエンド暗号化" : "未検証 ・ 「相互検証」で本人確認できます"}
        showBack
        leading={
          <button type="button" onClick={() => navigate(`/u/${account}`)} aria-label={`${name} のプロフィール`} style={{ background: "none", border: "none", padding: 0, cursor: "pointer", display: "flex" }}>
            <Avatar name={name} seed={account} avatarRef={contact?.avatar} size={32} />
          </button>
        }
      >
        <button
          type="button"
          onClick={() => void openVerify()}
          aria-label="相互検証コードを表示"
          style={{ background: "none", border: "none", cursor: "pointer", color: contact?.verified ? "var(--green)" : "var(--blue)", display: "flex", alignItems: "center", gap: 4, fontSize: 13, fontWeight: 700 }}
        >
          <Icon name={contact?.verified ? "verified" : "key"} size={16} />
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
        <div role="alertdialog" aria-label="ブロックの確認" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, padding: "12px 16px", borderBottom: "1px solid var(--border)", backgroundColor: "var(--surface)", fontSize: 14 }}>
          <span>この相手をブロックしますか?相手には通知されません。設定からいつでも解除できます。</span>
          <span style={{ display: "flex", gap: 8, flexShrink: 0 }}>
            <button type="button" onClick={() => setConfirmBlock(false)} style={{ background: "none", border: "none", cursor: "pointer", color: "var(--text-secondary)", fontSize: 14 }}>
              キャンセル
            </button>
            <button type="button" onClick={() => void doBlock()} style={{ background: "none", border: "none", cursor: "pointer", color: "var(--red)", fontSize: 14, fontWeight: 700 }}>
              ブロック
            </button>
          </span>
        </div>
      )}
      {codeGroups && (
        <VerifyDialog
          codes={codeGroups}
          verified={!!contact?.verified}
          onClose={() => setCodeGroups(null)}
          onMark={(v) => void markVerified(v)}
        />
      )}
      <div style={{ flex: 1, overflowY: "auto", padding: "12px 16px" }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "center", gap: 6, color: "var(--text-secondary)", fontSize: 12, margin: "8px 0 16px" }}>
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
          <div key={m.id} style={{ display: "flex", justifyContent: m.from_me ? "flex-end" : "flex-start", marginBottom: 8 }}>
            <div
              style={{
                maxWidth: "75%",
                padding: m.atts.length > 0 && !m.body ? 4 : "10px 14px",
                borderRadius: m.from_me ? "20px 20px 4px 20px" : "20px 20px 20px 4px",
                backgroundColor: m.from_me ? "var(--blue)" : "var(--surface)",
                color: m.from_me ? "#fff" : "var(--text-primary)",
                fontSize: 15,
                lineHeight: "20px",
                whiteSpace: "pre-wrap",
                overflowWrap: "anywhere",
                minWidth: m.atts.length > 0 ? 200 : undefined,
              }}
            >
              {m.atts.length > 0 && (
                <div style={{ marginTop: -12 }}>
                  <MediaGrid atts={m.atts} maxHeight={220} />
                </div>
              )}
              {m.body}
              <time
                title={fullDateTime(m.at)}
                style={{ display: "block", fontSize: 11, opacity: 0.75, marginTop: 2, textAlign: "right", padding: m.atts.length > 0 && !m.body ? "0 8px 4px" : 0 }}
              >
                {messageTime(m.at)}
              </time>
            </div>
          </div>
        ))}
        <div ref={bottomRef} />
      </div>
      {sendErr && (
        <div role="alert" style={{ padding: "6px 16px", color: "var(--red)", fontSize: 13 }}>
          {sendErr}
        </div>
      )}
      {images.length > 0 && (
        <div style={{ display: "flex", gap: 8, padding: "8px 16px 0" }}>
          {images.map((src, i) => (
            <div key={i} style={{ position: "relative", width: 64, height: 64, borderRadius: 12, overflow: "hidden" }}>
              <MediaPreview src={src} />
              <button
                type="button"
                aria-label="画像を外す"
                onClick={() => setImages((xs) => xs.filter((_, j) => j !== i))}
                style={{ position: "absolute", top: 2, right: 2, background: "rgba(15,20,25,0.75)", border: "none", borderRadius: 999, padding: 3, color: "#fff", cursor: "pointer", display: "flex" }}
              >
                <Icon name="close" size={12} />
              </button>
            </div>
          ))}
        </div>
      )}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void send();
        }}
        style={{ display: "flex", gap: 8, padding: "8px 16px calc(8px + var(--sab, 0px))", borderTop: images.length > 0 ? "none" : "1px solid var(--border)", alignItems: "center" }}
      >
        <input
          ref={fileRef}
          type="file"
          accept="image/png,image/jpeg,image/gif,image/webp,video/mp4,video/webm"
          multiple
          hidden
          onChange={(e) => {
            void addFiles(e.target.files);
            e.target.value = "";
          }}
        />
        <button
          type="button"
          aria-label="画像を添付"
          title="画像を添付(暗号化して送ります)"
          disabled={images.length >= MAX_IMAGES || sending}
          onClick={() => fileRef.current?.click()}
          style={{ background: "none", border: "none", color: "var(--blue)", cursor: "pointer", padding: 6, display: "flex" }}
        >
          <Icon name="image" size={20} />
        </button>
        <input
          aria-label="メッセージ"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            // IME の変換確定の Enter でフォームを送信しない(WebKit では確定後に keydown が届く)。
            if (e.key === "Enter" && (e.nativeEvent.isComposing || e.keyCode === 229)) e.preventDefault();
          }}
          placeholder={sending ? "送信中…" : "メッセージを入力"}
          style={{ flex: 1, minWidth: 0, backgroundColor: "var(--search-bg)", border: "1px solid transparent", borderRadius: "var(--radius-pill)", padding: "10px 16px", color: "var(--text-primary)", fontSize: 15, outline: "none", fontFamily: "inherit" }}
        />
        <button type="submit" aria-label="送信" disabled={!canSend} className="fab" style={{ width: 40, height: 40, position: "static", opacity: canSend ? 1 : 0.5 }}>
          <Icon name="send" size={18} color="#fff" />
        </button>
      </form>
    </div>
  );
}

/** 相互検証コードの表示と、照合結果の記録。 */
export function VerifyDialog({
  codes,
  verified,
  onClose,
  onMark,
}: {
  codes: string[];
  verified: boolean;
  onClose: () => void;
  onMark: (verified: boolean) => void;
}) {
  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="相互検証コード"
      style={{ position: "fixed", inset: 0, zIndex: 550, display: "flex", alignItems: "center", justifyContent: "center", backgroundColor: "rgba(91,112,131,0.4)", padding: 16 }}
      onClick={onClose}
    >
      <div style={{ backgroundColor: "var(--black)", borderRadius: 16, padding: 20, maxWidth: 420, width: "100%", border: "1px solid var(--border)" }} onClick={(e) => e.stopPropagation()}>
        <h2 style={{ fontSize: 18, fontWeight: 800, margin: "0 0 8px" }}>相互検証コード</h2>
        <p style={{ color: "var(--text-secondary)", fontSize: 13, lineHeight: "18px", margin: "0 0 12px" }}>
          相手と会うか通話しながら読み上げて照合します。12 組すべてが相手の画面と一致すれば、
          間に第三者がいないことが確認できます。一致しなければ連絡を止めてください。
        </p>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: "8px 12px", fontFamily: "ui-monospace, Consolas, monospace", fontSize: 19, fontWeight: 700, letterSpacing: 1, textAlign: "center" }}>
          {codes.map((g, i) => (
            <span key={i}>{g}</span>
          ))}
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 16 }}>
          {verified ? (
            <Button variant="secondary" onClick={() => onMark(false)}>
              検証済みの記録を取り消す
            </Button>
          ) : (
            <Button onClick={() => onMark(true)}>すべて一致した(検証済みとして記録)</Button>
          )}
          <Button variant="secondary" onClick={onClose}>
            閉じる
          </Button>
        </div>
      </div>
    </div>
  );
}
