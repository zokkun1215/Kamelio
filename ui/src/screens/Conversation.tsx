import React from "react";
import { useNavigate, useParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Icon } from "../components/Icon";
import { Avatar } from "../components/Avatar";
import { Button } from "../components/Button";
import { MediaGrid, MediaPreview, prepareMedia } from "../components/Media";
import { useUiStore } from "../store";
import { friendlyError, fullDateTime, logFailure, messageTime } from "../format";
import { countGraphemes, MESSAGE_MAX_GRAPHEMES } from "../graphemes";
import {
  blockAccount,
  getConversation,
  getDmDisappear,
  listContacts,
  markDmRead,
  sendDm,
  setContactVerified,
  setDmDisappear,
  uploadMedia,
  verificationCode,
  type ContactInfo,
  type MessageInfo,
} from "../backend";
import { LinkifiedText } from "../external-link";

const ACCOUNT_HEX = /^[0-9a-f]{64}$/;
const MAX_IMAGES = 4;

/** 添付中の画像。同じ内容でも別の添付として区別できるよう入力を一意 ID で管理する。 */
interface DraftImage {
  id: number;
  url: string;
}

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
  const [images, setImages] = React.useState<DraftImage[]>([]);
  const nextImageIdRef = React.useRef(0);
  const [sending, setSending] = React.useState(false);
  const [sendErr, setSendErr] = React.useState<string | null>(null);
  const [disappearSecs, setDisappearSecs] = React.useState(0);
  const [showControls, setShowControls] = React.useState(false);
  const bottomRef = React.useRef<HTMLDivElement>(null);
  const fileRef = React.useRef<HTMLInputElement>(null);
  const showToast = useUiStore((s) => s.showToast);
  const dmVersion = useUiStore((s) => s.dmVersion);
  const refreshBadges = useUiStore((s) => s.refreshBadges);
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

  React.useEffect(() => {
    let alive = true;
    getDmDisappear(account)
      .then((t) => alive && setDisappearSecs(t))
      .catch(logFailure("getDmDisappear", "debug"));
    return () => {
      alive = false;
    };
    // dmVersion でも読み直す — 相手が変えたタイマーが同期されて反映される。
  }, [account, dmVersion]);

  const changeDisappear = async (ttl: number) => {
    const prev = disappearSecs;
    setDisappearSecs(ttl);
    try {
      await setDmDisappear(account, ttl);
      reload();
      showToast(
        ttl === 0
          ? "消えるメッセージをオフにしました"
          : `消えるメッセージを ${disappearLabel(ttl) || `${ttl} 秒`} に設定しました（相手と同期され、設定した時点から数えます）`,
      );
    } catch (e) {
      setDisappearSecs(prev);
      showToast(friendlyError(e));
    }
  };
  const disappearLabel = (s: number) => (s === 86400 ? "24 時間" : s === 604800 ? "7 日" : s === 2592000 ? "30 日" : "");

  // 初回と新着通知(dmVersion: AppLayout の単一ポーラーが更新)で会話を読み直す。
  React.useEffect(() => {
    let alive = true;
    getConversation(account)
      .then((xs) => alive && setMsgs(xs))
      .catch(logFailure("getConversation"));
    return () => {
      alive = false;
    };
  }, [account, dmVersion]);

  React.useEffect(() => {
    bottomRef.current?.scrollIntoView({ block: "end" });
  }, [msgs.length]);

  // 開いた時・開いている間に新着があった時に既読水位を送る。
  // 送信間隔と設定の可否はエンジン側で制限する。
  React.useEffect(() => {
    if (!msgs.some((m) => !m.from_me)) return;
    markDmRead(account)
      .then(() => refreshBadges())
      .catch(logFailure("markDmRead"));
  }, [account, msgs, refreshBadges]);

  const addFiles = async (files: FileList | null) => {
    if (!files) return;
    const room = MAX_IMAGES - images.length;
    if (files.length > room) {
      showToast(
        room > 0
          ? `添付は ${MAX_IMAGES} 件までです。${files.length - room} 件は追加されませんでした`
          : `添付は ${MAX_IMAGES} 件までです`,
      );
    }
    for (const f of Array.from(files).slice(0, room)) {
      try {
        const url = await prepareMedia(f);
        const id = (nextImageIdRef.current += 1);
        setImages((xs) => (xs.length < MAX_IMAGES ? [...xs, { id, url }] : xs));
      } catch (e) {
        showToast(friendlyError(e, "この画像は添付できません"));
      }
    }
  };

  const draftLen = React.useMemo(() => countGraphemes(draft.trim()), [draft]);
  const remaining = MESSAGE_MAX_GRAPHEMES - draftLen;
  const canSend = (draft.trim().length > 0 || images.length > 0) && !sending && remaining >= 0;
  const send = async () => {
    if (!canSend) return;
    setSending(true);
    setSendErr(null);
    const body = draft.trim();
    // 送信開始時点の添付だけを送る。送信中に追加・削除された添付を巻き込まない
    // (追加された分は残し、送った分だけを取り除く)。
    const sentImages = images;
    try {
      // 画像は暗号化してノードに置き、復号鍵つきの参照だけをメッセージで送る。
      const refs: string[] = [];
      for (const img of sentImages) refs.push(await uploadMedia(img.url));
      await sendDm(account, body, refs);
      // 送信中に書き足した分は消さない。同じ内容の画像でも送った添付 ID だけで外す。
      setDraft((d) => (d.trim() === body ? "" : d));
      const sentIds = new Set(sentImages.map((img) => img.id));
      setImages((xs) => xs.filter((x) => !sentIds.has(x.id)));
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
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: "100dvh", paddingBottom: "env(safe-area-inset-bottom, 0px)", boxSizing: "border-box" }}>
      <ScreenHeader
        title={name}
        subtitle={contact?.verified ? "相互検証済み · E2E 暗号化" : "未検証 · 右上のメニューから本人確認できます"}
        showBack
        leading={
          <button type="button" onClick={() => navigate(`/u/${account}`)} aria-label={`${name} のプロフィール`} style={{ background: "none", border: "none", padding: 0, cursor: "pointer", display: "flex", flexShrink: 0 }}>
            <Avatar name={name} seed={account} avatarRef={contact?.avatar} size={32} />
          </button>
        }
      >
        <button
          type="button"
          className="nav-item"
          aria-label="会話の設定・操作"
          aria-expanded={showControls}
          title="会話の設定・操作"
          onClick={() => setShowControls((v) => !v)}
          style={{
            background: "none",
            border: "none",
            color: showControls || disappearSecs > 0 ? "var(--blue)" : "var(--text-secondary)",
            cursor: "pointer",
            padding: 8,
            marginRight: -8,
            borderRadius: "var(--radius-pill)",
            display: "flex",
            flexShrink: 0,
          }}
        >
          <Icon name="more" size={20} />
        </button>
      </ScreenHeader>
      {showControls && (
        <div
          style={{
            padding: "10px 16px",
            borderBottom: "1px solid var(--border)",
            backgroundColor: "var(--surface)",
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
          }}
        >
          <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, color: "var(--text-secondary)" }}>
            消えるメッセージ
            <select
              aria-label="消えるメッセージのタイマー"
              title="消えるメッセージの自動消去タイマー（相手と同期されます）"
              value={disappearSecs}
              onChange={(e) => void changeDisappear(Number(e.target.value))}
              style={{
                background: "var(--elevated)",
                color: disappearSecs > 0 ? "var(--blue)" : "var(--text-primary)",
                border: "1px solid var(--border)",
                borderRadius: "var(--radius-pill)",
                padding: "4px 10px",
                fontSize: 12,
                cursor: "pointer",
              }}
            >
              <option value={0}>オフ</option>
              <option value={86400}>24 時間</option>
              <option value={604800}>7 日</option>
              <option value={2592000}>30 日</option>
            </select>
          </label>
          <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
            <button
              type="button"
              onClick={() => {
                setShowControls(false);
                void openVerify();
              }}
              aria-label="相互検証コードを表示"
              style={{ background: "none", border: "none", cursor: "pointer", color: contact?.verified ? "var(--green)" : "var(--blue)", display: "flex", alignItems: "center", gap: 4, fontSize: 13, fontWeight: 700, whiteSpace: "nowrap" }}
            >
              <Icon name={contact?.verified ? "verified" : "key"} size={16} />
              相互検証
            </button>
            <button
              type="button"
              onClick={() => {
                setShowControls(false);
                setConfirmBlock(true);
              }}
              aria-label="この相手をブロック"
              style={{ background: "none", border: "none", cursor: "pointer", color: "var(--red)", fontSize: 13, fontWeight: 700, whiteSpace: "nowrap" }}
            >
              ブロック
            </button>
          </div>
          <div style={{ flexBasis: "100%", fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.6 }}>
            <div>
              消えるメッセージをオンにすると、この会話のメッセージが指定時間の経過後にこの端末と相手の端末の両方から自動で消去されます。設定は相手の端末にも同期されます。
            </div>
            <ul style={{ margin: "4px 0 0", paddingLeft: 18 }}>
              <li>設定・変更した時点より前のメッセージは、設定・変更した時点から指定時間後に消去されます（設定直後に消えることはありません）。</li>
              <li>設定・変更した後に送受信したメッセージは、送信から指定時間後に消去されます。</li>
              <li>設定・変更したことは相手に通知されます（オフにしたときも通知されます）。</li>
              <li>消去は双方のアプリが自動で行う仕組みです。画面の撮影や転送、改造したアプリによる保存までは防げません。</li>
            </ul>
          </div>
        </div>
      )}
      {disappearSecs > 0 && (
        <div style={{ padding: "6px 16px", borderBottom: "1px solid var(--border)", backgroundColor: "var(--surface)", color: "var(--text-secondary)", fontSize: 12, lineHeight: 1.6 }}>
          消えるメッセージ: {disappearLabel(disappearSecs)}。設定時点より前のメッセージは設定から {disappearLabel(disappearSecs)} 後、設定後のメッセージは送信から {disappearLabel(disappearSecs)} 後に双方の端末から自動消去されます。
        </div>
      )}
      {confirmBlock && (
        <div role="alertdialog" aria-label="ブロックの確認" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, padding: "12px 16px", borderBottom: "1px solid var(--border)", backgroundColor: "var(--surface)", fontSize: 14 }}>
          <span>この相手をブロックしますか？ 相手には通知されず、設定からいつでも解除できます。</span>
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
                lineHeight: 1.5,
                whiteSpace: "pre-wrap",
                overflowWrap: "anywhere",
                minWidth: m.atts.length > 0 ? 200 : undefined,
              }}
            >
              {m.atts.length > 0 && (
                <div style={{ marginTop: -12 }}>
                  <MediaGrid atts={m.atts} maxHeight={220} moderate={false} />
                </div>
              )}
              <LinkifiedText text={m.body} linkColor={m.from_me ? "#e8f4ff" : undefined} />
              <time
                title={fullDateTime(m.at)}
                style={{ display: "block", fontSize: 11, opacity: 0.75, marginTop: 2, textAlign: "right", padding: m.atts.length > 0 && !m.body ? "0 8px 4px" : 0, color: m.from_me && m.unsent ? "#ffd7d7" : undefined }}
              >
                {m.from_me && m.unsent ? "未送信" : m.from_me && m.read ? `既読 ${messageTime(m.at)}` : messageTime(m.at)}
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
          {images.map((img) => (
            <div key={img.id} style={{ position: "relative", width: 64, height: 64, borderRadius: "var(--radius-card)", overflow: "hidden" }}>
              <MediaPreview src={img.url} />
              <button
                type="button"
                aria-label="画像を外す"
                disabled={sending}
                onClick={() => setImages((xs) => xs.filter((x) => x.id !== img.id))}
                style={{ position: "absolute", top: 2, right: 2, background: "rgba(15,20,25,0.75)", border: "none", borderRadius: "var(--radius-pill)", padding: 3, color: "#fff", cursor: sending ? "default" : "pointer", display: "flex", opacity: sending ? 0.5 : 1 }}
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
          accept="image/png,image/jpeg,image/gif,image/webp"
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
          title="画像を添付（暗号化して送ります）"
          disabled={images.length >= MAX_IMAGES || sending}
          onClick={() => fileRef.current?.click()}
          style={{ background: "none", border: "none", color: "var(--blue)", cursor: "pointer", padding: 6, display: "flex" }}
        >
          <Icon name="image" size={20} />
        </button>
        <div style={{ flex: 1, minWidth: 0 }}>
          <input
            aria-label="メッセージ"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              // IME の変換確定の Enter でフォームを送信しない(WebKit では確定後に keydown が届く)。
              if (e.key === "Enter" && (e.nativeEvent.isComposing || e.keyCode === 229)) e.preventDefault();
            }}
            placeholder={sending ? "送信中…" : "メッセージを入力"}
            style={{ width: "100%", boxSizing: "border-box", backgroundColor: "var(--search-bg)", border: "1px solid transparent", borderRadius: "var(--radius-pill)", padding: "10px 16px", color: "var(--text-primary)", fontSize: 15, outline: "none", fontFamily: "inherit" }}
          />
          {remaining <= 20 && (
            <div aria-live="polite" style={{ color: remaining < 0 ? "var(--red)" : "var(--yellow)", fontSize: 13, marginTop: 4, textAlign: "right" }}>
              {remaining < 0 ? `${-remaining} 文字オーバー` : `残り ${remaining} 文字`}
            </div>
          )}
        </div>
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
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="相互検証コード"
      style={{ position: "fixed", inset: 0, zIndex: 550, display: "flex", alignItems: "center", justifyContent: "center", backgroundColor: "rgba(91,112,131,0.4)", padding: 16 }}
      onClick={onClose}
    >
      <div style={{ backgroundColor: "var(--black)", borderRadius: "var(--radius-card)", padding: 20, maxWidth: 420, width: "100%", border: "1px solid var(--border)" }} onClick={(e) => e.stopPropagation()}>
        <h2 style={{ fontSize: 17, fontWeight: 700, margin: "0 0 8px" }}>相互検証コード</h2>
        <p style={{ color: "var(--text-secondary)", fontSize: 13, lineHeight: 1.55, margin: "0 0 12px" }}>
          相手と会うか通話しながら読み上げて照合します。12 組すべてが相手の画面と一致すれば、
          間に第三者がいないことが確認できます。一致しなければ連絡を止めてください。
        </p>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: "8px 12px", fontFamily: "ui-monospace, Consolas, monospace", fontSize: 20, fontWeight: 700, letterSpacing: 1, textAlign: "center" }}>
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
            <Button onClick={() => onMark(true)}>すべて一致した（検証済みとして記録）</Button>
          )}
          <Button variant="secondary" onClick={onClose}>
            閉じる
          </Button>
        </div>
      </div>
    </div>
  );
}
