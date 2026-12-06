import React from "react";
import { Avatar } from "./Avatar";
import { Button } from "./Button";
import { Icon } from "./Icon";
import { prepareImage } from "./Media";
import { useUiStore } from "../store";
import { friendlyError, reltime } from "../format";
import { publishPost, uploadMedia } from "../backend";

const MAX_CHARS = 280;
const MAX_IMAGES = 4;

const segmenter: Intl.Segmenter | null =
  typeof Intl !== "undefined" && "Segmenter" in Intl
    ? new Intl.Segmenter("ja", { granularity: "grapheme" })
    : null;

function countGraphemes(text: string): number {
  if (!segmenter) return [...text].length;
  let n = 0;
  for (const _ of segmenter.segment(text)) n += 1;
  return n;
}

// DESIGN.md §4 Modal: overlay rgba(91,112,131,0.4) + 16px 角丸コンテンツ
export function ComposeModal() {
  const setComposeOpen = useUiStore((s) => s.setComposeOpen);
  const replyTo = useUiStore((s) => s.composeReplyTo);
  const me = useUiStore((s) => s.me);
  const showToast = useUiStore((s) => s.showToast);
  const bumpFeed = useUiStore((s) => s.bumpFeed);
  const [text, setText] = React.useState("");
  // 添付する画像(送れる大きさに整えたデータ URL)。投稿時にアップロードする。
  const [images, setImages] = React.useState<string[]>([]);
  const fileRef = React.useRef<HTMLInputElement>(null);
  // 文字数は書記素(見た目の 1 文字)単位で数える。家族の絵文字や国旗も 1 文字。
  // 投稿されるのは前後の空白を除いた本文なので、文字数もそれで数える。
  const length = React.useMemo(() => countGraphemes(text.trim()), [text]);
  const remaining = MAX_CHARS - length;
  const [posting, setPosting] = React.useState<false | "upload" | "post">(false);
  const canPost = (text.trim().length > 0 || images.length > 0) && remaining >= 0 && !posting;

  // 下書きがあるときは、アプリ内の確認を挟む(WebView によっては window.confirm が使えない)。
  const [confirmDiscard, setConfirmDiscard] = React.useState(false);
  // Esc・背景クリックは「一段戻る」操作: 確認表示中なら確認を閉じて編集に戻る。
  // 下書きを捨てるのは「破棄」ボタンを押したときだけ。
  const close = React.useCallback(() => {
    if (posting) return;
    if (confirmDiscard) {
      setConfirmDiscard(false);
      return;
    }
    if (text.trim().length > 0 || images.length > 0) {
      setConfirmDiscard(true);
      return;
    }
    setComposeOpen(false);
  }, [text, images.length, confirmDiscard, posting, setComposeOpen]);

  const addFiles = async (files: FileList | null) => {
    if (!files) return;
    const room = MAX_IMAGES - images.length;
    const picked = Array.from(files).slice(0, room);
    if (files.length > room) showToast(`画像は ${MAX_IMAGES} 枚までです`);
    for (const f of picked) {
      try {
        const url = await prepareImage(f);
        setImages((xs) => (xs.length < MAX_IMAGES ? [...xs, url] : xs));
      } catch (e) {
        showToast(e instanceof Error ? e.message : "この画像は添付できません");
      }
    }
  };

  const submit = async () => {
    if (!canPost) return;
    // 失敗時は下書きを残したままエラーを伝える。
    try {
      setPosting("upload");
      const refs: string[] = [];
      for (const img of images) {
        refs.push(await uploadMedia(img));
      }
      setPosting("post");
      await publishPost(text.trim(), refs, replyTo?.key);
      setComposeOpen(false);
      bumpFeed();
      showToast(replyTo ? "返信しました" : "投稿しました");
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setPosting(false);
    }
  };

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // IME の変換取り消しの Esc は、下書きの破棄確認として扱わない。
      if (e.key === "Escape" && !e.isComposing && e.keyCode !== 229) close();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [close]);

  const myName = me?.name || "あなた";

  return (
    <div
      onClick={close}
      style={{
        position: "fixed",
        inset: 0,
        backgroundColor: "rgba(91,112,131,0.4)",
        display: "flex",
        alignItems: "flex-start",
        justifyContent: "center",
        padding: "5vh 16px 0",
        zIndex: 500,
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={replyTo ? "返信を作成" : "投稿を作成"}
        onClick={(e) => e.stopPropagation()}
        style={{
          backgroundColor: "var(--black)",
          borderRadius: "var(--radius-card)",
          width: "100%",
          maxWidth: 600,
          maxHeight: "90vh",
          overflowY: "auto",
          padding: 16,
          boxShadow: "0 0 0 1px rgba(255,255,255,0.15)",
          animation: "modal-enter 0.15s ease-out",
        }}
      >
        <button
          aria-label="閉じる"
          onClick={close}
          className="nav-item"
          style={{ background: "none", border: "none", color: "var(--text-primary)", cursor: "pointer", padding: 8, display: "flex" }}
        >
          <Icon name="close" size={20} />
        </button>
        {replyTo && (
          <div style={{ display: "flex", gap: 12, marginTop: 8 }}>
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center" }}>
              <Avatar name={replyTo.author_name} seed={replyTo.author} avatarRef={replyTo.author_avatar} size={40} />
              <div style={{ width: 2, flex: 1, backgroundColor: "var(--border)", marginTop: 4 }} />
            </div>
            <div style={{ flex: 1, minWidth: 0, paddingBottom: 12 }}>
              <div style={{ fontSize: 15 }}>
                <strong>{replyTo.author_name}</strong>
                <span style={{ color: "var(--text-secondary)" }}> · {reltime(replyTo.at)}</span>
              </div>
              <div style={{ fontSize: 15, lineHeight: "20px", whiteSpace: "pre-wrap", overflowWrap: "anywhere", color: "var(--text-primary)" }}>
                {replyTo.body || (replyTo.atts.length > 0 ? "(画像)" : "")}
              </div>
              <div style={{ color: "var(--text-secondary)", fontSize: 14, marginTop: 8 }}>
                返信先: <span style={{ color: "var(--blue)" }}>{replyTo.author_name} さん</span>
              </div>
            </div>
          </div>
        )}
        <div style={{ display: "flex", gap: 12, marginTop: 8 }}>
          <Avatar name={myName} seed={me?.account} avatarRef={me?.avatar} size={40} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <textarea
              autoFocus
              aria-label={replyTo ? "返信の本文" : "投稿の本文"}
              value={text}
              onChange={(e) => setText(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && !e.nativeEvent.isComposing && e.keyCode !== 229) {
                  e.preventDefault();
                  void submit();
                }
              }}
              placeholder={replyTo ? "返信を書く" : "いまどうしてる?"}
              rows={4}
              style={{
                width: "100%",
                background: "none",
                border: "none",
                outline: "none",
                resize: "none",
                color: "var(--text-primary)",
                fontSize: 20,
                lineHeight: "24px",
                fontFamily: "inherit",
                paddingTop: 8,
              }}
            />
            {images.length > 0 && (
              <div style={{ display: "grid", gridTemplateColumns: `repeat(${Math.min(images.length, 2)}, minmax(0, 1fr))`, gap: 8, marginTop: 8 }}>
                {images.map((src, i) => (
                  <div key={i} style={{ position: "relative", borderRadius: 16, overflow: "hidden", height: images.length === 1 ? 280 : 140 }}>
                    <img src={src} alt="" style={{ width: "100%", height: "100%", objectFit: "cover", display: "block" }} />
                    <button
                      type="button"
                      aria-label="画像を外す"
                      disabled={!!posting}
                      onClick={() => setImages((xs) => xs.filter((_, j) => j !== i))}
                      style={{ position: "absolute", top: 6, left: 6, background: "rgba(15,20,25,0.75)", border: "none", borderRadius: 999, padding: 6, color: "#fff", cursor: "pointer", display: "flex" }}
                    >
                      <Icon name="close" size={16} />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 6, color: "var(--blue)", fontSize: 13, fontWeight: 700, padding: "8px 0 0 52px" }}>
          <Icon name="shield" size={14} />
          公開投稿として署名され、誰でも検証できます(画像も公開されます)
        </div>
        {confirmDiscard && (
          <div
            role="alertdialog"
            aria-label="下書きの破棄"
            style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, marginTop: 12, padding: 12, borderRadius: 12, backgroundColor: "var(--surface)", fontSize: 15 }}
          >
            <span>下書きを破棄しますか?</span>
            <span style={{ display: "flex", gap: 8 }}>
              <Button variant="secondary" style={{ height: 32 }} onClick={() => setConfirmDiscard(false)}>
                編集を続ける
              </Button>
              <Button variant="danger" style={{ height: 32 }} onClick={() => setComposeOpen(false)}>
                破棄
              </Button>
            </span>
          </div>
        )}
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, borderTop: "1px solid var(--border)", paddingTop: 12, marginTop: 12 }}>
          <div>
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
              title="画像を添付"
              disabled={images.length >= MAX_IMAGES || !!posting}
              onClick={() => fileRef.current?.click()}
              className="nav-item"
              style={{ background: "none", border: "none", color: "var(--blue)", cursor: "pointer", padding: 8, borderRadius: 999, display: "flex", opacity: images.length >= MAX_IMAGES ? 0.4 : 1 }}
            >
              <Icon name="image" size={20} />
            </button>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            {remaining <= 20 && (
              <span aria-live="polite" style={{ color: remaining < 0 ? "var(--red)" : "var(--yellow)", fontSize: 13 }}>
                {remaining < 0 ? `${-remaining} 文字オーバー` : `残り ${remaining} 文字`}
              </span>
            )}
            <Button disabled={!canPost} onClick={() => void submit()}>
              {posting === "upload" ? "画像を送信中…" : posting === "post" ? "署名して配布中…" : replyTo ? "返信する" : "投稿する"}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
