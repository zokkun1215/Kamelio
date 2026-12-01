import React from "react";
import { Avatar } from "./Avatar";
import { Button } from "./Button";
import { Icon } from "./Icon";
import { me } from "../mock/data";
import { useUiStore } from "../store";
import { friendlyError } from "../format";
import { inTauri, publishPost } from "../backend";

const MAX_CHARS = 280;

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
  const addPost = useUiStore((s) => s.addPost);
  const showToast = useUiStore((s) => s.showToast);
  const [text, setText] = React.useState("");
  // 文字数は書記素(見た目の 1 文字)単位で数える。家族の絵文字や国旗も 1 文字。
  // 投稿されるのは前後の空白を除いた本文なので、文字数もそれで数える。
  const length = React.useMemo(() => countGraphemes(text.trim()), [text]);
  const remaining = MAX_CHARS - length;
  const canPost = text.trim().length > 0 && remaining >= 0;

  // 下書きがあるときは、アプリ内の確認を挟む(WebView によっては window.confirm が使えない)。
  const [confirmDiscard, setConfirmDiscard] = React.useState(false);
  // Esc・背景クリックは「一段戻る」操作: 確認表示中なら確認を閉じて編集に戻る。
  // 下書きを捨てるのは「破棄」ボタンを押したときだけ。
  const close = React.useCallback(() => {
    if (confirmDiscard) {
      setConfirmDiscard(false);
      return;
    }
    if (text.trim().length > 0) {
      setConfirmDiscard(true);
      return;
    }
    setComposeOpen(false);
  }, [text, confirmDiscard, setComposeOpen]);

  const [posting, setPosting] = React.useState(false);
  const submit = async () => {
    if (!canPost || posting) return;
    if (inTauri()) {
      // 実配線: チェーンへの署名・Vault 永続化・ノード配布まで行う。
      // 失敗時は下書きを残したままエラーを伝える。
      setPosting(true);
      try {
        await publishPost(text.trim());
        addPost(text.trim());
        setComposeOpen(false);
        showToast("投稿しました");
      } catch (e) {
        showToast(friendlyError(e));
      } finally {
        setPosting(false);
      }
      return;
    }
    addPost(text.trim());
    setComposeOpen(false);
    showToast("投稿しました");
  };

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // IME の変換取り消しの Esc は、下書きの破棄確認として扱わない。
      if (e.key === "Escape" && !e.isComposing && e.keyCode !== 229) close();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [close]);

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
        aria-label="投稿を作成"
        onClick={(e) => e.stopPropagation()}
        style={{
          backgroundColor: "var(--black)",
          borderRadius: "var(--radius-card)",
          width: "100%",
          maxWidth: 600,
          padding: 16,
          boxShadow: "0 0 0 1px rgba(255,255,255,0.15)",
          animation: "modal-enter 0.15s ease-out",
        }}
      >
        <button
          aria-label="閉じる"
          onClick={close}
          className="nav-item"
          style={{
            background: "none",
            border: "none",
            color: "var(--text-primary)",
            cursor: "pointer",
            padding: 8,
            display: "flex",
          }}
        >
          <Icon name="close" size={20} />
        </button>
        <div style={{ display: "flex", gap: 12, marginTop: 8 }}>
          <Avatar name={me.displayName} seed={me.accountId} size={40} />
          <textarea
            autoFocus
            aria-label="投稿の本文"
            value={text}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => {
              if (
                e.key === "Enter" &&
                (e.ctrlKey || e.metaKey) &&
                !e.nativeEvent.isComposing &&
                e.keyCode !== 229
              ) {
                e.preventDefault();
                submit();
              }
            }}
            placeholder="いまどうしてる?"
            rows={4}
            style={{
              flex: 1,
              minWidth: 0,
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
        </div>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 6,
            color: "var(--blue)",
            fontSize: 13,
            fontWeight: 700,
            padding: "8px 0 0 52px",
          }}
        >
          <Icon name="shield" size={14} />
          公開投稿として署名され、誰でも検証できます
        </div>
        {confirmDiscard && (
          <div
            role="alertdialog"
            aria-label="下書きの破棄"
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 12,
              marginTop: 12,
              padding: 12,
              borderRadius: 12,
              backgroundColor: "var(--surface)",
              fontSize: 15,
            }}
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
        <div
          style={{
            display: "flex",
            justifyContent: "flex-end",
            alignItems: "center",
            gap: 12,
            borderTop: "1px solid var(--border)",
            paddingTop: 12,
            marginTop: 12,
          }}
        >
          {remaining <= 20 && (
            <span
              aria-live="polite"
              style={{ color: remaining < 0 ? "var(--red)" : "var(--yellow)", fontSize: 13 }}
            >
              {remaining < 0 ? `${-remaining} 文字オーバー` : `残り ${remaining} 文字`}
            </span>
          )}
          <Button disabled={!canPost} onClick={() => void submit()}>
            投稿する
          </Button>
        </div>
      </div>
    </div>
  );
}
