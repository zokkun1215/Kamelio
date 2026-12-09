import React from "react";
import { runtime } from "./transport";

// 外部 URL のリンク化と警告(§利用者要求 2026-12-09)。
// http/https だけをリンクにする(javascript: や data: は対象外)。

/** http(s) URL の検出。空白・引用符・括弧類で区切る。 */
const URL_RE = /https?:\/\/[^\s<>"')\]\}]+/gu;
/** 文末に付きがちな読点・句点・閉じ括弧は URL に含めない。 */
const TRAILING = /[.,;:!?\),。、\]\}>"']+$/u;

export interface UrlSegment {
  text: string;
  url: string | null;
}

/** テキストを URL とそれ以外に分割する。URL として妥当でないものはテキストのまま。 */
export function splitUrls(text: string): UrlSegment[] {
  const out: UrlSegment[] = [];
  const re = new RegExp(URL_RE);
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const trimmed = m[0].replace(TRAILING, "");
    let valid = false;
    if (trimmed) {
      try {
        const u = new URL(trimmed);
        valid = (u.protocol === "https:" || u.protocol === "http:") && u.hostname.length > 0;
      } catch {
        valid = false;
      }
    }
    if (!valid) continue;
    if (m.index > last) out.push({ text: text.slice(last, m.index), url: null });
    out.push({ text: trimmed, url: trimmed });
    // 末尾の句読点は URL に含めず、後続のプレーンテキスト側に残す。
    last = m.index + trimmed.length;
  }
  if (last < text.length) out.push({ text: text.slice(last), url: null });
  return out;
}

/** 外部 URL をプラットフォームに応じて開く。デスクトップ/Android は既定ブラウザ、web は新しいタブ。 */
export async function openExternalUrl(url: string): Promise<void> {
  const rt = runtime();
  if (rt === "desktop" || rt === "android") {
    const { openUrl } = await import("@tauri-apps/plugin-opener");
    await openUrl(url);
  } else {
    window.open(url, "_blank", "noreferrer");
  }
}

/** クリックした外部リンクの警告ダイアログを管理するフック。 */
export function useExternalLinkWarning(): {
  warnExternalLink: (url: string) => void;
  externalLinkDialog: React.ReactNode;
} {
  const [url, setUrl] = React.useState<string | null>(null);
  const [opening, setOpening] = React.useState(false);
  const warnExternalLink = React.useCallback((u: string) => setUrl(u), []);
  const close = React.useCallback(() => {
    setUrl(null);
    setOpening(false);
  }, []);
  const confirm = React.useCallback(() => {
    if (!url || opening) return;
    setOpening(true);
    openExternalUrl(url)
      .catch(() => undefined)
      .finally(close);
  }, [url, opening, close]);
  const externalLinkDialog = url ? (
    <div
      role="alertdialog"
      aria-modal="true"
      aria-label="外部リンクの確認"
      style={{
        position: "fixed",
        inset: 0,
        background: "rgba(0,0,0,0.6)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        zIndex: 1000,
        padding: 16,
      }}
      onClick={close}
    >
      <div
        style={{
          background: "var(--surface)",
          borderRadius: 16,
          padding: 20,
          maxWidth: 420,
          width: "100%",
        }}
        onClick={(e) => e.stopPropagation()}
      >
        <h2 style={{ fontSize: 17, fontWeight: 800, margin: "0 0 8px" }}>外部サイトを開きますか?</h2>
        <p style={{ fontSize: 13, color: "var(--text-secondary)", margin: "0 0 12px", lineHeight: "18px" }}>
          このリンクは kamelio の外のサイトへ移動します。開く前に URL を確認してください。
        </p>
        <p
          style={{
            fontSize: 13,
            fontFamily: "ui-monospace, Consolas, monospace",
            overflowWrap: "anywhere",
            background: "var(--black)",
            borderRadius: 8,
            padding: "8px 10px",
            margin: "0 0 16px",
            color: "var(--blue)",
          }}
        >
          {url}
        </p>
        <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
          <button
            type="button"
            onClick={close}
            style={{
              background: "none",
              border: "1px solid var(--text-secondary)",
              color: "var(--text-primary)",
              borderRadius: 9999,
              padding: "6px 16px",
              fontSize: 14,
              cursor: "pointer",
            }}
          >
            やめる
          </button>
          <button
            type="button"
            onClick={confirm}
            disabled={opening}
            style={{
              background: "var(--blue)",
              border: "none",
              color: "#fff",
              borderRadius: 9999,
              padding: "6px 16px",
              fontSize: 14,
              fontWeight: 700,
              cursor: "pointer",
            }}
          >
            {opening ? "開いています…" : "開く"}
          </button>
        </div>
      </div>
    </div>
  ) : null;
  return { warnExternalLink, externalLinkDialog };
}

/** テキスト中の URL をクリック可能なリンクにし、クリック時は警告ダイアログを出す。 */
export function LinkifiedText({ text, linkColor }: { text: string; linkColor?: string }) {
  const { warnExternalLink, externalLinkDialog } = useExternalLinkWarning();
  const segments = React.useMemo(() => splitUrls(text), [text]);
  return (
    <>
      {segments.map((s, i) =>
        s.url ? (
          <button
            key={i}
            type="button"
            style={{
              background: "none",
              border: "none",
              padding: 0,
              color: linkColor ?? "var(--blue)",
              font: "inherit",
              cursor: "pointer",
              textDecoration: "underline",
              overflowWrap: "anywhere",
            }}
            onClick={(e) => {
              e.stopPropagation();
              warnExternalLink(s.url as string);
            }}
          >
            {s.text}
          </button>
        ) : (
          <React.Fragment key={i}>{s.text}</React.Fragment>
        ),
      )}
      {externalLinkDialog}
    </>
  );
}
