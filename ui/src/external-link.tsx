import React from "react";
import { useScreenNavigate } from "./components/ScreenNavigation";
import { runtime } from "./transport";
import { isSpaceRuntime, spaceOrigin } from "./spaces";
import { spaceRouteFromUrl } from "./spaceLink";

// 外部 URL のリンク化と警告(§利用者要求 2026-12-09)。
// http/https だけをリンクにする(javascript: や data: は対象外)。

/** http(s) URL の検出。空白・引用符・括弧類に加え、日本語の句読点・全角括弧・全角空白でも区切る
 *  (日本語は空白で区切らないため、全角文字を区切りに含めないと後続の文ごと URL に吸収される)。 */
const URL_RE = /https?:\/\/[^\s<>"'。、！？「」『』【】（）〈〉《》　]+/gu;
/** 文末に付きがちな読点・句点・閉じ括弧は URL に含めない。対応の取れた括弧は残す。 */
const TRAILING_PUNCT = /[.,;:!?。、]/u;
const URL_AT = new RegExp(URL_RE.source, "uy");

function trimUrlCandidate(raw: string): string {
  // 閉じ括弧は対応の取れたものだけ URL に含め、最初の対応しない閉じ括弧より後ろは
  // プレーンテキストとして切り離す(URL の後ろに `)を参照` などが続いても吸収しない)。
  const stack: string[] = [];
  let cut = raw.length;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === "(") stack.push(")");
    else if (ch === "[") stack.push("]");
    else if (ch === "{") stack.push("}");
    else if (ch === ")" || ch === "]" || ch === "}") {
      if (stack.length > 0 && stack[stack.length - 1] === ch) {
        stack.pop();
      } else {
        cut = i;
        break;
      }
    }
  }
  let end = cut;
  while (end > 0 && TRAILING_PUNCT.test(raw[end - 1])) end -= 1;
  return raw.slice(0, end);
}

export interface UrlSegment {
  text: string;
  url: string | null;
}

/** テキストの index 位置に有効な URL があればその長さ、なければ 0。
 *  トークナイザ(RichText)が URL 内の # や @ をタグ・メンションと誤認しないための共有。 */
export function matchUrlAt(text: string, index: number): number {
  // ほとんどの文字は URL の開始ではないので、正規表現実行前に安く弾く。
  if (text[index] !== "h" && text[index] !== "H") return 0;
  const head = text.slice(index, index + 8).toLowerCase();
  if (!head.startsWith("http://") && !head.startsWith("https://")) return 0;
  URL_AT.lastIndex = index;
  const m = URL_AT.exec(text);
  URL_AT.lastIndex = 0;
  if (!m || m.index !== index) return 0;
  const trimmed = trimUrlCandidate(m[0]);
  if (!trimmed) return 0;
  try {
    const u = new URL(trimmed);
    if ((u.protocol === "https:" || u.protocol === "http:") && u.hostname.length > 0) return trimmed.length;
  } catch {
    return 0;
  }
  return 0;
}

/** テキストを URL とそれ以外に分割する。URL として妥当でないものはテキストのまま。 */
export function splitUrls(text: string): UrlSegment[] {
  const out: UrlSegment[] = [];
  const re = new RegExp(URL_RE);
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const trimmed = trimUrlCandidate(m[0]);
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
  const [error, setError] = React.useState<string | null>(null);
  const warnExternalLink = React.useCallback((u: string) => {
    setError(null);
    setUrl(u);
  }, []);
  const close = React.useCallback(() => {
    setUrl(null);
    setOpening(false);
    setError(null);
  }, []);
  const confirm = React.useCallback(() => {
    if (!url || opening) return;
    setOpening(true);
    setError(null);
    openExternalUrl(url).then(
      () => close(),
      () => {
        setOpening(false);
        setError("リンクを開けませんでした");
      },
    );
  }, [url, opening, close]);
  // フォーカス管理と ESC クローズ: 開いたらキャンセル側にフォーカスを移し、
  // ESC で閉じられるようにする。閉じたら開く前にフォーカスのあった要素へ戻す。
  const cancelRef = React.useRef<HTMLButtonElement | null>(null);
  React.useEffect(() => {
    if (!url) return;
    const previously = document.activeElement as HTMLElement | null;
    cancelRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        close();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      previously?.focus?.();
    };
  }, [url, close]);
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
      onClick={(e) => {
        e.stopPropagation();
        close();
      }}
    >
      <div
        style={{
          background: "var(--surface)",
          borderRadius: "var(--radius-card)",
          padding: 20,
          maxWidth: 420,
          width: "100%",
        }}
        onClick={(e) => e.stopPropagation()}
      >
        <h2 style={{ fontSize: 17, fontWeight: 700, margin: "0 0 8px" }}>外部サイトを開きますか？</h2>
        <p style={{ fontSize: 13, color: "var(--text-secondary)", margin: "0 0 12px", lineHeight: 1.5 }}>
          このリンクは kamelio の外のサイトへ移動します。開く前に URL を確認してください。
        </p>
        <p
          style={{
            fontSize: 13,
            fontFamily: "ui-monospace, Consolas, monospace",
            overflowWrap: "anywhere",
            background: "var(--black)",
            borderRadius: "var(--radius-control)",
            padding: "8px 10px",
            margin: "0 0 16px",
            color: "var(--blue)",
          }}
        >
          {url}
        </p>
        {error && (
          <p role="alert" style={{ fontSize: 13, color: "var(--red, #e05360)", margin: "0 0 12px" }}>
            {error}
          </p>
        )}
        <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
          <button
            type="button"
            ref={cancelRef}
            onClick={close}
            style={{
              background: "none",
              border: "1px solid var(--text-secondary)",
              color: "var(--text-primary)",
              borderRadius: "var(--radius-pill)",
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
              borderRadius: "var(--radius-pill)",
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
  const navigate = useScreenNavigate();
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
              const url = s.url as string;
              // 同じ kamelio のスペース共有 URL は外部サイト扱いにせず、そのまま参加画面へ。
              if (isSpaceRuntime() && typeof window !== "undefined") {
                const route = spaceRouteFromUrl(url, spaceOrigin());
                if (route) {
                  navigate(route);
                  return;
                }
              }
              warnExternalLink(url);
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
