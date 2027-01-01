import React from "react";
import { runtime } from "../transport";

// /updates/latest.json はリリーススクリプトが出す更新マニフェスト。
// まだリリースが無い・別オリジンで配信している場合はリンク自体を出さない。
interface UpdateManifest {
  version?: unknown;
  platforms?: unknown;
}

const MAC_RELEASES_URL = "https://github.com/zokkun1215/Kamelio/releases/latest";

let cached: Promise<string | null> | null = null;

function fetchDesktopVersion(): Promise<string | null> {
  if (!cached) {
    cached = fetch("/updates/latest.json", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((m: UpdateManifest | null) => {
        if (!m || typeof m.version !== "string") return null;
        const platforms = m.platforms;
        if (!platforms || typeof platforms !== "object" || Object.keys(platforms).length === 0) return null;
        return m.version;
      })
      .catch(() => null);
  }
  return cached;
}

/** web 版の入り口・設定画面に出すデスクトップ版ダウンロードリンク。 */
export function DesktopDownloadLink() {
  const [version, setVersion] = React.useState<string | null>(null);
  React.useEffect(() => {
    if (runtime() !== "web") return;
    let alive = true;
    const pending = fetchDesktopVersion();
    pending.then((v) => {
      // 画面が消えていても失敗の Promise をキャッシュに残さない(再マウントで再試行できる)。
      if (v === null && cached === pending) cached = null;
      if (!alive) return;
      if (v) setVersion(v);
    });
    return () => {
      alive = false;
    };
  }, []);
  if (runtime() !== "web" || !version) return null;
  return (
    <div
      style={{
        marginTop: 24,
        padding: "14px 16px",
        border: "1px solid var(--border)",
        borderRadius: "var(--radius-card)",
        maxWidth: 360,
        textAlign: "left",
      }}
    >
      <div style={{ fontSize: 14, fontWeight: 700 }}>デスクトップ版もあります（Win / Linux / macOS）</div>
      <p style={{ fontSize: 12, color: "var(--text-secondary)", margin: "4px 0 10px", lineHeight: 1.5 }}>
        ブラウザのデータ削除でアカウント情報が消える心配がなく、ノードへの直接接続やデスクトップ通知も使えます。
      </p>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
        <a
          href="/updates/"
          target="_blank"
          rel="noopener noreferrer"
          style={{
            display: "inline-block",
            background: "var(--blue)",
            color: "#fff",
            borderRadius: "var(--radius-pill)",
            padding: "8px 16px",
            fontSize: 13,
            fontWeight: 700,
            textDecoration: "none",
          }}
        >
          Win / Linux (v{version})
        </a>
        <a
          href={MAC_RELEASES_URL}
          target="_blank"
          rel="noopener noreferrer"
          style={{
            display: "inline-block",
            border: "1px solid var(--border)",
            color: "var(--text-primary)",
            borderRadius: "var(--radius-pill)",
            padding: "7px 14px",
            fontSize: 13,
            fontWeight: 700,
            textDecoration: "none",
          }}
        >
          macOS（.dmg・プレビュー版）
        </a>
      </div>
      <p style={{ fontSize: 11, color: "var(--text-secondary)", margin: "8px 0 0", lineHeight: 1.5 }}>
        ※ macOS 版は実機で十分にテストできていないため、プレビュー版です（未署名）。
      </p>
    </div>
  );
}
