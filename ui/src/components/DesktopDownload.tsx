import React from "react";
import { runtime } from "../transport";

// /updates/latest.json はリリーススクリプトが出す更新マニフェスト。
// まだリリースが無い・別オリジンで配信している場合はリンク自体を出さない。
interface UpdateManifest {
  version?: unknown;
  platforms?: unknown;
}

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

/** web 版の入り口画面に出すデスクトップ版ダウンロードリンク(/updates/ はリリースごとに生成されるダウンロードページ)。 */
export function DesktopDownloadLink() {
  const [version, setVersion] = React.useState<string | null>(null);
  React.useEffect(() => {
    if (runtime() !== "web") return;
    let alive = true;
    fetchDesktopVersion().then((v) => {
      if (alive && v) setVersion(v);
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
        border: "1px solid var(--text-secondary)",
        borderRadius: 12,
        maxWidth: 340,
        textAlign: "left",
      }}
    >
      <div style={{ fontSize: 14, fontWeight: 700 }}>パソコンではデスクトップ版がおすすめです</div>
      <p style={{ fontSize: 12, color: "var(--text-secondary)", margin: "4px 0 10px", lineHeight: "17px" }}>
        アプリを閉じてもメッセージの受信や通知ができ、ブラウザのデータ削除でアカウント情報が消える心配もありません。Tor による匿名通信にも対応しています。
      </p>
      <a
        href="/updates/"
        target="_blank"
        rel="noreferrer"
        style={{
          display: "inline-block",
          background: "var(--blue)",
          color: "#fff",
          borderRadius: 9999,
          padding: "8px 18px",
          fontSize: 14,
          fontWeight: 700,
          textDecoration: "none",
        }}
      >
        ダウンロード (v{version})
      </a>
    </div>
  );
}
