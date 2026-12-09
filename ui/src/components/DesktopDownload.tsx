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
    <div style={{ marginTop: 24, fontSize: 13 }}>
      <a href="/updates/" target="_blank" rel="noreferrer" style={{ color: "var(--blue)" }}>
        デスクトップ版 (v{version}) をダウンロード
      </a>
    </div>
  );
}
