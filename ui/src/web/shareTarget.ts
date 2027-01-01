// Service Worker の Web Share Target が Cache Storage に置いた共有内容を取り出す。
// SW 側(public/sw.js の handleShareTarget)とキーの形を合わせる。

export interface SharedTargetPayload {
  text: string;
  files: File[];
}

interface ShareMeta {
  text?: unknown;
  url?: unknown;
  title?: unknown;
  files?: unknown;
}

// React StrictMode の二重マウントでも同一トークンの共有内容が消えないよう短時間メモ化する。
const recentConsumes = new Map<string, Promise<SharedTargetPayload | null>>();

export function consumeShareTarget(token: string): Promise<SharedTargetPayload | null> {
  if (!/^[0-9a-zA-Z-]{1,48}$/.test(token)) return Promise.resolve(null);
  const existing = recentConsumes.get(token);
  if (existing) return existing;
  const p = consumeShareTargetOnce(token);
  recentConsumes.set(token, p);
  setTimeout(() => {
    if (recentConsumes.get(token) === p) recentConsumes.delete(token);
  }, 5_000);
  return p;
}

async function consumeShareTargetOnce(token: string): Promise<SharedTargetPayload | null> {
  if (typeof caches === "undefined" || typeof window === "undefined") return null;
  let cache: Cache | null = null;
  const keysToDelete: string[] = [];
  try {
    cache = await caches.open("kamelio-share-inbox");
    const base = new URL("./", window.location.href).href;
    const metaKey = new URL(`__share/${token}/meta`, base).href;
    const metaRes = await cache.match(metaKey);
    if (!metaRes) return null;
    keysToDelete.push(metaKey);
    // 壊れた meta でも画像ファイルが残らないよう、トークン配下の既知キーを消す対象にしておく。
    for (let i = 0; i < 4; i += 1) {
      keysToDelete.push(new URL(`__share/${token}/file/${i}`, base).href);
    }
    const meta = (await metaRes.json()) as ShareMeta;
    const fileDescs = Array.isArray(meta.files) ? (meta.files as { name?: unknown; type?: unknown }[]) : [];
    const files: File[] = [];
    for (let i = 0; i < fileDescs.length && i < 4; i += 1) {
      const key = new URL(`__share/${token}/file/${i}`, base).href;
      const res = await cache.match(key);
      if (!res) continue;
      const desc = fileDescs[i] ?? {};
      const name = typeof desc.name === "string" && desc.name ? desc.name : `shared-${i}`;
      const type =
        typeof desc.type === "string" && desc.type
          ? desc.type
          : res.headers.get("content-type") || "application/octet-stream";
      const blob = await res.blob();
      files.push(new File([blob], name, { type }));
    }
    const rawText = typeof meta.text === "string" ? meta.text.trim() : "";
    const rawUrl = typeof meta.url === "string" ? meta.url.trim() : "";
    const rawTitle = typeof meta.title === "string" ? meta.title.trim() : "";
    const textParts: string[] = [];
    if (rawText) {
      textParts.push(rawText);
    } else if (rawTitle) {
      textParts.push(rawTitle);
    }
    if (rawUrl && !textParts.some((part) => part.includes(rawUrl))) {
      textParts.push(rawUrl);
    }
    const text = textParts.join(" ").trim();
    return { text, files };
  } catch {
    return null;
  } finally {
    if (cache) {
      await Promise.all([...new Set(keysToDelete)].map((k) => cache!.delete(k).catch(() => false)));
    }
  }
}
