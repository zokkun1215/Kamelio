// 同じ kamelio(同一オリジン)のスペース共有 URL を、外部ブラウザを経由せず
// アプリ内のルートへ遷移させるための解析。
// 例: https://kamelio.top/#/spaces/<roomId>?link=<token>&k=<secret>
//     https://kamelio.top/#/spaces/<roomId>?invite=<token>

const SPACE_PATH = /^\/spaces\/([^/]+)$/;
const SPACE_QUERY_KEYS = ["invite", "link", "k"] as const;

export function spaceRouteFromUrl(rawUrl: string, currentOrigin: string): string | null {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  let origin: string;
  try {
    origin = new URL(currentOrigin).origin;
  } catch {
    return null;
  }
  if (url.origin !== origin) return null;
  if (!url.hash.startsWith("#/") || url.hash.includes("#", 2)) return null;
  const inner = url.hash.slice(1);
  const qIndex = inner.indexOf("?");
  const path = qIndex >= 0 ? inner.slice(0, qIndex) : inner;
  const query = qIndex >= 0 ? inner.slice(qIndex + 1) : "";
  const match = SPACE_PATH.exec(path);
  if (!match) return null;
  let roomId: string;
  try {
    roomId = decodeURIComponent(match[1]);
  } catch {
    return null;
  }
  if (!roomId || roomId.length > 128 || /[\u0000-\u001f\u007f/]/.test(roomId)) return null;
  const params = new URLSearchParams(query);
  const out = new URLSearchParams();
  for (const key of SPACE_QUERY_KEYS) {
    const value = params.get(key);
    if (value) out.set(key, value);
  }
  const qs = out.toString();
  return `/spaces/${encodeURIComponent(roomId)}${qs ? `?${qs}` : ""}`;
}
