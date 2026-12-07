import React from "react";
import { getMedia } from "../backend";
import { reportQuiet } from "../format";
import { Icon } from "./Icon";

// 暗号化添付(画像)の表示。参照からホストが取得・復号したデータ URL を
// 画面の寿命の間だけメモリに持つ(ロックで画面ごと破棄される)。

const cache = new Map<string, string>();
const inflight = new Map<string, Promise<string>>();

function load(ref: string): Promise<string> {
  const hit = cache.get(ref);
  if (hit) return Promise.resolve(hit);
  let p = inflight.get(ref);
  if (!p) {
    p = getMedia(ref)
      .then((url) => {
        cache.set(ref, url);
        // 上限を超えたら古いものから捨てる(Map は挿入順)。
        while (cache.size > 200) {
          const first = cache.keys().next().value;
          if (first === undefined) break;
          cache.delete(first);
        }
        return url;
      })
      .finally(() => inflight.delete(ref));
    inflight.set(ref, p);
  }
  return p;
}

/** ロック時に復号済みの画像を捨てる。 */
export function clearMediaCache() {
  cache.clear();
}

export function useMedia(ref?: string | null): { url: string | null; failed: boolean } {
  const [state, setState] = React.useState<{ url: string | null; failed: boolean }>(() => ({
    url: ref ? (cache.get(ref) ?? null) : null,
    failed: false,
  }));
  React.useEffect(() => {
    if (!ref) {
      setState({ url: null, failed: false });
      return;
    }
    let alive = true;
    const hit = cache.get(ref);
    if (hit) {
      setState({ url: hit, failed: false });
      return;
    }
    setState({ url: null, failed: false });
    load(ref)
      .then((url) => alive && setState({ url, failed: false }))
      .catch((e) => {
        reportQuiet("getMedia", e);
        if (alive) setState({ url: null, failed: true });
      });
    return () => {
      alive = false;
    };
  }, [ref]);
  return state;
}

function Lightbox({ url, onClose }: { url: string; onClose: () => void }) {
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="画像"
      onClick={onClose}
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 700,
        backgroundColor: "rgba(0,0,0,0.9)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: 16,
      }}
    >
      <button
        type="button"
        aria-label="閉じる"
        onClick={onClose}
        style={{ position: "absolute", top: 12, left: 12, background: "rgba(0,0,0,0.6)", border: "none", borderRadius: 999, padding: 8, color: "#fff", cursor: "pointer", display: "flex" }}
      >
        <Icon name="close" size={20} />
      </button>
      {/* 動画はタイルでその場で再生するので、拡大表示は画像だけ。 */}
      <img src={url} alt="" style={{ maxWidth: "100%", maxHeight: "100%", objectFit: "contain" }} onClick={(e) => e.stopPropagation()} />
    </div>
  );
}

/** データ URL が動画か。 */
export function isVideo(url: string): boolean {
  return url.startsWith("data:video/");
}

/** 添付の中身(画像・動画)をそのまま出す。 */
export function MediaPreview({ src, style }: { src: string; style?: React.CSSProperties }) {
  return isVideo(src) ? (
    <video src={src} muted playsInline controls style={{ width: "100%", height: "100%", objectFit: "cover", display: "block", ...style }} />
  ) : (
    <img src={src} alt="" style={{ width: "100%", height: "100%", objectFit: "cover", display: "block", ...style }} />
  );
}

function MediaTile({ refStr, height }: { refStr: string; height: number }) {
  const { url, failed } = useMedia(refStr);
  const [open, setOpen] = React.useState(false);
  if (url && isVideo(url)) {
    // 動画はその場で再生する(拡大表示はしない)。
    return (
      <div onClick={(e) => e.stopPropagation()} style={{ width: "100%", height, background: "#000" }}>
        <video src={url} controls playsInline preload="metadata" style={{ width: "100%", height: "100%", objectFit: "contain", display: "block" }} />
      </div>
    );
  }
  return (
    <>
      <button
        type="button"
        aria-label="画像を拡大"
        disabled={!url}
        onClick={(e) => {
          e.stopPropagation();
          setOpen(true);
        }}
        style={{
          width: "100%",
          height,
          padding: 0,
          border: "none",
          background: "var(--surface)",
          cursor: url ? "zoom-in" : "default",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          color: "var(--text-secondary)",
          fontSize: 13,
          overflow: "hidden",
        }}
      >
        {url ? (
          <img src={url} alt="" style={{ width: "100%", height: "100%", objectFit: "cover", display: "block" }} />
        ) : failed ? (
          "画像を読み込めませんでした"
        ) : (
          <span className="skeleton" style={{ width: "100%", height: "100%", borderRadius: 0 }} />
        )}
      </button>
      {open && url && <Lightbox url={url} onClose={() => setOpen(false)} />}
    </>
  );
}

/** プロフィールのヘッダー画像(無ければ単色)。 */
export function ProfileBanner({ headerRef, src }: { headerRef?: string | null; src?: string | null }) {
  const { url } = useMedia(src ? null : headerRef || null);
  const shown = src || url;
  return (
    <div style={{ height: 200, backgroundColor: "#1a2633", overflow: "hidden" }}>
      {shown && !isVideo(shown) && <img src={shown} alt="" style={{ width: "100%", height: "100%", objectFit: "cover", display: "block" }} />}
    </div>
  );
}

/** 投稿・メッセージに添付された画像(1〜4 枚)。 */
export function MediaGrid({ atts, maxHeight = 290 }: { atts: string[]; maxHeight?: number }) {
  if (atts.length === 0) return null;
  const n = Math.min(atts.length, 4);
  const cols = n === 1 ? 1 : 2;
  const rows = n <= 2 ? 1 : 2;
  const h = n === 1 ? maxHeight : Math.floor(maxHeight / rows);
  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))`,
        gap: 2,
        borderRadius: 16,
        overflow: "hidden",
        border: "1px solid var(--border)",
        marginTop: 12,
      }}
    >
      {atts.slice(0, 4).map((a, i) => (
        <div key={a} style={{ gridColumn: n === 3 && i === 0 ? "span 2" : undefined }}>
          <MediaTile refStr={a} height={h} />
        </div>
      ))}
    </div>
  );
}

/**
 * 選んだ画像ファイルを、送れる大きさのデータ URL にする。
 * 小さな PNG/JPEG/GIF/WebP はそのまま(GIF のアニメーションを保つ)、
 * それ以外は長辺 `maxDim` 以下の JPEG に縮める(位置情報などのメタデータも落ちる)。
 */
export async function prepareImage(file: File, maxDim = 2048): Promise<string> {
  const allowed = ["image/png", "image/jpeg", "image/gif", "image/webp"];
  const readAsDataUrl = () =>
    new Promise<string>((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(String(r.result));
      r.onerror = () => reject(new Error("read failed"));
      r.readAsDataURL(file);
    });
  const raw = await readAsDataUrl();
  const img = await new Promise<HTMLImageElement>((resolve, reject) => {
    const i = new Image();
    i.onload = () => resolve(i);
    i.onerror = () => reject(new Error("この画像は読み込めません"));
    i.src = raw;
  });
  const fits = img.naturalWidth <= maxDim && img.naturalHeight <= maxDim;
  // JPEG は撮影位置などの EXIF を含みうるので、常に描き直して落とす。
  if (allowed.includes(file.type) && file.type !== "image/jpeg" && fits && file.size <= 1.5 * 1024 * 1024) {
    return raw;
  }
  const scale = Math.min(1, maxDim / Math.max(img.naturalWidth, img.naturalHeight));
  const canvas = document.createElement("canvas");
  canvas.width = Math.max(1, Math.round(img.naturalWidth * scale));
  canvas.height = Math.max(1, Math.round(img.naturalHeight * scale));
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("画像を変換できませんでした");
  ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
  return canvas.toDataURL("image/jpeg", 0.85);
}

/** 動画の上限(エンジンの添付の上限と同じ)。 */
export const MAX_VIDEO_BYTES = 12 * 1024 * 1024;
/** GIF をそのまま送る上限(アニメーションを保つ)。 */
const MAX_GIF_BYTES = 5 * 1024 * 1024;

/**
 * 選んだファイル(画像・動画)を送れるデータ URL にする。動画(MP4・WebM)と GIF は
 * そのまま、ほかの画像は `prepareImage` で整える。
 */
export async function prepareMedia(file: File): Promise<string> {
  const read = () =>
    new Promise<string>((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(String(r.result));
      r.onerror = () => reject(new Error("read failed"));
      r.readAsDataURL(file);
    });
  if (file.type === "video/mp4" || file.type === "video/webm") {
    if (file.size > MAX_VIDEO_BYTES) throw new Error("動画は 12 MB までです");
    return read();
  }
  if (file.type === "image/gif" && file.size <= MAX_GIF_BYTES) return read();
  return prepareImage(file);
}

/** アバター用: 中央を正方形に切り抜いて縮める。 */
export async function prepareAvatar(file: File, size = 400): Promise<string> {
  const src = await prepareImage(file, 2048);
  const img = await new Promise<HTMLImageElement>((resolve, reject) => {
    const i = new Image();
    i.onload = () => resolve(i);
    i.onerror = () => reject(new Error("この画像は読み込めません"));
    i.src = src;
  });
  const side = Math.min(img.naturalWidth, img.naturalHeight);
  const canvas = document.createElement("canvas");
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("画像を変換できませんでした");
  ctx.drawImage(img, (img.naturalWidth - side) / 2, (img.naturalHeight - side) / 2, side, side, 0, 0, size, size);
  return canvas.toDataURL("image/jpeg", 0.88);
}
