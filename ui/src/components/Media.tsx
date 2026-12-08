import React from "react";
import { getMedia, runtime } from "../backend";
import { reportQuiet } from "../format";
import { Icon } from "./Icon";

// 暗号化添付(画像)の表示。参照からホストが取得・復号したデータ URL を
// 画面の寿命の間だけメモリに持つ(ロックで画面ごと破棄される)。
// 同時取得数を制限してタイムライン描画時の帯域・Worker キュー詰まりを防ぐ。

const cache = new Map<string, string>();
const inflight = new Map<string, Promise<string>>();
let cacheGen = 0;
let activeFetches = 0;
const fetchQueue: Array<{ run: () => void; cancel: () => void }> = [];

function maxConcurrentMedia(): number {
  return runtime() === "web" ? 2 : 4;
}

function scheduleMedia<T>(fn: () => Promise<T>, gen: number): Promise<T> {
  if (gen !== cacheGen) return Promise.reject(new Error("media cache cleared"));
  return new Promise<T>((resolve, reject) => {
    const run = () => {
      if (gen !== cacheGen) {
        reject(new Error("media cache cleared"));
        return;
      }
      activeFetches += 1;
      fn()
        .then(resolve, reject)
        .finally(() => {
          activeFetches -= 1;
          const next = fetchQueue.shift();
          if (next) next.run();
        });
    };
    if (activeFetches < maxConcurrentMedia()) run();
    else fetchQueue.push({ run, cancel: () => reject(new Error("media cache cleared")) });
  });
}

function load(ref: string): Promise<string> {
  const hit = cache.get(ref);
  if (hit) return Promise.resolve(hit);
  let p = inflight.get(ref);
  if (!p) {
    const gen = cacheGen;
    p = scheduleMedia(() => getMedia(ref), gen)
      .then((url) => {
        if (gen !== cacheGen) throw new Error("media cache cleared");
        cache.set(ref, url);
        // 上限を超えたら古いものから捨てる(Map は挿入順)。
        while (cache.size > 200) {
          const first = cache.keys().next().value;
          if (first === undefined) break;
          cache.delete(first);
        }
        return url;
      })
      .finally(() => {
        if (inflight.get(ref) === p) inflight.delete(ref);
      });
    inflight.set(ref, p);
  }
  return p;
}

/** 要素が画面内(前後 300px 以内)に入ったかを監視する(遅延取得用)。 */
export function useInView(alreadyCached = false): { ref: React.RefCallback<Element>; inView: boolean } {
  const [inView, setInView] = React.useState(alreadyCached || typeof IntersectionObserver === "undefined");
  const observerRef = React.useRef<IntersectionObserver | null>(null);
  const ref = React.useCallback(
    (node: Element | null) => {
      if (observerRef.current) {
        observerRef.current.disconnect();
        observerRef.current = null;
      }
      if (!node || inView || typeof IntersectionObserver === "undefined") return;
      const obs = new IntersectionObserver(
        (entries) => {
          if (entries.some((e) => e.isIntersecting)) {
            setInView(true);
            obs.disconnect();
          }
        },
        { rootMargin: "300px" },
      );
      obs.observe(node);
      observerRef.current = obs;
    },
    [inView],
  );
  React.useEffect(() => () => observerRef.current?.disconnect(), []);
  return { ref, inView };
}

/** 参照が既にメモリキャッシュにあるか。 */
export function hasCachedMedia(ref?: string | null): boolean {
  return !!ref && cache.has(ref);
}

/** ロック時に復号済みの画像と進行中の取得を捨てる。 */
export function clearMediaCache() {
  cacheGen += 1;
  cache.clear();
  inflight.clear();
  const pending = fetchQueue.splice(0);
  for (const job of pending) job.cancel();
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
  const { ref, inView } = useInView(hasCachedMedia(refStr));
  const { url, failed } = useMedia(inView ? refStr : null);
  const [open, setOpen] = React.useState(false);
  if (url && isVideo(url)) {
    // 動画はその場で再生する(拡大表示はしない)。
    return (
      <div ref={ref} onClick={(e) => e.stopPropagation()} style={{ width: "100%", height, background: "#000" }}>
        <video src={url} controls playsInline preload="metadata" style={{ width: "100%", height: "100%", objectFit: "contain", display: "block" }} />
      </div>
    );
  }
  return (
    <>
      <button
        ref={ref}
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
        <div key={`${a}-${i}`} style={{ gridColumn: n === 3 && i === 0 ? "span 2" : undefined }}>
          <MediaTile refStr={a} height={h} />
        </div>
      ))}
    </div>
  );
}

export { prepareAvatar, prepareImage, prepareMedia } from "../image-prepare";
