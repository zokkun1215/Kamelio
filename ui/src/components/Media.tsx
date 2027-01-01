import React from "react";
import { getMediaBatch } from "../backend";
import { reportQuiet } from "../format";
import { forgetMediaBlobUrl, mediaBlobForUrl } from "../mediaObjectUrls";
import {
  invalidateAutoModerationCache,
  releaseImageSafetySession,
  screenPublicImage,
  subscribeAutoModerationInvalidation,
  verdictSummaryText,
  type ImageScreenVerdict,
} from "../moderation/imageSafety";
import { Icon } from "./Icon";
import { useDialogFocus } from "../dialogFocus";

// 暗号化添付(画像)の表示。参照からホストが取得・復号した表示用 URL
// (object URL またはデータ URL)を画面の寿命の間だけメモリに持つ(ロックで画面ごと破棄される)。
//
// 取得は単発ではなくバッチ: 画面内に入った参照を短い待機(40ms)で集め、1 回の
// コマンドでまとめて取る。エンジン側で目録・断片の往復が画像をまたいで束ねられるため、
// 画像ごとの逐次往復よりはるかに少ない往復で済む(ブラウザ版は特に顕著)。

interface CachedMedia {
  url: string;
  bytes: number;
}

const cache = new Map<string, CachedMedia>();
const inflight = new Map<string, Promise<string>>();
/** 表示中の Media が参照している参照のピン数(退避で使用中 URL を消さない)。 */
const pinnedRefs = new Map<string, number>();
/** バイト上限と件数上限の両方で LRU 退避する(以前は 200 件だけでバイト上限なし)。 */
const MAX_CACHE_BYTES = 48 * 1024 * 1024;
const MAX_CACHE_ENTRIES = 200;
let cacheBytes = 0;
let cacheGen = 0;

/** object URL は参照カウントされないので、キャッシュから外すときに解放する。 */
function releaseUrl(url: string) {
  if (url.startsWith("blob:")) {
    forgetMediaBlobUrl(url);
    URL.revokeObjectURL(url);
  }
}

function urlBytes(url: string): number {
  const blob = mediaBlobForUrl(url);
  if (blob) return blob.size;
  // data URL は文字列長を近似サイズとして扱う。
  return url.length;
}

function cacheOverLimit(): boolean {
  return cache.size > MAX_CACHE_ENTRIES || cacheBytes > MAX_CACHE_BYTES;
}

function deleteCacheEntry(ref: string) {
  const entry = cache.get(ref);
  if (!entry) return;
  cache.delete(ref);
  cacheBytes = Math.max(0, cacheBytes - entry.bytes);
  releaseUrl(entry.url);
}

/** 使用されたエントリを LRU の末尾へ移動する。 */
function touchCacheEntry(ref: string) {
  const entry = cache.get(ref);
  if (!entry) return;
  cache.delete(ref);
  cache.set(ref, entry);
}

function pinMediaRef(ref: string) {
  pinnedRefs.set(ref, (pinnedRefs.get(ref) ?? 0) + 1);
}

function unpinMediaRef(ref: string) {
  const next = (pinnedRefs.get(ref) ?? 0) - 1;
  if (next > 0) pinnedRefs.set(ref, next);
  else pinnedRefs.delete(ref);
  evictOverflow();
}

/**
 * 表示外の処理(画像ハッシュ計算・コピー等)で URL を使う間、LRU で追い出されて
 * revoke されないように固定する。返り値を呼ぶと解除する。
 */
export function retainMediaReference(ref: string): () => void {
  pinMediaRef(ref);
  let released = false;
  return () => {
    if (released) return;
    released = true;
    unpinMediaRef(ref);
  };
}

function evictOverflow() {
  if (!cacheOverLimit()) return;
  // 挿入順(LRU)に走査し、表示中でないものから捨てる。
  for (const ref of [...cache.keys()]) {
    if (!cacheOverLimit()) break;
    if ((pinnedRefs.get(ref) ?? 0) > 0) continue;
    deleteCacheEntry(ref);
  }
}

// バッチ収集: 参照 → 待っている解決側、と未送出の参照の集合。
const waiters = new Map<string, Array<{ resolve: (url: string) => void; reject: (e: Error) => void }>>();
const pendingRefs = new Set<string>();
let flushTimer: ReturnType<typeof setTimeout> | undefined;

/** 1 バッチに載せる参照数の上限(エンジン側の上限 16 より手前で切る)。 */
const MAX_BATCH_REFS = 12;
/** 画面内に入ったタイミングのばらつきを束ねる待機時間。 */
const BATCH_WINDOW_MS = 40;

function scheduleFlush() {
  if (flushTimer !== undefined) return;
  flushTimer = setTimeout(() => {
    flushTimer = undefined;
    void flushBatch();
  }, BATCH_WINDOW_MS);
}

async function flushBatch() {
  const refs = [...pendingRefs].slice(0, MAX_BATCH_REFS);
  if (refs.length === 0) return;
  for (const r of refs) pendingRefs.delete(r);
  // 残りは次のバッチへ(別コマンドになるので、ワーカーの占有が長引きすぎない)。
  if (pendingRefs.size > 0) scheduleFlush();
  const gen = cacheGen;
  // このバッチの待ち手を先に確保しておく。await 中に clearMediaCache と新しい load が
  // 走っても、古いバッチが新しい世代の待ち手を奪わないようにする。
  const taken = new Map<string, Array<{ resolve: (url: string) => void; reject: (e: Error) => void }>>();
  for (const r of refs) {
    const ws = waiters.get(r);
    if (ws) {
      waiters.delete(r);
      taken.set(r, ws);
    }
  }
  let results: Record<string, string | null>;
  try {
    results = await getMediaBatch(refs);
  } catch (e) {
    reportQuiet("getMediaBatch", e);
    results = {};
  }
  for (const r of refs) {
    const ws = taken.get(r) ?? [];
    const url = results[r] ?? null;
    const stale = gen !== cacheGen;
    if (url && !stale) {
      deleteCacheEntry(r);
      const bytes = urlBytes(url);
      cache.set(r, { url, bytes });
      cacheBytes += bytes;
      evictOverflow();
      for (const w of ws) w.resolve(url);
    } else {
      // キャッシュが切り替わっていたら object URL は使わずに解放する。
      if (url) releaseUrl(url);
      for (const w of ws) {
        w.reject(new Error(stale ? "media cache cleared" : "media not found"));
      }
    }
  }
}

function load(ref: string): Promise<string> {
  const hit = cache.get(ref);
  if (hit) {
    touchCacheEntry(ref);
    return Promise.resolve(hit.url);
  }
  let p = inflight.get(ref);
  if (!p) {
    p = new Promise<string>((resolve, reject) => {
      const arr = waiters.get(ref) ?? [];
      arr.push({ resolve, reject });
      waiters.set(ref, arr);
      pendingRefs.add(ref);
      scheduleFlush();
    }).finally(() => {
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

/** 復号済みメディア URL を取得(キャッシュ再利用)。 */
export function loadMediaUrl(ref: string): Promise<string> {
  return load(ref);
}

/** ロック時に復号済みの画像と進行中の取得を捨てる。 */
export function clearMediaCache() {
  cacheGen += 1;
  for (const entry of cache.values()) releaseUrl(entry.url);
  cache.clear();
  cacheBytes = 0;
  pinnedRefs.clear();
  inflight.clear();
  // 未送出の参照を捨て、待っている側を失敗にする(世代が変わるので送出済みの分は
  // 解決時に捨てられる)。
  pendingRefs.clear();
  if (flushTimer !== undefined) {
    clearTimeout(flushTimer);
    flushTimer = undefined;
  }
  for (const ws of waiters.values()) {
    for (const w of ws) w.reject(new Error("media cache cleared"));
  }
  waiters.clear();
  invalidateAutoModerationCache();
  releaseImageSafetySession();
}

/** 公開画像のローカル自動モデレーション(PDQ + ONNX)結果を返すフック。 */
export function useScreenedImage(
  refStr: string | null | undefined,
  url: string | null | undefined,
  moderate: boolean,
): { checking: boolean; verdict: ImageScreenVerdict } {
  const shouldCheck = moderate && !!refStr && !!url && !isVideoRef(refStr);
  const [epoch, setEpoch] = React.useState(0);
  const [state, setState] = React.useState<{
    key: string;
    checking: boolean;
    verdict: ImageScreenVerdict;
  }>(() => ({
    key: "",
    checking: shouldCheck,
    verdict: { action: "allow" },
  }));

  React.useEffect(() => {
    if (!moderate) return;
    return subscribeAutoModerationInvalidation(() => setEpoch((n) => n + 1));
  }, [moderate]);

  React.useEffect(() => {
    if (!shouldCheck || !refStr || !url) {
      setState({ key: "", checking: false, verdict: { action: "allow" } });
      return;
    }
    const key = `${refStr}|${epoch}`;
    let alive = true;
    setState({ key, checking: true, verdict: { action: "allow" } });
    // 判定は fail-open(エラーでは表示側に倒す)。catch がないと checking のまま
    // 画像が永久に出ない。
    screenPublicImage(refStr, url)
      .then((verdict) => {
        if (alive) setState({ key, checking: false, verdict });
      })
      .catch(() => {
        if (alive) setState({ key, checking: false, verdict: { action: "allow" } });
      });
    return () => {
      alive = false;
    };
  }, [shouldCheck, refStr, url, epoch]);

  if (!shouldCheck) {
    return { checking: false, verdict: { action: "allow" } };
  }
  const currentKey = `${refStr}|${epoch}`;
  if (state.key !== currentKey) {
    return { checking: true, verdict: { action: "allow" } };
  }
  return { checking: state.checking, verdict: state.verdict };
}

export function useMedia(ref?: string | null): { url: string | null; failed: boolean } {
  const key = ref ?? null;
  const [state, setState] = React.useState<{
    ref: string | null;
    url: string | null;
    failed: boolean;
  }>(() => ({
    ref: key,
    url: key ? (cache.get(key)?.url ?? null) : null,
    failed: false,
  }));
  // 表示中の参照をピンして、LRU 退避で使用中の object URL を revoke しないようにする。
  React.useEffect(() => {
    if (!ref) return;
    pinMediaRef(ref);
    return () => unpinMediaRef(ref);
  }, [ref]);
  React.useEffect(() => {
    if (!ref) {
      setState({ ref: null, url: null, failed: false });
      return;
    }
    let alive = true;
    const hit = cache.get(ref);
    if (hit) {
      touchCacheEntry(ref);
      setState({ ref, url: hit.url, failed: false });
      return;
    }
    setState({ ref, url: null, failed: false });
    load(ref)
      .then((url) => alive && setState({ ref, url, failed: false }))
      .catch((e) => {
        reportQuiet("getMedia", e);
        if (alive) setState({ ref, url: null, failed: true });
      });
    return () => {
      alive = false;
    };
  }, [ref]);
  // ref が切り替わった描画では、前の ref の URL を返さない(画像モデレーションが
  // 別画像の判定をキャッシュするのを防ぐ)。effect 完了後に新しい URL を返す。
  if (state.ref !== key) {
    return { url: null, failed: false };
  }
  return { url: state.url, failed: state.failed };
}

function Lightbox({ url, alt, onClose }: { url: string; alt?: string; onClose: () => void }) {
  const dialogRef = React.useRef<HTMLDivElement>(null);
  useDialogFocus(true, dialogRef);
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div
      ref={dialogRef}
      tabIndex={-1}
      role="dialog"
      aria-modal="true"
      aria-label="画像"
      onClick={(e) => {
        e.stopPropagation();
        onClose();
      }}
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 700,
        backgroundColor: "rgba(0,0,0,0.9)",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        gap: 12,
        padding: 16,
      }}
    >
      <button
        type="button"
        aria-label="閉じる"
        onClick={(e) => {
          e.stopPropagation();
          onClose();
        }}
        style={{ position: "absolute", top: 12, left: 12, background: "rgba(0,0,0,0.6)", border: "none", borderRadius: "var(--radius-pill)", padding: 8, color: "#fff", cursor: "pointer", display: "flex" }}
      >
        <Icon name="close" size={20} />
      </button>
      {/* 動画はタイルでその場で再生するので、拡大表示は画像だけ。 */}
      <img src={url} alt={alt || ""} style={{ maxWidth: "100%", maxHeight: alt ? "82vh" : "100%", objectFit: "contain" }} onClick={(e) => e.stopPropagation()} />
      {alt && (
        <div
          onClick={(e) => e.stopPropagation()}
          style={{
            maxWidth: 640,
            maxHeight: "25vh",
            overflowY: "auto",
            padding: "8px 14px",
            borderRadius: "var(--radius-card)",
            backgroundColor: "rgba(22, 24, 28, 0.92)",
            color: "#e7e9ea",
            fontSize: 13,
            lineHeight: 1.5,
            wordBreak: "break-word",
          }}
        >
          <strong style={{ marginRight: 6, fontSize: 11, opacity: 0.75 }}>ALT</strong>
          {alt}
        </div>
      )}
    </div>
  );
}

/** データ URL が動画か。 */
export function isVideo(url: string): boolean {
  return url.startsWith("data:video/");
}

/** 参照(km1|<mime>|...)の種類が動画か。表示用 URL が blob 化されていても判定できる。 */
export function isVideoRef(refStr: string): boolean {
  return refStr.startsWith("km1|video/");
}

/** 添付の中身(画像・動画)をそのまま出す。 */
export function MediaPreview({ src, style }: { src: string; style?: React.CSSProperties }) {
  return isVideo(src) ? (
    <video src={src} muted playsInline controls style={{ width: "100%", height: "100%", objectFit: "cover", display: "block", ...style }} />
  ) : (
    <img src={src} alt="" style={{ width: "100%", height: "100%", objectFit: "cover", display: "block", ...style }} />
  );
}

function MediaTile({ refStr, alt, height, moderate }: { refStr: string; alt?: string; height: number; moderate: boolean }) {
  const { ref, inView } = useInView(hasCachedMedia(refStr));
  const { url, failed } = useMedia(inView ? refStr : null);
  const { checking, verdict } = useScreenedImage(refStr, url, moderate);
  const [revealed, setRevealed] = React.useState(false);
  const [open, setOpen] = React.useState(false);
  const [showAlt, setShowAlt] = React.useState(false);
  const verdictKey =
    verdict.action === "allow" ? "allow" : `${verdict.action}:${verdict.reason}`;

  React.useEffect(() => {
    setRevealed(false);
    setOpen(false);
    setShowAlt(false);
  }, [refStr, verdictKey]);

  React.useEffect(() => {
    if (!showAlt) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setShowAlt(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [showAlt]);

  if (url && isVideoRef(refStr)) {
    // 動画はその場で再生する(拡大表示はしない)。
    return (
      <div ref={ref} onClick={(e) => e.stopPropagation()} style={{ width: "100%", height, background: "#000" }}>
        <video src={url} controls playsInline preload="metadata" style={{ width: "100%", height: "100%", objectFit: "contain", display: "block" }} />
      </div>
    );
  }

  if (url && !checking && (verdict.action === "hide" || (verdict.action === "fold" && !revealed))) {
    const label = verdictSummaryText(verdict);
    return (
      <div
        ref={ref}
        onClick={(e) => e.stopPropagation()}
        style={{
          width: "100%",
          height,
          background: "var(--surface)",
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          gap: 8,
          padding: 12,
          textAlign: "center",
          color: "var(--text-secondary)",
          fontSize: 12,
        }}
      >
        <Icon name="shield" size={20} />
        <div>{label}</div>
        {verdict.action === "fold" ? (
          <button
            type="button"
            className="btn-outline"
            style={{ fontSize: 12, padding: "4px 12px" }}
            onClick={(e) => {
              e.stopPropagation();
              setRevealed(true);
            }}
          >
            表示する
          </button>
        ) : (
          <div style={{ fontSize: 12, opacity: 0.75 }}>モデレーション設定により非表示</div>
        )}
      </div>
    );
  }

  const readyUrl = url && !checking ? url : null;
  return (
    <div style={{ position: "relative", width: "100%", height }}>
      <button
        ref={ref}
        type="button"
        aria-label={alt ? `画像を拡大（${alt}）` : "画像を拡大"}
        disabled={!readyUrl}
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
          cursor: readyUrl ? "zoom-in" : "default",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          color: "var(--text-secondary)",
          fontSize: 13,
          overflow: "hidden",
        }}
      >
        {readyUrl ? (
          <img src={readyUrl} alt={alt || ""} style={{ width: "100%", height: "100%", objectFit: "cover", display: "block" }} />
        ) : failed ? (
          "画像を読み込めませんでした"
        ) : (
          <span className="skeleton" style={{ width: "100%", height: "100%", borderRadius: 0 }} />
        )}
      </button>
      {readyUrl && alt && (
        <>
          <button
            type="button"
            aria-label={showAlt ? "画像の説明（ALT）を閉じる" : "画像の説明（ALT）を表示"}
            title={showAlt ? "画像の説明（ALT）を閉じる" : "画像の説明（ALT）を表示"}
            aria-expanded={showAlt}
            onClick={(e) => {
              e.stopPropagation();
              setShowAlt((v) => !v);
            }}
            style={{
              position: "absolute",
              left: 8,
              bottom: 8,
              padding: "2px 6px",
              borderRadius: "var(--radius-control)",
              border: "none",
              background: "rgba(15, 20, 25, 0.8)",
              color: "#fff",
              fontSize: 11,
              fontWeight: 700,
              cursor: "pointer",
            }}
          >
            ALT
          </button>
          {showAlt && (
            <div
              onClick={(e) => e.stopPropagation()}
              style={{
                position: "absolute",
                inset: 0,
                background: "rgba(15, 20, 25, 0.92)",
                color: "#e7e9ea",
                padding: 12,
                fontSize: 13,
                lineHeight: 1.45,
                overflowY: "auto",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, marginBottom: 4 }}>
                <span style={{ fontSize: 11, fontWeight: 700, opacity: 0.75 }}>画像の説明（ALT）</span>
                <button
                  type="button"
                  aria-label="画像の説明を閉じる"
                  onClick={(e) => {
                    e.stopPropagation();
                    setShowAlt(false);
                  }}
                  style={{ background: "none", border: "none", color: "#e7e9ea", cursor: "pointer", padding: 2, display: "flex" }}
                >
                  <Icon name="close" size={14} />
                </button>
              </div>
              <div style={{ wordBreak: "break-word" }}>{alt}</div>
            </div>
          )}
        </>
      )}
      {open && readyUrl && <Lightbox url={readyUrl} alt={alt} onClose={() => setOpen(false)} />}
    </div>
  );
}

/** プロフィールのヘッダー画像(無ければ単色)。 */
export function ProfileBanner({ headerRef, src }: { headerRef?: string | null; src?: string | null }) {
  const { url } = useMedia(src ? null : headerRef || null);
  const { checking, verdict } = useScreenedImage(headerRef, url, !src && !!headerRef);
  const shown = src || (!checking && verdict.action === "allow" ? url : null);
  return (
    <div style={{ height: 200, backgroundColor: "var(--banner-bg)", overflow: "hidden" }}>
      {shown && !isVideo(shown) && <img src={shown} alt="" style={{ width: "100%", height: "100%", objectFit: "cover", display: "block" }} />}
    </div>
  );
}

/** 投稿・メッセージに添付された画像(1〜4 枚)。公開投稿ではローカル自動モデレーションを適用する。 */
export function MediaGrid({
  atts,
  alts,
  maxHeight = 290,
  moderate = true,
}: {
  atts: string[];
  alts?: string[];
  maxHeight?: number;
  /** 公開投稿の添付は true(既定)。E2EE DM では false を指定する。 */
  moderate?: boolean;
}) {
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
        borderRadius: "var(--radius-card)",
        overflow: "hidden",
        border: "1px solid var(--border)",
        marginTop: 12,
      }}
    >
      {atts.slice(0, 4).map((a, i) => (
        <div key={`${a}-${i}`} style={{ gridColumn: n === 3 && i === 0 ? "span 2" : undefined }}>
          <MediaTile refStr={a} alt={alts?.[i]} height={h} moderate={moderate} />
        </div>
      ))}
    </div>
  );
}

export { prepareAvatar, prepareImage, prepareMedia } from "../image-prepare";
