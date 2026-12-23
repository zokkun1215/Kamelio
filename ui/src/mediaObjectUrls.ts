// Web 版が復号済みメディアを object URL にしたとき、元の Blob も覚えておく。
// ページの CSP(connect-src 'self' http: https: ...)では blob: への fetch が拒否される
// ため、クリップボードへの画像コピーなどはこの対応表から直接 Blob を取る。

const mediaBlobs = new Map<string, Blob>();
// Media 側の LRU キャッシュ(最大 200 件)より少し多い程度に抑え、退避し損ねた
// Blob が無制限に残らないようにする。
const MAX_TRACKED_OBJECT_URLS = 256;

/** object URL を作ったら Blob を登録し、同じ URL を返す。 */
export function rememberMediaBlobUrl(url: string, blob: Blob): string {
  if (url.startsWith("blob:")) {
    mediaBlobs.delete(url);
    mediaBlobs.set(url, blob);
    while (mediaBlobs.size > MAX_TRACKED_OBJECT_URLS) {
      const oldest = mediaBlobs.keys().next().value;
      if (typeof oldest !== "string") break;
      mediaBlobs.delete(oldest);
    }
  }
  return url;
}

export function mediaBlobForUrl(url: string): Blob | undefined {
  return mediaBlobs.get(url);
}

/** object URL を revoke するときに登録も外す。 */
export function forgetMediaBlobUrl(url: string): void {
  mediaBlobs.delete(url);
}
