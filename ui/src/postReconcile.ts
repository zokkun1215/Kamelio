import type { PostInfo } from "./backend";

/**
 * 再取得した投稿一覧で、内容が同じ投稿は前のオブジェクトを再利用する。
 *
 * タイムラインは定期取得のたびに全投稿が新しいオブジェクトとして届くため、
 * そのまま state に入れると React.memo の PostCard が内容未変更でも全部再描画される。
 * 同じ内容なら参照を保ち、実際に変わったカードだけ描画し直す。
 */
export function samePost(a: PostInfo, b: PostInfo): boolean {
  if (a === b) return true;
  if (
    a.id !== b.id ||
    a.key !== b.key ||
    a.author !== b.author ||
    a.author_name !== b.author_name ||
    a.author_avatar !== b.author_avatar ||
    a.body !== b.body ||
    a.at !== b.at ||
    a.from_me !== b.from_me ||
    a.reply_to !== b.reply_to ||
    a.repost_of !== b.repost_of ||
    a.like_count !== b.like_count ||
    a.reply_count !== b.reply_count ||
    a.repost_count !== b.repost_count ||
    a.liked !== b.liked ||
    a.reposted !== b.reposted ||
    a.bookmarked !== b.bookmarked ||
    a.verified !== b.verified ||
    a.undelivered !== b.undelivered
  ) {
    return false;
  }
  // atts / alt_texts / mentions / moderation / poll など残りの項目は、
  // 将来フィールドが増えても比較漏れしないよう丸ごと比べる。
  return JSON.stringify(a) === JSON.stringify(b);
}

/** 新しい一覧を、前の一覧と同一内容の投稿オブジェクトを保ったまま反映する。 */
export function reconcilePosts(
  prev: PostInfo[] | null | undefined,
  next: PostInfo[],
): PostInfo[] {
  if (!prev || prev.length === 0) return next;
  const byKey = new Map<string, PostInfo>();
  for (const p of prev) byKey.set(p.key, p);
  let same = prev.length === next.length;
  const out = next.map((p, i) => {
    const old = byKey.get(p.key);
    if (old && samePost(old, p)) {
      if (prev[i] !== old) same = false;
      return old;
    }
    same = false;
    return p;
  });
  return same ? prev : out;
}

/**
 * 「みんな」で「さらに読み込む」を押した後の定期更新用:
 * 新着を先頭に足し、既存の続きの位置は保ちつつ、最初のページの内容が
 * 変わっていればその投稿だけ差し替える。
 */
export function mergeExtendedPosts(
  prev: PostInfo[] | null | undefined,
  firstPage: PostInfo[],
): PostInfo[] {
  if (!prev || prev.length === 0) return firstPage;
  const fresh = new Map<string, PostInfo>();
  for (const p of firstPage) fresh.set(p.key, p);
  const seen = new Set<string>();
  let changed = false;
  const kept = prev.map((old) => {
    seen.add(old.key);
    const updated = fresh.get(old.key);
    if (!updated) return old;
    if (samePost(old, updated)) return old;
    changed = true;
    return updated;
  });
  const added: PostInfo[] = [];
  for (const p of firstPage) {
    if (seen.has(p.key)) continue;
    seen.add(p.key);
    added.push(p);
  }
  if (added.length === 0 && !changed) return prev;
  return added.length === 0 ? kept : [...added, ...kept];
}
