import React from "react";
import { Avatar } from "./Avatar";
import { useScreenNavigate } from "./ScreenNavigation";
import { Button } from "./Button";
import { Icon } from "./Icon";
import { isVideoRef, loadMediaUrl, MediaGrid, retainMediaReference, useInView } from "./Media";
import { computePdqForImageUrl, invalidateAutoModerationCache, PDQ_MIN_QUALITY } from "../moderation/imageSafety";
import { modCategoryLabel } from "../moderation/categories";
import { ModerationReportFields } from "./ModerationReportFields";
import { RichText } from "./RichText";
import { copyPostContent } from "../copyPost";
import { OperatorBadge } from "./OperatorBadge";
import { onSessionReset, shortId, useUiStore } from "../store";
import { extractModListAccount, fallbackOnError, friendlyError, fullDateTime, logFailure, reltime } from "../format";
import { deletePost, getPost, listModListSubscriptions, modListAddTarget, modListAddTargets, muteAccount, muteThread, onModListSubChanged, pinPost, publishModFlag, reactPost, subscribeModList, syncModListsNow, toggleBookmark, unsubscribeModList, votePost, withdrawVote, type PollInfo, type PostInfo } from "../backend";

// DESIGN.md §4 Post Card + Action Icons 準拠

// 共有ブロックリスト購読状態の共有キャッシュ(カードごとの N+1 照会と二重クリックを防ぐ)。
let modListSubsLoaded = false;
let modListSubsFailed = false;
let modListSubsInflight: Promise<void> | null = null;
let modListSubsEpoch = 0;
const modListSubsSet = new Set<string>();
const modListSubsListeners = new Set<() => void>();

function notifyModListSubs(): void {
  for (const l of modListSubsListeners) l();
}

function subscribeModListSubs(listener: () => void): () => void {
  modListSubsListeners.add(listener);
  return () => {
    modListSubsListeners.delete(listener);
  };
}

function ensureModListSubsLoaded(): void {
  if (modListSubsLoaded || modListSubsInflight) return;
  const epoch = modListSubsEpoch;
  if (modListSubsFailed) {
    modListSubsFailed = false;
    notifyModListSubs();
  }
  modListSubsInflight = listModListSubscriptions()
    .then((subs) => {
      if (epoch !== modListSubsEpoch) return;
      modListSubsSet.clear();
      for (const s of subs) modListSubsSet.add(s.account.toLowerCase());
      modListSubsLoaded = true;
      modListSubsFailed = false;
      notifyModListSubs();
    })
    .catch((e) => {
      if (epoch !== modListSubsEpoch) return;
      modListSubsFailed = true;
      logFailure("modListSubscriptions", "debug")(e);
      notifyModListSubs();
    })
    .finally(() => {
      if (epoch === modListSubsEpoch) modListSubsInflight = null;
    });
}

function setModListSubLocal(account: string, subscribed: boolean): void {
  const acc = account.toLowerCase();
  if (subscribed) modListSubsSet.add(acc);
  else modListSubsSet.delete(acc);
  notifyModListSubs();
}
onModListSubChanged((acc, subscribed) => {
  if (modListSubsLoaded) setModListSubLocal(acc, subscribed);
});

/** ロック・アカウント切り替え時に共有ブロックリスト購読キャッシュを捨てる。 */
export function clearModListSubCache(): void {
  modListSubsEpoch += 1;
  modListSubsLoaded = false;
  modListSubsFailed = false;
  modListSubsInflight = null;
  modListSubsSet.clear();
  notifyModListSubs();
}
onSessionReset(clearModListSubCache);

/** 投稿内の `kamelio://modlist?a=...` リンクを 1 タップ購読できるカードとして展開する。 */
function ModListShareCard({
  body,
  author,
  authorName,
}: {
  body: string;
  author: string;
  authorName: string;
}) {
  const target = React.useMemo(() => extractModListAccount(body), [body]);
  const navigate = useScreenNavigate();
  const showToast = useUiStore((s) => s.showToast);
  const bumpFeed = useUiStore((s) => s.bumpFeed);
  const me = useUiStore((s) => s.me);
  const [busy, setBusy] = React.useState(false);
  const isSelf = !!target && me?.account === target;

  const ready = React.useSyncExternalStore(subscribeModListSubs, () => modListSubsLoaded);
  const failed = React.useSyncExternalStore(subscribeModListSubs, () => modListSubsFailed);
  const pending = !ready && !failed;
  const subscribed = React.useSyncExternalStore(subscribeModListSubs, () =>
    target ? modListSubsSet.has(target) : false,
  );

  React.useEffect(() => {
    if (!target || isSelf) return;
    ensureModListSubsLoaded();
  }, [target, isSelf]);

  if (!target) return null;
  const ownerLabel =
    target === author && authorName
      ? `${authorName} さんの共有ブロックリスト`
      : `@${shortId(target)} の共有ブロックリスト`;
  const toggle = async (e: React.MouseEvent) => {
    e.stopPropagation();
    if (busy || isSelf) return;
    if (!ready) {
      if (failed) ensureModListSubsLoaded();
      return;
    }
    setBusy(true);
    try {
      if (subscribed) {
        await unsubscribeModList(target);
        setModListSubLocal(target, false);
        invalidateAutoModerationCache();
        showToast("共有ブロックリストを解除しました");
      } else {
        await subscribeModList(target);
        setModListSubLocal(target, true);
        void syncModListsNow()
          .then(() => invalidateAutoModerationCache())
          .catch(logFailure("syncModListsNow", "debug"));
        showToast("共有ブロックリストを使い始めました");
      }
      bumpFeed();
    } catch (err) {
      showToast(friendlyError(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div
      onClick={(e) => e.stopPropagation()}
      style={{
        marginTop: 8,
        padding: "10px 12px",
        borderRadius: "var(--radius-card)",
        border: "1px solid var(--border)",
        backgroundColor: "var(--surface)",
        display: "flex",
        alignItems: "center",
        gap: 10,
      }}
    >
      <button
        type="button"
        onClick={(e) => {
          e.stopPropagation();
          navigate(`/u/${target}`);
        }}
        style={{
          flex: 1,
          minWidth: 0,
          display: "flex",
          alignItems: "center",
          gap: 10,
          background: "none",
          border: "none",
          padding: 0,
          textAlign: "left",
          color: "inherit",
          cursor: "pointer",
        }}
      >
        <span style={{ color: "var(--blue)", display: "inline-flex", flexShrink: 0 }}>
          <Icon name="shield" size={20} />
        </span>
        <span style={{ flex: 1, minWidth: 0, display: "block" }}>
          <span className="truncate" style={{ display: "block", fontSize: 14, fontWeight: 700 }}>{ownerLabel}</span>
          <span style={{ display: "block", fontSize: 12, color: "var(--text-secondary)" }}>
            登録された迷惑アカウント・投稿を自動で非表示にします
          </span>
        </span>
      </button>
      {!isSelf && (
        <button
          type="button"
          disabled={busy || pending}
          onClick={(e) => void toggle(e)}
          style={{
            background: subscribed ? "none" : "var(--blue)",
            border: subscribed ? "1px solid var(--border)" : "none",
            color: subscribed ? "var(--text-primary)" : "#fff",
            borderRadius: "var(--radius-pill)",
            padding: "6px 12px",
            fontSize: 12,
            fontWeight: 700,
            cursor: busy || pending ? "default" : "pointer",
            flexShrink: 0,
            opacity: busy || pending ? 0.6 : 1,
          }}
        >
          {pending ? "確認中…" : failed ? "再試行" : subscribed ? "使用中（解除）" : "このリストを使う"}
        </button>
      )}
    </div>
  );
}

/** 投稿キーから著者のアカウント ID を取り出す。 */
export function keyAuthor(key: string): string {
  return key.split(".")[0] ?? "";
}

export function postPath(key: string): string {
  return `/post/${encodeURIComponent(key)}`;
}

// リポスト元・返信先の投稿は画面をまたいで使い回す(同じ投稿を何度も取りに行かない)。
// タイムライン本体で既に取得済みの投稿も seedPostCache で先入れし、30 秒以内の
// 新鮮なキャッシュがあれば追加の get_post 往復を省く。
const POST_CACHE_TTL_MS = 30_000;
type PostCacheEntry = {
  promise: Promise<PostInfo | null>;
  settled: boolean;
  fetchedAt: number;
  value?: PostInfo | null;
};
const postCache = new Map<string, PostCacheEntry>();

function isFreshEntry(entry: PostCacheEntry | undefined): boolean {
  return !!entry?.settled && Date.now() - entry.fetchedAt < POST_CACHE_TTL_MS;
}

function hasFreshPost(key: string | null | undefined): boolean {
  return !!key && isFreshEntry(postCache.get(key));
}

function trimPostCache() {
  while (postCache.size > 200) {
    const first = postCache.keys().next().value;
    if (first === undefined) break;
    postCache.delete(first);
  }
}

/** タイムライン等で既に取得した投稿をキャッシュに先入れする(引用・リポスト元の不要な再取得を防ぐ)。 */
export function seedPostCache(posts: readonly PostInfo[]) {
  const now = Date.now();
  for (const p of posts) {
    // 素のリポスト殻自体は埋め込み対象にならないためキャッシュ枠を消費しない。
    if (p.repost_of && !p.body.trim() && p.atts.length === 0) continue;
    const entry: PostCacheEntry = {
      promise: Promise.resolve(p),
      settled: true,
      fetchedAt: now,
      value: p,
    };
    postCache.delete(p.key);
    postCache.set(p.key, entry);
  }
  trimPostCache();
}

function fetchPostEntry(key: string): PostCacheEntry {
  const entry: PostCacheEntry = {
    promise: getPost(key).catch(fallbackOnError("getPost", null)),
    settled: false,
    fetchedAt: 0,
  };
  entry.promise.then((v) => {
    entry.settled = true;
    entry.fetchedAt = Date.now();
    entry.value = v;
    // 見つからなかったものは次回取り直す(期限切れでないのに一時的な失敗を残さない)。
    if (v === null && postCache.get(key) === entry) postCache.delete(key);
  });
  postCache.delete(key);
  postCache.set(key, entry);
  trimPostCache();
  return entry;
}

/** 使い回しから外す(削除した投稿が引用・返信先の埋め込みに残らないように)。 */
export function forgetPost(key: string) {
  postCache.delete(key);
}
/** ロック・アカウント切り替え時に埋め込み投稿のキャッシュを捨てる。 */
export function clearPostCache() {
  postCache.clear();
}
export function usePost(key: string | null | undefined, enabled = true): PostInfo | null | undefined {
  const [state, setState] = React.useState<{ key: string | null; value: PostInfo | null | undefined }>(
    () => {
      if (!key) return { key: null, value: null };
      const prior = postCache.get(key);
      return { key, value: prior?.settled ? prior.value : undefined };
    },
  );
  React.useEffect(() => {
    if (!key) {
      setState({ key: null, value: null });
      return;
    }
    const prior = postCache.get(key);
    if (prior && isFreshEntry(prior)) {
      setState({ key, value: prior.value });
      return;
    }
    if (!enabled) {
      setState({ key, value: prior?.settled ? prior.value : undefined });
      return;
    }
    let alive = true;
    setState({ key, value: prior?.settled ? prior.value : undefined });
    const entry = prior && !prior.settled ? prior : fetchPostEntry(key);
    entry.promise.then((v) => {
      if (alive) setState({ key, value: v });
    });
    return () => {
      alive = false;
    };
  }, [key, enabled]);
  // key が切り替わった直後は前の投稿を返さない(effect で新しい値に置き換わるまで待つ)。
  if ((key ?? null) !== state.key) {
    if (!key) return null;
    const prior = postCache.get(key);
    return prior?.settled ? prior.value : undefined;
  }
  return state.value;
}

function ActionButton({
  icon,
  count,
  color,
  bg,
  active,
  label,
  onClick,
}: {
  icon: "reply" | "repost" | "like" | "like-filled" | "bookmark" | "share";
  count?: number;
  color: string;
  bg?: string;
  active?: boolean;
  label: string;
  onClick?: () => void;
}) {
  const vars = {
    "--action-color": color,
    "--action-bg": bg ?? `${color}1a`,
  } as React.CSSProperties;
  return (
    <button
      type="button"
      aria-label={label}
      aria-pressed={active === undefined ? undefined : active}
      title={label}
      className="action-button"
      style={vars}
      onClick={(e) => {
        e.stopPropagation();
        onClick?.();
      }}
    >
      <span className="action-icon">
        <Icon name={icon} size={18} />
      </span>
      {count !== undefined && count > 0 && <span>{count}</span>}
    </button>
  );
}

function sameVoteChoices(a: number[], b: number[]): boolean {
  const x = [...a].sort((m, n) => m - n);
  const y = [...b].sort((m, n) => m - n);
  return x.length === y.length && x.every((v, i) => v === y[i]);
}

/** 投票。結果は自分が投票するか終了するまで出さない。 */
function PollView({
  post,
  onChanged,
  onPollUpdated,
}: {
  post: PostInfo;
  onChanged?: () => void;
  onPollUpdated?: (poll: PollInfo) => void;
}) {
  const showToast = useUiStore((s) => s.showToast);
  const [poll, setPoll] = React.useState(post.poll);
  const [selected, setSelected] = React.useState<number[]>(post.poll?.my_votes ?? []);
  const [busy, setBusy] = React.useState(false);
  const [nowSec, setNowSec] = React.useState(() => Math.floor(Date.now() / 1000));
  const pollEnd = post.poll?.end;
  React.useEffect(() => {
    setPoll(post.poll);
    setSelected(post.poll?.my_votes ?? []);
  }, [post.poll]);
  const postKey = post.key;
  React.useEffect(() => {
    if (pollEnd === undefined) return;
    // 別の投票へ遷移してもコンポーネントが再利用されることがあるので、
    // 効き直すたびに現在時刻を入れ直す(終了済みのものに取り消しが出ないように)。
    // たまたま同じ end を持つ別の投票への切り替えにも効くよう key でも効かせる。
    setNowSec(Math.floor(Date.now() / 1000));
    const wait = (pollEnd + 1) * 1000 - Date.now();
    if (wait <= 0) return;
    const id = window.setTimeout(() => setNowSec(Math.floor(Date.now() / 1000)), Math.min(wait, 2_147_483_647));
    return () => window.clearTimeout(id);
  }, [pollEnd, postKey]);
  if (!poll) return null;

  const ended = nowSec > poll.end;
  const showResults = poll.my_votes.length > 0 || ended;
  const cast = async (choices: number[]) => {
    const canonical = [...new Set(choices)].sort((a, b) => a - b);
    if (busy || ended || canonical.length === 0 || sameVoteChoices(canonical, poll.my_votes)) return;
    const previous = poll;
    const counts = poll.options.map((_, i) => poll.counts[i] ?? 0);
    for (const c of poll.my_votes) counts[c] = Math.max(0, (counts[c] ?? 0) - 1);
    for (const c of canonical) counts[c] = (counts[c] ?? 0) + 1;
    const nextPoll: PollInfo = {
      ...poll,
      counts,
      total: poll.total + (poll.my_votes.length === 0 ? 1 : 0),
      my_votes: canonical,
    };
    setPoll(nextPoll);
    setSelected(canonical);
    setBusy(true);
    try {
      await votePost(post.key, canonical);
      onPollUpdated?.(nextPoll);
      onChanged?.();
    } catch (e) {
      setPoll(previous);
      setSelected(previous.my_votes);
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const withdraw = async () => {
    if (busy || ended || poll.my_votes.length === 0) return;
    const previous = poll;
    const counts = poll.options.map((_, i) => poll.counts[i] ?? 0);
    for (const c of poll.my_votes) counts[c] = Math.max(0, (counts[c] ?? 0) - 1);
    const nextPoll: PollInfo = { ...poll, counts, total: Math.max(0, poll.total - 1), my_votes: [] };
    setPoll(nextPoll);
    setSelected([]);
    setBusy(true);
    try {
      await withdrawVote(post.key);
      onPollUpdated?.(nextPoll);
    } catch (e) {
      setPoll(previous);
      setSelected(previous.my_votes);
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
    // 同期は成否に関わらず最後に 1 度だけ行う(複数の票を消す途中で失敗した
    // ときエンジン側は一部だけ消えているので、楽観の巻き戻しとずれる。
    // try 内で呼ぶと onChanged の同期例外で catch に落ちて二重実行になる)。
    onChanged?.();
  };

  return (
    <div
      role="group"
      aria-label="投票"
      onClick={(e) => e.stopPropagation()}
      style={{ marginTop: 10, padding: 10, border: "1px solid var(--border)", borderRadius: "var(--radius-card)" }}
    >
      <div style={{ display: "grid", gap: 8 }}>
        {poll.options.map((option, i) => {
          const marked = poll.multi ? selected.includes(i) : poll.my_votes.includes(i);
          const count = showResults ? (poll.counts[i] ?? 0) : 0;
          const pct = showResults && poll.total > 0 ? Math.round((count * 100) / poll.total) : 0;
          return (
            <button
              key={i}
              type="button"
              aria-pressed={marked}
              disabled={busy || ended}
              onClick={() => {
                if (poll.multi) {
                  setSelected((xs) => (xs.includes(i) ? xs.filter((x) => x !== i) : [...xs, i]));
                } else {
                  void cast([i]);
                }
              }}
              style={{
                width: "100%",
                textAlign: "left",
                padding: "10px 12px",
                border: `1px solid ${marked ? "var(--blue)" : "var(--border)"}`,
                borderRadius: "var(--radius-card)",
                background: marked ? "var(--blue-tint)" : "none",
                color: "var(--text-primary)",
                cursor: busy || ended ? "default" : "pointer",
                fontSize: 14,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", gap: 10 }}>
                <span style={{ overflowWrap: "anywhere" }}>{option}</span>
                {showResults && <span style={{ color: "var(--text-secondary)", flexShrink: 0 }}>{pct}%</span>}
              </div>
              {showResults && (
                <>
                  <div style={{ height: 4, borderRadius: "var(--radius-pill)", background: "var(--border)", marginTop: 8, overflow: "hidden" }}>
                    <div style={{ width: `${pct}%`, height: "100%", background: "var(--blue)", borderRadius: "var(--radius-pill)" }} />
                  </div>
                  <div style={{ color: "var(--text-secondary)", fontSize: 12, marginTop: 4 }}>{count} 票</div>
                </>
              )}
            </button>
          );
        })}
      </div>
      {poll.multi && !ended && (
        <div style={{ display: "flex", justifyContent: "flex-end", marginTop: 8 }}>
          <button
            type="button"
            disabled={busy || selected.length === 0 || sameVoteChoices(selected, poll.my_votes)}
            onClick={() => void cast(selected)}
            style={{
              background: "var(--blue)",
              border: "none",
              color: "#fff",
              borderRadius: "var(--radius-pill)",
              padding: "6px 14px",
              cursor: "pointer",
              fontWeight: 700,
              opacity: busy || selected.length === 0 || sameVoteChoices(selected, poll.my_votes) ? 0.5 : 1,
            }}
          >
            {poll.my_votes.length > 0 ? "投票を変更" : "投票する"}
          </button>
        </div>
      )}
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, marginTop: 8 }}>
        <div style={{ color: "var(--text-secondary)", fontSize: 12 }}>
          {ended ? "投票は終了しました" : `${fullDateTime(poll.end)} に終了`}
          {poll.multi ? "・複数選択可" : ""}
          {showResults ? `・${poll.total} 票` : "・投票すると結果を表示"}
        </div>
        {!ended && poll.my_votes.length > 0 && (
          <button
            type="button"
            disabled={busy}
            onClick={() => void withdraw()}
            style={{
              background: "none",
              border: "none",
              color: "var(--text-secondary)",
              fontSize: 12,
              cursor: busy ? "default" : "pointer",
              textDecoration: "underline",
              padding: 0,
              flexShrink: 0,
            }}
          >
            投票を取り消す
          </button>
        )}
      </div>
    </div>
  );
}

/** 引用・リポスト元を小さく出すカード。 */
function EmbeddedPost({ postKey }: { postKey: string }) {
  const { ref, inView } = useInView(hasFreshPost(postKey));
  const p = usePost(postKey, inView);
  const navigate = useScreenNavigate();
  if (p === undefined) {
    return <div ref={ref} className="skeleton" style={{ height: 64, marginTop: 12, borderRadius: "var(--radius-card)" }} />;
  }
  if (p === null) {
    return (
      <div ref={ref} style={{ marginTop: 12, padding: 12, border: "1px solid var(--border)", borderRadius: "var(--radius-card)", color: "var(--text-secondary)", fontSize: 14 }}>
        元の投稿を表示できません（削除・期限切れ、またはノードに見つかりません）
      </div>
    );
  }
  return (
    <div
      ref={ref}
      role="link"
      tabIndex={0}
      onClick={(e) => {
        e.stopPropagation();
        navigate(postPath(p.key));
      }}
      onKeyDown={(e) => {
        if (e.key === "Enter" && e.target === e.currentTarget) {
          e.preventDefault();
          navigate(postPath(p.key));
        }
      }}
      style={{ marginTop: 12, padding: 12, border: "1px solid var(--border)", borderRadius: "var(--radius-card)", cursor: "pointer" }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
        <Avatar name={p.author_name} seed={p.author} avatarRef={p.author_avatar} size={20} />
        <span className="truncate" style={{ fontWeight: 700, fontSize: 14 }}>{p.author_name}</span>
        <OperatorBadge account={p.author} iconSize={13} fontSize={10} />
        <span style={{ color: "var(--text-secondary)", fontSize: 14, flexShrink: 0 }}>· {reltime(p.at)}</span>
      </div>
      {p.moderation ? (
        <div style={{ color: "var(--text-secondary)", fontSize: 14, marginTop: 4 }}>
          {p.moderation.kind === "cw"
            ? `閲覧注意${p.moderation.text ? `: ${p.moderation.text}` : ""}`
            : `信頼するアカウントが報告しています（${p.moderation.count} 件: ${p.moderation.categories.map(modCategoryLabel).join("・")}）`}
          。開いて確認できます
        </div>
      ) : (
        <>
          {p.body && (
            <div style={{ fontSize: 15, lineHeight: 1.55, whiteSpace: "pre-wrap", overflowWrap: "anywhere", marginTop: 4 }}>
              <RichText text={p.body} mentions={p.mentions} />
            </div>
          )}
          {p.poll && (
            // 埋め込みの投票でも、投じた・取り消したあとキャッシュを捨てる —
            // 捨てないと画面を行き来したときに古い集計の写しが残る
            // (取消しが一部だけ失敗したときも次の表示で再同期される)。
            <PollView post={p} onChanged={() => forgetPost(p.key)} />
          )}
          <MediaGrid atts={p.atts} alts={p.alt_texts} maxHeight={200} />
        </>
      )}
    </div>
  );
}

export const PostCard = React.memo(function PostCard({
  post,
  onChanged,
  onUpdated,
  pinned,
  threadLine,
}: {
  post: PostInfo;
  onChanged?: () => void;
  onUpdated?: (next: PostInfo) => void;
  /** プロフィールの固定投稿として出す。 */
  pinned?: boolean;
  /** スレッドの途中(下の投稿へ線をつなぐ)。 */
  threadLine?: boolean;
}) {
  // 本文の無いリポストは「◯◯さんがリポスト」と元の投稿を出す。
  if (post.repost_of && !post.body.trim() && post.atts.length === 0) {
    return <RepostItem post={post} onChanged={onChanged} onUpdated={onUpdated} />;
  }
  return <PostBody post={post} onChanged={onChanged} onUpdated={onUpdated} pinned={pinned} threadLine={threadLine} />;
});

type MenuItem = { label: string; icon: "trash" | "pin" | "mute" | "quote" | "repost" | "shield" | "close"; danger?: boolean; onClick: () => void };

/** 投稿の「…」・リポストのメニュー。 */
function PopMenu({
  items,
  onClose,
  align = "right",
}: {
  items: MenuItem[];
  onClose: () => void;
  align?: "left" | "right";
}) {
  const ref = React.useRef<HTMLDivElement>(null);
  // 開いたら最初の項目へフォーカスし、閉じたら開く前の要素へ戻す。
  React.useEffect(() => {
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    ref.current?.querySelector<HTMLButtonElement>('button[role="menuitem"]')?.focus();
    return () => {
      if (opener?.isConnected) opener.focus();
    };
  }, []);
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp" && e.key !== "Home" && e.key !== "End") {
        return;
      }
      const items = Array.from(
        ref.current?.querySelectorAll<HTMLButtonElement>('button[role="menuitem"]') ?? [],
      );
      if (items.length === 0) return;
      const current = items.indexOf(document.activeElement as HTMLButtonElement);
      let next = current;
      if (e.key === "Home") next = 0;
      else if (e.key === "End") next = items.length - 1;
      else if (e.key === "ArrowDown") next = (current + 1 + items.length) % items.length;
      else next = (current - 1 + items.length) % items.length;
      e.preventDefault();
      items[next]?.focus();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <>
      <div
        onClick={(e) => {
          e.stopPropagation();
          onClose();
        }}
        style={{ position: "fixed", inset: 0, zIndex: 40 }}
      />
      <div
        ref={ref}
        role="menu"
        onClick={(e) => e.stopPropagation()}
        style={{
          position: "absolute",
          ...(align === "left" ? { left: 0 } : { right: 0 }),
          top: 28,
          zIndex: 41,
          minWidth: 220,
          maxWidth: "min(280px, calc(100vw - 32px))",
          backgroundColor: "var(--black)",
          borderRadius: "var(--radius-dropdown)",
          boxShadow: "var(--shadow-menu)",
          overflow: "hidden",
        }}
      >
        {items.map((it) => (
          <button
            key={it.label}
            role="menuitem"
            type="button"
            className="row-hover"
            onClick={() => it.onClick()}
            style={{
              display: "flex",
              alignItems: "center",
              gap: 12,
              width: "100%",
              padding: "12px 16px",
              background: "none",
              border: "none",
              color: it.danger ? "var(--red)" : "var(--text-primary)",
              fontSize: 14,
              fontWeight: 600,
              cursor: "pointer",
              textAlign: "left",
            }}
          >
            <Icon name={it.icon} size={18} />
            <span className="truncate">{it.label}</span>
          </button>
        ))}
      </div>
    </>
  );
}

function RepostItem({
  post,
  onChanged,
  onUpdated,
}: {
  post: PostInfo;
  onChanged?: () => void;
  onUpdated?: (next: PostInfo) => void;
}) {
  const { ref, inView } = useInView(hasFreshPost(post.repost_of));
  const original = usePost(post.repost_of, inView);
  const navigate = useScreenNavigate();
  return (
    <div ref={ref} style={{ borderBottom: "1px solid var(--border)" }}>
      <div
        style={{ display: "flex", alignItems: "center", gap: 8, padding: "8px 16px 0 44px", color: "var(--text-secondary)", fontSize: 13, fontWeight: 700 }}
      >
        <Icon name="repost" size={14} />
        <button
          type="button"
          onClick={() => navigate(`/u/${post.author}`)}
          style={{ background: "none", border: "none", padding: 0, color: "inherit", font: "inherit", cursor: "pointer" }}
        >
          {post.from_me ? "あなた" : `${post.author_name} さん`}がリポストしました
        </button>
        {!post.from_me && <OperatorBadge account={post.author} iconSize={13} fontSize={11} />}
      </div>
      {original === undefined ? (
        <div className="skeleton" style={{ height: 72, margin: "8px 16px 12px" }} />
      ) : original === null ? (
        <div style={{ padding: "8px 16px 12px 60px", color: "var(--text-secondary)", fontSize: 14 }}>
          元の投稿を表示できません（削除・期限切れ、またはノードに見つかりません）
        </div>
      ) : (
        <PostBody post={original} onChanged={onChanged} onUpdated={onUpdated} borderless />
      )}
    </div>
  );
}

function PostBody({
  post,
  onChanged,
  onUpdated,
  borderless,
  pinned,
  threadLine,
}: {
  post: PostInfo;
  onChanged?: () => void;
  onUpdated?: (next: PostInfo) => void;
  borderless?: boolean;
  pinned?: boolean;
  threadLine?: boolean;
}) {
  const showToast = useUiStore((s) => s.showToast);
  const openCompose = useUiStore((s) => s.openCompose);
  const openQuote = useUiStore((s) => s.openQuote);
  const bumpFeed = useUiStore((s) => s.bumpFeed);
  const me = useUiStore((s) => s.me);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const navigate = useScreenNavigate();
  // 押した直後に反映し、失敗したら該当欄だけ戻す。進行中の楽観更新は親の prop 更新で潰さない。
  const [state, setState] = React.useState(post);
  const stateRef = React.useRef(state);
  stateRef.current = state;
  const updatePoll = React.useCallback(
    (poll: PollInfo) => {
      const current = stateRef.current;
      const next: PostInfo = { ...current, poll };
      stateRef.current = next;
      setState(next);
      onUpdated?.(next);
      const patchPoll = (list: PostInfo[]) =>
        list.map((p) => (p.key === next.key ? { ...p, poll } : p));
      useUiStore.setState((s) => ({
        ...(s.cachedTimeline ? { cachedTimeline: patchPoll(s.cachedTimeline) } : {}),
        ...(s.cachedPublic ? { cachedPublic: { ...s.cachedPublic, posts: patchPoll(s.cachedPublic.posts) } } : {}),
      }));
    },
    [onUpdated],
  );
  const pendingReactRef = React.useRef({ like: false, repost: false });
  const bookmarkInFlightRef = React.useRef(false);
  React.useEffect(() => {
    setState((prev) => {
      if (prev.key !== post.key) {
        pendingReactRef.current = { like: false, repost: false };
        bookmarkInFlightRef.current = false;
        return post;
      }
      return {
        ...post,
        ...(pendingReactRef.current.like ? { liked: prev.liked, like_count: prev.like_count } : {}),
        ...(pendingReactRef.current.repost ? { reposted: prev.reposted, repost_count: prev.repost_count } : {}),
        ...(bookmarkInFlightRef.current ? { bookmarked: prev.bookmarked } : {}),
      };
    });
  }, [post]);
  const [menu, setMenu] = React.useState<null | "more" | "repost" | "confirm-delete">(null);
  const [opened, setOpened] = React.useState(false);
  const [flagging, setFlagging] = React.useState(false);
  const [flagBusy, setFlagBusy] = React.useState(false);
  const [flagCategory, setFlagCategory] = React.useState(1);
  const [flagComment, setFlagComment] = React.useState("");
  const [deleted, setDeleted] = React.useState(false);
  const isPinned = !!me?.pinned && me.pinned === state.key;

  const run = async (f: () => Promise<void>, done?: string) => {
    setMenu(null);
    try {
      await f();
      if (done) showToast(done);
      bumpFeed();
      onChanged?.();
    } catch (e) {
      showToast(friendlyError(e));
    }
  };
  const moreItems: MenuItem[] = state.from_me
    ? [
        {
          label: isPinned ? "固定を外す" : "プロフィールに固定",
          icon: "pin",
          onClick: () =>
            void run(async () => {
              await pinPost(isPinned ? "" : state.key);
              await refreshMe();
            }, isPinned ? "固定を外しました" : "プロフィールに固定しました"),
        },
        { label: "削除", icon: "trash", danger: true, onClick: () => setMenu("confirm-delete") },
      ]
    : [
        {
          label: "この投稿を報告",
          icon: "shield",
          onClick: () => {
            setMenu(null);
            setFlagging(true);
          },
        },
        {
          label: `${state.author_name} さんをミュート`,
          icon: "mute",
          onClick: () => void run(() => muteAccount(state.author, true), "ミュートしました"),
        },
        {
          label: "このスレッドをミュート",
          icon: "mute",
          onClick: () => void run(() => muteThread(state.reply_to || state.key, true), "このスレッドをミュートしました"),
        },
        {
          label: "この投稿を共有ブロックリストに追加",
          icon: "shield",
          onClick: () => void run(async () => { await modListAddTarget("post", state.id); }, "投稿を自分の共有ブロックリストに追加しました"),
        },
        {
          label: "投稿者を共有ブロックリストに追加",
          icon: "shield",
          onClick: () => void run(async () => { await modListAddTarget("account", state.author); }, "アカウントを自分の共有ブロックリストに追加しました"),
        },
        ...(state.atts.length > 0
          ? [
              {
                label: "添付画像を共有ブロックリストに追加",
                icon: "shield" as const,
                onClick: () =>
                  void run(async () => {
                    // 1 枚の失敗で他を巻き込まない。動画・読み込み失敗・
                    // 近単色(ハッシュが不安定)・重複はスキップして数える。
                    // ハッシュの計算は画像ごとに行い(1 枚の失敗で他を巻き込まない)、
                    // 登録は 1 回の版更新にまとめる(版と配布が件数分増えないように)。
                    const seen = new Set<string>();
                    const hashes: ["pdq", string][] = [];
                    let skipped = 0;
                    for (const att of state.atts.slice(0, 4)) {
                      const release = retainMediaReference(att);
                      try {
                        const url = await loadMediaUrl(att);
                        if (isVideoRef(att)) {
                          skipped += 1;
                          continue;
                        }
                        const { hashHex, quality } = await computePdqForImageUrl(url);
                        if (quality < PDQ_MIN_QUALITY || seen.has(hashHex)) {
                          skipped += 1;
                          continue;
                        }
                        seen.add(hashHex);
                        hashes.push(["pdq", hashHex]);
                      } catch {
                        skipped += 1;
                      } finally {
                        release();
                      }
                    }
                    if (hashes.length === 0) {
                      throw new Error(
                        skipped > 0
                          ? "対象の画像がありません（動画・単色に近い画像・読み込めない画像は登録できません）"
                          : "対象の画像がありません",
                      );
                    }
                    const changed = await modListAddTargets(hashes);
                    invalidateAutoModerationCache();
                    if (!changed) {
                      showToast("この画像はすでに共有ブロックリストに登録済みです");
                    } else if (skipped > 0) {
                      showToast(`画像 ${hashes.length} 件を共有ブロックリストに追加しました（${skipped} 件除外）`);
                    } else {
                      showToast("画像を自分の共有ブロックリストに追加しました");
                    }
                  }),
              },
            ]
          : []),
      ];
  const confirmItems: MenuItem[] = [
    {
      label: "削除する（取り消せません）",
      icon: "trash",
      danger: true,
      onClick: () =>
        void run(async () => {
          await deletePost(state.key);
          forgetPost(state.key);
          setDeleted(true);
          // 固定していた投稿なら、手元のプロフィールの固定も外れている。
          if (isPinned) await refreshMe();
        }, "投稿を削除しました"),
    },
    {
      label: "キャンセル",
      icon: "close",
      onClick: () => setMenu(null),
    },
  ];
  const repostItems: MenuItem[] = [
    {
      label: state.reposted ? "リポストを取り消す" : "リポスト",
      icon: "repost",
      onClick: () => {
        setMenu(null);
        void toggle("repost");
      },
    },
    {
      label: "引用",
      icon: "quote",
      onClick: () => {
        setMenu(null);
        openQuote(state);
      },
    },
  ];

  const toggle = async (kind: "like" | "repost") => {
    if (pendingReactRef.current[kind]) return;
    pendingReactRef.current[kind] = true;
    const on = kind === "like" ? !state.liked : !state.reposted;
    const key = state.key;
    const nextState: PostInfo =
      kind === "like"
        ? { ...state, liked: on, like_count: Math.max(0, state.like_count + (on ? 1 : -1)) }
        : { ...state, reposted: on, repost_count: Math.max(0, state.repost_count + (on ? 1 : -1)) };
    stateRef.current = nextState;
    setState(nextState);
    try {
      await reactPost(key, kind === "like" ? (on ? "like" : "unlike") : on ? "repost" : "unrepost");
      // ホームのキャッシュにも反映しておき、画面移動や再描画でいいね前の状態に戻らないようにする。
      // キャッシュはこの操作の欄だけを反映し、onUpdated には await の間に
      // ブックマーク・別種の反応などで進んだ現在の状態をマージして渡す
      // (開始時のスナップショットを渡すと親の再描画で新しい変更を巻き戻す)。
      const current = stateRef.current;
      if (current.key === key) {
        const updatedState: PostInfo =
          kind === "like"
            ? { ...current, liked: nextState.liked, like_count: nextState.like_count }
            : { ...current, reposted: nextState.reposted, repost_count: nextState.repost_count };
        stateRef.current = updatedState;
        onUpdated?.(updatedState);
      }
      const patchList = (list: PostInfo[]) =>
        list.map((p) =>
          p.key === key
            ? kind === "like"
              ? { ...p, liked: on, like_count: Math.max(0, p.like_count + (on ? 1 : -1)) }
              : { ...p, reposted: on, repost_count: Math.max(0, p.repost_count + (on ? 1 : -1)) }
            : p,
        );
      useUiStore.setState((s) => ({
        ...(s.cachedTimeline ? { cachedTimeline: patchList(s.cachedTimeline) } : {}),
        ...(s.cachedPublic ? { cachedPublic: { ...s.cachedPublic, posts: patchList(s.cachedPublic.posts) } } : {}),
      }));
      if (kind === "repost") {
        showToast(on ? "リポストしました" : "リポストを取り消しました");
        bumpFeed();
      }
      onChanged?.();
    } catch (e) {
      // 失敗した欄だけを現在の状態(ブックマーク・別種の反応の確定分を含む)から戻し、
      // 親の一覧にも同じロールバック結果を伝える(成功時に楽観状態を親へ渡しているため)。
      const current = stateRef.current;
      if (current.key === key) {
        const rolled: PostInfo =
          kind === "like"
            ? { ...current, liked: !on, like_count: Math.max(0, current.like_count + (on ? -1 : 1)) }
            : { ...current, reposted: !on, repost_count: Math.max(0, current.repost_count + (on ? -1 : 1)) };
        stateRef.current = rolled;
        setState((s) => (s.key === key ? rolled : s));
        onUpdated?.(rolled);
      }
      showToast(friendlyError(e));
    } finally {
      pendingReactRef.current[kind] = false;
    }
  };

  const bookmark = async () => {
    if (bookmarkInFlightRef.current) return;
    bookmarkInFlightRef.current = true;
    const key = stateRef.current.key;
    try {
      const on = await toggleBookmark(key);
      const prev = stateRef.current;
      if (prev.key === key) {
        const nextState: PostInfo = { ...prev, bookmarked: on };
        stateRef.current = nextState;
        setState(nextState);
        onUpdated?.(nextState);
      }
      const patchList = (list: PostInfo[]) =>
        list.map((p) => (p.key === key ? { ...p, bookmarked: on } : p));
      useUiStore.setState((s) => ({
        ...(s.cachedTimeline ? { cachedTimeline: patchList(s.cachedTimeline) } : {}),
        ...(s.cachedPublic ? { cachedPublic: { ...s.cachedPublic, posts: patchList(s.cachedPublic.posts) } } : {}),
      }));
      onChanged?.();
      showToast(on ? "ブックマークに追加しました" : "ブックマークから外しました");
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      bookmarkInFlightRef.current = false;
    }
  };

  const share = async () => {
    const images = state.atts
      .map((ref, i) => ({ ref, alt: state.alt_texts?.[i] }))
      .filter((img) => !isVideoRef(img.ref));
    const releases = images.map((img) => retainMediaReference(img.ref));
    try {
      const result = await copyPostContent(state.body, images, { loadMediaUrl });
      if (!result.copied) {
        showToast("コピーできませんでした");
      } else if (result.imagesIncluded === 0) {
        showToast(
          result.imagesRequested > 0 && result.imagesLoaded === 0
            ? "画像を読み込めなかったため、本文だけコピーしました"
            : "投稿の本文をコピーしました",
        );
      } else if (result.imagesIncluded < result.imagesRequested) {
        showToast("投稿の本文と画像をコピーしました（一部の画像は読み込めませんでした）");
      } else {
        showToast("投稿の本文と画像をコピーしました");
      }
    } catch {
      showToast("コピーできませんでした");
    } finally {
      for (const release of releases) release();
    }
  };

  const toUser = (e: React.MouseEvent) => {
    e.stopPropagation();
    navigate(`/u/${state.author}`);
  };

  const quote = state.repost_of && (state.body.trim() || state.atts.length > 0) ? state.repost_of : null;
  const mod = state.moderation;
  const folded = !!mod && !opened;
  const foldText = mod?.kind === "cw"
    ? `閲覧注意${mod.text ? `: ${mod.text}` : ""}`
    : mod?.kind === "post_flags"
      ? `信頼するアカウントがこの投稿を報告しています（${mod.count} 件: ${mod.categories.map(modCategoryLabel).join("・")}）`
      : mod
        ? `信頼するアカウントがこの投稿者を報告しています（${mod.count} 件: ${mod.categories.map(modCategoryLabel).join("・")}）`
        : "";
  const sendFlag = async () => {
    if (flagBusy) return;
    setFlagBusy(true);
    try {
      await publishModFlag("post", state.id, flagCategory, flagComment.trim());
      setFlagging(false);
      setFlagComment("");
      showToast("報告を公開しました。反映には少し時間がかかります");
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setFlagBusy(false);
    }
  };

  if (deleted) return null;

  return (
    <article
      className={`post-card row-hover${borderless || threadLine ? " post-card-borderless" : ""}`}
      onClick={() => navigate(postPath(state.key))}
    >
      {pinned && (
        <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "0 0 4px 28px", color: "var(--text-secondary)", fontSize: 13, fontWeight: 700 }}>
          <Icon name="pin" size={14} />
          固定された投稿
        </div>
      )}
      <div style={{ display: "flex", gap: 12 }}>
      <div style={{ display: "flex", flexDirection: "column", alignItems: "center", alignSelf: "stretch" }}>
        <button type="button" onClick={toUser} aria-label={`${state.author_name} のプロフィール`} style={{ background: "none", border: "none", padding: 0, cursor: "pointer" }}>
          <Avatar name={state.author_name} seed={state.author} avatarRef={state.author_avatar} size={40} />
        </button>
        {threadLine && <div style={{ width: 2, flex: 1, backgroundColor: "var(--border)", marginTop: 4, marginBottom: -12 }} />}
      </div>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, position: "relative" }}>
          <button
            type="button"
            onClick={toUser}
            className="truncate"
            style={{ fontWeight: 700, fontSize: 15, flexShrink: 1, minWidth: 0, background: "none", border: "none", padding: 0, color: "inherit", cursor: "pointer", textAlign: "left" }}
          >
            {state.author_name}
          </button>
          {state.verified && (
            <span style={{ color: "var(--blue)", display: "inline-flex", flexShrink: 0 }} title="相互検証済み" aria-label="相互検証済み">
              <Icon name="verified" size={16} />
            </span>
          )}
          <OperatorBadge account={state.author} iconSize={13} fontSize={11} />
          <span className="truncate post-meta" style={{ flexShrink: 2, minWidth: 0 }}>
            @{state.author.slice(0, 8)}
          </span>
          <span className="post-meta" style={{ flexShrink: 0 }}>·</span>
          <button
            type="button"
            className="post-meta"
            aria-label={`${fullDateTime(state.at)} の投稿を開く`}
            title={fullDateTime(state.at)}
            onClick={(e) => {
              e.stopPropagation();
              navigate(postPath(state.key));
            }}
            style={{
              flexShrink: 0,
              whiteSpace: "nowrap",
              background: "none",
              border: "none",
              padding: 0,
              color: "inherit",
              font: "inherit",
              cursor: "pointer",
            }}
          >
            <time dateTime={new Date(state.at * 1000).toISOString()}>
              {reltime(state.at)}
            </time>
          </button>
          <span style={{ flex: 1 }} />
          <button
            type="button"
            aria-label="その他"
            title="その他"
            onClick={(e) => {
              e.stopPropagation();
              setMenu(menu ? null : "more");
            }}
            className="icon-button"
            style={{ padding: 4, flexShrink: 0 }}
          >
            <Icon name="more" size={18} />
          </button>
          {(menu === "more" || menu === "confirm-delete") && (
            <PopMenu items={menu === "more" ? moreItems : confirmItems} onClose={() => setMenu(null)} />
          )}
        </div>
        {state.reply_to && (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              navigate(postPath(state.reply_to!));
            }}
            className="post-meta"
            style={{ background: "none", border: "none", padding: 0, cursor: "pointer" }}
          >
            返信先: <span style={{ color: "var(--blue)" }}>@{keyAuthor(state.reply_to).slice(0, 8)} の投稿</span>
          </button>
        )}
        {flagging && (
          <div onClick={(e) => e.stopPropagation()} style={{ marginTop: 8, padding: 12, border: "1px solid var(--border)", borderRadius: "var(--radius-card)" }}>
            <div style={{ fontWeight: 700, fontSize: 15 }}>この投稿を報告する</div>
            <div style={{ color: "var(--text-secondary)", fontSize: 13, marginTop: 4 }}>
              報告内容は公開され、あなたのアカウントからの報告であることが誰でも確認できます。
            </div>
            <ModerationReportFields
              category={flagCategory}
              onCategoryChange={setFlagCategory}
              comment={flagComment}
              onCommentChange={setFlagComment}
              disabled={flagBusy}
            />
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 8 }}>
              <Button type="button" variant="secondary" size="sm" disabled={flagBusy} onClick={() => setFlagging(false)}>
                キャンセル
              </Button>
              <Button type="button" size="sm" disabled={flagBusy} onClick={() => void sendFlag()}>
                {flagBusy ? "送信中…" : "公開する"}
              </Button>
            </div>
          </div>
        )}
        {mod && (
          <button
            type="button"
            className="mod-fold"
            onClick={(e) => {
              e.stopPropagation();
              setOpened((v) => !v);
            }}
          >
            {foldText} — {folded ? "表示する" : "隠す"}
          </button>
        )}
        {!folded && state.body && (
          <div className="post-body">
            <RichText text={state.body} mentions={state.mentions} />
          </div>
        )}
        {!folded && state.body && (
          <ModListShareCard body={state.body} author={state.author} authorName={state.author_name} />
        )}
        {!folded && state.poll && <PollView post={state} onChanged={onChanged} onPollUpdated={updatePoll} />}
        {!folded && <MediaGrid atts={state.atts} alts={state.alt_texts} />}
        {!folded && quote && <EmbeddedPost postKey={quote} />}
        {!folded && <div className="post-actions">
          <ActionButton icon="reply" count={state.reply_count} color="var(--blue)" bg="var(--blue-tint)" label="返信" onClick={() => openCompose(state)} />
          <span style={{ position: "relative" }}>
            <ActionButton
              icon="repost"
              count={state.repost_count}
              color="var(--green)"
              bg="var(--green-tint)"
              active={state.reposted}
              label="リポスト・引用"
              onClick={() => setMenu(menu === "repost" ? null : "repost")}
            />
            {menu === "repost" && <PopMenu align="left" items={repostItems} onClose={() => setMenu(null)} />}
          </span>
          <ActionButton
            icon={state.liked ? "like-filled" : "like"}
            count={state.like_count}
            color="var(--pink)"
            bg="var(--pink-tint)"
            active={state.liked}
            label={state.liked ? "いいねを取り消す" : "いいね"}
            onClick={() => void toggle("like")}
          />
          <ActionButton
            icon="bookmark"
            color="var(--blue)"
            bg="var(--blue-tint)"
            active={state.bookmarked}
            label={state.bookmarked ? "ブックマークを外す" : "ブックマーク"}
            onClick={() => void bookmark()}
          />
          <ActionButton icon="share" color="var(--blue)" bg="var(--blue-tint)" label="本文をコピー" onClick={() => void share()} />
        </div>}
      </div>
      </div>
    </article>
  );
}
