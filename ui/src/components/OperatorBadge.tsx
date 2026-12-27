import React from "react";
import operatorBadge from "../assets/operator-badge.png";
import {
  resolveOperatorBadges,
  type OperatorAccountStatus,
  type OperatorNodeStatus,
} from "../backend";
import { reportQuiet } from "../format";
import { onSessionReset } from "../store";

// ノード運営者バッジの解決キャッシュ。公開情報(アカウント ID と確認結果)だけを持つ。
// 画面内の投稿・検索結果・通知から要求されたアカウントを短いデバウンスで束ね、
// バックエンドのバッチ照会(resolve_operator_badges)へ 1 回で渡す。

const HEX64 = /^[0-9a-f]{64}$/;
const VERIFIED_TTL_MS = 10 * 60 * 1000;
const UNVERIFIED_TTL_MS = 2 * 60 * 1000;
const FLUSH_DELAY_MS = 60;
const BATCH_MAX = 64;

interface CacheEntry {
  status: OperatorAccountStatus;
  at: number;
}

const CACHE_MAX = 1024;
const cache = new Map<string, CacheEntry>();
const inflight = new Set<string>();
const waiting = new Set<string>();
const watched = new Map<string, number>();
const accountEpoch = new Map<string, number>();
const listeners = new Set<() => void>();
let flushTimer: ReturnType<typeof setTimeout> | null = null;
let refreshTimer: ReturnType<typeof setInterval> | null = null;
let sessionEpoch = 0;

function notify(): void {
  for (const listener of listeners) listener();
}

/** ロック・アカウント切り替え時に運営者バッジキャッシュと予約タイマーを捨てる。 */
export function clearOperatorBadgeCache(): void {
  sessionEpoch += 1;
  if (flushTimer !== null) {
    clearTimeout(flushTimer);
    flushTimer = null;
  }
  cache.clear();
  inflight.clear();
  waiting.clear();
  accountEpoch.clear();
  notify();
}
onSessionReset(clearOperatorBadgeCache);

function putCache(acc: string, entry: CacheEntry): void {
  if (cache.has(acc)) cache.delete(acc);
  cache.set(acc, entry);
  while (cache.size > CACHE_MAX) {
    const first = cache.keys().next().value;
    if (first === undefined) break;
    cache.delete(first);
  }
}

function isFresh(entry: CacheEntry): boolean {
  const ttl = entry.status.verified ? VERIFIED_TTL_MS : UNVERIFIED_TTL_MS;
  return Date.now() - entry.at < ttl;
}

export function getOperatorAccountStatus(account: string | null | undefined): OperatorAccountStatus | null {
  const acc = account?.toLowerCase();
  if (!acc || !HEX64.test(acc)) return null;
  const entry = cache.get(acc);
  return entry && isFresh(entry) ? entry.status : null;
}

/** バックエンドから返った確認結果をキャッシュへ反映する(設定画面の再確認などで使う)。 */
export function primeOperatorStatus(status: OperatorAccountStatus): void {
  const acc = status.account.toLowerCase();
  if (!HEX64.test(acc)) return;
  accountEpoch.set(acc, (accountEpoch.get(acc) ?? 0) + 1);
  waiting.delete(acc);
  putCache(acc, { status, at: Date.now() });
  notify();
}

/** 指定アカウントのキャッシュを捨てて再照会させる(自分の運営ノード設定を変えたとき)。 */
export function invalidateOperatorStatus(account: string | null | undefined): void {
  const acc = account?.toLowerCase();
  if (!acc || !HEX64.test(acc)) return;
  accountEpoch.set(acc, (accountEpoch.get(acc) ?? 0) + 1);
  cache.delete(acc);
  waiting.add(acc);
  scheduleFlush();
  notify();
}

function scheduleFlush(): void {
  if (flushTimer !== null) return;
  flushTimer = setTimeout(() => {
    flushTimer = null;
    void flushWaiting();
  }, FLUSH_DELAY_MS);
}

function requestAccount(account: string): void {
  const acc = account.toLowerCase();
  if (!HEX64.test(acc) || inflight.has(acc)) return;
  const entry = cache.get(acc);
  if (entry && isFresh(entry)) return;
  waiting.add(acc);
  scheduleFlush();
}

async function flushWaiting(): Promise<void> {
  const batch: string[] = [];
  for (const acc of waiting) {
    if (inflight.has(acc)) continue;
    const entry = cache.get(acc);
    if (entry && isFresh(entry)) {
      waiting.delete(acc);
      continue;
    }
    batch.push(acc);
    waiting.delete(acc);
    if (batch.length >= BATCH_MAX) break;
  }
  if (batch.length === 0) {
    // 残りの waiting はすべて inflight 中なので、完了時の finally から再スケジュールされる。
    return;
  }
  const startSession = sessionEpoch;
  const startEpochs = new Map<string, number>();
  for (const acc of batch) {
    inflight.add(acc);
    startEpochs.set(acc, accountEpoch.get(acc) ?? 0);
  }
  try {
    const statuses = await resolveOperatorBadges(batch, false);
    if (startSession !== sessionEpoch) return;
    const seen = new Set<string>();
    for (const status of statuses) {
      const acc = status.account.toLowerCase();
      if (!HEX64.test(acc)) continue;
      if ((accountEpoch.get(acc) ?? 0) !== (startEpochs.get(acc) ?? 0)) continue;
      seen.add(acc);
      putCache(acc, { status, at: Date.now() });
    }
    // バックエンドが返さなかったアカウントは短い間だけ未確認として扱う。
    const now = Date.now();
    for (const acc of batch) {
      if ((accountEpoch.get(acc) ?? 0) !== (startEpochs.get(acc) ?? 0)) continue;
      if (!seen.has(acc)) {
        putCache(acc, {
          status: { account: acc, verified: false, nodes: [], checked_at: 0 },
          at: now,
        });
      }
    }
  } catch (e) {
    reportQuiet("resolveOperatorBadges", e, "debug");
    // ロックやセッション切替による失敗を負キャッシュしない。
    const msg = String(e).toLowerCase();
    const isLocked = startSession !== sessionEpoch || msg.includes("locked") || msg.includes("no account");
    if (!isLocked) {
      const now = Date.now();
      for (const acc of batch) {
        if ((accountEpoch.get(acc) ?? 0) !== (startEpochs.get(acc) ?? 0)) continue;
        putCache(acc, {
          status: { account: acc, verified: false, nodes: [], checked_at: 0 },
          at: now,
        });
      }
    }
  } finally {
    if (startSession === sessionEpoch) {
      for (const acc of batch) inflight.delete(acc);
      notify();
      if (waiting.size > 0) scheduleFlush();
    }
  }
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function watchAccount(acc: string): void {
  watched.set(acc, (watched.get(acc) ?? 0) + 1);
  if (refreshTimer === null) {
    // 未確認の負キャッシュが切れたら取り直せるよう、表示中のアカウントを低頻度で再確認する。
    refreshTimer = setInterval(() => {
      for (const target of watched.keys()) requestAccount(target);
    }, 60_000);
  }
  requestAccount(acc);
}

function unwatchAccount(acc: string): void {
  const next = (watched.get(acc) ?? 0) - 1;
  if (next > 0) watched.set(acc, next);
  else watched.delete(acc);
  if (watched.size === 0 && refreshTimer !== null) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
}

/** アカウントの運営者確認状態を購読する。未取得ならバッチ照会を予約する。 */
export function useOperatorAccountStatus(account: string | null | undefined, enabled = true): OperatorAccountStatus | null {
  const acc = account?.toLowerCase() ?? "";
  const valid = enabled && HEX64.test(acc);
  const status = React.useSyncExternalStore(
    subscribe,
    () => {
      if (!valid) return null;
      const entry = cache.get(acc);
      return entry && isFresh(entry) ? entry.status : null;
    },
  );
  React.useEffect(() => {
    if (!valid) return;
    watchAccount(acc);
    return () => unwatchAccount(acc);
  }, [acc, valid]);
  return status;
}

export function useOperatorVerified(account: string | null | undefined, enabled = true): boolean {
  return useOperatorAccountStatus(account, enabled)?.verified === true;
}

/** 確認済みの運営ノード一覧(キャッシュから)。 */
export function verifiedOperatorNodes(status: OperatorAccountStatus | null | undefined): OperatorNodeStatus[] {
  return status?.nodes.filter((n) => n.verified) ?? [];
}

/**
 * ノード運営者バッジ。エンブレムのアイコンと控えめな文字色だけで表す。
 * `verified` を渡した場合はその真偽を優先し(プロフィールの取得結果など)、
 * 省略時はキャッシュ/バッチ照会の結果を使う。
 */
export function OperatorBadge({
  account,
  verified,
  iconSize = 14,
  fontSize = 11,
  style,
  className,
  title = "ノード運営者（公開ノードの運営者として本人確認済みのアカウント）",
}: {
  account?: string | null;
  verified?: boolean;
  iconSize?: number;
  fontSize?: number;
  style?: React.CSSProperties;
  className?: string;
  title?: string;
}) {
  const fetched = useOperatorVerified(account, verified === undefined);
  const show = verified ?? fetched;
  if (!show) return null;
  return (
    <span
      className={className}
      title={title}
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: 3,
        color: "var(--text-secondary)",
        fontSize,
        fontWeight: 600,
        lineHeight: 1.1,
        flexShrink: 0,
        whiteSpace: "nowrap",
        verticalAlign: "middle",
        ...style,
      }}
    >
      <img
        src={operatorBadge}
        alt=""
        width={iconSize}
        height={iconSize}
        style={{ display: "block", flexShrink: 0 }}
      />
      <span>ノード運営者</span>
    </span>
  );
}
