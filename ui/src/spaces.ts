// 音声スペース(Web版・Androidアプリ版)の API クライアントとクライアント側ユーティリティ。
//
// ルーム鍵はクライアント側で生成し、端末鍵でラップした暗号文だけをノードへ預ける。
// ノードは LiveKit の参加トークンを発行し、暗号化フレームを中継する SFU は
// 音声を復号しない。招待リンクにルーム鍵は含めない。

import { invoke, runtime } from "./transport";

export const SPACE_MAX_SPEAKERS = 5;
export const SPACE_MAX_LISTENERS = 30;
/** Android アプリ版で既定の接続先となる公式スペースサーバー。 */
export const DEFAULT_SPACE_API_BASE = "https://kamelio.top";
const SPACE_API_BASE_STORAGE_KEY = "kamelio.spaces.apiBase.v1";

export type SpaceRole = "host" | "speaker" | "listener";

export interface SpaceConfigResponse {
  enabled: boolean;
  wsUrl?: string;
  maxSpeakers?: number;
  maxListeners?: number;
  keyWrapAlg?: string;
}

export interface SpaceRoomView {
  id: string;
  title: string;
  hostName: string;
  active: boolean;
  public?: boolean;
  epoch: number;
  /** 直近のローテーション要求 ID(応答消失時の同一性確認に使う)。 */
  rotationId?: string | null;
  createdAt: number;
  expiresAt: number;
}

export interface SpaceCreateResponse {
  roomId: string;
  hostKey: string;
  epoch: number;
  room: SpaceRoomView;
  wsUrl: string;
}

export interface SpaceKeyEnvelope {
  v: number;
  alg: string;
  room: string;
  epoch: number;
  sender: string;
  account: string;
  device: string;
  signer: string;
  epk: string;
  kem: string;
  nonce: string;
  ct: string;
  sig: string;
}

export interface SpaceLinkEnvelope {
  v: number;
  alg: string;
  room: string;
  epoch: number;
  sender: string;
  nonce: string;
  ct: string;
}

export interface SpaceJoinResponse {
  livekitToken: string;
  wsUrl: string;
  room: SpaceRoomView;
  hostAccount: string;
  memberId: string;
  identity: string;
  memberToken: string;
  role: SpaceRole;
  name: string;
  avatar?: string;
  epoch: number;
  envelopes: SpaceKeyEnvelope[];
  linkEnvelope?: SpaceLinkEnvelope | null;
  viaLink?: boolean;
  speakRequested?: boolean;
  promoteRequested?: boolean;
  cohost?: boolean;
}

export interface SpaceStateResponse {
  active: boolean;
  ended?: boolean;
  epoch: number;
  role?: SpaceRole;
  name?: string;
  avatar?: string;
  speakRequested?: boolean;
  promoteRequested?: boolean;
  cohost?: boolean;
  envelopes?: SpaceKeyEnvelope[];
  linkEnvelope?: SpaceLinkEnvelope | null;
  linkToken?: string | null;
  room?: SpaceRoomView;
}

export interface SpaceInviteInfo {
  inviteToken: string;
  account: string;
  role: "speaker" | "listener";
  name: string;
  joined: boolean;
  hasKey: boolean;
  createdAt: number;
}

export interface SpaceMemberInfo {
  memberId: string;
  identity: string;
  account: string;
  role: SpaceRole;
  name: string;
  avatar?: string;
  /** 共有 URL から参加したメンバー。ルーム鍵は端末宛てラップではなく
   *  リンク用ラップで受け取るため、ローテーションの端末宛て配布対象から外す。 */
  viaLink?: boolean;
  /** ホストがスピーカー昇格を依頼し、本人の同意待ち。 */
  promoteRequested?: boolean;
  /** ホストから共同ホスト権限を付与されている。 */
  cohost?: boolean;
  joinedAt: number;
}

export interface SpaceSpeakRequest {
  memberId: string;
  identity: string;
  account: string;
  name: string;
  avatar?: string;
  viaLink?: boolean;
  joinedAt: number;
}

export interface SpaceRosterResponse {
  room: SpaceRoomView;
  maxSpeakers: number;
  maxListeners: number;
  speakerSeatsUsed: number;
  listenerSeatsUsed: number;
  invites: SpaceInviteInfo[];
  members: SpaceMemberInfo[];
  speakRequests?: SpaceSpeakRequest[];
  link?: {
    linkToken: string;
    epoch: number;
    commitment?: string | null;
    createdAt: number;
  } | null;
}

export class SpaceApiError extends Error {
  code: string;
  status: number;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "SpaceApiError";
    this.code = code;
    this.status = status;
  }
}

const SPACE_REQUEST_TIMEOUT_MS = 15_000;

/** スペース API の接続先オリジンを正規化する(HTTPS またはローカル検証用 HTTP のみ許可)。 */
export function normalizeSpaceApiBase(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const u = new URL(trimmed);
    const isLocalHttp =
      u.protocol === "http:" &&
      (u.hostname === "127.0.0.1" ||
        u.hostname === "localhost" ||
        u.hostname === "10.0.2.2");
    if (u.protocol !== "https:" && !isLocalHttp) return null;
    return u.origin;
  } catch {
    return null;
  }
}

/**
 * `/space/*` API のベース URL。
 * - Web 版: 配信元ノードと同一オリジンの相対パス(`""`)
 * - Android アプリ版: 既定は `https://kamelio.top`(検証・独自ノード用に上書き可)
 */
export function spaceApiBase(): string {
  if (runtime() !== "android") return "";
  const env = (import.meta as { env?: Record<string, unknown> }).env;
  if (env?.DEV === true) {
    try {
      const saved = normalizeSpaceApiBase(localStorage.getItem(SPACE_API_BASE_STORAGE_KEY));
      if (saved) return saved;
    } catch {
      // localStorage が読めない場合は既定値へ
    }
  }
  const fromEnv = normalizeSpaceApiBase(
    typeof env?.VITE_SPACE_API_BASE === "string" ? env.VITE_SPACE_API_BASE : undefined,
  );
  return fromEnv ?? DEFAULT_SPACE_API_BASE;
}

/** スペース共有 URL の照合・生成に使うオリジン。 */
export function spaceOrigin(): string {
  const base = spaceApiBase();
  if (base) return base;
  if (typeof window !== "undefined" && window.location?.origin) {
    return window.location.origin;
  }
  return DEFAULT_SPACE_API_BASE;
}

async function spaceRequest<T>(path: string, body?: unknown): Promise<T> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), SPACE_REQUEST_TIMEOUT_MS);
  const base = spaceApiBase();
  const url = base ? `${base}${path}` : path;
  try {
    let res: Response;
    try {
      res = await fetch(url, {
        method: body === undefined ? "GET" : "POST",
        cache: "no-store",
        headers: body === undefined ? undefined : { "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: ctl.signal,
      });
    } catch (e) {
      throw new SpaceApiError(
        0,
        "network",
        e instanceof Error && e.name === "AbortError"
          ? "ノードからの応答がありませんでした"
          : "ノードに接続できませんでした",
      );
    }
    let data: unknown = null;
    try {
      // 応答本文の読み取りまでタイムアウトの猶予に入れる(ヘッダーだけ返して
      // 本文を送り続けないノードで Promise が永久に残らないようにする)。
      data = await res.json();
    } catch (e) {
      if (ctl.signal.aborted || (e instanceof Error && e.name === "AbortError")) {
        throw new SpaceApiError(0, "network", "ノードからの応答がありませんでした");
      }
      data = null;
    }
    if (!res.ok) {
      const obj = (data ?? {}) as { error?: unknown; message?: unknown };
      const code = typeof obj.error === "string" ? obj.error : `http_${res.status}`;
      const message =
        typeof obj.message === "string" ? obj.message : "スペースの操作に失敗しました";
      throw new SpaceApiError(res.status, code, message);
    }
    return data as T;
  } finally {
    clearTimeout(timer);
  }
}

export function isSpaceRuntime(): boolean {
  const rt = runtime();
  return rt === "web" || rt === "android";
}

/** Insertable Streams E2EE とマイク/WebRTC が使えるブラウザか。Chrome / Edge 系を想定。 */
export function e2eeBrowserSupported(): boolean {
  if (typeof window === "undefined" || typeof navigator === "undefined") return false;
  if (typeof RTCPeerConnection === "undefined" || typeof Worker === "undefined") return false;
  const w = window as unknown as {
    RTCRtpScriptTransform?: unknown;
    RTCRtpSender?: { prototype?: { createEncodedStreams?: unknown } };
  };
  const insertable =
    typeof w.RTCRtpScriptTransform !== "undefined" ||
    typeof w.RTCRtpSender?.prototype?.createEncodedStreams !== "undefined";
  return insertable && typeof crypto !== "undefined" && !!crypto.subtle;
}

export async function getSpaceConfig(): Promise<SpaceConfigResponse> {
  return spaceRequest<SpaceConfigResponse>("/space/config");
}

export async function createSpace(title: string, hostAccount: string, hostName: string): Promise<SpaceCreateResponse> {
  return spaceRequest<SpaceCreateResponse>("/space/rooms", { title, hostAccount, hostName });
}

export interface PublicSpaceInfo {
  id: string;
  title: string;
  hostName: string;
  hostAccount: string;
  active: boolean;
  public: boolean;
  epoch: number;
  createdAt: number;
  expiresAt: number;
  speakerSeatsUsed: number;
  listenerSeatsUsed: number;
  maxSpeakers: number;
  maxListeners: number;
}

export interface SpaceJoinRequestInfo {
  requestId: string;
  account: string;
  name: string;
  avatar?: string;
  createdAt: number;
}

export interface SpaceJoinRequestStatus {
  status: "pending" | "approved" | "denied" | "expired";
  inviteToken?: string;
}

export async function getSpaceRoom(roomId: string): Promise<{ room: SpaceRoomView; wsUrl: string }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}`);
}

export async function listPublicSpaces(): Promise<{ rooms: PublicSpaceInfo[] }> {
  return spaceRequest("/space/public");
}

export async function setSpacePublic(
  roomId: string,
  hostKey: string,
  isPublic: boolean,
): Promise<{ ok: boolean; public: boolean; room: SpaceRoomView }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/public`, {
    hostKey,
    public: isPublic,
  });
}

export async function requestSpaceJoin(
  roomId: string,
  body: { account: string; name: string; avatar?: string },
): Promise<{ requestId: string; token: string; status: "pending"; expiresAt: number }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/join-request`, body);
}

export async function getSpaceJoinRequestStatus(
  roomId: string,
  requestId: string,
  token: string,
): Promise<SpaceJoinRequestStatus> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/join-request-status`, {
    requestId,
    token,
  });
}

export async function listSpaceJoinRequests(
  roomId: string,
  hostKey: string,
): Promise<{ requests: SpaceJoinRequestInfo[] }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/join-requests`, { hostKey });
}

export async function resolveSpaceJoinRequest(
  roomId: string,
  body: {
    hostKey: string;
    requestId: string;
    action: "approve" | "deny";
    inviteToken?: string;
  },
): Promise<{ ok: boolean; requestId: string; status: "approved" | "denied" }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/join-request-resolve`, body);
}

export async function createSpaceInvite(
  roomId: string,
  body: {
    hostKey: string;
    account: string;
    role: "speaker" | "listener";
    name: string;
    envelopes: SpaceKeyEnvelope[];
    /** 公開参加の承認時、既存メンバーの役割を招待発行で変えずに再接続させる。 */
    keepJoinedRole?: boolean;
  },
): Promise<{ inviteToken: string; account: string; role: SpaceRole; name: string; epoch: number; expiresAt: number }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/invites`, body);
}

/**
 * 参加リクエストの承認に失敗したときに、未使用の招待と鍵封筒だけを取り消す。
 * 承認済みのリクエストが参照している招待はサーバー側で残されるため、安全に呼べる。
 */
export async function cancelSpaceInvite(
  roomId: string,
  body: { hostKey: string; account: string; inviteToken: string },
): Promise<{ ok: boolean; removed?: boolean }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/invite-cancel`, body);
}

export async function joinSpaceWithInvite(
  roomId: string,
  invite: string,
  account: string,
  avatar?: string,
): Promise<SpaceJoinResponse> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/join`, {
    invite,
    account,
    ...(avatar !== undefined ? { avatar } : {}),
  });
}

export async function joinSpaceAsHost(
  roomId: string,
  hostKey: string,
  avatar?: string,
): Promise<SpaceJoinResponse> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/join-host`, {
    hostKey,
    ...(avatar !== undefined ? { avatar } : {}),
  });
}

export async function createSpaceShareLink(
  roomId: string,
  body: {
    hostKey: string;
    epoch: number;
    envelope: SpaceLinkEnvelope;
    newToken?: boolean;
    /** リンク秘密の SHA-256 コミットメント(64 桁 16 進)。 */
    commitment?: string;
  },
): Promise<{
  linkToken: string;
  epoch: number;
  commitment?: string | null;
  createdAt: number;
  expiresAt: number;
  regenerated: boolean;
}> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/share-link`, body);
}

export async function joinSpaceWithLink(
  roomId: string,
  body: { link: string; account: string; name: string; avatar?: string; memberToken?: string },
): Promise<SpaceJoinResponse> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/join-link`, body);
}

export async function getSpaceMemberToken(
  roomId: string,
  memberToken: string,
): Promise<SpaceJoinResponse> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/token`, { memberToken });
}

export async function setSpaceSpeakRequest(
  roomId: string,
  memberToken: string,
  requested: boolean,
): Promise<{ ok: boolean; requested: boolean }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/speak-request`, {
    memberToken,
    requested,
  });
}

export async function declineSpaceSpeakRequest(
  roomId: string,
  body: { hostKey: string; memberId: string },
): Promise<{ ok: boolean; memberId: string }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/decline-speak`, body);
}

export async function updateSpaceMemberRole(
  roomId: string,
  body: { hostKey: string; memberId: string; role: "speaker" | "listener" },
): Promise<{ ok: boolean; memberId: string; role: SpaceRole; promotionRequested?: boolean }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/role`, body);
}

/**
 * ホストが参加者へ共同ホスト権限を付与・取り消しする(元のホストの hostKey のみ)。
 * 共同ホストは roster・role・decline-speak のホストKeyフィールドに自分の memberToken を渡せる。
 */
export async function setSpaceCohost(
  roomId: string,
  body: { hostKey: string; memberId: string; enabled: boolean },
): Promise<{ ok: boolean; memberId: string; cohost: boolean }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/cohost`, body);
}

/** ホストからのスピーカー昇格依頼に同意する(リスナー本人)。 */
export async function acceptSpacePromotion(
  roomId: string,
  memberToken: string,
): Promise<{ ok: boolean; memberId: string; role: SpaceRole; promotionRequested?: boolean }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/promote-accept`, { memberToken });
}

/** ホストからのスピーカー昇格依頼を断る(リスナー本人)。 */
export async function declineSpacePromotion(
  roomId: string,
  memberToken: string,
): Promise<{ ok: boolean; memberId: string; role: SpaceRole; promotionRequested?: boolean }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/promote-decline`, { memberToken });
}

export async function stepDownFromSpeaker(
  roomId: string,
  memberToken: string,
): Promise<{ ok: boolean; role: SpaceRole }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/step-down`, { memberToken });
}

/** 共有 URL / 招待から参加したメンバーが退出して席を空ける。 */
export async function leaveSpace(
  roomId: string,
  memberToken: string,
): Promise<{ ok: boolean }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/leave`, { memberToken });
}

export async function getSpaceState(
  roomId: string,
  memberToken: string,
  knownEpoch?: number,
): Promise<SpaceStateResponse> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/state`, {
    memberToken,
    ...(knownEpoch !== undefined ? { knownEpoch } : {}),
  });
}

export async function getSpaceRoster(roomId: string, hostKey: string): Promise<SpaceRosterResponse> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/roster`, { hostKey });
}

export async function rotateSpaceKey(
  roomId: string,
  body: {
    hostKey: string;
    epoch: number;
    kickMemberId?: string;
    kickAccount?: string;
    envelopes: SpaceKeyEnvelope[];
    linkEnvelope?: SpaceLinkEnvelope;
    /** ローテーション応答消失時に同じ要求のコミットを識別するランダム ID。 */
    rotationId?: string;
    linkCommitment?: string;
  },
): Promise<{ ok: boolean; epoch: number; rotationId?: string | null; keyAccounts: number }> {
  return spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/rotate`, body);
}

export async function endSpace(roomId: string, hostKey: string): Promise<void> {
  await spaceRequest(`/space/rooms/${encodeURIComponent(roomId)}/end`, { hostKey });
}

/** エンジン: ルーム鍵を相手アカウントの検証済み端末すべてへラップし、ホスト端末鍵で署名する。 */
export async function sealRoomKeyForAccount(
  roomId: string,
  epoch: number,
  keyHex: string,
  accountHex: string,
): Promise<SpaceKeyEnvelope[]> {
  const json = await invoke<string>("space_seal_room_key", { roomId, epoch, keyHex, accountHex });
  const parsed: unknown = JSON.parse(json);
  if (!Array.isArray(parsed)) throw new Error("ルーム鍵データの形式が正しくありません");
  return parsed as SpaceKeyEnvelope[];
}

/** エンジン: 自分宛てのラップ文を、ホスト端末の検証済み端末リストで署名確認してから開く。 */
export async function openRoomKey(
  roomId: string,
  epoch: number,
  hostAccountHex: string,
  envelopes: SpaceKeyEnvelope[],
): Promise<string> {
  return invoke<string>("space_open_room_key", {
    roomId,
    epoch,
    hostAccountHex,
    envelopesJson: JSON.stringify(envelopes),
  });
}

/** エンジン: ルーム鍵を共有 URL 用のリンク秘密(32 バイト 16 進)で包む。 */
export async function sealRoomKeyForLink(
  roomId: string,
  epoch: number,
  keyHex: string,
  linkSecretHex: string,
): Promise<SpaceLinkEnvelope> {
  const json = await invoke<string>("space_seal_room_key_for_link", {
    roomId,
    epoch,
    keyHex,
    linkSecretHex,
  });
  const parsed: unknown = JSON.parse(json);
  if (!parsed || typeof parsed !== "object") throw new Error("ルーム鍵データの形式が正しくありません");
  return parsed as SpaceLinkEnvelope;
}

/** エンジン: 共有 URL 用のラップ文をリンク秘密で開く。 */
export async function openRoomKeyForLink(
  roomId: string,
  epoch: number,
  hostAccountHex: string,
  linkSecretHex: string,
  envelope: SpaceLinkEnvelope,
): Promise<string> {
  return invoke<string>("space_open_room_key_for_link", {
    roomId,
    epoch,
    hostAccountHex,
    linkSecretHex,
    envelopeJson: JSON.stringify(envelope),
  });
}

export function generateRoomKeyHex(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** ローテーション要求を識別する 16 バイト乱数の 16 進(32 文字)。 */
export function generateRotationId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** リンク秘密の SHA-256 コミットメント(64 桁 16 進)。秘密自体はノードへ送らない。 */
export async function linkSecretCommitment(secret: string): Promise<string> {
  const data = new TextEncoder().encode(`kamelio-space-link-secret-v1|${secret}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * 鍵ローテーションで端末宛てラップが必要なアカウントを選ぶ(サーバーの required と一致させる)。
 * 対象は「残る招待」と「ホスト以外・共有 URL 経由でない参加者」。共有 URL 参加者は
 * リンク用ラップで受け取るため端末宛ては送らない(送るとサーバーが unexpected_envelope で拒否する)。
 */
export function spaceRotationTargetAccounts(
  roster: Pick<SpaceRosterResponse, "invites" | "members">,
  excludeAccount?: string,
): string[] {
  const out: string[] = [];
  const exclude = excludeAccount?.toLowerCase();
  for (const account of [
    ...roster.invites.map((i) => i.account),
    ...roster.members.filter((m) => m.role !== "host" && m.viaLink !== true).map((m) => m.account),
  ]) {
    const norm = account.toLowerCase();
    if (norm === exclude || out.includes(norm)) continue;
    out.push(norm);
  }
  return out;
}

/** 共有 URL のリンク鍵。作り直しでも既存の有効なリンク鍵を維持し、接続中参加者の復号を保つ。 */
export function reuseOrGenerateLinkSecret(existing: string | undefined): string {
  return existing && /^[0-9a-f]{64}$/.test(existing) ? existing : generateRoomKeyHex();
}

export function roomKeyBytes(hex: string): ArrayBuffer {
  if (!/^[0-9a-f]{64}$/i.test(hex)) throw new Error("ルーム鍵の形式が正しくありません");
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out.buffer;
}

function spaceBaseUrl(): string {
  const base = spaceApiBase();
  if (base) return `${base}/`;
  return window.location.href.split("#")[0];
}

export function spaceInviteLink(roomId: string, inviteToken: string): string {
  return `${spaceBaseUrl()}#/spaces/${encodeURIComponent(roomId)}?invite=${encodeURIComponent(inviteToken)}`;
}

/**
 * 共有 URL。`link` はノードが発行する参加トークン、`k` はノードへ送らないリンク秘密。
 * `#` 以降のフラグメントに置くため、どちらも HTTP リクエストや Referer では送られない。
 */
export function spaceJoinLink(roomId: string, linkToken: string, linkSecret: string): string {
  return `${spaceBaseUrl()}#/spaces/${encodeURIComponent(roomId)}?link=${encodeURIComponent(linkToken)}&k=${encodeURIComponent(linkSecret)}`;
}

// --- 共有リンク参加者の memberToken(このタブ内のみ) -------------------------
// 共有リンク参加は memberToken を提示したときだけ同じ席・権限を引き継げる。
// リロードで再接続できるよう、このタブの sessionStorage にアカウント+ルーム単位で
// 保持する(サーバーや他タブには渡さない。タブを閉じれば消える)。

const LINK_MEMBER_KEY = "kamelio.spaces.linkMember.v1";
const LINK_MEMBER_LIMIT = 32;

interface LinkMemberRecord {
  roomId: string;
  account: string;
  token: string;
  at: number;
}

let linkMemberFallback: LinkMemberRecord[] = [];
let linkMemberDirty = false;

function linkMemberCutoff(): number {
  return Math.floor(Date.now() / 1000) - 13 * 3600;
}

function normalizeLinkMembers(parsed: unknown): LinkMemberRecord[] {
  if (!Array.isArray(parsed)) return [];
  const cutoff = linkMemberCutoff();
  const out: LinkMemberRecord[] = [];
  for (const x of parsed) {
    if (!x || typeof x !== "object") continue;
    const r = x as Partial<LinkMemberRecord>;
    if (
      typeof r.roomId !== "string" ||
      typeof r.account !== "string" ||
      typeof r.at !== "number" ||
      !Number.isFinite(r.at) ||
      r.at < cutoff ||
      typeof r.token !== "string" ||
      !/^[0-9a-f]{48}$/.test(r.token) ||
      !/^[0-9a-f]{64}$/.test(r.account)
    ) {
      continue;
    }
    if (out.some((o) => o.roomId === r.roomId && o.account === r.account)) continue;
    out.push({ roomId: r.roomId, account: r.account, token: r.token, at: r.at });
    if (out.length >= LINK_MEMBER_LIMIT) break;
  }
  return out;
}

function readLinkMembers(): LinkMemberRecord[] {
  if (!linkMemberDirty) {
    try {
      const raw = sessionStorage.getItem(LINK_MEMBER_KEY);
      if (raw !== null) {
        linkMemberFallback = normalizeLinkMembers(JSON.parse(raw));
      }
    } catch {
      // sessionStorage が使えない環境ではメモリ上のフォールバックを使う
    }
  }
  linkMemberFallback = normalizeLinkMembers(linkMemberFallback);
  return linkMemberFallback;
}

function writeLinkMembers(list: LinkMemberRecord[]): void {
  linkMemberFallback = normalizeLinkMembers(list);
  try {
    sessionStorage.setItem(LINK_MEMBER_KEY, JSON.stringify(linkMemberFallback));
    linkMemberDirty = false;
  } catch {
    // メモリ上のフォールバックで同じタブ内は継続できる。保存できていない間は
    // 古い sessionStorage の内容でメモリ上の更新を上書きしない。
    linkMemberDirty = true;
  }
}

export function readSpaceLinkMemberToken(account: string, roomId: string): string {
  const hit = readLinkMembers().find((r) => r.roomId === roomId && r.account === account);
  return hit?.token ?? "";
}

export function rememberSpaceLinkMemberToken(account: string, roomId: string, token: string): void {
  if (!/^[0-9a-f]{64}$/.test(account) || !/^[0-9a-f]{48}$/.test(token)) return;
  const rest = readLinkMembers().filter((r) => !(r.roomId === roomId && r.account === account));
  rest.unshift({ roomId, account, token, at: Math.floor(Date.now() / 1000) });
  writeLinkMembers(rest);
}

export function forgetSpaceLinkMemberToken(account: string, roomId: string): void {
  const next = readLinkMembers().filter((r) => !(r.roomId === roomId && r.account === account));
  writeLinkMembers(next);
}

/**
 * 退出要求に使ったトークンが今も保存中のものと一致するときだけ忘れる。
 * 退出応答待ちの間に再入室してトークンが更新されていた場合、新しい方を消さない。
 */
export function forgetSpaceLinkMemberTokenIfMatches(
  account: string,
  roomId: string,
  token: string,
): void {
  const list = readLinkMembers();
  const hit = list.find((r) => r.roomId === roomId && r.account === account);
  if (!hit || hit.token !== token) return;
  writeLinkMembers(list.filter((r) => !(r.roomId === roomId && r.account === account)));
}

// --- ホスト権限(hostKey)のタブ内記憶 --------------------------------------
// hostKey はルームの管理権限そのもの。Vault や localStorage には置かず、
// タブを閉じると消える sessionStorage にだけ置く(再読み込みでは復元できる)。

const HOSTED_KEY = "kamelio.spaces.hosted.v1";

export interface HostedSpacePendingRotation {
  epoch: number;
  rotationId: string;
  selfEnvelopes: SpaceKeyEnvelope[];
}

export interface HostedSpaceRecord {
  roomId: string;
  hostKey: string;
  title: string;
  hostAccount: string;
  hostName: string;
  epoch: number;
  createdAt: number;
  wsUrl: string;
  /** ホスト自身の端末で開けるようラップしたルーム鍵(暗号文のみ。平文鍵は保存しない)。 */
  selfEnvelopes: SpaceKeyEnvelope[];
  /** 共有 URL の参加トークンと、ノードへ送らないリンク秘密(タブ内のホスト操作にだけ使う)。 */
  linkToken?: string;
  linkSecret?: string;
  /** 確定済みの現在世代に対応するローテーション要求 ID。 */
  rotationId?: string;
  /** サーバー確認待ちのローテーション候補。確定済みの鍵と世代は上書きしない。 */
  pendingRotation?: HostedSpacePendingRotation;
  /** linkSecret で包んだルーム鍵の世代。現在の世代と違えば包み直す。 */
  linkEpoch?: number;
  /** リンク秘密の SHA-256 コミットメント(別タブの秘密食い違い検出用)。 */
  linkCommit?: string;
}

// sessionStorage が使えない環境(容量超過・無効化)でも、同じタブ内では
// ホスト権限を失わないためのメモリ上の控え。平文のルーム鍵は入れない。
let hostedFallback: HostedSpaceRecord[] = [];
/** 直前の保存に失敗したとき true。保存先の古い内容でメモリ上の記録を上書きしない。 */
let hostedDirty = false;

function hostedCutoff(): number {
  // ルーム TTL(12 時間) + 1 時間の余裕。平文のルーム鍵は保存していない。
  return Math.floor(Date.now() / 1000) - 13 * 3600;
}

function normalizeHostedSpaces(parsed: unknown, cutoff: number): HostedSpaceRecord[] {
  if (!Array.isArray(parsed)) return [];
  const out: HostedSpaceRecord[] = [];
  for (const x of parsed) {
    if (!x || typeof x !== "object") continue;
    const r = x as HostedSpaceRecord;
    if (
      typeof r.roomId !== "string" ||
      typeof r.hostKey !== "string" ||
      typeof r.title !== "string" ||
      typeof r.createdAt !== "number" ||
      !Number.isFinite(r.createdAt) ||
      r.createdAt < cutoff
    ) {
      continue;
    }
    const normalized: HostedSpaceRecord = {
      roomId: r.roomId,
      hostKey: r.hostKey,
      title: r.title,
      hostAccount: r.hostAccount,
      hostName: r.hostName,
      epoch: typeof r.epoch === "number" ? r.epoch : 1,
      createdAt: r.createdAt,
      wsUrl: r.wsUrl,
      selfEnvelopes: Array.isArray(r.selfEnvelopes) ? r.selfEnvelopes : [],
    };
    if (typeof r.rotationId === "string" && /^[0-9a-f]{16,64}$/.test(r.rotationId)) {
      normalized.rotationId = r.rotationId;
    }
    const pending: unknown = r.pendingRotation;
    if (
      pending &&
      typeof pending === "object" &&
      typeof (pending as HostedSpacePendingRotation).epoch === "number" &&
      Number.isInteger((pending as HostedSpacePendingRotation).epoch) &&
      (pending as HostedSpacePendingRotation).epoch > 0 &&
      typeof (pending as HostedSpacePendingRotation).rotationId === "string" &&
      /^[0-9a-f]{16,64}$/.test((pending as HostedSpacePendingRotation).rotationId) &&
      Array.isArray((pending as HostedSpacePendingRotation).selfEnvelopes)
    ) {
      normalized.pendingRotation = {
        epoch: (pending as HostedSpacePendingRotation).epoch,
        rotationId: (pending as HostedSpacePendingRotation).rotationId,
        selfEnvelopes: (pending as HostedSpacePendingRotation).selfEnvelopes,
      };
    }
    if (typeof r.linkSecret === "string" && /^[0-9a-f]{64}$/.test(r.linkSecret)) {
      // リンクの発行リクエスト前に秘密だけ先に保存することがあるため、
      // トークンがまだ無くても(または不正でも)正しい形式の秘密は残す。
      normalized.linkSecret = r.linkSecret;
      if (typeof r.linkCommit === "string" && /^[0-9a-f]{64}$/.test(r.linkCommit)) {
        normalized.linkCommit = r.linkCommit;
      }
      if (typeof r.linkToken === "string" && /^[0-9a-f]{48}$/.test(r.linkToken)) {
        normalized.linkToken = r.linkToken;
        normalized.linkEpoch =
          typeof r.linkEpoch === "number" && Number.isInteger(r.linkEpoch) && r.linkEpoch > 0
            ? r.linkEpoch
            : 0;
      }
    }
    out.push(normalized);
  }
  return out;
}

function cloneHosted(list: HostedSpaceRecord[]): HostedSpaceRecord[] {
  return list.map((r) => ({
    ...r,
    selfEnvelopes: [...r.selfEnvelopes],
    ...(r.pendingRotation
      ? {
          pendingRotation: {
            ...r.pendingRotation,
            selfEnvelopes: [...r.pendingRotation.selfEnvelopes],
          },
        }
      : {}),
  }));
}

export function readHostedSpaces(): HostedSpaceRecord[] {
  const cutoff = hostedCutoff();
  if (!hostedDirty) {
    try {
      const raw = sessionStorage.getItem(HOSTED_KEY);
      if (raw !== null) {
        const parsed: unknown = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          hostedFallback = normalizeHostedSpaces(parsed, cutoff);
          return cloneHosted(hostedFallback);
        }
      }
    } catch {
      // 保存領域が使えない場合はメモリ上の控えを返す。
    }
  }
  return cloneHosted(hostedFallback.filter((r) => r.createdAt >= cutoff));
}

function writeHostedSpaces(list: HostedSpaceRecord[]): void {
  // 12 時間を超えた古い記録は捨てる。
  const kept = list.filter((r) => r.createdAt >= hostedCutoff());
  hostedFallback = cloneHosted(kept);
  try {
    sessionStorage.setItem(HOSTED_KEY, JSON.stringify(kept));
    hostedDirty = false;
  } catch {
    // 保存できなくてもメモリ上の控えで現在のタブは動く。
    hostedDirty = true;
  }
}

export function rememberHostedSpace(record: HostedSpaceRecord): void {
  const list = readHostedSpaces().filter((r) => r.roomId !== record.roomId);
  list.unshift(record);
  writeHostedSpaces(list);
}

/** サーバー確認前のローテーション候補を保存する(確定済みの epoch / selfEnvelopes は変えない)。 */
export function stageHostedSpaceRotation(
  roomId: string,
  epoch: number,
  selfEnvelopes: SpaceKeyEnvelope[],
  rotationId: string,
): void {
  if (!/^[0-9a-f]{16,64}$/.test(rotationId)) return;
  const list = readHostedSpaces();
  const hit = list.find((r) => r.roomId === roomId);
  if (!hit) return;
  hit.pendingRotation = { epoch, rotationId, selfEnvelopes };
  writeHostedSpaces(list);
}

/** 指定の候補だけを破棄する(別のローテーション候補が入っていれば残す)。 */
export function clearHostedSpacePendingRotation(roomId: string, rotationId: string): void {
  const list = readHostedSpaces();
  const hit = list.find((r) => r.roomId === roomId);
  if (!hit || hit.pendingRotation?.rotationId !== rotationId) return;
  delete hit.pendingRotation;
  writeHostedSpaces(list);
}

export function updateHostedSpaceKey(
  roomId: string,
  epoch: number,
  selfEnvelopes: SpaceKeyEnvelope[],
  rotationId?: string,
): void {
  const list = readHostedSpaces();
  const hit = list.find((r) => r.roomId === roomId);
  if (!hit) return;
  hit.epoch = epoch;
  hit.selfEnvelopes = selfEnvelopes;
  if (rotationId && /^[0-9a-f]{16,64}$/.test(rotationId)) {
    hit.rotationId = rotationId;
  } else if (rotationId === undefined) {
    delete hit.rotationId;
  }
  if (hit.pendingRotation && hit.pendingRotation.epoch <= epoch) {
    delete hit.pendingRotation;
  }
  writeHostedSpaces(list);
}

/** 発行リクエストの前にリンク秘密(とコミットメント)を保存する(再試行で同じ秘密を使う)。 */
export function updateHostedSpaceLinkSecret(
  roomId: string,
  linkSecret: string,
  linkCommit?: string,
): void {
  if (!/^[0-9a-f]{64}$/.test(linkSecret)) return;
  const list = readHostedSpaces();
  const hit = list.find((r) => r.roomId === roomId);
  if (!hit) return;
  hit.linkSecret = linkSecret;
  if (linkCommit !== undefined) {
    if (/^[0-9a-f]{64}$/.test(linkCommit)) hit.linkCommit = linkCommit;
    else delete hit.linkCommit;
  }
  writeHostedSpaces(list);
}

export function updateHostedSpaceLink(
  roomId: string,
  linkToken: string,
  linkSecret: string,
  linkEpoch: number,
  linkCommit?: string,
): void {
  const list = readHostedSpaces();
  const hit = list.find((r) => r.roomId === roomId);
  if (!hit) return;
  hit.linkToken = linkToken;
  hit.linkSecret = linkSecret;
  hit.linkEpoch = linkEpoch;
  if (linkCommit !== undefined) {
    if (/^[0-9a-f]{64}$/.test(linkCommit)) hit.linkCommit = linkCommit;
    else delete hit.linkCommit;
  }
  writeHostedSpaces(list);
}

export function forgetHostedSpace(roomId: string): void {
  writeHostedSpaces(readHostedSpaces().filter((r) => r.roomId !== roomId));
}

export function shortAccount(hex: string, head = 8, tail = 4): string {
  if (hex.length <= head + tail + 1) return hex;
  return `${hex.slice(0, head)}…${hex.slice(hex.length - tail)}`;
}
