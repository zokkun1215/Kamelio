// Tauri コマンドのブリッジ。Tauri 環境では実コマンドを呼び、
// ブラウザのみの開発(vite dev)ではモック(mock/data.ts)で代替する。
// 画面はこのモジュールだけを使い、実機とモックで別の経路を持たない。
// 秘密情報(パスワード・フレーズ)はすべてここを通り、UI 側の状態には残さない設計。

import { hasEngine, invoke, runtime, webAutoUnlock, webGatewayBase, webImportVaultBackup, type InvokePriority } from "./transport";
import * as mock from "./mock/data";
import { logFailure, reportQuiet } from "./format";

export { runtime };
export type { Runtime } from "./transport";

export interface Status {
  onboarded: boolean;
  unlocked: boolean;
}

/** 本物のエンジン(デスクトップ・Android の Tauri、またはブラウザ版の WebAssembly)があるか。
 *  false はモックで動くブラウザ開発(`npm run dev`)。 */
export const inTauri = hasEngine;

// ---------------------------------------------------------------------------
// アカウント・オンボーディング
// ---------------------------------------------------------------------------

export async function getStatus(): Promise<Status> {
  if (inTauri()) return invoke<Status>("get_status");
  return { onboarded: true, unlocked: true };
}

/// パスワードを忘れたときのやり直し。ロック中に限り、この端末の保存データを消去する。
/// `vaultFile` を指定した場合はそのアカウントの Vault だけを削除する。
export async function resetDevice(vaultFile?: string): Promise<void> {
  let targetFile = vaultFile;
  if (runtime() === "web" && !targetFile) {
    // reset_device は vaultFile 未指定時、アクティブな Vault だけを削除する。
    // 自動解除ラップも同じ対象だけを消す(他アカウントのラップは残す)。
    targetFile = await webAutoUnlock
      .status("")
      .then((s) => s.vaultFile || undefined)
      .catch((e) => {
        logFailure("autoUnlock.status")(e);
        return undefined;
      });
  }
  if (inTauri()) await invoke("reset_device", { vaultFile: vaultFile ?? null });
  if (runtime() === "web" && targetFile) {
    await webAutoUnlock.disable(targetFile).catch(logFailure("autoUnlock.disable"));
  }
}

/// 新規アカウント作成。返り値はリカバリーフレーズ(表示専用・保持しない)。
export async function createAccount(): Promise<string> {
  if (inTauri()) return invoke<string>("create_account");
  return mock.phrase;
}

/// パスワード確定で Vault をシールして永続化。
export async function finalizeAccount(password: string): Promise<void> {
  if (inTauri()) await invoke("finalize_account", { password });
}

export async function restoreAccount(phrase: string, password: string): Promise<void> {
  if (inTauri()) await invoke("restore_account", { phrase, password });
}

export async function unlock(password: string): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("unlock", { password });
  return true;
}

export async function lockApp(): Promise<void> {
  // メモリ上の鍵破棄と、現在の Vault の自動解除ラップ削除は Worker 側の
  // lock_app 処理で行う(他アカウントのラップは残る)。
  if (inTauri()) await invoke("lock_app");
}

// ---------------------------------------------------------------------------
// 自動ログイン(Web 版・非抽出 CryptoKey ラップ)
// ---------------------------------------------------------------------------

/** ブラウザ版で自動解除機能を使える環境か。 */
export function supportsAutoUnlock(): boolean {
  return runtime() === "web" && typeof indexedDB !== "undefined" && typeof crypto?.subtle !== "undefined";
}

/** 指定 Vault(空なら保存中の全ファイル名も返す)の自動解除ラップ状態。 */
export async function getAutoUnlockStatus(vaultFile = ""): Promise<{ enabled: boolean; vaultFile: string; vaultFiles: string[] }> {
  if (runtime() !== "web") return { enabled: false, vaultFile: "", vaultFiles: [] };
  return webAutoUnlock.status(vaultFile);
}

/** 現在アンロック中の Vault 鍵を非抽出 CryptoKey でラップして保存する。 */
export async function enableAutoUnlock(): Promise<string> {
  if (runtime() !== "web") throw "この機能はブラウザ版でのみ使えます";
  const res = await webAutoUnlock.enable();
  return res.vaultFile;
}

/** 自動解除ラップを破棄する(vaultFile 省略で全件)。 */
export async function disableAutoUnlock(vaultFile?: string): Promise<void> {
  if (runtime() !== "web") return;
  await webAutoUnlock.disable(vaultFile);
}

export interface AutoUnlockResult {
  ok: boolean;
  /** 失敗理由(内部コード。friendlyError で利用者向けの文言に変換する)。 */
  reason: string;
  /** 一時的な失敗で、保存済みラップを残したか(次回起動時に再試行できる)。 */
  retryable: boolean;
}

/** 保存済みラップでパスワードなしにアンロックする。 */
export async function unlockWithSavedAutoUnlock(vaultFile: string): Promise<AutoUnlockResult> {
  if (runtime() !== "web") return { ok: false, reason: "unlock failed", retryable: false };
  // lock_mins の期限判定は Worker 側で Vault 復号後の AppData から行う。
  return webAutoUnlock.consume(vaultFile);
}

/** タブを閉じた時刻の記録フックを登録する(起動時に 1 回)。 */
export function initAutoUnlockLifecycle(): void {
  if (runtime() === "web") webAutoUnlock.bindLifecycle();
}

/** 音声スペースの参加状態をネイティブ側へ伝える(トレイ自動ロックの抑止用)。 */
export async function notifySpaceActive(active: boolean): Promise<void> {
  if (inTauri()) await invoke("set_space_active", { active });
}

/// オンボーディングの中断。作成途中のアカウント(鍵・フレーズ)をホスト側で破棄する。
export async function abandonOnboarding(): Promise<void> {
  if (inTauri()) await invoke("abandon_onboarding");
}

/// 自分が運営している公開ノードのアドレス一覧(未設定なら空配列)。
export async function getOperatorNodes(): Promise<string[]> {
  if (inTauri()) return invoke<string[]>("get_operator_nodes");
  return [];
}

/// 自分が運営している公開ノードのアドレス一覧を設定・公開する(空配列で解除)。
export async function setOperatorNodes(addrs: string[]): Promise<string[]> {
  if (inTauri()) return invoke<string[]>("set_operator_nodes", { addrs });
  return addrs.map((a) => a.trim()).filter(Boolean);
}

/// 旧クライアント互換: 先頭の 1 件を取得・設定する。
export async function getOperatorNode(): Promise<string> {
  if (inTauri()) return invoke<string>("get_operator_node");
  return "";
}

export async function setOperatorNode(addr: string): Promise<string> {
  if (inTauri()) return invoke<string>("set_operator_node", { addr });
  return addr.trim();
}

export interface OperatorNodeStatus {
  address: string;
  verified: boolean;
  reachable: boolean;
  latency_ms: number | null;
  verified_at: number;
  advertise: string | null;
  operator: string | null;
  operator_matches: boolean;
  advertise_matches: boolean;
}

export interface OperatorAccountStatus {
  account: string;
  verified: boolean;
  nodes: OperatorNodeStatus[];
  checked_at: number;
}

export interface OperatorDirectoryEntry {
  account: string;
  name: string;
  avatar: string;
  address: string;
  latency_ms: number | null;
  verified_at: number;
  connected: boolean;
}

const MOCK_OPERATOR_ACCOUNT = mock.contacts[0]?.account ?? "";
const MOCK_OPERATOR_ADDR = "168.138.222.165:9393";
function mockOperatorStatus(account: string): OperatorAccountStatus {
  const acc = account.toLowerCase();
  if (acc === MOCK_OPERATOR_ACCOUNT) {
    return {
      account: acc,
      verified: true,
      checked_at: mock.now(),
      nodes: [
        {
          address: MOCK_OPERATOR_ADDR,
          verified: true,
          reachable: true,
          latency_ms: 42,
          verified_at: mock.now(),
          advertise: MOCK_OPERATOR_ADDR,
          operator: acc,
          operator_matches: true,
          advertise_matches: true,
        },
      ],
    };
  }
  return { account: acc, verified: false, checked_at: mock.now(), nodes: [] };
}

/// 複数アカウントのノード運営者バッジ状態を解決する(名前横バッジ用)。
export async function resolveOperatorBadges(
  accounts: string[],
  force = false,
): Promise<OperatorAccountStatus[]> {
  if (inTauri()) {
    // 名前横バッジの裏側照会は前景の操作(診断取得・画面遷移)より後でよい。
    return invoke<OperatorAccountStatus[]>("resolve_operator_badges", { accounts, force }, "normal");
  }
  return accounts.filter((a) => /^[0-9a-f]{64}$/i.test(a)).map(mockOperatorStatus);
}

/// このクライアントで稼働を確認できた運営ノードの一覧。
export async function listOperatorDirectory(force = false): Promise<OperatorDirectoryEntry[]> {
  if (inTauri()) return invoke<OperatorDirectoryEntry[]>("list_operator_directory", { force }, "normal");
  if (!MOCK_OPERATOR_ACCOUNT) return [];
  const c = mock.contacts[0];
  return [
    {
      account: MOCK_OPERATOR_ACCOUNT,
      name: c.name,
      avatar: c.avatar,
      address: MOCK_OPERATOR_ADDR,
      latency_ms: 42,
      verified_at: mock.now(),
      connected: false,
    },
  ];
}

/// 指定ノード(clearnet IP:ポート)を接続先ノード一覧へ 1 件追加する。
export async function addNode(addr: string): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("add_node", { addr });
  return true;
}

/// 自分のアカウント ID(16 進 64 文字)。ロック中などで取得できなければ null。
export async function getAccountId(): Promise<string | null> {
  if (inTauri()) {
    try {
      return await invoke<string>("get_account_id");
    } catch (e) {
      // ロック中・アカウント未作成は正常な状態(呼び出し側が null を扱う)。
      reportQuiet("getAccountId", e, "debug");
      return null;
    }
  }
  return mock.me.account;
}

/** OS 起動時の自動スタート(最小化起動)が有効かどうか(デスクトップ版のみ)。 */
export async function getAutostart(): Promise<boolean> {
  if (runtime() === "desktop") return invoke<boolean>("get_autostart");
  return false;
}

/** OS 起動時の自動スタート(最小化起動)を切り替える(デスクトップ版のみ)。 */
export async function setAutostart(enabled: boolean): Promise<boolean> {
  if (runtime() === "desktop") return invoke<boolean>("set_autostart", { enabled });
  return false;
}

/** 起動時またはロック中に届いた `kamelio://` ディープリンクを取り出す。 */
export async function takePendingDeepLink(): Promise<string | null> {
  if (runtime() === "desktop") return invoke<string | null>("take_pending_deep_link");
  return null;
}

/// リカバリーフレーズをテキストファイルに書き出す。作成中以外はパスワードが必要。
export async function exportRecoveryPhrase(path: string, password?: string): Promise<void> {
  if (inTauri()) await invoke("export_recovery_phrase", { path, password: password ?? null });
}

/** リカバリーフレーズのテキストファイルの中身(ダウンロード用。デスクトップはホストが書く)。 */
export function recoveryPhraseFileBody(phrase: string): string {
  return [
    "kamelio リカバリーフレーズ",
    "========================",
    "",
    "このファイルはアカウントを復元する唯一の手段です。",
    "安全な場所に保管し、他人と共有しないでください。",
    "紙に書き写して保管することをおすすめします。",
    "",
    phrase,
    "",
  ].join("\n");
}

/** テキストをファイルとしてダウンロードさせる(ブラウザ版・ブラウザ開発)。 */
export function downloadText(filename: string, body: string): void {
  const blob = new Blob([body], { type: "text/plain;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/** バイト列をファイルとしてダウンロードさせる(ブラウザ版の Vault バックアップ用)。 */
export function downloadBytes(filename: string, bytes: Uint8Array): void {
  const blob = new Blob([bytes as BlobPart], { type: "application/octet-stream" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/** ブラウザ版で現在のアカウントの Vault バックアップ(暗号化済み)を書き出す。 */
export async function exportVaultBackup(): Promise<{ name: string; bytes: Uint8Array }> {
  if (runtime() === "web") {
    return invoke<{ name: string; bytes: Uint8Array }>("prepare_vault_backup");
  }
  return { name: "kamelio-vault.bin", bytes: new Uint8Array() };
}

/** ブラウザ版で Vault バックアップを復元する。成功時はアカウント ID を返す。 */
export async function importVaultBackup(bytes: Uint8Array, password: string): Promise<string> {
  if (runtime() === "web") {
    return webImportVaultBackup(bytes, password);
  }
  throw "この機能はブラウザ版でのみ使えます";
}

/** フレーズをファイルに保存できるか(Android の WebView はダウンロードを扱えないので書き写す)。 */
export const canSavePhraseFile = (): boolean => runtime() !== "android";

/// リカバリーフレーズを再表示する(パスワードの再入力が必要)。
export async function revealRecoveryPhrase(password: string): Promise<string> {
  if (inTauri()) return invoke<string>("reveal_recovery_phrase", { password });
  if (password.length < 8) throw "wrong password";
  return mock.phrase;
}

export interface AccountInfo {
  file: string;
  account: string;
  /** 表示名(Vault を開けたときに記録される。未設定・未確認なら空)。 */
  name: string;
  active: boolean;
}

export async function listAccounts(): Promise<AccountInfo[]> {
  if (!inTauri()) return [];
  return invoke<AccountInfo[]>("list_accounts");
}

export async function switchAccount(file: string, password: string): Promise<void> {
  if (inTauri()) await invoke("switch_account", { file, password });
}

/// 現在のアカウントからログアウトし、この端末の Vault を削除する。
/// 他アカウントが残っていれば true、残っていなければ false を返す。
export async function logoutAccount(password: string): Promise<boolean> {
  // ログアウト対象の Vault の自動解除ラップは Worker 側の logout_account 処理で削除する。
  if (inTauri()) return invoke<boolean>("logout_account", { password });
  if (password.length < 8) throw "wrong password";
  return false;
}

// ---------------------------------------------------------------------------
// 自分のプロフィール
// ---------------------------------------------------------------------------

export interface MyProfile {
  account: string;
  name: string;
  bio: string;
  avatar: string;
  following: number;
  followers: number;
  /** ヘッダー画像(添付参照。無ければ空)。 */
  header: string;
  /** 固定した投稿のキー(無ければ空)。 */
  pinned: string;
  published: boolean;
  device_revoked: boolean;
}

export async function getMyProfile(): Promise<MyProfile> {
  if (inTauri()) return invoke<MyProfile>("get_my_profile");
  return { ...mock.me };
}

/// 表示名・自己紹介・アバターを公開する。`avatar` は添付参照(空文字で外す、undefined で据え置き)。
export async function updateProfile(displayName: string, bio: string, avatar?: string, preserveBio = false): Promise<void> {
  if (inTauri()) {
    await invoke("update_profile", { displayName, bio, avatar: avatar ?? null, preserveBio });
    return;
  }
  mock.me.name = displayName;
  if (!preserveBio) mock.me.bio = bio;
  if (avatar !== undefined) mock.me.avatar = avatar;
  mock.me.published = true;
}

export interface PublishStatus {
  needs_manual_publish: boolean;
  last_publish: number;
}

/// 公開情報の状態(期限切れで手動の再公開が必要か)。
export async function getPublishStatus(): Promise<PublishStatus> {
  if (!inTauri()) return { needs_manual_publish: false, last_publish: 0 };
  return invoke<PublishStatus>("get_publish_status");
}

export async function publishIdentity(displayName: string, bio: string): Promise<void> {
  if (inTauri()) await invoke("publish_identity", { displayName, bio });
}

// ---------------------------------------------------------------------------
// ノード
// ---------------------------------------------------------------------------

export async function getNodes(): Promise<string[]> {
  if (inTauri()) return invoke<string[]>("get_nodes");
  return [];
}

export async function getDiscoveredNodes(): Promise<string[]> {
  if (!inTauri()) return [];
  return invoke<string[]>("get_discovered_nodes");
}

export async function setNodes(nodes: string[]): Promise<void> {
  if (inTauri()) await invoke("set_nodes", { nodes });
}

export async function getCommMode(): Promise<string> {
  if (inTauri()) return invoke<string>("get_comm_mode");
  return "standard";
}

export async function setCommMode(mode: string): Promise<void> {
  if (inTauri()) await invoke("set_comm_mode", { mode });
}

export interface TorStatusInfo {
  supported: boolean;
  enabled: boolean;
  phase: "disabled" | "stopped" | "starting" | "bootstrapping" | "ready" | "failed" | "unsupported" | string;
  percent: number;
}

/** 組み込み Tor(Arti)接続が有効か(デスクトップ版のみ)。 */
export async function getTorEnabled(): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("get_tor_enabled");
  return false;
}

export async function getTorStatus(): Promise<TorStatusInfo> {
  if (inTauri()) return invoke<TorStatusInfo>("get_tor_status");
  return { supported: false, enabled: false, phase: "disabled", percent: 0 };
}

export async function setTorEnabled(enabled: boolean): Promise<void> {
  if (inTauri()) await invoke("set_tor_enabled", { enabled });
  else if (enabled) throw new Error("tor unsupported");
}

/** 更新のインストール後にアプリを再起動する(Linux の自動更新で使用)。 */
export async function restartApp(): Promise<void> {
  if (inTauri()) await invoke("restart_app");
}

// ---------------------------------------------------------------------------
// 連絡先・フォロー・ブロック
// ---------------------------------------------------------------------------

export interface ContactInfo {
  account: string;
  name: string;
  devices: number;
  avatar: string;
  bio: string;
  following: boolean;
  verified: boolean;
}

export async function listContacts(): Promise<ContactInfo[]> {
  if (inTauri()) return invoke<ContactInfo[]>("list_contacts");
  return mock.contacts.map((c) => ({ ...c }));
}

export async function addContact(accountHex: string): Promise<void> {
  if (inTauri()) await invoke("add_contact", { accountHex });
}

/// フォロー(連絡先に追加してタイムラインに表示する)。招待リンクも受け付ける。
export async function followAccount(account: string): Promise<void> {
  if (inTauri()) {
    await invoke("follow_account", { account });
    return;
  }
  const c = mock.contacts.find((x) => x.account === account);
  if (c) c.following = true;
}

export async function unfollowAccount(account: string): Promise<void> {
  if (inTauri()) {
    await invoke("unfollow_account", { account });
    return;
  }
  const c = mock.contacts.find((x) => x.account === account);
  if (c) c.following = false;
}

export async function removeContact(account: string): Promise<void> {
  if (inTauri()) await invoke("remove_contact", { account });
}

/// 相互検証の照合結果を記録する(今の端末鍵に対して。鍵が変わると外れる)。
export async function setContactVerified(accountHex: string, verified: boolean): Promise<void> {
  if (inTauri()) {
    await invoke("set_contact_verified", { accountHex, verified });
    return;
  }
  const c = mock.contacts.find((x) => x.account === accountHex);
  if (c) c.verified = verified;
}

export async function verificationCode(accountHex: string): Promise<string[]> {
  if (inTauri()) return invoke<string[]>("verification_code_cmd", { accountHex });
  return ["10394", "88213", "00412", "73920", "11847", "56023", "90311", "42098", "67120", "38841", "20973", "51168"];
}

/** kamelio://add?... または https://...(/#)/add?... の招待リンクか判定する。 */
export function isInviteLink(s: string): boolean {
  const v = s.trim();
  if (v.startsWith("kamelio://add?")) return true;
  return /^https?:\/\/[^/\s]+(?:\/[^\s?#]*)?(?:\/#)?\/add\?/i.test(v);
}

/// 自分の招待リンク(アカウント ID + 自分が公開しているノード)。
/// メッセンジャーなどで押せるよう https の URL にする。# より後ろはサーバーに
/// 送られないので、開いても kamelio.top にはアカウント ID が見えない。
/// アプリを持っていない相手もブラウザ版でそのままつながれる。
export async function getInviteLink(): Promise<string> {
  const raw = !inTauri() ? `kamelio://add?a=${mock.me.account}` : await invoke<string>("get_invite_link");
  const q = raw.split("?")[1];
  if (!q) return raw;
  // ブラウザ版では自分のオリジンとサブパスを使う(開発・セルフホストではそちらに開かせる)。
  const base =
    runtime() === "web"
      ? new URL("./", window.location.href).href.replace(/\/$/, "")
      : "https://kamelio.top";
  return `${base}/#/add?${q}`;
}

/// アカウントをブロックする(DM は捨て、投稿は表示しない)。
export async function blockAccount(accountHex: string): Promise<void> {
  if (inTauri()) await invoke("block_account", { accountHex });
}

export async function unblockAccount(accountHex: string): Promise<void> {
  if (inTauri()) await invoke("unblock_account", { accountHex });
}

export async function listBlocked(): Promise<string[]> {
  if (!inTauri()) return [];
  return invoke<string[]>("list_blocked");
}

// ---------------------------------------------------------------------------
// DM
// ---------------------------------------------------------------------------

export interface PollResult {
  received: number;
  errors: number;
  /** 既読水位だけが進んだ(新着本文はないが会話表示は更新が必要)。 */
  read_receipts_advanced: boolean;
  /** 通知一覧の中身が変わった(通知画面は即座に読み直す)。 */
  notifications_changed: boolean;
  /** 1 poll の復号上限で後回しにした封筒がある(続けて次の poll を呼ぶ)。 */
  deferred_by_cap: boolean;
  /** 消えるメッセージの期限切れで Vault の履歴・通知を消去した(開いている画面は読み直す)。 */
  history_purged: boolean;
}

/** オンライン復帰時にノードの一時的な失敗バックオフを解除する(スマホの回線切替対策)。 */
export async function notifyNetworkRestored(): Promise<void> {
  if (!inTauri()) return;
  try {
    await invoke("notify_network_restored");
  } catch (e) {
    reportQuiet("notifyNetworkRestored", e, "debug");
  }
}

export interface PollOptions {
  /** バックオフ中でも未検証の通知クレームを試し直す(通知タブ表示時・可視復帰時)。 */
  forceClaims?: boolean;
}

export async function pollMessages(opts?: PollOptions): Promise<PollResult> {
  if (inTauri()) {
    return invoke<PollResult>("poll_messages", { forceClaims: opts?.forceClaims === true });
  }
  return { received: 0, errors: 0, read_receipts_advanced: false, notifications_changed: false, deferred_by_cap: false, history_purged: false };
}

/** AppLayout の単一ポーラーに、今すぐ受信巡回するよう依頼する(通知タブ表示時など)。 */
export function requestPollNow(opts?: PollOptions): void {
  if (typeof window === "undefined") return;
  window.dispatchEvent(new CustomEvent("kamelio:request-poll", { detail: opts ?? {} }));
}

/**
 * 通知画面の同期: フォロー中タイムラインを取得して反応通知の生成元を回す
 * (連続呼び出しはエンジン側で間引く)。未検証クレームの強制再試行は
 * requestPollNow({ forceClaims: true }) が行う。通知に変化があったら true。
 */
export async function syncNotifications(): Promise<boolean> {
  // タイムライン同期は重いので、Web では background 優先度で Worker に渡す
  // (画面内のメディア復号や操作を待たせない。Home の定期同期と同じ扱い)。
  if (inTauri()) return invoke<boolean>("sync_notifications", undefined, "background");
  return false;
}

export interface MessageInfo {
  id: string;
  peer: string;
  from_me: boolean;
  body: string;
  at: number;
  atts: string[];
  /** 相手がこの発言まで読んだ(自分の発言だけ)。 */
  read: boolean;
  /** 相手のどの配送先にも置けていない(自分の発言だけ)。 */
  unsent: boolean;
}

export async function getConversation(accountHex: string): Promise<MessageInfo[]> {
  if (inTauri()) return invoke<MessageInfo[]>("get_conversation", { accountHex });
  return (mock.messages[accountHex] ?? []).map((m) => ({ ...m }));
}

export async function sendDm(accountHex: string, body: string, attachments: string[] = []): Promise<void> {
  if (inTauri()) {
    await invoke("send_dm", { accountHex, body, attachments });
    return;
  }
  (mock.messages[accountHex] ??= []).push({
    id: `local-${Date.now()}`,
    peer: accountHex,
    from_me: true,
    body,
    at: Math.floor(Date.now() / 1000),
    atts: attachments,
    read: false,
    unsent: false,
  });
}

/** 会話を開いたことをエンジンに伝え、既読水位を送らせる。 */
export async function markDmRead(accountHex: string): Promise<void> {
  if (inTauri()) await invoke("mark_dm_read", { accountHex });
}

export interface ConversationSummary {
  peer: string;
  name: string;
  avatar: string;
  last_body: string;
  last_at: number;
  /** 開いていない間に届いた相手からの発言がある。 */
  unread: boolean;
}

export async function listConversations(): Promise<ConversationSummary[]> {
  if (inTauri()) return invoke<ConversationSummary[]>("list_conversations");
  return mock.contacts.map((c) => {
    const msgs = mock.messages[c.account] ?? [];
    const last = msgs[msgs.length - 1];
    return { peer: c.account, name: c.name, avatar: c.avatar, last_body: last?.body ?? "", last_at: last?.at ?? 0, unread: false };
  });
}

// ---------------------------------------------------------------------------
// 公開投稿
// ---------------------------------------------------------------------------

export interface ModerationInfo {
  kind: "cw" | "post_flags" | "account_flags";
  text: string | null;
  count: number;
  categories: number[];
  sensitive_only: boolean;
}

export interface PollInfo {
  options: string[];
  end: number;
  multi: boolean;
  counts: number[];
  total: number;
  my_votes: number[];
}

export interface PostInfo {
  id: string;
  /// 投稿キー(`著者.端末.連番.投稿ID`)。返信・反応・リンクに使う。
  key: string;
  author: string;
  author_name: string;
  author_avatar: string;
  body: string;
  at: number;
  from_me: boolean;
  atts: string[];
  alt_texts?: string[];
  reply_to: string | null;
  repost_of: string | null;
  like_count: number;
  reply_count: number;
  repost_count: number;
  liked: boolean;
  reposted: boolean;
  bookmarked: boolean;
  verified: boolean;
  /** メンションした相手。 */
  mentions: { account: string; name: string }[];
  /** 投稿の直後だけ: 保存はしたが、まだどのノードにも置けていない(後で自動的に置き直す)。 */
  undelivered?: boolean;
  /** モデレーションによる折りたたみ判定。 */
  moderation?: ModerationInfo;
  poll?: PollInfo;
}

export interface TimelineFetchOptions {
  /** Web 版 Worker に渡す優先度。定期取得は background にして画像復号や操作を待たせない。 */
  priority?: InvokePriority;
}

export async function fetchTimeline(opts?: TimelineFetchOptions): Promise<PostInfo[]> {
  if (inTauri()) {
    return applyCachedNodeCounts(await invoke<PostInfo[]>("fetch_timeline", undefined, opts?.priority));
  }
  return mock.posts.filter((p) => !mock.isReaction(p)).map((p) => ({ ...p }));
}

/** ネットワーク同期なしで手元キャッシュからタイムラインを即座に返す。 */
export async function getCachedTimeline(): Promise<PostInfo[]> {
  if (inTauri()) return applyCachedNodeCounts(await invoke<PostInfo[]>("get_cached_timeline"));
  return mock.posts.filter((p) => !mock.isReaction(p)).map((p) => ({ ...p }));
}

/** 「みんなの投稿」の 1 ページ。 */
export interface PublicPage {
  posts: PostInfo[];
  /** 続きを取るときに渡す値(null なら終わり)。 */
  next: string | null;
  /** つながっているノードが「みんなの投稿」に対応しているか。 */
  supported: boolean;
  /** モデレーションで表示から外した候補の件数。 */
  moderation_omitted: number;
}

/** 「みんなの投稿」(ノードが受け取った、投稿者が掲載を選んだ投稿。新しい順)。 */
export async function fetchPublicTimeline(
  before?: string,
  opts?: TimelineFetchOptions,
): Promise<PublicPage> {
  if (inTauri()) {
    const page = await invoke<PublicPage>(
      "fetch_public_timeline",
      { before: before ?? null },
      opts?.priority,
    );
    return { ...page, posts: applyCachedNodeCounts(page.posts) };
  }
  return { posts: mock.posts.filter((p) => !mock.isReaction(p)).map((p) => ({ ...p })), next: null, supported: true, moderation_omitted: 0 };
}

let mockListPublicly = true;
let mockDmOpen = true;
let mockPublicHideReplies = false;

/** 自分の投稿を「みんなの投稿」に載せるか。 */
export async function getListPublicly(): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("get_list_publicly");
  return mockListPublicly;
}

export async function setListPublicly(enabled: boolean): Promise<void> {
  if (inTauri()) {
    await invoke("set_list_publicly", { enabled });
    return;
  }
  mockListPublicly = enabled;
}

/** 「みんな」で返信を省くか(Vault に保存する表示設定)。 */
export async function getPublicHideReplies(): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("get_public_hide_replies");
  return mockPublicHideReplies;
}

export async function setPublicHideReplies(enabled: boolean): Promise<void> {
  if (inTauri()) {
    await invoke("set_public_hide_replies", { enabled });
    return;
  }
  mockPublicHideReplies = enabled;
}

/** 連絡先でない相手からの DM を受け付けるか。 */
export interface PublishFollowsInfo {
  following: boolean;
  followers: boolean;
}

let mockPublishFollows: PublishFollowsInfo = { following: true, followers: true };

export async function getPublishFollows(): Promise<PublishFollowsInfo> {
  if (inTauri()) return invoke<PublishFollowsInfo>("get_publish_follows");
  return { ...mockPublishFollows };
}

export async function setPublishFollows(following: boolean, followers: boolean): Promise<void> {
  if (inTauri()) {
    await invoke("set_publish_follows", { following, followers });
    return;
  }
  mockPublishFollows = { following, followers };
}

export async function getDmOpen(): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("get_dm_open");
  return mockDmOpen;
}

export async function setDmOpen(enabled: boolean): Promise<void> {
  if (inTauri()) {
    await invoke("set_dm_open", { enabled });
    return;
  }
  mockDmOpen = enabled;
}

export async function getReadReceipts(): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("get_read_receipts");
  return true;
}

export async function setReadReceipts(enabled: boolean): Promise<void> {
  if (inTauri()) await invoke("set_read_receipts", { enabled });
}

export async function getNotifyOs(): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("get_notify_os");
  return true;
}

export async function setNotifyOs(enabled: boolean): Promise<void> {
  if (inTauri()) await invoke("set_notify_os", { enabled });
}

export async function getNotifyBody(): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("get_notify_body");
  return true;
}

export async function setNotifyBody(enabled: boolean): Promise<void> {
  if (inTauri()) await invoke("set_notify_body", { enabled });
}

/** 自動ロックまでの分数(0=ロックしない)。 */
export async function getLockMins(): Promise<number> {
  if (inTauri()) return invoke<number>("get_lock_mins");
  return 0;
}

export async function setLockMins(mins: number): Promise<void> {
  if (inTauri()) await invoke("set_lock_mins", { mins });
}

/** 閉じるボタンで隠した時点で即ロックするか(デスクトップ)。 */
export async function getLockOnClose(): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("get_lock_on_close");
  return false;
}

export async function setLockOnClose(on: boolean): Promise<void> {
  if (inTauri()) await invoke("set_lock_on_close", { on });
}

export interface PublishOptions {
  /** 添付画像ごとの代替テキスト(最大 200 文字)。 */
  altTexts?: string[];
  /** 返信先の投稿キー。 */
  replyTo?: string;
  /** 引用する投稿キー。 */
  quoteOf?: string;
  /** メンションするアカウント(最大 5)。 */
  mentions?: string[];
  /** 閲覧注意の文面(空なら付けない)。 */
  cw?: string;
  /** 投票(返信・引用では付けられない)。days は 1/3/7。 */
  poll?: { options: string[]; days: number; multi: boolean };
}

export async function publishPost(content: string, attachments: string[] = [], opts: PublishOptions = {}): Promise<PostInfo> {
  if (inTauri())
    return invoke<PostInfo>("publish_post_cmd", {
      content,
      attachments,
      altTexts: opts.altTexts ?? null,
      replyTo: opts.replyTo ?? null,
      quoteOf: opts.quoteOf ?? null,
      mentions: opts.mentions ?? [],
      cw: opts.cw ?? null,
      poll: opts.poll ?? null,
    });
  return mock.addPost(content, attachments, opts);
}

// ---------------------------------------------------------------------------
// 分散モデレーション
// ---------------------------------------------------------------------------

export interface ModTargetInfo {
  kind: "account" | "post" | "pdq";
  id: string;
  name: string;
}

export interface OwnModListInfo {
  seq: number;
  targets: ModTargetInfo[];
  published_seq: number;
  pending_publish: boolean;
}

export interface ModListSubscriptionInfo {
  account: string;
  name: string;
  seq: number;
  target_count: number;
  targets: ModTargetInfo[];
}

export interface ModerationPolicyInfo {
  account_threshold: number;
  sensitive_mode: "fold" | "show" | "hide" | string;
  image_safety_enabled: boolean;
  image_nsfw_enabled: boolean;
  image_nsfl_enabled: boolean;
  pdq_enabled: boolean;
  pdq_threshold: number;
}

export interface OwnModFlagInfo {
  target_kind: "account" | "post" | string;
  target_hex: string;
  target_name: string;
  category: number;
  created_at: number;
}

let mockModSeq = 0;
let mockOwnModTargets: ModTargetInfo[] = [];
let mockModPolicy: ModerationPolicyInfo = {
  account_threshold: 2,
  sensitive_mode: "fold",
  image_safety_enabled: false,
  image_nsfw_enabled: true,
  image_nsfl_enabled: true,
  pdq_enabled: true,
  pdq_threshold: 31,
};

export async function getOwnModList(): Promise<OwnModListInfo> {
  if (inTauri()) return invoke<OwnModListInfo>("get_own_mod_list");
  return { seq: mockModSeq, targets: [...mockOwnModTargets], published_seq: mockModSeq, pending_publish: false };
}

export async function modListAddTarget(kind: "account" | "post" | "pdq", idHex: string): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("mod_list_add_target", { kind, idHex });
  return modListAddTargets([[kind, idHex]]);
}

/** 複数対象を 1 回の版更新でまとめて追加する。 */
export async function modListAddTargets(targets: [("account" | "post" | "pdq"), string][]): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("mod_list_add_targets", { targets });
  let changed = false;
  for (const [kind, raw] of targets) {
    const id = raw.trim().toLowerCase();
    if (!mockOwnModTargets.some((t) => t.kind === kind && t.id === id)) {
      mockOwnModTargets.push({ kind, id, name: "" });
      changed = true;
    }
  }
  if (changed) mockModSeq += 1;
  return changed;
}

export async function modListRemoveTarget(kind: "account" | "post" | "pdq", idHex: string): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("mod_list_remove_target", { kind, idHex });
  const id = idHex.trim().toLowerCase();
  const before = mockOwnModTargets.length;
  mockOwnModTargets = mockOwnModTargets.filter((t) => !(t.kind === kind && t.id === id));
  const changed = mockOwnModTargets.length !== before;
  if (changed) mockModSeq += 1;
  return changed;
}

const modListSubListeners = new Set<(accountHex: string, subscribed: boolean) => void>();

/** 共有ブロックリストの購読・解除が成功したときの通知を受け取る(画面間で状態を揃える)。 */
export function onModListSubChanged(fn: (accountHex: string, subscribed: boolean) => void): () => void {
  modListSubListeners.add(fn);
  return () => {
    modListSubListeners.delete(fn);
  };
}

function emitModListSubChanged(accountHex: string, subscribed: boolean): void {
  const acc = accountHex.toLowerCase();
  for (const fn of modListSubListeners) {
    try {
      fn(acc, subscribed);
    } catch {
      // 1 つの購読者の例外で他を止めない
    }
  }
}

export async function subscribeModList(accountHex: string): Promise<void> {
  if (inTauri()) await invoke("subscribe_mod_list", { accountHex });
  emitModListSubChanged(accountHex, true);
}

export async function unsubscribeModList(accountHex: string): Promise<void> {
  if (inTauri()) await invoke("unsubscribe_mod_list", { accountHex });
  emitModListSubChanged(accountHex, false);
}

export async function listModListSubscriptions(): Promise<ModListSubscriptionInfo[]> {
  if (inTauri()) return invoke<ModListSubscriptionInfo[]>("list_mod_list_subscriptions");
  return [];
}

/** 自分の ModList と購読中の ModList を今すぐ同期する。 */
export async function syncModListsNow(): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("sync_mod_lists_now");
  return false;
}

export async function getModerationPolicy(): Promise<ModerationPolicyInfo> {
  if (inTauri()) return invoke<ModerationPolicyInfo>("get_moderation_policy");
  return { ...mockModPolicy };
}

export async function setModerationPolicy(
  accountThreshold: number,
  sensitiveMode: "fold" | "show" | "hide",
  imageSafetyEnabled?: boolean,
  pdqEnabled?: boolean,
  pdqThreshold?: number,
  imageNsfwEnabled?: boolean,
  imageNsflEnabled?: boolean,
): Promise<void> {
  if (inTauri()) {
    await invoke("set_moderation_policy", {
      accountThreshold,
      sensitiveMode,
      imageSafetyEnabled: imageSafetyEnabled ?? null,
      imageNsfwEnabled: imageNsfwEnabled ?? null,
      imageNsflEnabled: imageNsflEnabled ?? null,
      pdqEnabled: pdqEnabled ?? null,
      pdqThreshold: pdqThreshold ?? null,
    });
    return;
  }
  mockModPolicy = {
    account_threshold: Math.max(1, Math.min(10, accountThreshold)),
    sensitive_mode: sensitiveMode,
    image_safety_enabled: imageSafetyEnabled ?? mockModPolicy.image_safety_enabled,
    image_nsfw_enabled: imageNsfwEnabled ?? mockModPolicy.image_nsfw_enabled,
    image_nsfl_enabled: imageNsflEnabled ?? mockModPolicy.image_nsfl_enabled,
    pdq_enabled: pdqEnabled ?? mockModPolicy.pdq_enabled,
    pdq_threshold: pdqThreshold !== undefined ? Math.max(0, Math.min(64, pdqThreshold)) : mockModPolicy.pdq_threshold,
  };
}

/** 自分の ModList と購読中の ModList に含まれる PDQ 知覚ハッシュ(64 桁 hex)の和集合を返す。 */
export async function listBlockedPdqHashes(): Promise<string[]> {
  if (inTauri()) return invoke<string[]>("list_blocked_pdq_hashes");
  return mockOwnModTargets.filter((t) => t.kind === "pdq").map((t) => t.id);
}

/** 公開投稿やアカウントにフラグを付ける。フラグ自体は公開の発言になる。 */
export async function publishModFlag(targetKind: "account" | "post", targetHex: string, category: number, comment: string): Promise<void> {
  if (inTauri()) await invoke("publish_mod_flag_cmd", { targetKind, targetHex, category, comment });
}

/** 自分が付けたフラグを取り消す(撤回フラグを公開する)。 */
export async function retractModFlag(targetKind: "account" | "post", targetHex: string): Promise<void> {
  if (inTauri()) await invoke("retract_mod_flag", { targetKind, targetHex });
}

export async function listOwnModFlags(): Promise<OwnModFlagInfo[]> {
  if (inTauri()) return invoke<OwnModFlagInfo[]>("list_own_mod_flags");
  return [];
}

/** 自分の投稿を削除する(フォロワーの手元・ノードからも消える)。 */
export async function deletePost(key: string): Promise<void> {
  if (inTauri()) {
    await invoke("delete_post", { key });
    // 返信の削除などで対象投稿の返信数が減るので、古いノード件数キャッシュを使わない。
    clearNodeCountsCache();
    return;
  }
  mock.deletePost(key);
  clearNodeCountsCache();
}

/** 投稿をプロフィールに固定する(空文字で外す)。 */
export async function pinPost(key: string): Promise<void> {
  if (inTauri()) {
    await invoke("pin_post", { key });
    return;
  }
  mock.me.pinned = key;
}

/** ヘッダー画像を設定する(添付参照。空文字で外す)。 */
export async function setProfileHeader(header: string): Promise<void> {
  if (inTauri()) {
    await invoke("set_profile_header", { header });
    return;
  }
  mock.me.header = header;
}

export interface ReactionCount {
  key: string;
  likes: number;
  reposts: number;
  replies: number;
}

/** ノードが数えた反応の数(フォローしていない人の反応も入る。目安)。 */
export async function reactionCounts(keys: string[]): Promise<ReactionCount[]> {
  if (!inTauri() || keys.length === 0) return [];
  return invoke<ReactionCount[]>("reaction_counts", { keys });
}

/**
 * 利用者が最近いいね・リポストを切り替えた投稿(キー → 時刻 ms・最後の操作)。
 * ノードの数が取り消しや追加をまだ反映していない間に古い値で上書きされるのを防ぎつつ、
 * 他人の反応数まで 0 に落とさないよう手元のキャッシュ値を増減して保つ。
 */
interface OwnToggleEntry {
  likeAt: number;
  likeAction: "like" | "unlike" | null;
  repostAt: number;
  repostAction: "repost" | "unrepost" | null;
}
const ownToggles = new Map<string, OwnToggleEntry>();
const OWN_TOGGLE_MS = 10 * 60 * 1000;

/** ロック・アカウント切り替え時に直近の反応トグル記録を捨てる。 */
export function clearOwnToggles(): void {
  ownToggles.clear();
  keyCountVersion.clear();
}

function recentToggleAction(key: string, field: "like" | "repost"): "like" | "unlike" | "repost" | "unrepost" | null {
  const t = ownToggles.get(key);
  if (!t) return null;
  const at = field === "like" ? t.likeAt : t.repostAt;
  if (Date.now() - at >= OWN_TOGGLE_MS) return null;
  return field === "like" ? t.likeAction : t.repostAction;
}

const NODE_COUNTS_CACHE_MAX = 512;
/** キャッシュしたノード件数を使う期間。外部の反応の減少などで古い値が居座らないようにする。 */
const NODE_COUNTS_TTL_MS = 10 * 60 * 1000;
const nodeCountsCache = new Map<string, { c: ReactionCount; at: number }>();
/** セッション切替で進め、切替前に始まった取得結果の反映を丸ごと捨てる。 */
let nodeCountsGeneration = 0;
/** 投稿キーごとのローカル反応変更バージョン(他投稿の進行中取得を巻き込まない)。 */
const keyCountVersion = new Map<string, number>();

/** ロック・アカウント切り替え時にノード件数キャッシュを捨てる(別アカウントへ持ち越さない)。 */
export function clearNodeCountsCache(): void {
  nodeCountsGeneration += 1;
  nodeCountsCache.clear();
  keyCountVersion.clear();
}

function mergeIncomingNodeCount(incoming: ReactionCount): ReactionCount {
  const prev = nodeCountsCache.get(incoming.key)?.c;
  const likeAct = recentToggleAction(incoming.key, "like");
  const repostAct = recentToggleAction(incoming.key, "repost");
  const likes = likeAct
    ? prev
      ? prev.likes
      : likeAct === "unlike"
        ? Math.max(0, incoming.likes - 1)
        : incoming.likes
    : incoming.likes;
  const reposts = repostAct
    ? prev
      ? prev.reposts
      : repostAct === "unrepost"
        ? Math.max(0, incoming.reposts - 1)
        : incoming.reposts
    : incoming.reposts;
  return {
    key: incoming.key,
    likes,
    reposts,
    replies: incoming.replies,
  };
}

function rememberNodeCounts(counts: ReactionCount[]): Map<string, ReactionCount> {
  const at = Date.now();
  const merged = new Map<string, ReactionCount>();
  for (const raw of counts) {
    const c = mergeIncomingNodeCount(raw);
    merged.set(c.key, c);
    nodeCountsCache.delete(c.key);
    nodeCountsCache.set(c.key, { c, at });
  }
  while (nodeCountsCache.size > NODE_COUNTS_CACHE_MAX) {
    const first = nodeCountsCache.keys().next().value;
    if (first === undefined) break;
    nodeCountsCache.delete(first);
  }
  return merged;
}

/** テスト・デバッグ用: ノード反応数キャッシュへ直接書き込む。 */
export function seedNodeCountsForTest(counts: ReactionCount[]): void {
  rememberNodeCounts(counts);
}

/** 取得済みのノード反応数キャッシュを即座に反映し、再読み込み時の件数チラつき(4→1→4)を防ぐ。 */
export function applyCachedNodeCounts(posts: PostInfo[]): PostInfo[] {
  if (nodeCountsCache.size === 0 || posts.length === 0) return posts;
  const now = Date.now();
  let changed = false;
  const next = posts.map((p) => {
    const entry = nodeCountsCache.get(p.key);
    if (!entry) return p;
    if (now - entry.at > NODE_COUNTS_TTL_MS) {
      nodeCountsCache.delete(p.key);
      return p;
    }
    const c = entry.c;
    const like_count = Math.max(p.like_count, c.likes);
    const repost_count = Math.max(p.repost_count, c.reposts);
    const reply_count = Math.max(p.reply_count, c.replies);
    if (like_count === p.like_count && repost_count === p.repost_count && reply_count === p.reply_count) {
      return p;
    }
    changed = true;
    return { ...p, like_count, repost_count, reply_count };
  });
  return changed ? next : posts;
}

export async function withNodeCounts(posts: PostInfo[]): Promise<PostInfo[]> {
  const keys = posts.slice(0, 64).map((p) => p.key);
  const generation = nodeCountsGeneration;
  const startVersions = new Map(keys.map((k) => [k, keyCountVersion.get(k) ?? 0]));
  let counts: ReactionCount[] = [];
  try {
    counts = await reactionCounts(keys);
  } catch (e) {
    // ノードの数は検証できない目安なので、取れなければ手元の数だけで表示する
    // (投稿の表示そのものは失敗させない)。画面ごとに呼ばれるので debug で残す。
    reportQuiet("reactionCounts", e, "debug");
    return applyCachedNodeCounts(posts);
  }
  if (counts.length === 0 || generation !== nodeCountsGeneration) {
    return applyCachedNodeCounts(posts);
  }
  const fresh = counts.filter((c) => (keyCountVersion.get(c.key) ?? 0) === (startVersions.get(c.key) ?? 0));
  if (fresh.length === 0) return applyCachedNodeCounts(posts);
  const by = rememberNodeCounts(fresh);
  const now = Date.now();
  return posts.map((p) => {
    const cached = nodeCountsCache.get(p.key);
    const c =
      by.get(p.key) ??
      (cached && now - cached.at <= NODE_COUNTS_TTL_MS ? cached.c : undefined);
    if (!c) return p;
    return {
      ...p,
      like_count: Math.max(p.like_count, c.likes),
      repost_count: Math.max(p.repost_count, c.reposts),
      reply_count: Math.max(p.reply_count, c.replies),
    };
  });
}

/**
 * 投稿一覧を先に表示しつつ、ノードの反応数だけを裏で取得して差分反映する。
 * `isAlive()` が false(画面離脱や新しいリクエストに置換済み)ならコールバックを呼ばない。
 */
export function patchNodeCountsAsync(
  posts: PostInfo[],
  isAlive: () => boolean,
  onPatched: (updater: (cur: PostInfo[]) => PostInfo[]) => void,
): void {
  if (!inTauri() || posts.length === 0) return;
  const keys = posts.slice(0, 64).map((p) => p.key);
  const generation = nodeCountsGeneration;
  const startVersions = new Map(keys.map((k) => [k, keyCountVersion.get(k) ?? 0]));
  reactionCounts(keys)
    .then((counts) => {
      // 画面離脱・セッション切替後に届いた古い結果はキャッシュしない。
      if (!isAlive() || generation !== nodeCountsGeneration || counts.length === 0) return;
      const fresh = counts.filter((c) => (keyCountVersion.get(c.key) ?? 0) === (startVersions.get(c.key) ?? 0));
      if (fresh.length === 0) return;
      const by = rememberNodeCounts(fresh);
      onPatched((cur) =>
        cur.map((p) => {
          const c = by.get(p.key);
          if (!c) return p;
          const like_count = Math.max(p.like_count, c.likes);
          const repost_count = Math.max(p.repost_count, c.reposts);
          const reply_count = Math.max(p.reply_count, c.replies);
          if (like_count === p.like_count && repost_count === p.repost_count && reply_count === p.reply_count) {
            return p;
          }
          return { ...p, like_count, repost_count, reply_count };
        }),
      );
    })
    .catch((e) => {
      reportQuiet("reactionCounts", e, "debug");
    });
}

export type ReactAction = "like" | "unlike" | "repost" | "unrepost";

/** 投票する(終了前は再投票で上書きできる)。 */
export async function votePost(key: string, choices: number[]): Promise<void> {
  if (inTauri()) {
    await invoke("vote_post", { key, choices });
    return;
  }
  const p = mock.posts.find((x) => x.key === key);
  if (p?.poll) {
    const canonical = [...new Set(choices)].sort((a, b) => a - b);
    if (
      canonical.length === 0 ||
      canonical.some((c) => c < 0 || c >= p.poll!.options.length) ||
      (!p.poll.multi && canonical.length !== 1) ||
      Math.floor(Date.now() / 1000) > p.poll.end
    ) {
      throw "投票の選択が正しくありません";
    }
    for (const c of p.poll.my_votes) p.poll.counts[c] = Math.max(0, (p.poll.counts[c] ?? 0) - 1);
    for (const c of canonical) p.poll.counts[c] = (p.poll.counts[c] ?? 0) + 1;
    if (p.poll.my_votes.length === 0) p.poll.total += 1;
    p.poll.my_votes = canonical;
  }
}

/** 投票を取り消す(自分の投票の投稿を削除する。結果の表示は元に戻る)。 */
export async function withdrawVote(key: string): Promise<void> {
  if (inTauri()) {
    await invoke("withdraw_vote", { target: key });
    return;
  }
  const p = mock.posts.find((x) => x.key === key);
  if (p?.poll && p.poll.my_votes.length > 0) {
    for (const c of p.poll.my_votes) p.poll.counts[c] = Math.max(0, (p.poll.counts[c] ?? 0) - 1);
    p.poll.total = Math.max(0, p.poll.total - 1);
    p.poll.my_votes = [];
  }
}

export async function reactPost(key: string, action: ReactAction): Promise<void> {
  if (inTauri()) {
    await invoke("react_post", { key, action });
  } else {
    mock.react(key, action);
  }
  // 反応の保存に成功した後だけキャッシュとトグル履歴を更新する(失敗時は汚さない)。
  keyCountVersion.set(key, (keyCountVersion.get(key) ?? 0) + 1);
  const existing = nodeCountsCache.get(key);
  if (existing) {
    const c = existing.c;
    const next: ReactionCount = {
      key: c.key,
      likes:
        action === "like"
          ? c.likes + 1
          : action === "unlike"
            ? Math.max(0, c.likes - 1)
            : c.likes,
      reposts:
        action === "repost"
          ? c.reposts + 1
          : action === "unrepost"
            ? Math.max(0, c.reposts - 1)
            : c.reposts,
      replies: c.replies,
    };
    nodeCountsCache.delete(key);
    nodeCountsCache.set(key, { c: next, at: Date.now() });
  }
  const t: OwnToggleEntry = ownToggles.get(key) ?? {
    likeAt: 0,
    likeAction: null,
    repostAt: 0,
    repostAction: null,
  };
  if (action === "like" || action === "unlike") {
    t.likeAt = Date.now();
    t.likeAction = action;
  } else {
    t.repostAt = Date.now();
    t.repostAction = action;
  }
  ownToggles.delete(key);
  ownToggles.set(key, t);
  // 古いものから捨てる(Map は挿入順)。
  while (ownToggles.size > 256) {
    const first = ownToggles.keys().next().value;
    if (first === undefined) break;
    ownToggles.delete(first);
  }
}

/// ブックマークの切り替え(手元だけ)。戻り値は新しい状態。
export async function toggleBookmark(key: string): Promise<boolean> {
  if (inTauri()) return invoke<boolean>("toggle_bookmark", { key });
  const p = mock.posts.find((x) => x.key === key);
  if (p) p.bookmarked = !p.bookmarked;
  return !!p?.bookmarked;
}

export async function listBookmarks(): Promise<PostInfo[]> {
  if (inTauri()) return applyCachedNodeCounts(await invoke<PostInfo[]>("list_bookmarks"));
  return applyCachedNodeCounts(mock.posts.filter((p) => p.bookmarked).map((p) => ({ ...p })));
}

export async function myPosts(): Promise<PostInfo[]> {
  if (inTauri()) return applyCachedNodeCounts(await invoke<PostInfo[]>("my_posts"));
  return applyCachedNodeCounts(mock.posts.filter((p) => p.from_me && !mock.isReaction(p)).map((p) => ({ ...p })));
}

/** ネットワーク同期なしで、手元にある自分の投稿だけを即座に返す(プロフィール画面の初期表示用)。 */
export async function getCachedMyPosts(): Promise<PostInfo[]> {
  if (inTauri()) return applyCachedNodeCounts(await invoke<PostInfo[]>("get_cached_my_posts"));
  return applyCachedNodeCounts(mock.posts.filter((p) => p.from_me && !mock.isReaction(p)).map((p) => ({ ...p })));
}

export async function likedPosts(): Promise<PostInfo[]> {
  if (inTauri()) return applyCachedNodeCounts(await invoke<PostInfo[]>("liked_posts"));
  return applyCachedNodeCounts(mock.posts.filter((p) => p.liked).map((p) => ({ ...p })));
}

export async function getPost(key: string): Promise<PostInfo | null> {
  if (inTauri()) {
    const p = await invoke<PostInfo | null>("get_post", { key });
    return p ? applyCachedNodeCounts([p])[0] : null;
  }
  const p = mock.posts.find((x) => x.key === key);
  return p ? applyCachedNodeCounts([{ ...p }])[0] : null;
}

export async function getReplies(key: string): Promise<PostInfo[]> {
  if (inTauri()) return applyCachedNodeCounts(await invoke<PostInfo[]>("get_replies", { key }));
  return applyCachedNodeCounts(mock.posts.filter((p) => p.reply_to === key).map((p) => ({ ...p })));
}

// ---------------------------------------------------------------------------
// ユーザーページ・検索・通知
// ---------------------------------------------------------------------------

export interface FollowListEntry {
  account: string;
  name: string;
  avatar: string;
  following: boolean;
}

export interface UserView {
  account: string;
  found: boolean;
  name: string;
  bio: string;
  avatar: string;
  is_self: boolean;
  is_contact: boolean;
  following: boolean;
  blocked: boolean;
  verified: boolean;
  posts: PostInfo[];
  header: string;
  pinned: string;
  /** 相手が自分をフォローしている。 */
  follows_you: boolean;
  muted: boolean;
  /** 相手が公開設定オンで共有しているフォロー中一覧(`null` = 非公開)。 */
  public_following: FollowListEntry[] | null;
  /** 相手が公開設定オンで共有しているフォロワー一覧(`null` = 非公開)。 */
  public_followers: FollowListEntry[] | null;
  /** 相手がプロフィールで宣言している運営ノードアドレス一覧(空 = 未設定)。 */
  operator_nodes?: string[];
  /** ノード側と相互一致して稼働確認できたか。 */
  operator_verified?: boolean;
  /** 宣言ノードごとの確認状態。 */
  operator_statuses?: OperatorNodeStatus[];
  /** 既に同期済みの共有ブロックリスト登録件数。 */
  mod_list_count?: number;
  /** さらに古い投稿を読むときのカーソル(null なら続きなし)。 */
  next: string | null;
}

export interface UserPostsPage {
  posts: PostInfo[];
  next: string | null;
}

export async function fetchUserPosts(account: string, before: string): Promise<UserPostsPage> {
  if (inTauri()) {
    const page = await invoke<UserPostsPage>("fetch_user_posts", { account, before });
    return { ...page, posts: applyCachedNodeCounts(page.posts) };
  }
  return {
    posts: mock.posts
      .filter((p) => p.author === account && !mock.isReaction(p))
      .map((p) => ({ ...p })),
    next: null,
  };
}

export async function fetchUser(account: string): Promise<UserView> {
  if (inTauri()) {
    const u = await invoke<UserView>("fetch_user", { account });
    return { ...u, posts: applyCachedNodeCounts(u.posts) };
  }
  const c = mock.contacts.find((x) => x.account === account);
  const self = account === mock.me.account;
  const opStatus = /^[0-9a-f]{64}$/i.test(account) ? mockOperatorStatus(account) : null;
  return {
    account,
    found: !!c || self,
    name: self ? mock.me.name : (c?.name ?? `${account.slice(0, 8)}…`),
    bio: self ? mock.me.bio : (c?.bio ?? ""),
    avatar: "",
    is_self: self,
    is_contact: !!c,
    following: !!c?.following,
    blocked: false,
    verified: !!c?.verified,
    posts: mock.posts.filter((p) => p.author === account && !mock.isReaction(p)).map((p) => ({ ...p })),
    header: self ? mock.me.header : "",
    pinned: self ? mock.me.pinned : "",
    follows_you: !!c,
    muted: false,
    public_following: null,
    public_followers: null,
    operator_nodes: opStatus?.nodes.map((n) => n.address) ?? [],
    operator_verified: opStatus?.verified ?? false,
    operator_statuses: opStatus?.nodes ?? [],
    mod_list_count: 0,
    next: null,
  };
}

export interface UserHit {
  account: string;
  name: string;
  avatar: string;
  following: boolean;
}

export interface SearchResult {
  users: UserHit[];
  posts: PostInfo[];
  account: string | null;
}

export async function search(query: string): Promise<SearchResult> {
  if (inTauri()) {
    const r = await invoke<SearchResult>("search", { query });
    return { ...r, posts: applyCachedNodeCounts(r.posts) };
  }
  const q = query.trim().toLowerCase();
  const id = /^[0-9a-f]{64}$/.test(q) ? q : null;
  if (!q) return { users: [], posts: [], account: null };
  return {
    users: mock.contacts
      .filter((c) => c.name.toLowerCase().includes(q) || c.account.startsWith(q))
      .map((c) => ({ account: c.account, name: c.name, avatar: c.avatar, following: c.following })),
    posts: applyCachedNodeCounts(
      mock.posts.filter((p) => !mock.isReaction(p) && p.body.toLowerCase().includes(q)).map((p) => ({ ...p })),
    ),
    account: id,
  };
}

/** 「みんなの投稿」の検索(ハッシュタグ・語句)。 */
export async function searchPublic(query: string, before?: string): Promise<PublicPage> {
  if (inTauri()) {
    const page = await invoke<PublicPage>("search_public", { query, before: before ?? null });
    return { ...page, posts: applyCachedNodeCounts(page.posts) };
  }
  const q = query.trim().toLowerCase();
  return {
    posts: applyCachedNodeCounts(
      mock.posts.filter((p) => !mock.isReaction(p) && q && p.body.toLowerCase().includes(q)).map((p) => ({ ...p })),
    ),
    next: null,
    supported: true,
    moderation_omitted: 0,
  };
}

// ---------------------------------------------------------------------------
// フォロワー・ミュート・リスト・おすすめ
// ---------------------------------------------------------------------------

export async function listFollowers(): Promise<UserHit[]> {
  if (inTauri()) return invoke<UserHit[]>("list_followers");
  return mock.contacts.map((c) => ({ account: c.account, name: c.name, avatar: c.avatar, following: c.following }));
}

export async function listFollowing(): Promise<UserHit[]> {
  if (inTauri()) return invoke<UserHit[]>("list_following");
  return mock.contacts
    .filter((c) => c.following)
    .map((c) => ({ account: c.account, name: c.name, avatar: c.avatar, following: true }));
}

export interface MuteSettings {
  words: string[];
  accounts: UserHit[];
  threads: string[];
}

const mockMutes: { words: string[]; accounts: string[]; threads: string[] } = { words: [], accounts: [], threads: [] };
const mockDmDisappear = new Map<string, number>();
const mockGroupDisappear = new Map<string, number>();

export async function getMutes(): Promise<MuteSettings> {
  if (inTauri()) return invoke<MuteSettings>("get_mutes");
  return {
    words: [...mockMutes.words],
    accounts: mockMutes.accounts.map((a) => ({ account: a, name: `${a.slice(0, 8)}…`, avatar: "", following: false })),
    threads: [...mockMutes.threads],
  };
}

export async function setMutedWords(words: string[]): Promise<void> {
  if (inTauri()) {
    await invoke("set_muted_words", { words });
    return;
  }
  mockMutes.words = words;
}

export async function muteAccount(account: string, muted: boolean): Promise<void> {
  if (inTauri()) {
    await invoke("mute_account", { account, muted });
    return;
  }
  mockMutes.accounts = mockMutes.accounts.filter((a) => a !== account);
  if (muted) mockMutes.accounts.push(account);
}

export async function muteThread(postKey: string, muted: boolean): Promise<void> {
  if (inTauri()) {
    await invoke("mute_thread", { postKey, muted });
    return;
  }
  mockMutes.threads = mockMutes.threads.filter((k) => k !== postKey);
  if (muted) mockMutes.threads.push(postKey);
}

export async function getDmDisappear(peer: string): Promise<number> {
  if (inTauri()) return invoke<number>("get_dm_disappear", { peer });
  return mockDmDisappear.get(peer) ?? 0;
}

export async function setDmDisappear(peer: string, ttlSecs: number): Promise<void> {
  if (inTauri()) {
    await invoke("set_dm_disappear", { peer, ttlSecs });
    return;
  }
  if (ttlSecs > 0) mockDmDisappear.set(peer, ttlSecs);
  else mockDmDisappear.delete(peer);
}

export async function getGroupDisappear(groupHex: string): Promise<number> {
  if (inTauri()) return invoke<number>("get_group_disappear", { groupHex });
  return mockGroupDisappear.get(groupHex) ?? 0;
}

export async function setGroupDisappear(groupHex: string, ttlSecs: number): Promise<void> {
  if (inTauri()) {
    await invoke("set_group_disappear", { groupHex, ttlSecs });
    return;
  }
  if (ttlSecs > 0) mockGroupDisappear.set(groupHex, ttlSecs);
  else mockGroupDisappear.delete(groupHex);
}

export interface ListInfo {
  id: string;
  name: string;
  members: UserHit[];
}

const mockLists: ListInfo[] = [];

export async function getLists(): Promise<ListInfo[]> {
  if (inTauri()) return invoke<ListInfo[]>("get_lists");
  return mockLists.map((l) => ({ ...l, members: [...l.members] }));
}

export async function createList(name: string): Promise<string> {
  if (inTauri()) return invoke<string>("create_list", { name });
  const id = String(mockLists.length + 1);
  mockLists.push({ id, name, members: [] });
  return id;
}

export async function renameList(id: string, name: string): Promise<void> {
  if (inTauri()) {
    await invoke("rename_list", { id, name });
    return;
  }
  const l = mockLists.find((x) => x.id === id);
  if (l) l.name = name;
}

export async function deleteList(id: string): Promise<void> {
  if (inTauri()) {
    await invoke("delete_list", { id });
    return;
  }
  const i = mockLists.findIndex((x) => x.id === id);
  if (i >= 0) mockLists.splice(i, 1);
}

export async function setListMember(id: string, account: string, member: boolean): Promise<void> {
  if (inTauri()) {
    await invoke("set_list_member", { id, account, member });
    return;
  }
  const l = mockLists.find((x) => x.id === id);
  if (!l) return;
  l.members = l.members.filter((m) => m.account !== account);
  if (member) {
    const c = mock.contacts.find((x) => x.account === account);
    l.members.push({ account, name: c?.name ?? `${account.slice(0, 8)}…`, avatar: "", following: !!c?.following });
  }
}

export async function listTimeline(id: string): Promise<PostInfo[]> {
  if (inTauri()) return applyCachedNodeCounts(await invoke<PostInfo[]>("list_timeline", { id }));
  const l = mockLists.find((x) => x.id === id);
  const members = new Set(l?.members.map((m) => m.account) ?? []);
  return applyCachedNodeCounts(mock.posts.filter((p) => members.has(p.author) && !mock.isReaction(p)).map((p) => ({ ...p })));
}

export async function suggestAccounts(): Promise<UserHit[]> {
  if (inTauri()) return invoke<UserHit[]>("suggest_accounts");
  return [];
}

export interface NotifInfo {
  id: string;
  /// like / reply / repost / quote / mention / follow / group_invite / group_removed / device_linked / device_revoked
  kind: string;
  actor: string;
  actor_name: string;
  actor_avatar: string;
  post_key: string;
  text: string;
  /** いいね・リポスト通知の対象投稿の抜粋(手元のキャッシュにある場合)。 */
  post_preview: string;
  at: number;
  unread: boolean;
}

export async function listNotifications(): Promise<NotifInfo[]> {
  if (inTauri()) return invoke<NotifInfo[]>("list_notifications");
  return mock.notifications.map((n) => ({ ...n }));
}

export async function markNotificationsRead(): Promise<void> {
  if (inTauri()) {
    await invoke("mark_notifications_read");
    return;
  }
  mock.notifications.forEach((n) => (n.unread = false));
}

export interface NodeDiagnostic {
  addr: string;
  manual: boolean;
  effective: boolean;
  rtt_ms: number | null;
  last_ok: number;
  last_fail: number;
  fails: number;
  hung: boolean;
  backoff_remaining_secs: number;
}

export interface ConnectionDiagnostics {
  nodes: NodeDiagnostic[];
  pending_posts: number;
  unsent_dms: number;
  pending_seed_groups: number;
  pending_link_transfers: number;
  pending_total: number;
  last_identity_publish: number;
  last_post_refresh: number;
}

export async function getConnectionDiagnostics(): Promise<ConnectionDiagnostics> {
  if (inTauri()) {
    // 設定画面を開いた直後はバックグラウンドの同期処理で Worker が混んでいる
    // ことがあるため、通常コマンドより優先して取得する。
    return invoke<ConnectionDiagnostics>("get_connection_diagnostics", {}, "high");
  }
  return {
    nodes: [],
    pending_posts: 0,
    unsent_dms: 0,
    pending_seed_groups: 0,
    pending_link_transfers: 0,
    pending_total: 0,
    last_identity_publish: mock.now() - 3600,
    last_post_refresh: mock.now() - 7200,
  };
}

/** 「再確認」: バックオフを解除し、実際に各ノードへ問い合わせた結果の診断情報を返す。 */
export async function retryNodeConnections(): Promise<ConnectionDiagnostics> {
  if (inTauri()) return invoke<ConnectionDiagnostics>("retry_node_connections", {}, "high");
  return getConnectionDiagnostics();
}

export interface Badges {
  notifications: number;
  /** 未読のある DM・グループ会話の数。 */
  dm: number;
  groups: number;
  /** ウィンドウタイトル用の重複を除いた未読合計。 */
  total: number;
}

export async function getBadges(): Promise<Badges> {
  if (inTauri()) return invoke<Badges>("get_badges");
  const notifications = mock.notifications.filter((n) => n.unread).length;
  return { notifications, dm: 0, groups: 0, total: notifications };
}

// ---------------------------------------------------------------------------
// 添付(画像)
// ---------------------------------------------------------------------------

/// 画像(データ URL)を暗号化してノードに置き、参照を返す。
export async function uploadMedia(dataUrl: string): Promise<string> {
  if (inTauri()) return invoke<string>("upload_media", { data: dataUrl });
  const ref = `mock:${Math.random().toString(36).slice(2)}`;
  mock.media.set(ref, dataUrl);
  return ref;
}

/// web: GET 配信の並列取得が使えないときは、エンジンのバッチ経路(RPC)で取る。
async function getMediaBatchEngine(refs: string[]): Promise<Record<string, string | null>> {
  return invoke<Record<string, string | null>>("get_media_batch_meta", { refs });
}

/** メディア探索ノードの一覧(30 秒キャッシュ。設定で変わることは稀で、
 *  古い一覧で取れなかった分はエンジン経路が新しい一覧で拾う)。 */
let mediaNodesCache: { at: number; nodes: string[] } | null = null;

/** ロック・アカウント切り替え時にメディア探索ノードのキャッシュを捨てる。 */
export function clearMediaNodesCache(): void {
  mediaNodesCache = null;
}

async function mediaNodes(): Promise<string[]> {
  if (mediaNodesCache && Date.now() - mediaNodesCache.at < 30_000) return mediaNodesCache.nodes;
  try {
    const nodes = await invoke<string[]>("get_media_nodes");
    mediaNodesCache = { at: Date.now(), nodes };
    return nodes;
  } catch {
    return mediaNodesCache?.nodes ?? [];
  }
}

/// 参照群をまとめて取得・復号し、参照 → 表示用 URL(object URL またはデータ URL)の
/// 対応表で返す。取れなかった参照は null。画像をまたいで往復がバッチ化されるので、
/// 画面に見える分をまとめて頼むのが最も速い。
export async function getMediaBatch(refs: string[]): Promise<Record<string, string | null>> {
  if (runtime() === "web") {
    // GET 配信に対応したノードから配信されているときは、ブラウザの fetch で直接
    // 並列に取る(内容アドレスの照合つき。復号・検証はワーカーのエンジン)。
    // 取れなかった分はエンジンの従来経路(RPC・逐次)で拾う。
    const base = webGatewayBase();
    if (base) {
      const { objEndpointSupported, fetchMediaParallelDetailed } = await import("./web/mediaFetch");
      if (await objEndpointSupported(base)) {
        // パイプラインの予期せぬ失敗でフォールバックごと止まらないよう、
        // 取れた分は必ず活かし、残りだけエンジンの従来経路に任せる。
        let fast: Record<string, string> = {};
        let rejected = new Set<string>();
        try {
          const nodes = await mediaNodes();
          const res = await fetchMediaParallelDetailed(refs, base, nodes);
          fast = res.urls;
          rejected = res.rejected;
        } catch (e) {
          reportQuiet("fetchMediaParallel", e);
        }
        // 構造的に不正で別経路でも成功しない参照はエンジンへ投げ直さない。
        const missing = refs.filter((r) => !(r in fast) && !rejected.has(r));
        if (missing.length === 0) {
          const out: Record<string, string | null> = {};
          for (const r of refs) out[r] = fast[r] ?? null;
          return out;
        }
        // エンジン経路が失敗しても、並列取得で取れた分は返す。
        let rest: Record<string, string | null> = {};
        try {
          rest = await getMediaBatchEngine(missing);
        } catch (e) {
          reportQuiet("getMediaBatch fallback", e);
        }
        const out: Record<string, string | null> = {};
        for (const r of refs) out[r] = fast[r] ?? (rejected.has(r) ? null : (rest[r] ?? null));
        return out;
      }
    }
    // 配信元が GET 配信に未対応(古いノード・静的ホスティング)のときは従来経路だけ。
    return getMediaBatchEngine(refs);
  }
  if (inTauri()) {
    const items = await invoke<{ r: string; url?: string | null; error?: string }[]>("get_media_batch", { refs });
    const out: Record<string, string | null> = {};
    for (const i of items) out[i.r] = i.url ?? null;
    return out;
  }
  const out: Record<string, string | null> = {};
  for (const r of refs) out[r] = mock.media.get(r) ?? null;
  return out;
}

// ---------------------------------------------------------------------------
// グループ
// ---------------------------------------------------------------------------

export interface GroupInfo {
  id: string;
  members: number;
  is_creator: boolean;
  names: string[];
  last_body: string;
  last_at: number;
  /** 開いていない間に届いた他メンバーの発言がある。 */
  unread: boolean;
}

export interface GroupReplyInfo {
  sender: string;
  mid: string;
  excerpt: string;
  at: number;
}

export interface GroupMessageInfo {
  id: string;
  sender: string;
  body: string;
  at: number;
  /** エンベロープのメッセージ ID。旧平文には無く、返信はできない。 */
  mid: string | null;
  reply: GroupReplyInfo | null;
  /** 自分の発言を読んだ現在の他メンバーの人数。 */
  read_count: number;
}

export interface MemberInfo {
  account: string;
  name: string;
  avatar: string;
  devices: number;
  is_self: boolean;
}

export async function createGroup(): Promise<string> {
  if (!inTauri()) return "mock-group";
  return invoke<string>("create_group");
}

export async function listGroups(): Promise<GroupInfo[]> {
  if (!inTauri()) return [];
  return invoke<GroupInfo[]>("list_groups");
}

export async function inviteToGroup(groupHex: string, accountHex: string): Promise<void> {
  if (!inTauri()) return;
  return invoke<void>("invite_to_group", { groupHex, accountHex });
}

export async function sendGroupMessage(groupHex: string, body: string, replyTo?: string | null): Promise<void> {
  if (!inTauri()) return;
  return invoke<void>("send_group_message", { groupHex, body, replyTo: replyTo ?? null });
}

/** グループを開いたことをエンジンに伝え、既読水位を送らせる。 */
export async function markGroupRead(groupHex: string): Promise<void> {
  if (inTauri()) await invoke("mark_group_read", { groupHex });
}

export async function getGroupMessages(groupHex: string): Promise<GroupMessageInfo[]> {
  if (!inTauri()) return [];
  return invoke<GroupMessageInfo[]>("get_group_messages", { groupHex });
}

export async function groupMembers(groupHex: string): Promise<MemberInfo[]> {
  if (!inTauri()) return [];
  return invoke<MemberInfo[]>("group_members", { groupHex });
}

export async function removeGroupMember(groupHex: string, accountHex: string): Promise<void> {
  if (inTauri()) await invoke("remove_group_member", { groupHex, accountHex });
}

export async function leaveGroup(groupHex: string): Promise<void> {
  if (inTauri()) await invoke("leave_group", { groupHex });
}

export interface GroupInviteInfo {
  group_hex: string;
  inviter: string;
  inviter_name: string;
  inviter_avatar: string;
  /** 招待者が確かめ済みか。偽なら成り済ましの可能性を警告する。 */
  verified: boolean;
  /** 未検証の招待を利用者が承認済みか(招待者の本人確認待ち)。 */
  accepted: boolean;
  at: number;
}

/** グループ招待の承認結果。未検証の招待は本人確認待ちとして保留される。 */
export type AcceptGroupInviteOutcome = "joined" | "pending_verification" | "removed";

/** 承認待ちのグループ招待の一覧。 */
export async function listGroupInvites(): Promise<GroupInviteInfo[]> {
  if (!inTauri()) return [];
  return invoke<GroupInviteInfo[]>("list_group_invites");
}

/**
 * グループ招待を承認する。検証済みの招待は参加して一覧に出る("joined")。
 * 未検証の招待は承認だけを記録し、本人確認が済むまで参加しない
 * ("pending_verification")。本人確認の結果、その間に作成者が自分を外して
 * いた場合は参加せず "removed" を返す。
 */
export async function acceptGroupInvite(groupHex: string): Promise<AcceptGroupInviteOutcome> {
  if (inTauri()) return invoke<AcceptGroupInviteOutcome>("accept_group_invite", { groupHex });
  return "joined";
}

/** グループ招待を拒否する(作成者に通知が行き、名簿から外される)。 */
export async function declineGroupInvite(groupHex: string): Promise<void> {
  if (inTauri()) await invoke("decline_group_invite", { groupHex });
}

// ---------------------------------------------------------------------------
// 端末(複数端末・リンク)
// ---------------------------------------------------------------------------

export interface DevicesView {
  devices: { device: string; this: boolean; added: number; label: string; pending_transfer?: boolean }[];
  revoked: boolean;
}

export async function listDevices(): Promise<DevicesView> {
  if (inTauri()) return invoke<DevicesView>("list_devices");
  return {
    devices: [{ device: "a1b2c3d4e5f60718293a4b5c6d7e8f90", this: true, added: mock.now() - 86400 * 30, label: "この端末" }],
    revoked: false,
  };
}

export async function renameDevice(device: string, label: string): Promise<void> {
  if (inTauri()) await invoke("rename_device", { device, label });
}

export async function revokeDevice(device: string): Promise<void> {
  if (inTauri()) await invoke("revoke_device", { device });
}

export interface LinkStatus {
  phase: "waiting" | "verify" | "ready" | "done" | "expired";
  code: string[];
  expires_at: number;
  peer_label: string;
}

/// 新しい端末: リンクを始め、既存の端末に入力してもらうリンクコードを得る。
export async function linkJoinStart(label?: string): Promise<string> {
  if (inTauri()) return invoke<string>("link_join_start", { label: label?.trim() || null });
  mock.link.join = 0;
  return "kamelio://link?n=168.138.222.165:9393&k=0123456789abcdef0123456789abcdef";
}

export async function linkJoinPoll(): Promise<LinkStatus> {
  if (inTauri()) return invoke<LinkStatus>("link_join_poll");
  mock.link.join += 1;
  const phase = mock.link.join < 2 ? "waiting" : mock.link.join < 4 ? "verify" : "ready";
  return { phase, code: phase === "waiting" ? [] : mock.linkCode, expires_at: mock.now() + 1800, peer_label: "" };
}

export async function linkJoinFinish(password: string): Promise<void> {
  if (inTauri()) await invoke("link_join_finish", { password });
}

export async function linkJoinCancel(): Promise<void> {
  if (inTauri()) await invoke("link_join_cancel");
}

/// 既存の端末: 新しい端末のリンクコードを受け付ける。
export async function linkAcceptStart(code: string): Promise<void> {
  if (inTauri()) {
    await invoke("link_accept_start", { code });
    return;
  }
  mock.link.accept = 0;
}

export async function linkAcceptPoll(): Promise<LinkStatus> {
  if (inTauri()) return invoke<LinkStatus>("link_accept_poll");
  mock.link.accept += 1;
  return mock.link.accept < 2
    ? { phase: "waiting", code: [], expires_at: mock.now() + 1800, peer_label: "" }
    : { phase: "verify", code: mock.linkCode, expires_at: mock.now() + 1800, peer_label: "サブ端末" };
}

export async function linkAcceptConfirm(): Promise<void> {
  if (inTauri()) await invoke("link_accept_confirm");
}

export async function linkAcceptCancel(): Promise<void> {
  if (inTauri()) await invoke("link_accept_cancel");
}
