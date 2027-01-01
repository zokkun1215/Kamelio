import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { Icon } from "../components/Icon";
import { invalidateAutoModerationCache, releaseImageSafetySession } from "../moderation/imageSafety";
import { modCategoryLabel } from "../moderation/categories";
import {
  MOD_LIST_IMPORT_MAX_TARGETS,
  formatModListText,
  parseModListText,
} from "../moderation/modListText";
import { Button } from "../components/Button";
import { Toggle } from "../components/Toggle";
import { QrCameraScanner, decodeQrFromImageFile, supportsQrScan } from "../components/QrCode";
import { shortId, useUiStore } from "../store";
import { useNavigate, useSearchParams } from "react-router-dom";
import { getMutes, muteAccount, muteThread, setMutedWords,
  exportRecoveryPhrase,
  getCommMode,
  getDmOpen,
  getPublishFollows,
  getLockMins,
  getAutoUnlockStatus,
  enableAutoUnlock,
  disableAutoUnlock,
  supportsAutoUnlock,
  getNotifyBody,
  getNotifyOs,
  getReadReceipts,
  getLockOnClose,
  getListPublicly,
  getTorStatus,
  setTorEnabled,
  setDmOpen,
  setPublishFollows,
  setLockMins,
  setNotifyBody,
  setNotifyOs,
  setReadReceipts,
  setLockOnClose,
  setListPublicly,
  getDiscoveredNodes,
  getNodes,
  getConnectionDiagnostics,
  retryNodeConnections,
  getPublishStatus,
  exportVaultBackup,
  importVaultBackup,
  downloadBytes,
  canSavePhraseFile,
  downloadText,
  recoveryPhraseFileBody,
  runtime,
  linkAcceptCancel,
  linkAcceptConfirm,
  linkAcceptPoll,
  linkAcceptStart,
  listAccounts,
  listBlocked,
  listContacts,
  listDevices,
  renameDevice,
  lockApp,
  logoutAccount,
  publishIdentity,
  revealRecoveryPhrase,
  revokeDevice,
  setCommMode,
  setContactVerified,
  setNodes,
  switchAccount,
  unblockAccount,
  verificationCode,
  getAutostart,
  getOperatorNodes,
  getOwnModList,
  getModerationPolicy,
  listModListSubscriptions,
  listOperatorDirectory,
  listOwnModFlags,
  modListAddTarget,
  modListAddTargets,
  modListRemoveTarget,
  resolveOperatorBadges,
  retractModFlag,
  setAutostart,
  setModerationPolicy,
  setOperatorNodes,
  subscribeModList,
  syncModListsNow,
  unsubscribeModList,
  addNode as addConnectionNode,
  type AccountInfo,
  type ConnectionDiagnostics,
  type ModListSubscriptionInfo,
  type ModerationPolicyInfo,
  type OperatorAccountStatus,
  type OperatorDirectoryEntry,
  type OperatorNodeStatus,
  type OwnModFlagInfo,
  type OwnModListInfo,
  type TorStatusInfo,
  type ContactInfo,
  type DevicesView,
  type LinkStatus,
} from "../backend";
import { ago, extractModListAccount, friendlyError, fullDateTime, logFailure, shortDate } from "../format";
import {
  formatBytes,
  getWebStorageInfo,
  isIosBrowserNotInstalled,
  requestPersistentStorage,
  type WebStorageInfo,
} from "../web/storageInfo";
import { useOnlineStatus } from "../components/OfflineBanner";
import { webRpcErrorOf } from "../transport";
import { Avatar } from "../components/Avatar";
import { OperatorBadge, invalidateOperatorStatus, primeOperatorStatus } from "../components/OperatorBadge";
import { DesktopDownloadLink } from "../components/DesktopDownload";
import { PwaInstallHint } from "../components/PwaInstallHint";
import { VerifyDialog } from "./Conversation";
import { clearMediaCache } from "../components/Media";
import { clearPostCache } from "../components/PostCard";
import { openExternalUrl } from "../external-link";
import { setThemeMode, useThemeMode, type ThemeMode } from "../theme";
import {
  checkForUpdates,
  getCurrentAppVersion,
  installDownloadedUpdate,
  openUpdateDownload,
  resetUpdatesAfterTorChange,
  showUpdateNotice,
  useUpdateStore,
} from "../updates";

// kamelio 固有の設定: 通信モード(§5)・相互検証(§14)・端末リンク(§18)
type CommModeOption = "standard" | "relay";

const COMM_MODES: { id: CommModeOption; label: string; desc: string }[] = [
  {
    id: "standard",
    label: "スタンダード",
    desc: "ノードに直接接続し、通信に遅延をかけません。最も速く動きます。内容は常にエンドツーエンドで暗号化されます。",
  },
  {
    id: "relay",
    label: "リレー（推奨）",
    desc: "通信に短いランダムな遅延（最大 0.5 秒）をかけ、あなたの操作と通信のタイミングを観測者が結びつけにくくします。少し遅くなります。",
  },
];

/** ノードは IP リテラル:ポート のみ(ホスト名・不正文字列を保存させない)。 */
function validNodeAddrInput(value: string): boolean {
  if (value.length < 5 || value.length > 320) return false;
  let host = "";
  let portStr = "";
  if (value.startsWith("[")) {
    const end = value.indexOf("]");
    if (end <= 1) return false;
    host = value.slice(1, end);
    const rest = value.slice(end + 1);
    if (!rest.startsWith(":")) return false;
    portStr = rest.slice(1);
    if (!/^[0-9a-fA-F:]+$/.test(host) || !host.includes(":")) return false;
  } else {
    const i = value.lastIndexOf(":");
    if (i <= 0) return false;
    host = value.slice(0, i);
    portStr = value.slice(i + 1);
    const parts = host.split(".");
    if (parts.length !== 4) return false;
    for (const part of parts) {
      if (!/^\d{1,3}$/.test(part) || Number(part) > 255) return false;
    }
  }
  if (!/^\d{1,5}$/.test(portStr)) return false;
  const port = Number(portStr);
  return port >= 1 && port <= 65535;
}

function Section({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  return (
    <section className="settings-section">
      <h2 className="section-heading">{title}</h2>
      {children}
    </section>
  );
}

const muted: React.CSSProperties = {
  color: "var(--text-secondary)",
  fontSize: 13,
  lineHeight: 1.5,
  margin: "0 0 12px",
};

const THEME_OPTIONS: { id: ThemeMode; label: string }[] = [
  { id: "dark", label: "ダーク" },
  { id: "light", label: "ライト" },
  { id: "system", label: "端末に合わせる" },
];

function AppearanceSettings() {
  const mode = useThemeMode();
  const showToast = useUiStore((s) => s.showToast);
  const choose = (next: ThemeMode) => {
    if (mode === next) return;
    setThemeMode(next);
    showToast(
      next === "dark"
        ? "外観をダークにしました"
        : next === "light"
          ? "外観をライトにしました"
          : "外観を端末に合わせました",
    );
  };
  return (
    <Section title="外観">
      <p style={muted}>
        画面の配色を選びます。この端末に保存され、ロック画面やオンボーディングにも反映されます。
      </p>
      <div role="group" aria-label="外観" className="segmented">
        {THEME_OPTIONS.map((opt) => (
          <button
            key={opt.id}
            type="button"
            className="segmented-option"
            aria-pressed={mode === opt.id}
            onClick={() => choose(opt.id)}
          >
            {opt.label}
          </button>
        ))}
      </div>
      {mode === "system" && (
        <p style={{ ...muted, marginTop: 8, marginBottom: 0, fontSize: 12 }}>
          端末のライト/ダーク設定に合わせて自動で切り替わります。
        </p>
      )}
    </Section>
  );
}

function operatorStatusText(n: OperatorNodeStatus): string {
  if (n.verified) return "稼働確認済み";
  if (!n.reachable) return "未確認（ノードに到達できません）";
  if (!n.operator) return "未確認（--operator が設定されていません）";
  if (!n.operator_matches) return "未確認（--operator がこのアカウントと一致しません）";
  if (!n.advertise) return "未確認（--advertise が設定されていません）";
  if (!n.advertise_matches) return `未確認（--advertise が登録アドレスと一致しません: ${n.advertise}）`;
  return "未確認";
}

function OperatorCheckStep({
  done,
  number,
  title,
  children,
}: {
  done: boolean;
  number: number;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <li style={{ display: "flex", gap: 8, alignItems: "flex-start", marginBottom: 10 }}>
      <span
        aria-hidden
        style={{
          width: 22,
          height: 22,
          borderRadius: "var(--radius-pill)",
          display: "inline-flex",
          alignItems: "center",
          justifyContent: "center",
          border: `1px solid ${done ? "var(--green)" : "var(--border)"}`,
          color: done ? "var(--green)" : "var(--text-secondary)",
          flexShrink: 0,
          fontSize: 12,
          fontWeight: 700,
        }}
      >
        {done ? <Icon name="check" size={14} /> : number}
      </span>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontSize: 13, fontWeight: 700, color: done ? "var(--text-primary)" : "var(--text-secondary)" }}>
          {title}
        </div>
        <div style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.5, marginTop: 2 }}>
          {children}
        </div>
      </div>
    </li>
  );
}

// 分散モデレーションの設定。自分の ModList・購読先・表示ポリシー・自分のフラグを管理する。
function ModerationSettings() {
  const me = useUiStore((s) => s.me);
  const showToast = useUiStore((s) => s.showToast);
  const bumpFeed = useUiStore((s) => s.bumpFeed);
  const [searchParams, setSearchParams] = useSearchParams();
  const [own, setOwn] = React.useState<OwnModListInfo | null>(null);
  const [subs, setSubs] = React.useState<ModListSubscriptionInfo[]>([]);
  const [ownFlags, setOwnFlags] = React.useState<OwnModFlagInfo[]>([]);
  const [policy, setPolicy] = React.useState<ModerationPolicyInfo>({
    account_threshold: 2,
    sensitive_mode: "fold",
    image_safety_enabled: false,
    image_nsfw_enabled: true,
    image_nsfl_enabled: true,
    pdq_enabled: true,
    pdq_threshold: 31,
  });
  const [expandedSub, setExpandedSub] = React.useState<string | null>(null);
  const [targetKind, setTargetKind] = React.useState<"account" | "post" | "pdq">("account");
  const [targetId, setTargetId] = React.useState("");
  const [subInput, setSubInput] = React.useState("");
  const [confirmAdd, setConfirmAdd] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const importModListRef = React.useRef<HTMLInputElement | null>(null);
  const validHex = (v: string) => /^[0-9a-f]{64}$/.test(v.trim().toLowerCase());
  const parseModListAccount = (raw: string): string | null => {
    const s = raw.trim();
    if (/^[0-9a-f]{64}$/i.test(s)) return s.toLowerCase();
    const fromLink = extractModListAccount(s);
    if (fromLink) return fromLink;
    const m = s.match(/(?:[?&#](?:a|modlist)=)([0-9a-f]{64})(?![0-9a-f])/i);
    return m ? m[1].toLowerCase() : null;
  };
  const parsedSubAccount = parseModListAccount(subInput);
  React.useEffect(() => {
    const ml = searchParams.get("modlist");
    if (ml && /^[0-9a-f]{64}$/i.test(ml.trim())) {
      setSubInput(ml.trim().toLowerCase());
      const next = new URLSearchParams(searchParams);
      next.delete("modlist");
      setSearchParams(next, { replace: true });
    }
  }, [searchParams, setSearchParams]);
  const reload = React.useCallback(() => {
    void Promise.all([getOwnModList(), listModListSubscriptions(), listOwnModFlags(), getModerationPolicy()])
      .then(([o, ss, fl, pol]) => {
        setOwn(o);
        setSubs(ss);
        setOwnFlags(fl);
        setPolicy(pol);
      })
      .catch((e) => showToast(friendlyError(e)));
  }, [showToast]);
  React.useEffect(() => reload(), [reload]);
  const run = async (f: () => Promise<unknown>, done: string) => {
    if (busy) return;
    setBusy(true);
    try {
      await f();
      invalidateAutoModerationCache();
      showToast(done);
      bumpFeed();
      reload();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };
  const [policyBusy, setPolicyBusy] = React.useState(false);
  const savePolicy = async (next: ModerationPolicyInfo) => {
    if (policyBusy) return;
    const prev = policy;
    setPolicyBusy(true);
    setPolicy(next);
    try {
      await setModerationPolicy(
        next.account_threshold,
        (next.sensitive_mode as "fold" | "show" | "hide") || "fold",
        next.image_safety_enabled,
        next.pdq_enabled,
        next.pdq_threshold,
        next.image_nsfw_enabled,
        next.image_nsfl_enabled,
      );
      invalidateAutoModerationCache();
      if (
        !next.image_safety_enabled ||
        next.sensitive_mode === "show" ||
        (!next.image_nsfw_enabled && !next.image_nsfl_enabled)
      ) {
        // AI 判定を使わない設定へ変えたら ONNX のメモリを即時解放する。
        releaseImageSafetySession();
      }
      bumpFeed();
      showToast("表示設定を保存しました");
    } catch (e) {
      setPolicy(prev);
      showToast(friendlyError(e));
    } finally {
      setPolicyBusy(false);
    }
  };
  const importModListFile = async (file: File) => {
    if (busy) return;
    setBusy(true);
    try {
      if (file.size > 512 * 1024) {
        throw new Error("ファイルが大きすぎます（512KB まで）");
      }
      const parsed = parseModListText(await file.text());
      if (parsed.overLimit) {
        throw new Error(`登録できる件数の上限（${MOD_LIST_IMPORT_MAX_TARGETS} 件）を超えています`);
      }
      if (parsed.targets.length === 0) {
        throw new Error(
          parsed.invalidLines.length > 0
            ? "登録できる行がありませんでした（形式を確認してください）"
            : "登録する対象がありません",
        );
      }
      const changed = await modListAddTargets(
        parsed.targets.map((t) => [t.kind, t.id] as [typeof t.kind, string]),
      );
      invalidateAutoModerationCache();
      bumpFeed();
      if (changed) {
        const skipped: string[] = [];
        if (parsed.invalidLines.length > 0) skipped.push(`形式不一致 ${parsed.invalidLines.length} 行`);
        if (parsed.duplicates > 0) skipped.push(`重複 ${parsed.duplicates} 行`);
        showToast(
          `${parsed.targets.length} 件を共有ブロックリストに追加しました` +
            (skipped.length > 0 ? `（${skipped.join("・")}は読み飛ばしました）` : ""),
        );
      } else {
        showToast("読み込んだ対象はすべて登録済みでした");
      }
      reload();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };
  const pdqPresets = [16, 24, 31, 40, 48];
  const kindLabel = (k: string) => (k === "account" ? "アカウント" : k === "pdq" ? "画像" : "投稿");
  const inputStyle: React.CSSProperties = { width: "100%", boxSizing: "border-box", padding: "8px 12px", borderRadius: "var(--radius-control)", border: "1px solid var(--border)", background: "none", color: "var(--text-primary)", fontSize: 14 };
  return (
    <Section title="モデレーション">
      <p style={muted}>
        信頼できる人の「共有ブロックリスト」を使うと、その人がブロックした迷惑アカウント・投稿・画像を自動で非表示にできます。
        自分の共有ブロックリストも作って友達に共有でき、ユーザーページや投稿の「…」メニューから簡単に追加できます。
      </p>

      <strong style={{ fontSize: 15 }}>表示設定（この端末）</strong>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 8, marginTop: 8, marginBottom: 14 }}>
        <label style={{ fontSize: 13, color: "var(--text-secondary)" }}>
          折りたたむ報告の人数
          <select
            aria-label="折りたたむ報告の人数"
            disabled={policyBusy}
            value={policy.account_threshold}
            onChange={(e) => void savePolicy({ ...policy, account_threshold: Number(e.target.value) })}
            style={{ ...inputStyle, background: "var(--black)", marginTop: 4 }}
          >
            {[1, 2, 3, 4, 5, 10].map((n) => (
              <option key={n} value={n}>{n} 人以上の報告で折りたたむ</option>
            ))}
          </select>
        </label>
        <label style={{ fontSize: 13, color: "var(--text-secondary)" }}>
          センシティブ報告・自動判定の扱い
          <select
            aria-label="センシティブ報告・自動判定の扱い"
            disabled={policyBusy}
            value={policy.sensitive_mode}
            onChange={(e) => void savePolicy({ ...policy, sensitive_mode: e.target.value })}
            style={{ ...inputStyle, background: "var(--black)", marginTop: 4 }}
          >
            <option value="fold">折りたたんで表示</option>
            <option value="show">そのまま表示</option>
            <option value="hide">完全に非表示</option>
          </select>
        </label>
      </div>

      <strong style={{ fontSize: 15 }}>画像の自動判定（この端末内）</strong>
      <p style={{ ...muted, marginTop: 4, marginBottom: 8 }}>
        公開投稿の画像・アバター・ヘッダーを端末内で判定します。DM の添付は対象外で、画像が外部に送られることもありません。
      </p>
      <div style={{ display: "grid", gap: 10, marginBottom: 16 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, fontSize: 14 }}>
          <span>
            不適切な画像を AI で自動判定
            <span style={{ display: "block", fontSize: 12, color: "var(--text-secondary)" }}>
              既定ではオフです。オンにすると端末内の AI が性的・グロテスクな画像を見つけ、上の表示設定に従って扱います。
            </span>
          </span>
          <Toggle
            checked={policy.image_safety_enabled}
            disabled={policyBusy}
            label="不適切な画像の自動判定の切り替え"
            onChange={(next) => void savePolicy({ ...policy, image_safety_enabled: next })}
          />
        </div>
        {policy.image_safety_enabled && (
          <div style={{ display: "grid", gap: 8, paddingLeft: 14, borderLeft: "2px solid var(--border)" }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, fontSize: 14 }}>
              <span>
                性的な画像（成人向け）を対象にする
                <span style={{ display: "block", fontSize: 12, color: "var(--text-secondary)" }}>
                  性的な表現が明確な画像を隠します（肌色の多さだけでは判定しません）
                </span>
              </span>
              <Toggle
                checked={policy.image_nsfw_enabled}
                disabled={policyBusy}
                label="性的な画像を AI 判定の対象にする"
                onChange={(next) => void savePolicy({ ...policy, image_nsfw_enabled: next })}
              />
            </div>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, fontSize: 14 }}>
              <span>
                グロテスク・衝撃的な画像を対象にする
                <span style={{ display: "block", fontSize: 12, color: "var(--text-secondary)" }}>
                  暴力・流血・グロテスクと判定された画像を隠します
                </span>
              </span>
              <Toggle
                checked={policy.image_nsfl_enabled}
                disabled={policyBusy}
                label="グロテスク・衝撃的な画像を AI 判定の対象にする"
                onChange={(next) => void savePolicy({ ...policy, image_nsfl_enabled: next })}
              />
            </div>
          </div>
        )}
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, fontSize: 14 }}>
          <span>
            類似画像の自動遮断（画像指紋）
            <span style={{ display: "block", fontSize: 12, color: "var(--text-secondary)" }}>
              自分の共有ブロックリストや購読中のリストに登録された画像と似ている画像を自動遮断します
            </span>
          </span>
          <Toggle
            checked={policy.pdq_enabled}
            disabled={policyBusy}
            label="類似画像の自動遮断の切り替え"
            onChange={(next) => void savePolicy({ ...policy, pdq_enabled: next })}
          />
        </div>
        {policy.pdq_enabled && (
          <label style={{ fontSize: 13, color: "var(--text-secondary)" }}>
            類似画像の判定の厳しさ
            <select
              aria-label="類似画像の判定の厳しさ"
              disabled={policyBusy}
              value={policy.pdq_threshold}
              onChange={(e) => void savePolicy({ ...policy, pdq_threshold: Number(e.target.value) })}
              style={{ ...inputStyle, background: "var(--black)", marginTop: 4 }}
            >
              {!pdqPresets.includes(policy.pdq_threshold) && (
                <option value={policy.pdq_threshold}>カスタム（距離 {policy.pdq_threshold}）</option>
              )}
              <option value={16}>とても厳格（ほぼ同じ画像のみ）</option>
              <option value={24}>やや厳格</option>
              <option value={31}>標準（推奨）</option>
              <option value={40}>広め</option>
              <option value={48}>とても広め</option>
            </select>
          </label>
        )}
      </div>

      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
        <strong style={{ fontSize: 15 }}>自分の共有ブロックリスト</strong>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
          {me?.account && (
            <Button
              variant="secondary"
              disabled={busy}
              style={{ height: 30, fontSize: 12 }}
              onClick={() => {
                const link = `kamelio://modlist?a=${me.account}`;
                void navigator.clipboard
                  .writeText(link)
                  .then(() => showToast("共有リンクをコピーしました。タイムラインに貼ると誰でも 1 タップで使えます"))
                  .catch(() => showToast("クリップボードへのコピーに失敗しました"));
              }}
            >
              共有リンクをコピー
            </Button>
          )}
          <Button
            variant="secondary"
            disabled={busy}
            style={{ height: 30, fontSize: 12 }}
            onClick={() => void run(() => syncModListsNow(), "共有ブロックリストを同期しました")}
          >
            今すぐ同期
          </Button>
          <Button
            variant="secondary"
            disabled={busy}
            style={{ height: 30, fontSize: 12 }}
            onClick={() => importModListRef.current?.click()}
          >
            ファイルから読み込み
          </Button>
          <Button
            variant="secondary"
            disabled={busy || !own || own.targets.length === 0}
            style={{ height: 30, fontSize: 12 }}
            onClick={() => {
              if (!own) return;
              downloadText(
                "kamelio-modlist.txt",
                formatModListText(own.targets.map((t) => ({ kind: t.kind, id: t.id }))),
              );
            }}
          >
            ファイルに保存
          </Button>
          <input
            ref={importModListRef}
            type="file"
            accept=".txt,.list,text/plain"
            aria-label="共有ブロックリストのテキストファイル"
            style={{ display: "none" }}
            onChange={(e) => {
              const file = e.target.files?.[0] ?? null;
              e.target.value = "";
              if (file) void importModListFile(file);
            }}
          />
        </div>
      </div>
      <div style={{ ...muted, marginTop: 4 }}>
        登録 {own?.targets.length ?? 0} 件{own?.pending_publish ? "・公開処理中" : ""}{own && own.published_seq < own.seq ? "・未公開の変更あり" : ""}
        <br />
        画像指紋(PDQ)などはテキストファイルから一括登録できます(1 行に <code>pdq &lt;64桁16進&gt;</code>、<code>account</code> / <code>post</code> も同形式)。
      </div>
      <details style={{ marginTop: 8 }}>
        <summary style={{ fontSize: 13, color: "var(--text-secondary)", cursor: "pointer" }}>
          上級者向け: ID を直接入力して追加
        </summary>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 8 }}>
          <select aria-label="対象の種類" value={targetKind} onChange={(e) => setTargetKind(e.target.value as "account" | "post" | "pdq")} style={{ ...inputStyle, width: "auto", minWidth: 112, background: "var(--black)" }}>
            <option value="account">アカウント</option>
            <option value="post">投稿</option>
            <option value="pdq">画像指紋</option>
          </select>
          <input aria-label="対象 ID" value={targetId} onChange={(e) => setTargetId(e.target.value)} placeholder={targetKind === "pdq" ? "64 文字の画像ハッシュ（16 進）" : "64 文字の 16 進 ID"} style={{ ...inputStyle, flex: "1 1 180px", width: "auto" }} />
          <Button disabled={busy || !validHex(targetId)} onClick={() => setConfirmAdd(true)}>追加</Button>
        </div>
      </details>
      {confirmAdd && validHex(targetId) && (
        <div style={{ marginTop: 8, padding: 10, border: "1px solid var(--border)", borderRadius: "var(--radius-card)" }}>
          <div style={{ fontSize: 14, fontWeight: 700 }}>公開リストに追加しますか？</div>
          <div style={{ ...muted, marginTop: 4 }}>
            追加・削除の記録はあなたの署名付きで公開され、誰が追加したか誰でも確認できます。
          </div>
          <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 8 }}>
            <button type="button" disabled={busy} onClick={() => setConfirmAdd(false)} style={{ background: "none", border: "1px solid var(--border)", color: "var(--text-primary)", borderRadius: "var(--radius-pill)", padding: "6px 14px", cursor: "pointer" }}>キャンセル</button>
            <Button disabled={busy} onClick={() => {
              const id = targetId.trim().toLowerCase();
              setConfirmAdd(false);
              void run(async () => {
                await modListAddTarget(targetKind, id);
                setTargetId("");
              }, "共有ブロックリストに追加しました");
            }}>公開して追加</Button>
          </div>
        </div>
      )}
      <div style={{ marginTop: 10, display: "grid", gap: 6 }}>
        {(own?.targets ?? []).length === 0 ? <div style={muted}>対象はまだありません</div> : own?.targets.map((t) => (
          <div key={`${t.kind}:${t.id}`} style={{ display: "flex", alignItems: "center", gap: 8, padding: "7px 0", borderBottom: "1px solid var(--border)" }}>
            <span style={{ color: "var(--text-secondary)", fontSize: 13, width: 76, flexShrink: 0 }}>{kindLabel(t.kind)}</span>
            <div style={{ flex: 1, minWidth: 0 }}>
              {t.name && <div className="truncate" style={{ fontWeight: 700, fontSize: 13 }}>{t.name}</div>}
              <code className="truncate" style={{ display: "block", fontSize: 12, color: t.name ? "var(--text-secondary)" : "inherit" }}>{t.id}</code>
            </div>
            <button type="button" disabled={busy} onClick={() => void run(() => modListRemoveTarget(t.kind, t.id), "共有ブロックリストから削除しました")} style={{ background: "none", border: "none", color: "var(--red)", cursor: "pointer", fontWeight: 700, flexShrink: 0 }}>削除</button>
          </div>
        ))}
      </div>

      <strong style={{ display: "block", fontSize: 15, marginTop: 18 }}>購読中の共有ブロックリスト</strong>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 8 }}>
        <input
          aria-label="購読するアカウント ID または共有リンク"
          value={subInput}
          onChange={(e) => setSubInput(e.target.value)}
          placeholder="アカウント ID または kamelio://modlist?a=…"
          style={{ ...inputStyle, flex: "1 1 200px", width: "auto" }}
        />
        <Button
          disabled={busy || !parsedSubAccount || subs.length >= 32}
          onClick={() =>
            void run(async () => {
              if (!parsedSubAccount) return;
              await subscribeModList(parsedSubAccount);
              setSubInput("");
              await syncModListsNow().catch(() => {});
            }, "購読を追加しました")
          }
        >
          購読
        </Button>
      </div>
      <div style={{ marginTop: 10, display: "grid", gap: 6 }}>
        {subs.length === 0 ? <div style={muted}>購読しているリストはありません</div> : subs.map((x) => {
          const isExpanded = expandedSub === x.account;
          return (
            <div key={x.account} style={{ padding: "7px 0", borderBottom: "1px solid var(--border)" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="truncate" style={{ fontWeight: 700, fontSize: 14 }}>{x.name || `@${x.account.slice(0, 8)}`}</div>
                  <div style={{ color: "var(--text-secondary)", fontSize: 12 }}>{x.target_count} 件・{x.seq ? `バージョン ${x.seq}` : "未取得"}</div>
                </div>
                {x.target_count > 0 && (
                  <button
                    type="button"
                    onClick={() => setExpandedSub(isExpanded ? null : x.account)}
                    style={{ background: "none", border: "none", color: "var(--blue)", cursor: "pointer", fontSize: 12, fontWeight: 700, flexShrink: 0 }}
                  >
                    {isExpanded ? "閉じる" : "中身を見る"}
                  </button>
                )}
                <button type="button" disabled={busy} onClick={() => void run(() => unsubscribeModList(x.account), "購読を解除しました")} style={{ background: "none", border: "none", color: "var(--red)", cursor: "pointer", fontWeight: 700, flexShrink: 0 }}>解除</button>
              </div>
              {isExpanded && (
                <div style={{ marginTop: 8, padding: "8px 10px", backgroundColor: "var(--surface)", borderRadius: "var(--radius-control)", display: "grid", gap: 4 }}>
                  {x.targets.map((t) => (
                    <div key={`${t.kind}:${t.id}`} style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12 }}>
                      <span style={{ color: "var(--text-secondary)", width: 64, flexShrink: 0 }}>{kindLabel(t.kind)}</span>
                      <span className="truncate" style={{ flex: 1 }}>
                        {t.name ? `${t.name} (${t.id.slice(0, 8)}…)` : t.id}
                      </span>
                    </div>
                  ))}
                  {x.target_count > x.targets.length && (
                    <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>ほか {x.target_count - x.targets.length} 件</div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>

      <strong style={{ display: "block", fontSize: 15, marginTop: 18 }}>自分が付けたフラグ</strong>
      <div style={{ marginTop: 8, display: "grid", gap: 6 }}>
        {ownFlags.length === 0 ? (
          <div style={muted}>付けたフラグはありません</div>
        ) : (
          ownFlags.map((f) => (
            <div key={`${f.target_kind}:${f.target_hex}`} style={{ display: "flex", alignItems: "center", gap: 8, padding: "7px 0", borderBottom: "1px solid var(--border)" }}>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontSize: 13, fontWeight: 700 }}>
                  {f.target_kind === "account" ? "アカウント" : "投稿"}・{modCategoryLabel(f.category)}
                </div>
                <div className="truncate" style={{ fontSize: 12, color: "var(--text-secondary)", fontFamily: f.target_name ? "inherit" : "ui-monospace, Consolas, monospace" }}>
                  {f.target_name ? `${f.target_name} (${f.target_hex.slice(0, 8)}…)` : f.target_hex}
                </div>
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={() => void run(() => retractModFlag(f.target_kind as "account" | "post", f.target_hex), "フラグを取り消しました")}
                style={{ background: "none", border: "none", color: "var(--red)", cursor: "pointer", fontSize: 13, fontWeight: 700, flexShrink: 0 }}
              >
                取り消す
              </button>
            </div>
          ))
        )}
      </div>
    </Section>
  );
}

interface NodeOperatorInfo {
  name: string;
  operator: string;
  contact: string;
  jurisdiction: string;
  logging: string;
  extraPolicy: string;
  policyUrl: string;
  transparencyUrl: string;
  updatedAt: string;
}

interface WebNodeMeta {
  gateway?: boolean;
  isolated?: boolean;
  objget?: boolean;
  advertise?: string;
  operator?: string;
  registerPow?: number;
  operatorInfo?: NodeOperatorInfo;
}

function TorConnectionSection() {
  const showToast = useUiStore((s) => s.showToast);
  const [status, setStatus] = React.useState<TorStatusInfo | null>(null);
  const [busy, setBusy] = React.useState(false);
  const activeRef = React.useRef(true);
  const refresh = React.useCallback(() => {
    getTorStatus()
      .then((s) => {
        if (activeRef.current) setStatus(s);
      })
      .catch(logFailure("getTorStatus", "debug"));
  }, []);
  React.useEffect(() => {
    activeRef.current = true;
    refresh();
    const timer = window.setInterval(refresh, 1500);
    return () => {
      activeRef.current = false;
      window.clearInterval(timer);
    };
  }, [refresh]);
  const change = async (next: boolean) => {
    if (busy) return;
    setBusy(true);
    try {
      await setTorEnabled(next);
      // Rust 側は Tor 切り替えで保留中の更新情報・ダウンロードを破棄するため、
      // 画面の更新状態も破棄して同期させる(古い ready 表示や壊れた再試行を残さない)。
      resetUpdatesAfterTorChange();
      refresh();
      showToast(next ? "Tor 経由の接続を開始しています" : "直接接続に戻しました");
      // 直接接続に戻したら更新確認をすぐ再開する(1 時間待たせない)。
      if (!next) void checkForUpdates().catch(logFailure("check updates after tor change"));
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      if (activeRef.current) setBusy(false);
    }
  };
  if (status && !status.supported) return null;
  const enabled = status?.enabled ?? false;
  const phase = status?.phase ?? "disabled";
  const percent = status?.percent ?? 0;
  const starting = enabled && (phase === "starting" || phase === "stopped");
  const bootstrapping = enabled && phase === "bootstrapping";
  const ready = enabled && phase === "ready";
  const failed = enabled && phase === "failed";
  const statusText = !enabled
    ? "現在はノードに直接接続しています。"
    : ready
      ? "Tor 経由でノードに接続できます。"
      : failed
        ? "Tor ネットワークに接続できませんでした。しばらくすると自動で再試行します。"
        : bootstrapping
          ? `Tor ネットワークに接続しています… ${percent}%`
          : starting
            ? "Tor を起動しています…"
            : "Tor に接続しています…";
  const statusColor = !enabled
    ? "var(--text-secondary)"
    : ready
      ? "var(--green)"
      : failed
        ? "var(--red)"
        : "var(--yellow)";
  return (
    <Section title="Tor 接続（デスクトップ版）">
      <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
        <strong style={{ fontSize: 14 }}>Tor 経由で接続</strong>
        <Toggle
          checked={enabled}
          busy={busy}
          label="Tor 経由でノードに接続するかの切り替え"
          onChange={(next) => void change(next)}
        />
      </div>
      <p style={muted}>
        オンにすると、ノードへの接続をすべて組み込みの Tor（Arti）経由にします。ノードにはあなたの IP
        アドレスではなく Tor の出口 IP が見えます。メッセージや投稿の暗号化は従来どおりです。初回は Tor
        ネットワークへの接続に時間がかかることがあり、通信も遅くなります。
      </p>
      <p style={muted}>
        Tor 接続中は、直接接続による IP 漏れを避けるためアプリの更新確認を停止します。ブラウザで開く外部リンクは
        Tor 経由になりません。オフにすると直接接続に戻ります。
      </p>
      <div role="status" aria-live="polite" style={{ fontSize: 13, lineHeight: 1.5, color: statusColor, fontWeight: 700 }}>
        {statusText}
      </div>
      {(starting || bootstrapping) && (
        <div style={{ marginTop: 8 }}>
          <div
            role="progressbar"
            aria-label="Tor 接続の進捗"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={bootstrapping ? percent : 0}
            style={{ height: 6, borderRadius: "var(--radius-pill)", backgroundColor: "var(--surface)", overflow: "hidden" }}
          >
            <div
              style={{
                height: "100%",
                width: `${bootstrapping ? Math.max(2, Math.min(100, percent)) : 4}%`,
                backgroundColor: "var(--blue)",
                transition: "width 0.2s",
              }}
            />
          </div>
        </div>
      )}
      {failed && (
        <p style={{ ...muted, marginTop: 8, marginBottom: 0, fontSize: 12 }}>
          Tor 接続をオフにすると、直接接続ですぐに利用できます。
        </p>
      )}
    </Section>
  );
}

function rpcErrorText(reason: string): string {
  if (reason === "timeout") return "タイムアウト";
  if (reason === "route-unavailable") return "通信経路なし";
  if (reason === "no-response") return "応答なし";
  if (reason.startsWith("HTTP 502") || reason.startsWith("HTTP 503") || reason.startsWith("HTTP 504")) {
    return `中継経路の一時的な混雑・接続失敗（${reason}）`;
  }
  return reason;
}

function ConnectionDiagnosticsSection({ active = true }: { active?: boolean }) {
  const online = useOnlineStatus();
  const [diag, setDiag] = React.useState<ConnectionDiagnostics | null>(null);
  const [nodeInfo, setNodeInfo] = React.useState<WebNodeMeta | null>(null);
  // 配信元ノード情報は接続診断と独立に取得・表示する(診断が遅い・失敗しても
  // 「取得できません」を先に見せたり、取得済みの情報を捨てたりしない)。
  const [nodeInfoLoading, setNodeInfoLoading] = React.useState(runtime() === "web");
  const [loading, setLoading] = React.useState(false);
  const [failed, setFailed] = React.useState(false);
  const seqRef = React.useRef(0);
  const nodeInfoSeqRef = React.useRef(0);
  const nodeInfoBusyRef = React.useRef(false);
  const diagBusyRef = React.useRef(false);
  const diagProbeBusyRef = React.useRef(false);
  const mountedRef = React.useRef(true);
  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const fetchNodeInfo = React.useCallback(async (isAlive: () => boolean = () => mountedRef.current, quiet = false) => {
    if (runtime() !== "web") {
      setNodeInfoLoading(false);
      return;
    }
    // 定期取得(quiet)は前の要求が終わるまで重ねない。失敗が続く環境で
    // 8 秒×2 回の取得を 5 秒ごとに重ねて通信を増やさないため。
    if (quiet && nodeInfoBusyRef.current) return;
    const seq = ++nodeInfoSeqRef.current;
    const current = () => isAlive() && seq === nodeInfoSeqRef.current;
    nodeInfoBusyRef.current = true;
    if (!quiet) setNodeInfoLoading(true);
    const load = async (): Promise<WebNodeMeta | null> => {
      for (let attempt = 0; attempt < 2; attempt += 1) {
        if (!current()) return null;
        const ctl = new AbortController();
        const timer = window.setTimeout(() => ctl.abort(), 8_000);
        try {
          const r = await fetch(new URL("kamelio-node.json", window.location.href), {
            cache: "no-store",
            signal: ctl.signal,
          });
          if (!r.ok) {
            if (r.status >= 500 || r.status === 408 || r.status === 429) continue;
            return null;
          }
          const j: unknown = await r.json();
          if (!j || typeof j !== "object" || (j as { kamelio?: unknown }).kamelio !== 1) return null;
          const o = j as Record<string, unknown>;
          let operatorInfo: NodeOperatorInfo | undefined;
          const rawInfo = o.operatorInfo;
          if (rawInfo && typeof rawInfo === "object") {
            const r2 = rawInfo as Record<string, unknown>;
            const pick = (k: string) => (typeof r2[k] === "string" ? (r2[k] as string) : "");
            const info: NodeOperatorInfo = {
              name: pick("name"),
              operator: pick("operator"),
              contact: pick("contact"),
              jurisdiction: pick("jurisdiction"),
              logging: pick("logging"),
              extraPolicy: pick("extraPolicy"),
              policyUrl: pick("policyUrl"),
              transparencyUrl: pick("transparencyUrl"),
              updatedAt: pick("updatedAt"),
            };
            if (Object.values(info).some((v) => v.trim() !== "")) operatorInfo = info;
          }
          return {
            gateway: o.gateway === true,
            isolated: o.isolated === true,
            objget: o.objget === true,
            advertise: typeof o.advertise === "string" ? o.advertise : undefined,
            operator: typeof o.operator === "string" ? o.operator : undefined,
            registerPow: typeof o.registerPow === "number" ? o.registerPow : undefined,
            operatorInfo,
          };
        } catch {
          if (attempt === 0) await new Promise((resolve) => window.setTimeout(resolve, 800));
        } finally {
          window.clearTimeout(timer);
        }
      }
      return null;
    };
    const meta = await load();
    if (seq === nodeInfoSeqRef.current) nodeInfoBusyRef.current = false;
    if (!current()) return;
    if (meta) {
      setNodeInfo(meta);
      setNodeInfoLoading(false);
    } else if (!quiet) {
      setNodeInfo(null);
      setNodeInfoLoading(false);
    }
  }, []);

  const fetchDiagnostics = React.useCallback(async (isAlive: () => boolean = () => mountedRef.current, probe = false, quiet = false) => {
    // 実行中の要求があるときは重ねない。通常取得の最中なら定期(quiet)だけでなく
    // 再マウント・オンライン復帰の非 quiet 取得も現在の実行に任せ、seq を進めて
    // 実行中の結果を捨てることがないようにする(明示的な「再確認」プローブのみ上書き)。
    if (diagBusyRef.current && (quiet || !probe || diagProbeBusyRef.current)) return;
    diagBusyRef.current = true;
    diagProbeBusyRef.current = probe;
    const seq = ++seqRef.current;
    const current = () => isAlive() && seq === seqRef.current;
    if (!quiet) {
      setLoading(true);
      setFailed(false);
    }
    // エンジン呼び出しが詰まっても画面が「確認中…」のまま固まらないよう上限を設ける。
    // Web 版は単一 Worker で、設定画面を開いた直後は同期処理と競合しうるため長めに取る。
    // 自動リトライは副作用のない診断取得(probe=false)だけに限り、実際にノードを
    // 叩く再確認プローブはタイムアウト後に自動で二重実行しない。
    const requestDiagnostics = () =>
      new Promise<ConnectionDiagnostics>((resolve, reject) => {
        const timer = window.setTimeout(
          () => reject(new Error("connection diagnostics timed out")),
          probe ? 75_000 : 45_000,
        );
        (probe ? retryNodeConnections() : getConnectionDiagnostics()).then(
          (d) => {
            window.clearTimeout(timer);
            resolve(d);
          },
          (e) => {
            window.clearTimeout(timer);
            reject(e);
          },
        );
      });
    const diagnostics = probe
      ? requestDiagnostics()
      : requestDiagnostics().catch(async (first) => {
          if (!current()) throw first;
          await new Promise((resolve) => window.setTimeout(resolve, 600));
          if (!current()) throw first;
          return requestDiagnostics();
        });
    try {
      const d = await diagnostics;
      if (!current()) return;
      setDiag(d);
      setFailed(false);
    } catch (e) {
      if (!current()) return;
      if (!quiet) {
        setFailed(true);
        logFailure("getConnectionDiagnostics", "debug")(e);
      }
    } finally {
      // 上書きされた古い呼び出しの完了で、新しい呼び出しの busy 印を消さない。
      if (seq === seqRef.current) {
        diagBusyRef.current = false;
        diagProbeBusyRef.current = false;
      }
      if (!quiet && current()) setLoading(false);
    }
  }, []);

  const refreshAll = React.useCallback(
    (probe = false) => {
      const alive = () => mountedRef.current;
      void fetchNodeInfo(alive, false);
      void fetchDiagnostics(alive, probe, false);
    },
    [fetchNodeInfo, fetchDiagnostics],
  );

  React.useEffect(() => {
    const load = () => {
      if (mountedRef.current) refreshAll(false);
    };
    refreshAll(false);
    // 配信元設定の再取得に成功したら、取得できていなかった情報も更新する。
    window.addEventListener("kamelio:gateway-ready", load);
    return () => {
      window.removeEventListener("kamelio:gateway-ready", load);
    };
  }, [refreshAll, online]);

  // 表示中(ネットワークタブかつ可視)は定期的に取り直し、バックオフからの復帰を反映する。
  React.useEffect(() => {
    if (!active) return;
    let lastNodeInfoTry = 0;
    const tick = () => {
      if (document.visibilityState === "hidden" || !mountedRef.current) return;
      void fetchDiagnostics(() => mountedRef.current, false, true);
      if (nodeInfo === null && !nodeInfoLoading && Date.now() - lastNodeInfoTry >= 30_000) {
        lastNodeInfoTry = Date.now();
        void fetchNodeInfo(() => mountedRef.current, true);
      }
    };
    const timer = window.setInterval(tick, 5_000);
    const onVisible = () => {
      if (document.visibilityState === "visible") tick();
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [active, fetchDiagnostics, fetchNodeInfo, nodeInfo, nodeInfoLoading]);
  return (
    <Section title="接続診断">
      <p style={muted}>
        接続中のノードの応答状況、送信待ちのデータ、最終公開時刻を表示します。値はこの端末が確認したものです。
      </p>
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
        <span
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: 5,
            padding: "2px 8px",
            borderRadius: "var(--radius-pill)",
            backgroundColor: "var(--surface)",
            color: online ? "var(--green)" : "var(--yellow)",
            fontSize: 12,
            fontWeight: 700,
          }}
        >
          <span
            aria-hidden
            style={{ width: 7, height: 7, borderRadius: "var(--radius-pill)", backgroundColor: online ? "var(--green)" : "var(--yellow)" }}
          />
          {online ? "オンライン" : "オフライン"}
        </span>
        <span style={{ flex: 1 }} />
        <Button
          variant="secondary"
          disabled={loading}
          onClick={() => refreshAll(true)}
          style={{ height: 30, fontSize: 12 }}
        >
          {loading ? "確認中…" : "再確認"}
        </Button>
      </div>
      {runtime() === "web" && (
        <div
          style={{
            padding: "8px 10px",
            borderRadius: "var(--radius-card)",
            backgroundColor: "var(--surface)",
            fontSize: 12,
            lineHeight: 1.5,
            marginBottom: 10,
          }}
        >
          <div>
            配信元: <code>{window.location.host}</code>
          </div>
          {nodeInfo ? (
            <>
              <div>
                ゲートウェイ中継: {nodeInfo.gateway ? "有効" : "無効"}
                {nodeInfo.isolated ? "・分離モード" : ""}・GET 配信: {nodeInfo.objget ? "対応" : "非対応"}
              </div>
              {nodeInfo.advertise && (
                <div>
                  告知アドレス: <code>{nodeInfo.advertise}</code>
                </div>
              )}
              {nodeInfo.operator && (
                <div>
                  運営者: <code>{shortId(nodeInfo.operator)}</code>
                </div>
              )}
              {nodeInfo.registerPow !== undefined && nodeInfo.registerPow > 0 && (
                <div>登録 PoW: {nodeInfo.registerPow} bits</div>
              )}
              <div style={{ marginTop: 8, paddingTop: 8, borderTop: "1px solid var(--border)" }}>
                {nodeInfo.operatorInfo ? (
                  <>
                    <div style={{ fontWeight: 600, color: "var(--text-primary)" }}>ノード個別情報</div>
                    {nodeInfo.operatorInfo.name && <div>ノード名: {nodeInfo.operatorInfo.name}</div>}
                    {nodeInfo.operatorInfo.operator && <div>運営者: {nodeInfo.operatorInfo.operator}</div>}
                    {nodeInfo.operatorInfo.contact && <div>お問い合わせ: {nodeInfo.operatorInfo.contact}</div>}
                    {nodeInfo.operatorInfo.jurisdiction && <div>準拠法・管轄: {nodeInfo.operatorInfo.jurisdiction}</div>}
                    {nodeInfo.operatorInfo.logging && <div>ログ: {nodeInfo.operatorInfo.logging}</div>}
                    {nodeInfo.operatorInfo.extraPolicy && <div>追加の配信拒否基準: {nodeInfo.operatorInfo.extraPolicy}</div>}
                    {nodeInfo.operatorInfo.policyUrl && <div>運営規約: {nodeInfo.operatorInfo.policyUrl}</div>}
                    {nodeInfo.operatorInfo.transparencyUrl && <div>透明性レポート: {nodeInfo.operatorInfo.transparencyUrl}</div>}
                    {nodeInfo.operatorInfo.updatedAt && <div>最終更新日: {nodeInfo.operatorInfo.updatedAt}</div>}
                  </>
                ) : (
                  <div style={{ color: "var(--text-secondary)" }}>ノード個別情報は未登録です。</div>
                )}
              </div>
            </>
          ) : nodeInfoLoading ? (
            <div style={{ color: "var(--text-secondary)" }}>配信元ノードの情報を確認中…</div>
          ) : (
            <div style={{ color: "var(--text-secondary)" }}>
              配信元ノードの情報を取得できません（通信が不安定か、静的ホスティングの可能性があります）。「再確認」でもう一度取得できます。
            </div>
          )}
        </div>
      )}
      {failed && (
        <p role="alert" style={{ color: "var(--red)", fontSize: 12, margin: "0 0 8px" }}>
          診断情報を取得できませんでした。
        </p>
      )}
      {diag && (
        <>
          <div
            style={{
              fontSize: 12,
              color: diag.pending_total > 0 ? "var(--yellow)" : "var(--text-secondary)",
              marginBottom: 6,
            }}
          >
            {diag.pending_total > 0
              ? `未送信: 投稿 ${diag.pending_posts}・DM ${diag.unsent_dms}・シード配布 ${diag.pending_seed_groups}・端末リンク ${diag.pending_link_transfers}`
              : "未送信のデータはありません"}
          </div>
          <div style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 8 }}>
            最終プロフィール公開: {diag.last_identity_publish ? fullDateTime(diag.last_identity_publish) : "未実行"}・
            最終投稿の期限延長: {diag.last_post_refresh ? fullDateTime(diag.last_post_refresh) : "未実行"}
          </div>
          {diag.nodes.length === 0 ? (
            <p style={{ ...muted, margin: 0 }}>ノードが設定されていません。</p>
          ) : (
            diag.nodes.map((n) => (
              <div
                key={n.addr}
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                  padding: "6px 0",
                  borderTop: "1px solid var(--border)",
                  fontSize: 12,
                }}
              >
                <span
                  aria-hidden
                  style={{
                    width: 8,
                    height: 8,
                    borderRadius: "var(--radius-pill)",
                    flexShrink: 0,
                    backgroundColor:
                      n.last_ok > 0 && n.last_ok >= n.last_fail
                        ? "var(--green)"
                        : n.fails > 0
                          ? "var(--red)"
                          : "var(--text-secondary)",
                  }}
                />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div
                    style={{
                      fontFamily: "ui-monospace, Consolas, monospace",
                      overflowWrap: "anywhere",
                      color: "var(--text-primary)",
                    }}
                  >
                    {n.addr}
                    {n.manual ? "・手動" : ""}
                    {n.effective ? "・使用候補" : ""}
                  </div>
                  <div style={{ color: "var(--text-secondary)" }}>
                    {n.rtt_ms != null ? `応答 ${n.rtt_ms}ms` : "応答時間 未計測"}
                    {n.last_ok > 0 ? `・最終成功 ${ago(n.last_ok)}` : ""}
                    {n.fails > 0 ? `・失敗 ${n.fails} 回${n.hung ? "（応答なし）" : ""}` : ""}
                    {n.backoff_remaining_secs > 0 ? `・再接続まで約 ${Math.ceil(n.backoff_remaining_secs / 60) || 1} 分待ち` : ""}
                    {n.last_ok > 0 && n.last_fail > n.last_ok ? `・最終失敗 ${ago(n.last_fail)}` : ""}
                  </div>
                  {(() => {
                    const err = webRpcErrorOf(n.addr);
                    if (!err || !(n.fails > 0 || n.hung || n.last_fail > n.last_ok)) return null;
                    return (
                      <div style={{ color: "var(--red)" }}>
                        最後の通信エラー: {rpcErrorText(err.reason)}（{ago(err.at)}）
                      </div>
                    );
                  })()}
                </div>
              </div>
            ))
          )}
        </>
      )}
    </Section>
  );
}

function WebStorageSection() {
  const showToast = useUiStore((s) => s.showToast);
  const [info, setInfo] = React.useState<WebStorageInfo | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [persistBusy, setPersistBusy] = React.useState(false);
  const [file, setFile] = React.useState<File | null>(null);
  const [password, setPassword] = React.useState("");
  const [feedback, setFeedback] = React.useState("");
  const fileRef = React.useRef<HTMLInputElement>(null);
  const refresh = React.useCallback(() => {
    void getWebStorageInfo()
      .then(setInfo)
      .catch(logFailure("getWebStorageInfo", "debug"));
  }, []);
  React.useEffect(() => {
    refresh();
    void requestPersistentStorage()
      .then(() => refresh())
      .catch(() => {});
  }, [refresh]);

  const ensurePersist = async () => {
    if (persistBusy) return;
    setPersistBusy(true);
    try {
      const ok = await requestPersistentStorage();
      showToast(ok ? "保存領域の永続化を有効にしました" : "ブラウザが永続化を許可しませんでした");
      refresh();
    } finally {
      setPersistBusy(false);
    }
  };

  const exportBackup = async () => {
    if (busy) return;
    setBusy(true);
    try {
      const b = await exportVaultBackup();
      if (!b.bytes || b.bytes.length === 0) throw new Error("バックアップを作成できませんでした");
      const name = b.name && b.name.endsWith(".bin") ? b.name : `${b.name || "kamelio-vault"}.bin`;
      downloadBytes(name, b.bytes);
      setFeedback(`バックアップを保存しました: ${name} (${formatBytes(b.bytes.length)})`);
      showToast("暗号化されたバックアップをダウンロードしました");
      refresh();
    } catch (e) {
      showToast(friendlyError(e, "バックアップを作成できませんでした"));
    } finally {
      setBusy(false);
    }
  };

  const restore = async () => {
    if (!file || !password || busy) return;
    if (file.size < 12 || file.size > 24 * 1024 * 1024) {
      showToast("バックアップファイルのサイズが正しくありません（最大 24 MB）");
      return;
    }
    setBusy(true);
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      await importVaultBackup(bytes, password);
      setPassword("");
      setFeedback("バックアップを復元しました。再読み込み後、パスワードでロック解除してください。");
      setTimeout(() => window.location.reload(), 1000);
    } catch (e) {
      setBusy(false);
      showToast(friendlyError(e, "バックアップを復元できませんでした"));
    }
  };

  return (
    <Section title="保存領域とバックアップ">
      <p style={muted}>
        アカウントのデータはこのブラウザの保存領域（OPFS）に暗号化して保存されます。ブラウザのデータ削除や端末の掃除で消えることがあるため、
        大切なデータはバックアップを保存してください。バックアップには現在のアカウントの鍵・連絡先・投稿・設定などが含まれ、保存したときのパスワードで暗号化されています。
      </p>
      {isIosBrowserNotInstalled() && (
        <div
          role="note"
          style={{
            padding: "10px 12px",
            borderRadius: "var(--radius-card)",
            border: "1px solid var(--yellow)",
            color: "var(--text-primary)",
            fontSize: 13,
            lineHeight: 1.5,
            marginBottom: 12,
            backgroundColor: "var(--surface)",
          }}
        >
          iPhone / iPad の Safari では、ホーム画面に追加していない場合、しばらく使わないうちに保存データが消えることがあります。
          共有メニューの「ホーム画面に追加」でインストールし、バックアップも保存してください。
        </div>
      )}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 10,
          flexWrap: "wrap",
          padding: "8px 10px",
          borderRadius: "var(--radius-card)",
          backgroundColor: "var(--surface)",
          marginBottom: 12,
        }}
      >
        <div style={{ flex: 1, minWidth: 180 }}>
          <div style={{ fontSize: 13, color: "var(--text-primary)" }}>
            使用量:{" "}
            {info
              ? !info.supported
                ? "非対応"
                : `${formatBytes(info.usage)}${info.quota != null ? ` / ${formatBytes(info.quota)}` : ""}`
              : "確認中…"}
          </div>
          <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
            永続化:{" "}
            {info
              ? !info.supported
                ? "非対応"
                : info.persisted
                  ? "有効（ブラウザによる自動削除の対象外）"
                  : "無効（ブラウザの判断で消える可能性があります）"
              : "確認中…"}
          </div>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <Button variant="secondary" style={{ height: 30, fontSize: 12 }} onClick={refresh}>
            再確認
          </Button>
          {info?.supported && !info.persisted && (
            <Button
              variant="secondary"
              style={{ height: 30, fontSize: 12 }}
              disabled={persistBusy}
              onClick={() => void ensurePersist()}
            >
              {persistBusy ? "要求中…" : "永続化を要求"}
            </Button>
          )}
        </div>
      </div>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
        <Button variant="secondary" disabled={busy} onClick={() => void exportBackup()}>
          {busy ? "処理中…" : "暗号化バックアップを保存"}
        </Button>
      </div>
      <p style={{ ...muted, fontSize: 12, marginTop: 6 }}>
        バックアップは保存したときのパスワードで暗号化されています。復元するときはそのパスワードを入力してください。
      </p>
      <div style={{ marginTop: 12, borderTop: "1px solid var(--border)", paddingTop: 12 }}>
        <strong style={{ display: "block", fontSize: 13, marginBottom: 6 }}>バックアップから復元</strong>
        <input
          ref={fileRef}
          type="file"
          accept=".bin,application/octet-stream"
          style={{ display: "none" }}
          onChange={(e) => {
            const f = e.target.files?.[0] ?? null;
            setFile(f);
            setFeedback(f ? `選択: ${f.name} (${formatBytes(f.size)})` : "");
            e.target.value = "";
          }}
        />
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
          <Button variant="secondary" disabled={busy} onClick={() => fileRef.current?.click()}>
            バックアップファイルを選択
          </Button>
          {file && (
            <span style={{ fontSize: 12, color: "var(--text-secondary)", overflowWrap: "anywhere" }}>
              {file.name} ({formatBytes(file.size)})
            </span>
          )}
        </div>
        <div style={{ display: "flex", gap: 8, marginTop: 8, flexWrap: "wrap" }}>
          <input
            className="text-input"
            type="password"
            aria-label="バックアップのパスワード"
            placeholder="このバックアップのパスワード"
            autoComplete="current-password"
            value={password}
            disabled={busy}
            onChange={(e) => setPassword(e.target.value)}
            style={{ flex: "1 1 200px", minWidth: 0 }}
          />
          <Button variant="secondary" disabled={busy || !file || !password} onClick={() => void restore()}>
            {busy ? "復元中…" : "復元して再読み込み"}
          </Button>
        </div>
        <p style={{ ...muted, fontSize: 12, marginTop: 6 }}>
          復元すると、そのバックアップのアカウントがこの端末のアクティブなアカウントになります（既存のアカウントは残ります）。
        </p>
        {feedback && (
          <div role="status" style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4 }}>
            {feedback}
          </div>
        )}
      </div>
    </Section>
  );
}

export function SettingsScreen() {
  const setUnlocked = useUiStore((s) => s.setUnlocked);
  const setOnboarded = useUiStore((s) => s.setOnboarded);
  const resetSession = useUiStore((s) => s.resetSession);
  const showToast = useUiStore((s) => s.showToast);

  // ノード設定(実配線)。clearnet の host:port。
  const [nodes, setNodesState] = React.useState<string[]>([]);
  // ピア交換で自動発見されたノード(読み取り専用)。
  const [discovered, setDiscovered] = React.useState<string[]>([]);
  // アカウント切り替え。
  const [accounts, setAccounts] = React.useState<AccountInfo[]>([]);
  const [switchTarget, setSwitchTarget] = React.useState<string | null>(null);
  const [switchPassword, setSwitchPassword] = React.useState("");
  const [switchBusy, setSwitchBusy] = React.useState(false);
  const [logoutOpen, setLogoutOpen] = React.useState(false);
  const [logoutPassword, setLogoutPassword] = React.useState("");
  const [logoutBusy, setLogoutBusy] = React.useState(false);
  const [nodeInput, setNodeInput] = React.useState("");
  const [nodeBusy, setNodeBusy] = React.useState(false);
  const [publishBusy, setPublishBusy] = React.useState(false);
  const me = useUiStore((s) => s.me);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const tabRaw = params.get("tab");
  const tab: "general" | "moderation" | "network" | "security" =
    tabRaw === "moderation" || tabRaw === "network" || tabRaw === "security"
      ? tabRaw
      : params.get("modlist")
        ? "moderation"
        : "general";

  const [commMode, setCommModeState] = React.useState<CommModeOption>("standard");

  // 公開情報が期限切れで、自動では出し直せない(手動の再公開が必要)。
  const [needsRepublish, setNeedsRepublish] = React.useState(false);
  React.useEffect(() => {
    getPublishStatus()
      .then((s) => setNeedsRepublish(s.needs_manual_publish))
      .catch(logFailure("getPublishStatus"));
  }, []);
  // 自分の投稿を「みんなの投稿」に載せるか(既定でオン)。
  const [listPublicly, setListPubliclyState] = React.useState(true);
  React.useEffect(() => {
    getListPublicly().then(setListPubliclyState).catch(logFailure("getListPublicly"));
  }, []);
  const toggleListPublicly = async (next: boolean) => {
    setListPubliclyState(next);
    try {
      await setListPublicly(next);
      showToast(next ? "これからの投稿を「みんな」に載せます" : "これからの投稿は「みんな」に載せません");
    } catch (e) {
      setListPubliclyState(!next);
      showToast(friendlyError(e));
    }
  };
  // 連絡先でない相手からの DM を受け付けるか(既定でオン)。
  const [dmOpen, setDmOpenState] = React.useState(true);
  React.useEffect(() => {
    getDmOpen().then(setDmOpenState).catch(logFailure("getDmOpen"));
  }, []);
  const toggleDmOpen = async (next: boolean) => {
    setDmOpenState(next);
    try {
      await setDmOpen(next);
      showToast(next ? "フォロー外からの DM を受け付けます" : "フォロー外からの DM は受け付けません");
    } catch (e) {
      setDmOpenState(!next);
      showToast(friendlyError(e));
    }
  };
  // フォロー中・フォロワー一覧の公開(既定でオン。公開プロフィールを出しているときだけ実際に公開される)。
  const [publishFollows, setPublishFollowsState] = React.useState({ following: false, followers: false });
  const [publishFollowsBusy, setPublishFollowsBusy] = React.useState(false);
  const [publishFollowsReady, setPublishFollowsReady] = React.useState(false);
  React.useEffect(() => {
    getPublishFollows()
      .then((v) => {
        setPublishFollowsState(v);
        setPublishFollowsReady(true);
      })
      .catch(logFailure("getPublishFollows"));
  }, []);
  const togglePublishFollows = async (patch: { following?: boolean; followers?: boolean }) => {
    if (!publishFollowsReady || publishFollowsBusy) return;
    const prev = publishFollows;
    const next = { ...prev, ...patch };
    setPublishFollowsState(next);
    setPublishFollowsBusy(true);
    try {
      await setPublishFollows(next.following, next.followers);
      if (patch.following !== undefined) {
        showToast(patch.following ? "フォロー中一覧を公開しました" : "フォロー中一覧を非公開にしました");
      } else if (patch.followers !== undefined) {
        showToast(patch.followers ? "フォロワー一覧を公開しました" : "フォロワー一覧を非公開にしました");
      }
    } catch (e) {
      setPublishFollowsState(prev);
      showToast(friendlyError(e));
    } finally {
      setPublishFollowsBusy(false);
    }
  };
  // 既読水位の送信(既定でオン。受け取った水位の記録は続ける)。
  const [readReceipts, setReadReceiptsState] = React.useState(true);
  React.useEffect(() => {
    getReadReceipts().then(setReadReceiptsState).catch(logFailure("getReadReceipts"));
  }, []);
  const toggleReadReceipts = async (next: boolean) => {
    setReadReceiptsState(next);
    try {
      await setReadReceipts(next);
      showToast(next ? "既読を送ります" : "既読を送りません");
    } catch (e) {
      setReadReceiptsState(!next);
      showToast(friendlyError(e));
    }
  };
  // OS レベルの通知(既定でオン)と本文の露出。
  const [notifyOs, setNotifyOsState] = React.useState(true);
  const [notifyBody, setNotifyBodyState] = React.useState(true);
  const [autostart, setAutostartState] = React.useState(false);
  const [autostartBusy, setAutostartBusy] = React.useState(false);
  const [autostartReady, setAutostartReady] = React.useState(false);
  const [operatorNodes, setOperatorNodesState] = React.useState<string[]>([]);
  const [operatorInput, setOperatorInput] = React.useState("");
  const [operatorNodesBusy, setOperatorNodesBusy] = React.useState(false);
  const [operatorNodesReady, setOperatorNodesReady] = React.useState(false);
  const [operatorStatus, setOperatorStatus] = React.useState<OperatorAccountStatus | null>(null);
  const [operatorChecking, setOperatorChecking] = React.useState(false);
  const [operatorDirectory, setOperatorDirectory] = React.useState<OperatorDirectoryEntry[]>([]);
  const [operatorDirectoryBusy, setOperatorDirectoryBusy] = React.useState(false);
  const [operatorConnectBusy, setOperatorConnectBusy] = React.useState<string | null>(null);
  const [operatorConnectFeedback, setOperatorConnectFeedback] = React.useState<{ address: string; added: boolean } | null>(null);

  const mountedRef = React.useRef(true);
  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);
  const opStatusSeqRef = React.useRef(0);
  const opDirSeqRef = React.useRef(0);

  const refreshOperatorStatus = React.useCallback(
    (force = false) => {
      const account = me?.account;
      if (!account || !/^[0-9a-f]{64}$/i.test(account)) {
        setOperatorStatus(null);
        return;
      }
      const seq = ++opStatusSeqRef.current;
      setOperatorChecking(true);
      void resolveOperatorBadges([account], force)
        .then((list) => {
          if (!mountedRef.current || opStatusSeqRef.current !== seq) return;
          const st = list.find((x) => x.account === account.toLowerCase()) ?? null;
          if (st) {
            setOperatorStatus(st);
            primeOperatorStatus(st);
          }
        })
        .catch(logFailure("resolveOperatorBadges"))
        .finally(() => {
          if (mountedRef.current && opStatusSeqRef.current === seq) {
            setOperatorChecking(false);
          }
        });
    },
    [me?.account],
  );

  const refreshOperatorDirectory = React.useCallback((force = false) => {
    const seq = ++opDirSeqRef.current;
    setOperatorDirectoryBusy(true);
    void listOperatorDirectory(force)
      .then((list) => {
        if (mountedRef.current && opDirSeqRef.current === seq) {
          setOperatorDirectory(list);
        }
      })
      .catch(logFailure("listOperatorDirectory"))
      .finally(() => {
        if (mountedRef.current && opDirSeqRef.current === seq) {
          setOperatorDirectoryBusy(false);
        }
      });
  }, []);

  React.useEffect(() => {
    let alive = true;
    setOperatorNodesReady(false);
    setOperatorStatus(null);
    getOperatorNodes()
      .then((v) => {
        if (alive) {
          setOperatorNodesState(v ?? []);
          setOperatorNodesReady(true);
        }
      })
      .catch((e) => {
        // 取得できていない空配列を基準に保存すると既存の登録を消すため、
        // 失敗時は編集を有効にしない。
        logFailure("getOperatorNodes")(e);
      });
    return () => {
      alive = false;
    };
  }, [me?.account]);

  React.useEffect(() => {
    if (tab !== "network") return;
    refreshOperatorStatus(false);
    refreshOperatorDirectory(false);
  }, [tab, refreshOperatorStatus, refreshOperatorDirectory]);

  const saveOperatorNodes = (next: string[]) => {
    if (operatorNodesBusy) return;
    setOperatorNodesBusy(true);
    void setOperatorNodes(next)
      .then((saved) => {
        if (!mountedRef.current) return;
        setOperatorNodesState(saved);
        setOperatorInput("");
        if (me?.account) invalidateOperatorStatus(me.account);
        refreshOperatorStatus(true);
        refreshOperatorDirectory(false);
        showToast(saved.length > 0 ? "運営ノードをプロフィールに公開しました" : "運営ノードの登録を解除しました");
      })
      .catch((e) => {
        if (mountedRef.current) showToast(friendlyError(e));
      })
      .finally(() => {
        if (mountedRef.current) setOperatorNodesBusy(false);
      });
  };

  const addOperatorNode = () => {
    const v = operatorInput.trim();
    if (!v) return;
    if (operatorNodes.includes(v)) {
      showToast("すでに登録されています");
      return;
    }
    if (operatorNodes.length >= 4) {
      showToast("登録できる運営ノードは最大 4 件です");
      return;
    }
    saveOperatorNodes([...operatorNodes, v]);
  };

  const connectOperatorDirectoryNode = (address: string) => {
    if (operatorConnectBusy) return;
    setOperatorConnectBusy(address);
    void addConnectionNode(address)
      .then((added) => {
        if (!mountedRef.current) return;
        setOperatorConnectFeedback({ address, added });
        showToast(added ? `接続先ノードに ${address} を追加しました` : "すでに接続先ノードに登録済みです");
        setOperatorDirectory((prev) =>
          prev.map((e) => (e.address === address ? { ...e, connected: true } : e)),
        );
        if (added) {
          setNodesState((prev) => (prev.includes(address) ? prev : [...prev, address]));
        }
        void getNodes()
          .then((list) => {
            if (!mountedRef.current) return;
            setNodesState(list.includes(address) ? list : added ? [...list, address] : list);
          })
          .catch(logFailure("getNodes"));
        refreshOperatorDirectory(false);
      })
      .catch((e) => {
        if (mountedRef.current) showToast(friendlyError(e));
      })
      .finally(() => {
        if (mountedRef.current) setOperatorConnectBusy(null);
      });
  };

  React.useEffect(() => {
    let alive = true;
    getNotifyOs()
      .then((v) => {
        if (alive) setNotifyOsState(v);
      })
      .catch(logFailure("getNotifyOs"));
    getNotifyBody()
      .then((v) => {
        if (alive) setNotifyBodyState(v);
      })
      .catch(logFailure("getNotifyBody"));
    if (runtime() !== "desktop") {
      return () => {
        alive = false;
      };
    }
    getAutostart()
      .then((v) => {
        if (alive) setAutostartState(v);
      })
      .catch(logFailure("getAutostart"))
      .finally(() => {
        if (alive) setAutostartReady(true);
      });
    return () => {
      alive = false;
    };
  }, []);
  const toggleNotifyOs = async (next: boolean) => {
    setNotifyOsState(next);
    try {
      await setNotifyOs(next);
      window.dispatchEvent(new CustomEvent("kamelio:notify-os-changed", { detail: next }));
      showToast(next ? "OS の通知を表示します" : "OS の通知を表示しません");
    } catch (e) {
      setNotifyOsState(!next);
      showToast(friendlyError(e));
    }
  };
  const toggleNotifyBody = async (next: boolean) => {
    setNotifyBodyState(next);
    try {
      await setNotifyBody(next);
      showToast(next ? "通知に本文を表示します" : "通知に本文を表示しません");
    } catch (e) {
      setNotifyBodyState(!next);
      showToast(friendlyError(e));
    }
  };
  // 自動ロックまでの時間(操作がない時間が続くとロック)。
  const lockMins = useUiStore((s) => s.lockMins);
  const setLockMinsStore = useUiStore((s) => s.setLockMinsState);
  const bumpSessionEpoch = useUiStore((s) => s.bumpSessionEpoch);
  React.useEffect(() => {
    let alive = true;
    getLockMins()
      .then((m) => {
        if (alive) setLockMinsStore(m);
      })
      .catch(logFailure("getLockMins"));
    return () => {
      alive = false;
    };
  }, [setLockMinsStore]);
  // 閉じるボタンで隠した時点で即ロックするか(デスクトップのみ)。
  const [lockOnClose, setLockOnCloseState] = React.useState(false);
  React.useEffect(() => {
    if (runtime() !== "desktop") return;
    let alive = true;
    getLockOnClose()
      .then((v) => {
        if (alive) setLockOnCloseState(v);
      })
      .catch(logFailure("getLockOnClose"));
    return () => {
      alive = false;
    };
  }, []);
  const changeLockOnClose = async (on: boolean) => {
    setLockOnCloseState(on);
    try {
      await setLockOnClose(on);
      showToast(on ? "閉じた時点でロックします" : "閉じてもすぐにはロックしません");
    } catch (e) {
      setLockOnCloseState(!on);
      showToast(friendlyError(e));
    }
  };
  const changeLockMins = async (mins: number) => {
    const prev = lockMins;
    setLockMinsStore(mins);
    try {
      await setLockMins(mins);
      showToast(mins === 0 ? "自動ロックしません" : "自動ロックの時間を変更しました");
    } catch (e) {
      setLockMinsStore(prev);
      showToast(friendlyError(e));
    }
  };
  // 自動ログイン(非抽出 CryptoKey でラップした Vault 鍵をこのブラウザに保存)。
  const sessionEpoch = useUiStore((s) => s.sessionEpoch);
  const [autoUnlockOn, setAutoUnlockOn] = React.useState(false);
  const [autoUnlockConfirm, setAutoUnlockConfirm] = React.useState(false);
  const [autoUnlockBusy, setAutoUnlockBusy] = React.useState(false);
  const autoUnlockFileRef = React.useRef("");
  React.useEffect(() => {
    if (!supportsAutoUnlock()) return;
    let alive = true;
    setAutoUnlockConfirm(false);
    setAutoUnlockOn(false);
    autoUnlockFileRef.current = "";
    getAutoUnlockStatus("")
      .then((s) => {
        if (!alive) return;
        autoUnlockFileRef.current = s.vaultFile;
        setAutoUnlockOn(s.enabled);
      })
      .catch((e) => {
        if (!alive) return;
        logFailure("getAutoUnlockStatus")(e);
      });
    return () => {
      alive = false;
    };
  }, [sessionEpoch]);
  const changeAutoUnlock = async (next: boolean, confirmed = false) => {
    if (autoUnlockBusy) return;
    // トグルから有効化する場合は必ず確認ダイアログを開き、ダイアログの
    // 「有効にする」ボタン(confirmed=true)からだけ実際に有効化する。
    if (next && (!confirmed || autoUnlockOn)) {
      setAutoUnlockConfirm(true);
      return;
    }
    if (!next && !autoUnlockFileRef.current) {
      // 対象の Vault が不明なまま全アカウントのラップを消さない。
      setAutoUnlockConfirm(false);
      showToast("自動ログインの設定を変更できませんでした。画面を更新してもう一度お試しください");
      return;
    }
    setAutoUnlockBusy(true);
    try {
      if (next) {
        const file = await enableAutoUnlock();
        autoUnlockFileRef.current = file;
        setAutoUnlockOn(true);
        showToast("この端末ではパスワードなしでロックを解除します");
      } else {
        await disableAutoUnlock(autoUnlockFileRef.current);
        autoUnlockFileRef.current = "";
        setAutoUnlockOn(false);
        showToast("自動ログインをオフにしました");
      }
      setAutoUnlockConfirm(false);
    } catch (e) {
      showToast(friendlyError(e, "設定を変更できませんでした"));
    } finally {
      setAutoUnlockBusy(false);
    }
  };
  React.useEffect(() => {
    let alive = true;
    getNodes().then((xs) => alive && setNodesState(xs)).catch(logFailure("getNodes"));
    getDiscoveredNodes().then((xs) => alive && setDiscovered(xs)).catch(logFailure("getDiscoveredNodes"));
    listAccounts().then((xs) => alive && setAccounts(xs)).catch(logFailure("listAccounts"));
    getCommMode().then((m) => {
      if (alive && (m === "standard" || m === "relay")) {
        setCommModeState(m);
      }
    }).catch(logFailure("getCommMode"));
    // 発見はバックグラウンドで進むため、定期的に再取得する。
    const t = setInterval(() => {
      getDiscoveredNodes().then((xs) => alive && setDiscovered(xs)).catch(logFailure("getDiscoveredNodes"));
    }, 15000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  const changeMode = async (m: CommModeOption) => {
    const prev = commMode;
    setCommModeState(m);
    try {
      await setCommMode(m);
    } catch (e) {
      setCommModeState(prev);
      showToast(friendlyError(e));
    }
  };

  const saveNodes = async (next: string[]) => {
    if (nodeBusy) return;
    setNodeBusy(true);
    try {
      await setNodes(next);
      setNodesState(next);
      showToast("ノードを保存しました");
    } catch (e) {
      // 一部失敗でも保存はされている。内容を表示する。
      showToast(friendlyError(e));
      // 実際に保存された内容(バックエンドの検証・永続化結果)を取り直す。
      try {
        setNodesState(await getNodes());
      } catch {
        // 取得もできなければ次回の再読込に任せる。
      }
    } finally {
      setNodeBusy(false);
    }
  };

  const addNode = () => {
    if (nodeBusy) return;
    const v = nodeInput.trim();
    if (!v || nodes.includes(v) || nodes.length >= 8) return;
    if (/\.onion(:\d+)?$/i.test(v)) {
      showToast("オニオン(.onion)ノードは廃止されました。クリアネットのノードを追加してください");
      return;
    }
    if (!validNodeAddrInput(v)) {
      showToast("ノードは IP アドレス:ポート の形式で入力してください（例: 168.138.222.165:9393）");
      return;
    }
    setNodeInput("");
    void saveNodes([...nodes, v]);
  };

  // 期限切れなどで公開し直すとき(保存済みの表示名・自己紹介・アイコンで出し直す)。
  const publish = async () => {
    if (!me?.name || publishBusy) return;
    setPublishBusy(true);
    try {
      await publishIdentity(me.name, me.bio);
      setNeedsRepublish(false);
      void refreshMe();
      showToast("ノードに公開しました。アカウント ID を相手に伝えられます");
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setPublishBusy(false);
    }
  };

  // アカウントの切り替え。成功するとアクティブな Vault が入れ替わるので、
  // Worker/ページを壊さずに全画面のキャッシュと状態を初期化してホームへ移る。
  const doSwitch = async () => {
    if (!switchTarget || !switchPassword || switchBusy) return;
    setSwitchBusy(true);
    try {
      await switchAccount(switchTarget, switchPassword);
      setSwitchPassword("");
      setSwitchTarget(null);
      clearMediaCache();
      clearPostCache();
      resetSession();
      bumpSessionEpoch();
      navigate("/", { replace: true });
    } catch (e) {
      showToast(friendlyError(e, "切り替えられませんでした。パスワードを確認してください"));
      setSwitchBusy(false);
      setSwitchPassword("");
    }
  };

  const updateState = useUpdateStore();
  const [currentVersion, setCurrentVersion] = React.useState<string | null>(null);
  React.useEffect(() => {
    if (runtime() !== "desktop" && runtime() !== "android") return;
    let alive = true;
    getCurrentAppVersion()
      .then((v) => {
        if (alive) setCurrentVersion(v);
      })
      .catch(logFailure("getCurrentAppVersion"));
    return () => {
      alive = false;
    };
  }, []);
  const manualUpdateCheck = async () => {
    const result = await checkForUpdates();
    if (result === "latest") showToast("このバージョンは最新です");
    if (result === "failed") showToast("更新を確認できませんでした。後でもう一度お試しください");
    if (result === "unsupported") {
      showToast("Tor 接続中は更新確認を停止しています。Tor 接続をオフにしてから確認してください");
    }
  };

  const doLogout = async () => {
    if (!logoutPassword || logoutBusy) return;
    setLogoutBusy(true);
    try {
      const hasRemaining = await logoutAccount(logoutPassword);
      setLogoutPassword("");
      setLogoutOpen(false);
      clearMediaCache();
      clearPostCache();
      resetSession();
      bumpSessionEpoch();
      navigate("/", { replace: true });
      setUnlocked(false);
      if (!hasRemaining) {
        setOnboarded(false);
      }
    } catch (e) {
      showToast(friendlyError(e, "ログアウトできませんでした。パスワードを確認してください"));
      setLogoutPassword("");
    } finally {
      setLogoutBusy(false);
    }
  };

  const lockNow = async () => {
    try {
      await lockApp();
      // 復号済みのメッセージ・画像・下書きなどの画面状態もロック時に破棄する。
      clearMediaCache();
      clearPostCache();
      resetSession();
      setUnlocked(false);
    } catch (e) {
      showToast(friendlyError(e, "ロックできませんでした"));
    }
  };

  const operatorNodeStatuses = operatorNodes.map((address) => ({
    address,
    status: operatorStatus?.nodes.find((n) => n.address === address),
  }));
  const operatorStep1 = !!operatorStatus && operatorStatus.nodes.some((n) => n.reachable && n.operator_matches);
  const operatorStep2 = operatorNodes.length > 0;
  const operatorStep3 = operatorStatus?.verified === true;

  return (
    <div>
      <ScreenHeader title="設定" />
      <div role="tablist" className="tabs">
        {(
          [
            ["general", "一般"],
            ["moderation", "モデレーション"],
            ["network", "ネットワーク"],
            ["security", "セキュリティ"],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            role="tab"
            aria-selected={tab === key}
            onClick={() => setParams(key === "general" ? {} : { tab: key }, { replace: true })}
            className="tab"
          >
            {label}
          </button>
        ))}
      </div>

      <div style={{ display: tab === "general" ? undefined : "none" }}>
      <AppearanceSettings />
      <Section title="アカウント">
        <p style={muted}>
          この端末に追加されているアカウントです。切り替えにはパスワードが必要です。
        </p>
        {accounts.map((a) => (
          <div
            key={a.file}
            style={{
              backgroundColor: "var(--surface)",
              borderRadius: "var(--radius-card)",
              padding: "8px 12px",
              marginBottom: 8,
              fontSize: 14,
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              <span style={{ overflowWrap: "anywhere", minWidth: 0 }}>
                {a.active ? "● " : ""}
                {a.name && <strong style={{ marginRight: 6 }}>{a.name}</strong>}
                <span style={{ fontFamily: "ui-monospace, Consolas, monospace", color: a.name ? "var(--text-secondary)" : "inherit", fontSize: a.name ? 12 : 14 }}>
                  {a.account ? `${a.account.slice(0, 12)}…` : "(パスワード確認前)"}
                </span>
              </span>
              {a.active ? (
                <button
                  type="button"
                  aria-label="このアカウントからログアウト"
                  disabled={logoutBusy || switchBusy}
                  onClick={() => {
                    setSwitchTarget(null);
                    setSwitchPassword("");
                    setLogoutOpen((o) => !o);
                    setLogoutPassword("");
                  }}
                  style={{ background: "none", border: "none", color: "var(--red)", cursor: logoutBusy || switchBusy ? "default" : "pointer", fontSize: 13, flexShrink: 0, opacity: logoutBusy || switchBusy ? 0.5 : 1 }}
                >
                  ログアウト
                </button>
              ) : (
                <button
                  type="button"
                  aria-label="このアカウントに切り替え"
                  disabled={logoutBusy || switchBusy}
                  onClick={() => {
                    setLogoutOpen(false);
                    setLogoutPassword("");
                    setSwitchTarget(switchTarget === a.file ? null : a.file);
                    setSwitchPassword("");
                  }}
                  style={{ background: "none", border: "none", color: "var(--blue)", cursor: logoutBusy || switchBusy ? "default" : "pointer", fontSize: 13, flexShrink: 0, opacity: logoutBusy || switchBusy ? 0.5 : 1 }}
                >
                  切り替え
                </button>
              )}
            </div>
            {a.active && logoutOpen && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void doLogout();
                }}
                style={{ marginTop: 10 }}
              >
                <p style={{ ...muted, fontSize: 12, marginBottom: 8 }}>
                  この端末からこのアカウントのデータ(鍵・メッセージ履歴など)を削除してログアウトします。
                  再度使うにはリカバリーフレーズ、または他のリンク済み端末が必要です。
                </p>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <input
                    className="text-input"
                    type="password"
                    aria-label="現在のパスワード"
                    placeholder="現在のパスワード"
                    autoComplete="current-password"
                    value={logoutPassword}
                    onChange={(e) => setLogoutPassword(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && (e.nativeEvent.isComposing || e.keyCode === 229)) e.preventDefault();
                    }}
                    style={{ flex: 1, minWidth: 160 }}
                  />
                  <Button
                    type="submit"
                    variant="secondary"
                    disabled={logoutBusy || !logoutPassword}
                    style={{ color: "var(--red)", flexShrink: 0 }}
                  >
                    {logoutBusy ? "処理中…" : "ログアウトする"}
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    disabled={logoutBusy}
                    onClick={() => {
                      setLogoutOpen(false);
                      setLogoutPassword("");
                    }}
                    style={{ flexShrink: 0 }}
                  >
                    やめる
                  </Button>
                </div>
              </form>
            )}
            {switchTarget === a.file && (
              <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
                <input
                  className="text-input"
                  type="password"
                  aria-label="アカウントのパスワード"
                  placeholder="パスワード"
                  value={switchPassword}
                  onChange={(e) => setSwitchPassword(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) {
                      void doSwitch();
                    }
                  }}
                  style={{ flex: 1, minWidth: 0 }}
                />
                <Button variant="secondary" disabled={switchBusy || !switchPassword} onClick={() => void doSwitch()}>
                  {switchBusy ? "確認中…" : "開く"}
                </Button>
              </div>
            )}
          </div>
        ))}
        <Button
          variant="secondary"
          onClick={() => useUiStore.getState().setAddingAccount(true)}
        >
          サブアカウントを追加
        </Button>
      </Section>

      {runtime() === "desktop" && (
        <Section title="デスクトップ起動">
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
            <div>
              <div style={{ fontSize: 15, fontWeight: 700 }}>OS 起動時に自動で起動する</div>
              <div style={muted}>
                PC にログインしたとき、トレイに最小化した状態で kamelio を自動起動します。
              </div>
            </div>
            <Toggle
              checked={autostart}
              disabled={autostartBusy || !autostartReady}
              label="OS 起動時に自動で起動する"
              onChange={(next) => {
                setAutostartBusy(true);
                void setAutostart(next)
                  .then((actual) => {
                    setAutostartState(actual);
                    showToast(actual ? "OS 起動時の自動起動を有効にしました" : "OS 起動時の自動起動を無効にしました");
                  })
                  .catch((e) => showToast(friendlyError(e)))
                  .finally(() => setAutostartBusy(false));
              }}
            />
          </div>
        </Section>
      )}

      {(runtime() === "desktop" || runtime() === "android") && (
        <Section title="アプリの更新">
          <p style={muted}>
            現在のバージョン: {currentVersion ?? "確認中…"}
          </p>
          {updateState.version ? (
            <p style={{ ...muted, color: "var(--text-primary)" }}>
              新しいバージョン {updateState.version} があります。
              {runtime() === "desktop" && !updateState.manualOnly && updateState.update !== null
                ? updateState.error === "install failed"
                  ? "自動インストールに失敗しました。ダウンロードページから新しいバージョンを入手してください。"
                  : updateState.phase === "ready"
                    ? "ダウンロードと署名の検証が終わっています。再起動すると適用されます。"
                    : updateState.phase === "downloading"
                      ? "バックグラウンドでダウンロードしています。"
                      : updateState.error === "tor blocked"
                        ? "Tor 接続中のため自動ダウンロードを停止しています。Tor 接続をオフにして再度確認するか、ダウンロードページから入手してください。"
                        : updateState.error === "download failed"
                          ? "ダウンロードに失敗しました。再試行するか、ダウンロードページから入手してください。"
                          : "バックグラウンドで準備しています。"
                : "ダウンロードページから新しいバージョンを入手してください。"}
            </p>
          ) : (
            <p style={muted}>
              {updateState.lastResult === "latest"
                ? "このバージョンは最新です。"
                : updateState.lastResult === "unsupported" && runtime() === "desktop"
                  ? "Tor 接続中は更新確認を停止しています。"
                  : "起動時と 1 時間ごとに自動で更新を確認します。"}
            </p>
          )}
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <Button variant="secondary" disabled={updateState.phase === "checking"} onClick={() => void manualUpdateCheck()}>
              {updateState.phase === "checking" ? "確認中…" : "今すぐ確認"}
            </Button>
            {updateState.version && updateState.dismissed && (
              <Button variant="secondary" onClick={showUpdateNotice}>案内を表示</Button>
            )}
            {runtime() === "desktop" && !updateState.manualOnly && updateState.phase === "ready" && (
              <Button onClick={() => void installDownloadedUpdate().catch(logFailure("install update"))}>再起動して適用</Button>
            )}
            {updateState.version &&
              (runtime() === "android" ||
                updateState.manualOnly ||
                updateState.error === "install failed" ||
                updateState.error === "download failed" ||
                updateState.error === "tor blocked") && (
              <Button onClick={() => void openUpdateDownload().catch(logFailure("open update download"))}>ダウンロードページを開く</Button>
            )}
          </div>
        </Section>
      )}

      {/* web 版ではアプリの更新セクションが出ないので、PWA インストールとデスクトップ版の案内を出す */}
      <PwaInstallHint />
      <DesktopDownloadLink />
      </div>

      <div style={{ display: tab === "moderation" ? undefined : "none" }}>
        <ModerationSettings />
      </div>

      <div style={{ display: tab === "network" ? undefined : "none" }}>
      <Section title="ノード運営者バッジ（任意）">
        <p style={muted}>
          自分で公開ノード（<code>kamelio-node</code>）を運営している場合、次の 3 ステップでプロフィールに
          「ノード運営者」バッジが表示され、他の人が 1 タップであなたのノードに接続できるようになります。
          1 アカウントで最大 4 件まで登録できます。
        </p>
        <ol style={{ listStyle: "none", margin: "0 0 14px", padding: 0 }}>
          <OperatorCheckStep done={operatorStep1} number={1} title="ノードを --operator 付きで起動する">
            <code
              style={{
                display: "block",
                marginTop: 4,
                padding: "6px 8px",
                borderRadius: "var(--radius-control)",
                backgroundColor: "var(--surface)",
                fontFamily: "ui-monospace, Consolas, monospace",
                fontSize: 11,
                overflowWrap: "anywhere",
              }}
            >
              kamelio-node &lt;公開IP:ポート&gt; --operator {me?.account ?? "<自分のアカウントID>"} --advertise &lt;公開IP:ポート&gt;
            </code>
            <span style={{ display: "block", marginTop: 4 }}>
              登録するノードと同じアドレスを <code>--advertise</code> に指定してください。
            </span>
          </OperatorCheckStep>
          <OperatorCheckStep done={operatorStep2} number={2} title="ノードのアドレスを保存する">
            下の欄に公開アドレス（IP:ポート）を入力して追加してください。
          </OperatorCheckStep>
          <OperatorCheckStep done={operatorStep3} number={3} title="稼働と運営者を確認する">
            {operatorStep3
              ? "ノードの告知内容とプロフィールが一致し、稼働を確認できました。"
              : operatorStep2
                ? operatorChecking
                  ? "確認中…"
                  : me?.published === false
                    ? "プロフィールを公開すると確認結果が反映されます。"
                    : "「今すぐ確認」を押すか、ノードの設定を見直してください。"
                : "アドレスを保存すると確認できます。"}
          </OperatorCheckStep>
        </ol>
        {operatorNodes.length > 0 && (
          <div style={{ marginBottom: 10 }}>
            {operatorNodeStatuses.map(({ address, status }) => (
              <div
                key={address}
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                  padding: "6px 10px",
                  borderRadius: "var(--radius-card)",
                  backgroundColor: "var(--surface)",
                  marginBottom: 6,
                }}
              >
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontSize: 12, color: "var(--text-primary)", fontFamily: "ui-monospace, Consolas, monospace", overflowWrap: "anywhere" }}>
                    {address}
                  </div>
                  <div style={{ fontSize: 11, color: "var(--text-secondary)", marginTop: 2 }}>
                    {status ? operatorStatusText(status) : operatorChecking ? "確認中…" : "未確認"}
                    {status?.verified && status.latency_ms != null ? `・応答 ${status.latency_ms}ms` : ""}
                  </div>
                </div>
                <button
                  type="button"
                  aria-label={`${address} を削除`}
                  disabled={operatorNodesBusy}
                  onClick={() => saveOperatorNodes(operatorNodes.filter((x) => x !== address))}
                  style={{
                    background: "none",
                    border: "none",
                    color: "var(--red)",
                    cursor: operatorNodesBusy ? "default" : "pointer",
                    opacity: operatorNodesBusy ? 0.5 : 1,
                    fontSize: 12,
                    flexShrink: 0,
                  }}
                >
                  削除
                </button>
              </div>
            ))}
          </div>
        )}
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <input
            className="text-input"
            aria-label="運営中のノードアドレス"
            placeholder="例: 203.0.113.10:9393"
            value={operatorInput}
            disabled={!operatorNodesReady || operatorNodesBusy}
            onChange={(e) => setOperatorInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) addOperatorNode();
            }}
            style={{ flex: "1 1 220px", minWidth: 0, fontFamily: "ui-monospace, Consolas, monospace" }}
          />
          <Button
            variant="secondary"
            disabled={!operatorNodesReady || operatorNodesBusy || !operatorInput.trim()}
            onClick={addOperatorNode}
          >
            {operatorNodesBusy ? "保存中…" : "追加"}
          </Button>
          <Button
            variant="secondary"
            disabled={operatorChecking}
            onClick={() => {
              refreshOperatorStatus(true);
              refreshOperatorDirectory(true);
            }}
          >
            {operatorChecking ? "確認中…" : "今すぐ確認"}
          </Button>
        </div>

        <div style={{ marginTop: 18 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
            <strong style={{ fontSize: 15 }}>運営中ノード一覧</strong>
            <span style={{ flex: 1 }} />
            <Button
              variant="secondary"
              disabled={operatorDirectoryBusy}
              onClick={() => refreshOperatorDirectory(true)}
              style={{ height: 28, fontSize: 12 }}
            >
              {operatorDirectoryBusy ? "確認中…" : "一覧を更新"}
            </Button>
          </div>
          <p style={muted}>
            中央の一覧はなく、プロフィールとノードの稼働をこの端末で実際に確認できたものだけを表示します。
          </p>
          {operatorDirectory.length === 0 ? (
            <p style={muted}>
              まだ確認できた運営ノードはありません。連絡先やフォロワーのプロフィールを開くと確認できます。
            </p>
          ) : (
            operatorDirectory.map((entry) => (
              <div
                key={`${entry.account}:${entry.address}`}
                style={{ display: "flex", alignItems: "center", gap: 10, padding: "8px 0", borderTop: "1px solid var(--border)" }}
              >
                <button
                  type="button"
                  onClick={() => navigate(`/u/${entry.account}`)}
                  style={{ display: "flex", alignItems: "center", gap: 10, flex: 1, minWidth: 0, background: "none", border: "none", padding: 0, color: "inherit", cursor: "pointer", textAlign: "left" }}
                >
                  <Avatar name={entry.name} seed={entry.account} avatarRef={entry.avatar} size={36} />
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 5, minWidth: 0 }}>
                      <span className="truncate" style={{ fontWeight: 700, fontSize: 14 }}>{entry.name}</span>
                      <OperatorBadge account={entry.account} verified iconSize={13} fontSize={10} />
                    </div>
                    <div style={{ fontSize: 12, color: "var(--text-secondary)", fontFamily: "ui-monospace, Consolas, monospace", overflowWrap: "anywhere" }}>
                      {entry.address}
                    </div>
                    <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                      {entry.latency_ms != null ? `応答 ${entry.latency_ms}ms・` : ""}稼働確認 {shortDate(entry.verified_at)}
                    </div>
                  </div>
                </button>
                <Button
                  variant="secondary"
                  disabled={entry.connected || operatorConnectBusy === entry.address}
                  onClick={() => connectOperatorDirectoryNode(entry.address)}
                  style={{ height: 30, fontSize: 12, flexShrink: 0 }}
                >
                  {entry.connected ? "接続済み" : operatorConnectBusy === entry.address ? "接続中…" : "接続"}
                </Button>
              </div>
            ))
          )}
          {operatorConnectFeedback && (
            <div role="status" style={{ marginTop: 8, fontSize: 12, color: "var(--text-secondary)" }}>
              {operatorConnectFeedback.added
                ? `${operatorConnectFeedback.address} を接続先ノードに追加しました。`
                : `${operatorConnectFeedback.address} はすでに接続済みです。`}
            </div>
          )}
        </div>
      </Section>

      <ConnectionDiagnosticsSection active={tab === "network"} />

      <Section title="ノード">
        <p style={muted}>
          メッセージの預け入れ・受け取りに使うノードです（IPアドレス:ポート）。
          接続できるノードが 1 つでもあれば、ノード同士の情報交換で他のノードが自動的に見つかります。
        </p>
        {nodes.map((n) => (
          <div
            key={n}
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              backgroundColor: "var(--surface)",
              borderRadius: "var(--radius-card)",
              padding: "8px 12px",
              marginBottom: 8,
              fontSize: 14,
              fontFamily: "ui-monospace, Consolas, monospace",
            }}
          >
            <span style={{ overflowWrap: "anywhere" }}>{n}</span>
            <button
              type="button"
              aria-label={`${n} を削除`}
              disabled={nodeBusy}
              onClick={() => void saveNodes(nodes.filter((x) => x !== n))}
              style={{ background: "none", border: "none", color: "var(--red)", cursor: nodeBusy ? "default" : "pointer", opacity: nodeBusy ? 0.5 : 1, fontSize: 13, flexShrink: 0 }}
            >
              削除
            </button>
          </div>
        ))}
        <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
          <input
            className="text-input"
            aria-label="ノードのアドレス"
            placeholder="例: 192.0.2.1:9393"
            value={nodeInput}
            onChange={(e) => setNodeInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) addNode();
            }}
            style={{ flex: 1, minWidth: 0 }}
          />
          <Button variant="secondary" disabled={nodeBusy || !nodeInput.trim()} onClick={addNode}>
            追加
          </Button>
        </div>
        {discovered.length > 0 && (
          <div style={{ marginTop: 16 }}>
            <p style={{ ...muted, marginBottom: 8 }}>
              自動発見されたノード({discovered.length} 件)— 到達を確認済みで、配布と受け取りに自動で使われます
            </p>
            {discovered.map((n) => (
              <div
                key={n}
                style={{
                  backgroundColor: "var(--surface)",
                  borderRadius: "var(--radius-card)",
                  padding: "6px 12px",
                  marginBottom: 6,
                  fontSize: 13,
                  fontFamily: "ui-monospace, Consolas, monospace",
                  color: "var(--text-secondary)",
                  overflowWrap: "anywhere",
                }}
              >
                {n}
              </div>
            ))}
          </div>
        )}
        <p style={{ ...muted, marginTop: 20 }}>
          このアプリをノードにする機能は廃止されました。ノードを運用するには、別ソフトの
          kamelio-node CLI をサーバー上で運用してください。
        </p>
      </Section>

      </div>

      <div style={{ display: tab === "general" ? undefined : "none" }}>
      <Section title="公開プロフィール">
        <p style={muted}>
          表示名・自己紹介・アイコンを公開すると、あなたのアカウント ID を知る相手が、ノード経由であなたを
          見つけてメッセージを送れるようになります。配送先（メールボックス）も公開されます。
          公開した情報はアプリを開いている間に自動で更新されます。
        </p>
        {needsRepublish && (
          <p role="alert" style={{ ...muted, color: "var(--red)" }}>
            以前に公開した情報の有効期限が切れています。このままでは相手から見つけてもらえず、
            メッセージも届きません。もう一度公開してください。
          </p>
        )}
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 12 }}>
          <Avatar name={me?.name || "?"} seed={me?.account} avatarRef={me?.avatar} size={48} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <div className="truncate" style={{ fontWeight: 700 }}>{me?.name || "(まだ公開していません)"}</div>
            {me?.bio && <div className="truncate" style={{ color: "var(--text-secondary)", fontSize: 13 }}>{me.bio}</div>}
          </div>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <Button variant="secondary" onClick={() => navigate("/profile?edit=1")}>
            プロフィールを編集
          </Button>
          {needsRepublish && me?.name && (
            <Button variant="secondary" disabled={publishBusy} onClick={() => void publish()}>
              {publishBusy ? "公開中…" : "もう一度公開する"}
            </Button>
          )}
        </div>
        {nodes.length === 0 && (
          <p style={{ ...muted, marginTop: 8 }}>公式ノードに公開されます。自分のノードを使う場合は「ネットワーク」タブで追加してください。</p>
        )}
        <div style={{ marginTop: 20, borderTop: "1px solid var(--border)", paddingTop: 16 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
            <strong style={{ fontSize: 14 }}>投稿を「みんな」に載せる</strong>
            <Toggle
              checked={listPublicly}
              label="投稿を「みんな」に載せるかの切り替え"
              onChange={(next) => void toggleListPublicly(next)}
            />
          </div>
          <p style={muted}>
            オンにすると、これからの投稿と返信がホームの「みんな」タブに表示され、あなたをフォローしていない人にも
            見えるようになります（いいねは載らず、リポストはこの設定がオンのとき通常の投稿と同様に載ります）。切り替えはこれからの投稿にだけ効き、すでに載った
            投稿は期限（約 90 日）まで残ります。オフにしても、アカウント ID を知っている人は投稿を読めます。
          </p>
        </div>
        <div style={{ marginTop: 20, borderTop: "1px solid var(--border)", paddingTop: 16 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
            <strong style={{ fontSize: 14 }}>フォロー外からの DM を受け付ける</strong>
            <Toggle
              checked={dmOpen}
              label="フォロー外からの DM を受け付けるかの切り替え"
              onChange={(next) => void toggleDmOpen(next)}
            />
          </div>
          <p style={muted}>
            オンにすると、連絡先に入れていない人からの DM も会話の一覧に表示されます(送信者は端末リストで
            確かめた上で表示します)。オフにすると、これから届く見知らぬ相手からの DM は受け取りません。
            すでに届いている会話は残ります。
          </p>
        </div>
        <div style={{ marginTop: 20, borderTop: "1px solid var(--border)", paddingTop: 16 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
            <strong style={{ fontSize: 14 }}>フォロー中一覧を公開する</strong>
            <Toggle
              checked={publishFollows.following}
              busy={publishFollowsBusy}
              disabled={!publishFollowsReady}
              label="フォロー中一覧を公開するかの切り替え"
              onChange={(next) => void togglePublishFollows({ following: next })}
            />
          </div>
          <p style={muted}>
            既定でオン(公開)です。他の利用者があなたのプロフィール画面から
            フォロー中のアカウント一覧(最大 512 件)を見られるようになります。公開したくない場合は
            オフにしてください。
          </p>
        </div>
        <div style={{ marginTop: 20, borderTop: "1px solid var(--border)", paddingTop: 16 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
            <strong style={{ fontSize: 14 }}>フォロワー一覧を公開する</strong>
            <Toggle
              checked={publishFollows.followers}
              busy={publishFollowsBusy}
              disabled={!publishFollowsReady}
              label="フォロワー一覧を公開するかの切り替え"
              onChange={(next) => void togglePublishFollows({ followers: next })}
            />
          </div>
          <p style={muted}>
            既定でオン(公開)です。あなたが把握しているフォロワーの一覧(最大 512 件)を
            プロフィール画面で公開します。オフにすると非公開に戻ります。
          </p>
        </div>
      </Section>

      <Section title="メッセージと通知">
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
          <strong style={{ fontSize: 14 }}>既読を送る</strong>
          <Toggle
            checked={readReceipts}
            label="既読を送るかの切り替え"
            onChange={(next) => void toggleReadReceipts(next)}
          />
        </div>
        <p style={muted}>
          会話を開くと、読んだメッセージまで既読になったことを相手に伝えます(グループでは既読人数が表示されます)。
          オフにしても、相手からの既読は引き続き表示されます。既読を送ると、アプリを使っている時間帯が会話相手に伝わる場合があります。
        </p>
        <div style={{ display: "flex", alignItems: "center", gap: 10, margin: "16px 0 8px" }}>
          <strong style={{ fontSize: 14 }}>通知を表示</strong>
          <Toggle
            checked={notifyOs}
            label="OS の通知を表示するかの切り替え"
            onChange={(next) => void toggleNotifyOs(next)}
          />
        </div>
        <p style={muted}>
          アプリをバックグラウンドにしている間も、メッセージや返信・いいねなどの新着を OS の通知でお知らせします。
        </p>
        <div style={{ display: "flex", alignItems: "center", gap: 10, margin: "16px 0 8px" }}>
          <strong style={{ fontSize: 14 }}>通知に本文を表示</strong>
          <Toggle
            checked={notifyBody}
            label="通知に本文を表示するかの切り替え"
            onChange={(next) => void toggleNotifyBody(next)}
          />
        </div>
        <p style={muted}>
          オフにすると、通知は「新しいメッセージ」などの文だけになり、本文の抜粋を画面に出しません。
        </p>
      </Section>

      </div>

      <div style={{ display: tab === "network" ? undefined : "none" }}>
      <Section title="通信モード">
        <div role="radiogroup" aria-label="通信モード">
          {COMM_MODES.map((m) => (
            <label
              key={m.id}
              style={{
                display: "flex",
                gap: 12,
                padding: "10px 0",
                cursor: "pointer",
                alignItems: "flex-start",
              }}
            >
              <input
                type="radio"
                name="commmode"
                checked={commMode === m.id}
                onChange={() => void changeMode(m.id)}
                style={{ marginTop: 3, accentColor: "var(--blue)", flexShrink: 0 }}
              />
              <div>
                <div style={{ fontWeight: 700, fontSize: 15 }}>{m.label}</div>
                <div style={{ color: "var(--text-secondary)", fontSize: 13, lineHeight: 1.5 }}>{m.desc}</div>
              </div>
            </label>
          ))}
        </div>
      </Section>

      {runtime() === "desktop" && tab === "network" && <TorConnectionSection />}

      </div>

      <div style={{ display: tab === "security" ? undefined : "none" }}>
      <Section title="ロック">
        <p style={muted}>
          アプリをロックすると、鍵はメモリから消去されます。再開するにはパスワードが必要です。
        </p>
        <Button variant="secondary" onClick={lockNow}>
          今すぐロック
        </Button>
        <div style={{ marginTop: 20, borderTop: "1px solid var(--border)", paddingTop: 16 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
            <strong style={{ fontSize: 14 }}>自動ロック</strong>
            <select
              className="text-input"
              style={{ width: "auto", padding: "4px 8px", fontSize: 13 }}
              value={lockMins}
              onChange={(e) => void changeLockMins(Number(e.target.value))}
              aria-label="自動ロックまでの時間"
            >
              <option value={5}>5 分</option>
              <option value={15}>15 分</option>
              <option value={30}>30 分</option>
              <option value={60}>1 時間</option>
              <option value={360}>6 時間</option>
              <option value={720}>12 時間</option>
              <option value={0}>ロックしない</option>
            </select>
          </div>
          <p style={muted}>
            設定した時間、マウス・キーボード・タッチ操作がない場合に自動でロックします。操作を続けている間はロックされません。音声スペースへの参加中は、バックグラウンド再生を続けるため自動ロックされません（スペースを退出すると再び時間の計測が始まります）。
          </p>
          {runtime() === "desktop" && (
            <>
              <div style={{ display: "flex", alignItems: "center", gap: 10, margin: "8px 0" }}>
                <strong style={{ fontSize: 14 }}>閉じた時点でロックする</strong>
                <Toggle
                  checked={lockOnClose}
                  label="閉じた時点でロックするかの切り替え"
                  onChange={(next) => void changeLockOnClose(next)}
                />
              </div>
              <p style={muted}>
                オンにすると、ウィンドウを閉じた時点ですぐにロックします（自動ロックの時間を待ちません）。
              </p>
            </>
          )}
        </div>
      </Section>

      {supportsAutoUnlock() && (
        <Section title="自動ログイン">
          <p style={muted}>
            この端末のブラウザに保存した鍵（取り出し不可の CryptoKey）で Vault を保護しておき、タブを閉じて開き直したときにパスワードなしでロックを解除します。パスワード自体は保存しません。
          </p>
          <div style={{ display: "flex", alignItems: "center", gap: 10, margin: "8px 0" }}>
            <strong style={{ fontSize: 14 }}>この端末ではパスワード入力を省略する</strong>
            <Toggle
              checked={autoUnlockOn}
              label="この端末でパスワード入力を省略するか"
              onChange={(next) => void changeAutoUnlock(next)}
            />
          </div>
          {autoUnlockConfirm && !autoUnlockOn && (
            <div
              role="alertdialog"
              aria-label="自動ログインを有効にする確認"
              style={{
                marginTop: 8,
                padding: 14,
                borderRadius: "var(--radius-card)",
                backgroundColor: "var(--surface)",
                fontSize: 13,
                lineHeight: 1.6,
              }}
            >
              <p style={{ margin: "0 0 8px" }}>
                有効にすると、このブラウザを使える人はパスワードを知らなくても Vault を開けます。共用端末では有効にしないでください。
              </p>
              <p style={{ margin: "0 0 12px", color: "var(--text-secondary)" }}>
                「今すぐロック」・無操作による自動ロック・ログアウトを行うと保存した鍵は破棄されます。また、タブを閉じてから自動ロック時間以上経過した場合は、再びパスワードが必要になります。ブラウザのサイトデータを削除すると無効になります。
              </p>
              <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
                <Button
                  variant="secondary"
                  style={{ height: 32 }}
                  disabled={autoUnlockBusy}
                  onClick={() => setAutoUnlockConfirm(false)}
                >
                  キャンセル
                </Button>
                <Button
                  variant="primary"
                  style={{ height: 32 }}
                  disabled={autoUnlockBusy}
                  onClick={() => void changeAutoUnlock(true, true)}
                >
                  {autoUnlockBusy ? "保存中…" : "有効にする"}
                </Button>
              </div>
            </div>
          )}
          {autoUnlockOn && (
            <p style={{ ...muted, marginTop: 4 }}>
              この端末で有効です。オフにするかロックすると、保存した解除用の鍵は消去されます。
            </p>
          )}
        </Section>
      )}

      <VerificationSection />

      <DevicesSection />

      <RecoverySection active={tab === "security"} />

      {runtime() === "web" && <WebStorageSection />}
      </div>

      <div style={{ display: tab === "moderation" ? undefined : "none" }}>
      <MuteSection />
      <BlockedSection />
      </div>


      <div style={{ display: tab === "security" ? undefined : "none" }}>
      <Section title="使用している暗号方式">
        <dl style={{ margin: 0 }}>
          {[
            ["暗号化", "Camellia-256/GCM、X25519 と ML-KEM-1024 のハイブリッド鍵共有"],
            ["署名", "Ed25519 と ML-DSA-65 のハイブリッド署名(両方の検証が必須)"],
            ["鍵の保管", "Argon2id でパスワードから鍵を導出し、端末内で暗号化"],
            ["メッセージ", "KIKA v2 + Double Ratchet(前方秘匿性)"],
          ].map(([k, v]) => (
            <div key={k} style={{ display: "flex", gap: 12, padding: "6px 0", fontSize: 14, lineHeight: 1.5 }}>
              <dt style={{ color: "var(--text-secondary)", width: 88, flexShrink: 0 }}>{k}</dt>
              <dd style={{ margin: 0, minWidth: 0 }}>{v}</dd>
            </div>
          ))}
        </dl>
      </Section>
      </div>

      <div
        style={{
          padding: 16,
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 12,
          flexWrap: "wrap",
          fontSize: 13,
          color: "var(--text-secondary)",
        }}
      >
        <span>オープンソース (AGPL-3.0)</span>
        <a
          href="https://github.com/zokkun1215/Kamelio"
          target="_blank"
          rel="noopener noreferrer"
          onClick={(e) => {
            if (runtime() !== "web") {
              e.preventDefault();
              void openExternalUrl("https://github.com/zokkun1215/Kamelio").catch((err) => {
                logFailure("openExternalUrl")(err);
                showToast("リンクを開けませんでした");
              });
            }
          }}
          style={{
            padding: "6px 0",
            color: "var(--blue)",
            fontSize: 13,
            fontWeight: 700,
            textDecoration: "underline",
          }}
        >
          GitHub (zokkun1215/Kamelio)
        </a>
      </div>
    </div>
  );
}

/** ミュート(語句・アカウント)。手元だけの設定で、相手には知られない。 */
function MuteSection() {
  const navigate = useNavigate();
  const showToast = useUiStore((s) => s.showToast);
  const bumpFeed = useUiStore((s) => s.bumpFeed);
  const [words, setWords] = React.useState<string[]>([]);
  const [accounts, setAccounts] = React.useState<{ account: string; name: string }[]>([]);
  const [threads, setThreads] = React.useState<string[]>([]);
  const [draft, setDraft] = React.useState("");
  const reload = React.useCallback(() => {
    getMutes()
      .then((m) => {
        setWords(m.words);
        setAccounts(m.accounts);
        setThreads(m.threads ?? []);
      })
      .catch(logFailure("getMutes"));
  }, []);
  React.useEffect(reload, [reload]);
  const saveWords = async (next: string[]) => {
    try {
      await setMutedWords(next);
      setWords(next);
      bumpFeed();
      return true;
    } catch (e) {
      showToast(friendlyError(e));
      return false;
    }
  };
  const add = async () => {
    const w = draft.trim();
    if (!w) return;
    if (words.some((x) => x.toLowerCase() === w.toLowerCase())) {
      setDraft("");
      return;
    }
    // 保存できなかった(長すぎる・件数の上限)ときは、入力を残して直せるようにする。
    if (await saveWords([...words, w])) setDraft("");
  };
  const unmute = async (account: string) => {
    try {
      await muteAccount(account, false);
      showToast("ミュートを解除しました");
      bumpFeed();
      reload();
    } catch (e) {
      showToast(friendlyError(e));
    }
  };
  const unmuteThread = async (postKey: string) => {
    try {
      await muteThread(postKey, false);
      showToast("スレッドのミュートを解除しました");
      bumpFeed();
      reload();
    } catch (e) {
      showToast(friendlyError(e));
    }
  };
  return (
    <Section title="ミュート">
      <p style={muted}>
        ミュートした語句を含む投稿と、ミュートしたアカウントの投稿・通知を表示しません。この端末だけの設定で、
        相手やノードには知られません。
      </p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void add();
        }}
        style={{ display: "flex", gap: 8, marginBottom: 8 }}
      >
        <input
          className="text-input"
          aria-label="ミュートする語句"
          placeholder="ミュートする語句(#タグも可)"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.nativeEvent.isComposing || e.keyCode === 229)) e.preventDefault();
          }}
        />
        <Button variant="secondary" type="submit" disabled={!draft.trim()} style={{ flexShrink: 0 }}>
          追加
        </Button>
      </form>
      {words.length > 0 && (
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 12 }}>
          {words.map((w) => (
            <span key={w} style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "4px 6px 4px 12px", borderRadius: "var(--radius-pill)", backgroundColor: "var(--surface)", fontSize: 14 }}>
              {w}
              <button
                type="button"
                aria-label={`「${w}」のミュートを解除`}
                onClick={() => void saveWords(words.filter((x) => x !== w))}
                style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer", display: "flex", padding: 2 }}
              >
                <Icon name="close" size={14} />
              </button>
            </span>
          ))}
        </div>
      )}
      {accounts.length === 0 ? (
        <p style={{ ...muted, margin: 0 }}>ミュート中のアカウントはありません。投稿の「…」やユーザーページから追加できます。</p>
      ) : (
        accounts.map((a) => (
          <div key={a.account} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, padding: "6px 0" }}>
            <span className="truncate" style={{ fontWeight: 700 }}>{a.name}</span>
            <Button variant="secondary" style={{ height: 32, fontSize: 13 }} onClick={() => void unmute(a.account)}>
              解除
            </Button>
          </div>
        ))
      )}
      {threads.length > 0 && (
        <div style={{ marginTop: 14 }}>
          <strong style={{ display: "block", fontSize: 14, marginBottom: 6 }}>ミュート中のスレッド ({threads.length})</strong>
          {threads.map((k) => (
            <div key={k} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, padding: "6px 0", borderBottom: "1px solid var(--border)" }}>
              <button
                type="button"
                onClick={() => navigate(`/post/${encodeURIComponent(k)}`)}
                className="truncate"
                style={{ background: "none", border: "none", padding: 0, color: "var(--blue)", cursor: "pointer", fontSize: 12, textAlign: "left", flex: 1, minWidth: 0 }}
              >
                スレッドを見る ({k.slice(0, 8)}…)
              </button>
              <Button variant="secondary" style={{ height: 30, fontSize: 12, flexShrink: 0 }} onClick={() => void unmuteThread(k)}>
                解除
              </Button>
            </div>
          ))}
        </div>
      )}
    </Section>
  );
}

/** ブロック中のアカウントの一覧と解除。 */
function BlockedSection() {
  const navigate = useNavigate();
  const [blocked, setBlocked] = React.useState<string[]>([]);
  const showToast = useUiStore((s) => s.showToast);
  const reload = React.useCallback(() => {
    listBlocked().then(setBlocked).catch(logFailure("listBlocked"));
  }, []);
  React.useEffect(reload, [reload]);
  const unblock = async (hex: string) => {
    try {
      await unblockAccount(hex);
      showToast("ブロックを解除しました");
      reload();
    } catch (e) {
      showToast(friendlyError(e));
    }
  };
  return (
    <Section title="ブロック中のアカウント">
      {blocked.length === 0 ? (
        <p style={muted}>ブロックしているアカウントはありません。会話画面の「ブロック」から追加できます。</p>
      ) : (
        blocked.map((hex) => (
          <div key={hex} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, padding: "6px 0" }}>
            <button
              type="button"
              onClick={() => navigate(`/u/${hex}`)}
              style={{ background: "none", border: "none", padding: 0, color: "var(--blue)", cursor: "pointer", fontSize: 12, textAlign: "left", overflowWrap: "anywhere" }}
            >
              {`${hex.slice(0, 8)}…${hex.slice(-8)}`}
            </button>
            <Button variant="secondary" style={{ height: 32, fontSize: 13, flexShrink: 0 }} onClick={() => void unblock(hex)}>
              解除
            </Button>
          </div>
        ))
      )}
    </Section>
  );
}

/** 相互検証(§14): 連絡先を選んでコードを表示し、照合結果を記録する。 */
function VerificationSection() {
  const showToast = useUiStore((s) => s.showToast);
  const [contacts, setContacts] = React.useState<ContactInfo[]>([]);
  const [target, setTarget] = React.useState("");
  const [verification, setVerification] = React.useState<{
    account: string;
    codes: string[];
  } | null>(null);
  const reload = React.useCallback(() => {
    listContacts().then(setContacts).catch(logFailure("listContacts"));
  }, []);
  React.useEffect(reload, [reload]);
  const contact = contacts.find((c) => c.account === verification?.account);
  const show = async () => {
    if (!target) return;
    const account = target;
    try {
      const codes = await verificationCode(account);
      if (target !== account) return;
      // コード表示時点の連絡先に束縛し、表示後に選択が変わっても別アカウントを
      // 検証済みにしない。
      setVerification({ account, codes });
    } catch (e) {
      showToast(friendlyError(e));
    }
  };
  const mark = async (v: boolean) => {
    const account = verification?.account;
    if (!account) return;
    try {
      await setContactVerified(account, v);
      showToast(v ? "相互検証済みとして記録しました" : "検証済みの記録を取り消しました");
      setVerification(null);
      reload();
    } catch (e) {
      showToast(friendlyError(e));
    }
  };
  return (
    <Section title="相互検証">
      <p style={muted}>
        {"相手と会うか通話しながら、検証コードを読み上げて照合します。" +
          "すべて一致すれば、間に第三者が入っていない(なりすましや中間者攻撃がない)ことを確認できます。" +
          "検証済みの相手には青いチェックが付き、相手の鍵が変わると自動で外れます。"}
      </p>
      {contacts.length === 0 ? (
        <p style={muted}>連絡先がまだありません。</p>
      ) : (
        <div style={{ display: "flex", gap: 8 }}>
          <select aria-label="検証する連絡先" className="text-input" value={target} onChange={(e) => { setTarget(e.target.value); setVerification(null); }} style={{ flex: 1, minWidth: 0, fontSize: 15, padding: 8 }}>
            <option value="">連絡先を選ぶ…</option>
            {contacts.map((c) => (
              <option key={c.account} value={c.account}>
                {c.name}
                {c.verified ? "(検証済み)" : ""}
              </option>
            ))}
          </select>
          <Button variant="secondary" disabled={!target} onClick={() => void show()}>
            コードを表示
          </Button>
        </div>
      )}
      {verification && <VerifyDialog codes={verification.codes} verified={!!contact?.verified} onClose={() => setVerification(null)} onMark={(v) => void mark(v)} />}
    </Section>
  );
}

/** 複数端末(§18): 端末の一覧・名前編集・解除・新しい端末のリンク。 */
function DevicesSection() {
  const showToast = useUiStore((s) => s.showToast);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const [view, setView] = React.useState<DevicesView | null>(null);
  const [confirmRevoke, setConfirmRevoke] = React.useState<string | null>(null);
  const [editingDevice, setEditingDevice] = React.useState<string | null>(null);
  const [labelDraft, setLabelDraft] = React.useState("");
  const [linking, setLinking] = React.useState(false);
  const [scanning, setScanning] = React.useState(false);
  const [code, setCode] = React.useState("");
  const [status, setStatus] = React.useState<LinkStatus | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [nowSec, setNowSec] = React.useState(() => Math.floor(Date.now() / 1000));
  const linkReqIdRef = React.useRef(0);
  const qrFileInputRef = React.useRef<HTMLInputElement | null>(null);
  const canScanQr = React.useMemo(() => supportsQrScan(), []);

  const reload = React.useCallback(() => {
    listDevices().then(setView).catch(logFailure("listDevices"));
  }, []);
  React.useEffect(reload, [reload]);

  // 画面を閉じたら進行中のリンク手続きを片付ける。
  React.useEffect(() => {
    return () => {
      linkReqIdRef.current += 1;
      void linkAcceptCancel().catch(logFailure("linkAcceptCancel"));
    };
  }, []);

  // 有効期限カウントダウン表示のため 1 秒ごとに更新し、期限到達時は expired へ遷移する。
  React.useEffect(() => {
    if (!status?.expires_at || status.phase === "expired" || status.phase === "done") return;
    const t = setInterval(() => {
      const cur = Math.floor(Date.now() / 1000);
      setNowSec(cur);
      if (cur >= status.expires_at) {
        setStatus((prev) =>
          prev && (prev.phase === "waiting" || prev.phase === "verify")
            ? { ...prev, phase: "expired", expires_at: 0 }
            : prev,
        );
      }
    }, 1000);
    return () => clearInterval(t);
  }, [status?.expires_at, status?.phase]);

  // リンクの進行を数秒ごとに確かめる(新しい端末の情報が届くとコードが出る)。多重実行を防ぐ。
  const linkPhase = status?.phase;
  React.useEffect(() => {
    if (linkPhase !== "waiting") return;
    let alive = true;
    let inFlight = false;
    const t = setInterval(() => {
      if (inFlight) return;
      inFlight = true;
      linkAcceptPoll()
        .then((s) => {
          if (alive) setStatus(s);
        })
        .catch((e) => {
          if (alive) showToast(friendlyError(e));
        })
        .finally(() => {
          inFlight = false;
        });
    }, 3000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [linkPhase, showToast]);

  const startWithCode = async (raw: string) => {
    if (busy) return;
    const trimmed = raw.trim();
    if (!trimmed.startsWith("kamelio://link?")) {
      showToast("リンクコードは kamelio://link? で始まる文字列です");
      return;
    }
    const reqId = ++linkReqIdRef.current;
    setBusy(true);
    setScanning(false);
    try {
      await linkAcceptStart(trimmed);
      if (reqId !== linkReqIdRef.current) {
        void linkAcceptCancel().catch(logFailure("linkAcceptCancel"));
        return;
      }
      setNowSec(Math.floor(Date.now() / 1000));
      const polled = await linkAcceptPoll();
      if (reqId !== linkReqIdRef.current) {
        void linkAcceptCancel().catch(logFailure("linkAcceptCancel"));
        return;
      }
      setStatus(polled);
    } catch (e) {
      if (reqId === linkReqIdRef.current) {
        showToast(friendlyError(e));
      }
    } finally {
      if (reqId === linkReqIdRef.current) {
        setBusy(false);
      }
    }
  };

  const pasteCode = async () => {
    try {
      const text = (await navigator.clipboard.readText()).trim();
      if (!text) {
        showToast("クリップボードが空です");
        return;
      }
      setCode(text);
      if (text.startsWith("kamelio://link?")) {
        showToast("リンクコードを貼り付けました");
      } else {
        showToast("貼り付けましたが、kamelio://link? で始まるコードではありません");
      }
    } catch {
      showToast("クリップボードを読み取れませんでした。入力欄に直接貼り付けてください");
    }
  };

  const handleQrImage = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const decoded = await decodeQrFromImageFile(file);
      if (!decoded) {
        showToast("画像から QR コードを読み取れませんでした");
        return;
      }
      setCode(decoded);
      if (decoded.startsWith("kamelio://link?")) {
        await startWithCode(decoded);
      } else {
        showToast("リンク用の QR コードではありません");
      }
    } catch {
      showToast("画像を読み込めませんでした");
    }
  };

const confirm = async () => {
    if (busy) return;
    setBusy(true);
    try {
      await linkAcceptConfirm();
      showToast("新しい端末をリンクしました。端末リストを公開し直しています");
      cancel(false);
      reload();
      void refreshMe();
    } catch (e) {
      showToast(friendlyError(e));
      const raw = e instanceof Error ? e.message : String(e);
      if (raw.includes("link transfer deposit failed")) {
        // 端末登録と自動再送待ちは Vault にコミット済み。サーバ側の取り消しは
        // 呼ばず(自動再送を消さない)、画面だけ閉じて端末一覧を更新する。
        cancel(false);
        reload();
        void refreshMe();
      }
    } finally {
      setBusy(false);
    }
  };

  const cancel = (notify = true) => {
    linkReqIdRef.current += 1;
    if (notify) void linkAcceptCancel().catch(logFailure("linkAcceptCancel"));
    setBusy(false);
    setLinking(false);
    setScanning(false);
    setStatus(null);
    setCode("");
  };

  const retryLink = () => {
    linkReqIdRef.current += 1;
    void linkAcceptCancel().catch(logFailure("linkAcceptCancel"));
    setBusy(false);
    setScanning(false);
    setStatus(null);
    setCode("");
  };

  const saveLabel = async (device: string) => {
    if (busy) return;
    setBusy(true);
    try {
      await renameDevice(device, labelDraft);
      setEditingDevice(null);
      setLabelDraft("");
      reload();
      showToast("端末名を保存しました");
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (device: string) => {
    if (busy) return;
    setBusy(true);
    try {
      await revokeDevice(device);
      showToast("端末のリンクを解除しました");
      setConfirmRevoke(null);
      reload();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const remainingText = React.useMemo(() => {
    if (!status?.expires_at) return null;
    const left = Math.max(0, status.expires_at - nowSec);
    return `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
  }, [status?.expires_at, nowSec]);

  const activeStep: 1 | 2 | 3 =
    !status || status.phase === "expired" ? 1 : status.phase === "waiting" ? 2 : 3;

  return (
    <Section title="リンク済みの端末">
      <p style={muted}>
        同じアカウントを最大 5 台の端末で使えます。リンクした端末はルート鍵で署名された端末リストに載り、
        相手からのメッセージは全端末に届きます。あなたが送ったメッセージも他の端末に写しが届きます。
      </p>
      {view?.revoked && (
        <p role="alert" style={{ ...muted, color: "var(--red)" }}>
          この端末は同じアカウントの別の端末からリンクを解除されました。投稿・送信・公開はできません。
        </p>
      )}
      {(view?.devices ?? []).map((d) => {
        const displayName = d.label || (d.this ? "この端末" : "リンク済みの端末");
        const isEditing = editingDevice === d.device;
        return (
          <div key={d.device} style={{ backgroundColor: "var(--surface)", borderRadius: "var(--radius-card)", padding: "8px 12px", marginBottom: 8 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              <div style={{ minWidth: 0 }}>
                <div style={{ fontWeight: 700, fontSize: 15, display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  <span>{displayName}</span>
                  {d.this && d.label && (
                    <span style={{ color: "var(--green)", fontSize: 12, fontWeight: 600 }}>この端末</span>
                  )}
                  {d.pending_transfer ? (
                    <span style={{ color: "var(--text-secondary)", fontSize: 12, fontWeight: 400 }}>・転送の再送待ち</span>
                  ) : null}
                </div>
                <div style={{ color: "var(--text-secondary)", fontSize: 12, fontFamily: "ui-monospace, Consolas, monospace" }}>
                  {d.device.slice(0, 16)}
                  {d.added > 0 ? `・${shortDate(d.added)}から` : ""}
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 10, flexShrink: 0 }}>
                {!isEditing && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      setConfirmRevoke(null);
                      setEditingDevice(d.device);
                      setLabelDraft(d.label);
                    }}
                    style={{ background: "none", border: "none", color: "var(--blue)", fontSize: 13, cursor: busy ? "default" : "pointer", opacity: busy ? 0.5 : 1 }}
                  >
                    名前変更
                  </button>
                )}
                {d.this ? (
                  <span style={{ color: "var(--green)", fontSize: 13, fontWeight: 700 }}>使用中</span>
                ) : confirmRevoke === d.device ? (
                  <span style={{ display: "flex", gap: 8, fontSize: 13 }}>
                    <button type="button" disabled={busy} onClick={() => setConfirmRevoke(null)} style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer" }}>
                      やめる
                    </button>
                    <button type="button" disabled={busy} onClick={() => void revoke(d.device)} style={{ background: "none", border: "none", color: "var(--red)", fontWeight: 700, cursor: "pointer" }}>
                      解除する
                    </button>
                  </span>
                ) : (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      setEditingDevice(null);
                      setLabelDraft("");
                      setConfirmRevoke(d.device);
                    }}
                    style={{ background: "none", border: "none", color: "var(--red)", fontSize: 13, cursor: busy ? "default" : "pointer", opacity: busy ? 0.5 : 1 }}
                  >
                    解除
                  </button>
                )}
              </div>
            </div>
            {isEditing && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void saveLabel(d.device);
                }}
                style={{ display: "flex", gap: 8, marginTop: 8 }}
              >
                <input
                  className="text-input"
                  aria-label="端末名"
                  placeholder="例: 自宅 PC / ブラウザ"
                  maxLength={40}
                  value={labelDraft}
                  onChange={(e) => setLabelDraft(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && (e.nativeEvent.isComposing || e.keyCode === 229)) e.preventDefault();
                  }}
                  autoFocus
                  style={{ flex: 1, minWidth: 0, fontSize: 13, padding: "6px 10px" }}
                />
                <Button variant="secondary" type="submit" disabled={busy} style={{ height: 32, fontSize: 13 }}>
                  保存
                </Button>
                <Button
                  variant="secondary"
                  type="button"
                  onClick={() => {
                    setEditingDevice(null);
                    setLabelDraft("");
                  }}
                  style={{ height: 32, fontSize: 13 }}
                >
                  中止
                </Button>
              </form>
            )}
          </div>
        );
      })}
      {confirmRevoke && (
        <p style={{ ...muted, fontSize: 12 }}>
          解除した端末は端末リストから外れ、新しい投稿やメッセージの送受信ができなくなります(解除前の過去投稿は残ります)。
          ただし、リンクした端末はルート鍵を持っているため、紛失・盗難の場合はアカウントを作り直すことをおすすめします。
        </p>
      )}
      {!linking ? (
        <Button variant="secondary" disabled={!!view?.revoked} onClick={() => setLinking(true)}>
          新しい端末をリンク
        </Button>
      ) : (
        <div style={{ backgroundColor: "var(--surface)", borderRadius: "var(--radius-card)", padding: 12 }}>
          <div style={{ display: "flex", gap: 6, marginBottom: 10 }}>
            {([
              [1, "1. コード入力"],
              [2, "2. 接続待ち"],
              [3, "3. 検証コード照合"],
            ] as const).map(([n, text]) => {
              const done = activeStep > n;
              const current = activeStep === n;
              return (
                <div
                  key={n}
                  style={{
                    flex: 1,
                    fontSize: 11,
                    fontWeight: current ? 700 : 500,
                    textAlign: "center",
                    padding: "4px 2px",
                    borderRadius: "var(--radius-control)",
                    backgroundColor: current ? "var(--blue)" : "var(--black)",
                    color: current ? "#fff" : done ? "var(--green)" : "var(--text-secondary)",
                  }}
                >
                  {done ? "✓ " : ""}
                  {text}
                </div>
              );
            })}
          </div>
          {!status && (
            <>
              <p style={{ ...muted, marginBottom: 8 }}>
                新しい端末で kamelio を開き、「既存の端末とリンク」から表示された QR コードを読み取るか、リンクコードを入力してください。
              </p>
              <div style={{ display: "flex", gap: 8 }}>
                <input
                  className="text-input"
                  aria-label="リンクコード"
                  placeholder="kamelio://link?n=…&k=…"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  style={{ flex: 1, minWidth: 0, fontSize: 13, fontFamily: "ui-monospace, Consolas, monospace", padding: 8 }}
                />
                <Button variant="secondary" disabled={busy || !code.trim().startsWith("kamelio://link?")} onClick={() => void startWithCode(code)}>
                  {busy ? "接続中…" : "次へ"}
                </Button>
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 8 }}>
                <Button variant="secondary" disabled={busy} style={{ height: 32, fontSize: 12 }} onClick={() => void pasteCode()}>
                  貼り付け
                </Button>
                {canScanQr && (
                  <>
                    <Button variant="secondary" disabled={busy} style={{ height: 32, fontSize: 12 }} onClick={() => setScanning((s) => !s)}>
                      {scanning ? "カメラを閉じる" : "カメラで QR 読み取り"}
                    </Button>
                    <Button variant="secondary" disabled={busy} style={{ height: 32, fontSize: 12 }} onClick={() => qrFileInputRef.current?.click()}>
                      画像から QR 読み取り
                    </Button>
                    <input
                      ref={qrFileInputRef}
                      type="file"
                      accept="image/*"
                      style={{ display: "none" }}
                      onChange={(e) => void handleQrImage(e)}
                    />
                  </>
                )}
              </div>
              {scanning && (
                <QrCameraScanner
                  onDetected={(val) => {
                    setScanning(false);
                    setCode(val);
                    if (val.startsWith("kamelio://link?")) {
                      void startWithCode(val);
                    } else {
                      showToast("リンク用の QR コードではありません");
                    }
                  }}
                  onError={(msg) => {
                    setScanning(false);
                    showToast(msg);
                  }}
                  onClose={() => setScanning(false)}
                />
              )}
            </>
          )}
          {status?.phase === "waiting" && (
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <p style={{ ...muted, margin: 0 }}>新しい端末からの応答を待っています…(新しい端末の画面を開いたままにしてください)</p>
              {remainingText && (
                <span style={{ color: "var(--text-secondary)", fontSize: 12, fontFamily: "ui-monospace, Consolas, monospace" }}>
                  残り {remainingText}
                </span>
              )}
            </div>
          )}
          {status?.phase === "verify" && (
            <>
              {status.peer_label && (
                <div style={{ fontSize: 13, fontWeight: 700, marginBottom: 8, color: "var(--blue)" }}>
                  リンク先の端末: 「{status.peer_label}」
                </div>
              )}
              <p style={{ ...muted, marginBottom: 8 }}>
                新しい端末に表示されている検証コードと、下のコードが 12 組すべて一致することを確かめてください。
                一致しない場合は、第三者が割り込んでいます。リンクせずに中止してください。
              </p>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: "8px 12px", fontFamily: "ui-monospace, Consolas, monospace", fontSize: 20, fontWeight: 700, textAlign: "center", margin: "8px 0 12px" }}>
                {status.code.map((g, i) => (
                  <span key={i}>{g}</span>
                ))}
              </div>
              <p style={{ ...muted, fontSize: 12 }}>
                一致を確かめてリンクすると、新しい端末にアカウントの鍵(リカバリーフレーズと同じもの)・連絡先・設定・
                ミュート・リスト・最近のメッセージが暗号化されて送られます。
                {remainingText ? ` (残り ${remainingText})` : ""}
              </p>
              <div style={{ display: "flex", gap: 8 }}>
                <Button disabled={busy} onClick={() => void confirm()}>
                  {busy ? "送信中…" : "すべて一致した — リンクする"}
                </Button>
              </div>
            </>
          )}
          {status?.phase === "expired" && (
            <div>
              <p style={{ ...muted, color: "var(--red)", marginBottom: 8 }}>時間切れになりました。最初からやり直してください。</p>
              <Button variant="secondary" style={{ height: 32, fontSize: 13, marginRight: 8 }} onClick={retryLink}>
                もう一度やり直す
              </Button>
            </div>
          )}
          <Button variant="secondary" style={{ marginTop: 8, height: 32, fontSize: 13 }} onClick={() => cancel()}>
            中止
          </Button>
        </div>
      )}
    </Section>
  );
}

/** リカバリーフレーズの再表示・保存(パスワードの再入力が必要)。 */
function RecoverySection({ active }: { active: boolean }) {
  const showToast = useUiStore((s) => s.showToast);
  const [password, setPassword] = React.useState("");
  const [phrase, setPhrase] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);
  const revealGenRef = React.useRef(0);
  const activeRef = React.useRef(active);
  activeRef.current = active;

  const hide = React.useCallback(() => {
    revealGenRef.current += 1;
    setPhrase(null);
    setPassword("");
  }, []);

  // 設定タブを離れたら表示済みフレーズとパスワードを消す。
  React.useEffect(() => {
    if (!active) hide();
  }, [active, hide]);

  // 画面が隠れたら(Hidden タブ・アプリ切替)消す。
  React.useEffect(() => {
    const onVisibility = () => {
      if (document.visibilityState === "hidden") hide();
    };
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("pagehide", hide);
    return () => {
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("pagehide", hide);
    };
  }, [hide]);

  // 放置時に表示・入力中のパスワードを自動で消す。
  React.useEffect(() => {
    if (!phrase && !password) return;
    const timer = window.setTimeout(hide, 60_000);
    return () => window.clearTimeout(timer);
  }, [phrase, password, hide]);

  const reveal = async () => {
    if (!password || busy) return;
    const gen = ++revealGenRef.current;
    setBusy(true);
    try {
      const next = await revealRecoveryPhrase(password);
      // 表示待ちの間に隠す・タブ離脱・画面非表示・アンマウントが起きたら出さない。
      if (
        revealGenRef.current !== gen ||
        !activeRef.current ||
        document.visibilityState === "hidden"
      ) {
        return;
      }
      // 表示後も保存操作で同じパスワードを使えるよう、ここでは消さない
      // (「隠す」や自動消去でまとめて破棄する)。
      setPhrase(next);
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    if (!password || busy || !canSavePhraseFile()) return;
    setBusy(true);
    try {
      if (runtime() === "desktop") {
        const { save: saveDialog } = await import("@tauri-apps/plugin-dialog");
        const path = await saveDialog({
          defaultPath: "kamelio-recovery-phrase.txt",
          filters: [{ name: "テキスト", extensions: ["txt"] }],
        });
        if (!path) return;
        await exportRecoveryPhrase(path, password);
      } else {
        // ブラウザ版: 未表示でも必ずパスワードを検証してフレーズを取得してからダウンロードする。
        const p = phrase ?? (await revealRecoveryPhrase(password));
        downloadText("kamelio-recovery-phrase.txt", recoveryPhraseFileBody(p));
      }
      // 保存まで終わったらパスワードは保持しない(再保存は再入力から)。
      setPassword("");
      showToast("保存しました。安全な場所に移してください");
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section title="リカバリーフレーズ">
      <p style={muted}>
        アカウントを復元できる 24 語です。表示・保存にはパスワードの再入力が必要です。周りに人がいないことを確かめてください。
      </p>
      {phrase ? (
        <>
          <ol style={{ backgroundColor: "var(--surface)", borderRadius: "var(--radius-card)", padding: 12, display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: "6px 12px", fontSize: 14, fontFamily: "ui-monospace, Consolas, monospace", margin: "0 0 12px", listStyle: "none" }}>
            {phrase.split(/\s+/).map((w, i) => (
              <li key={i} style={{ whiteSpace: "nowrap" }}>
                <span style={{ color: "var(--text-secondary)", display: "inline-block", minWidth: "2.2em" }}>{i + 1}.</span>
                {w}
              </li>
            ))}
          </ol>
          <div style={{ display: "flex", gap: 8 }}>
            {canSavePhraseFile() && (
              <Button variant="secondary" disabled={busy || !password} onClick={() => void save()}>
                テキストファイルに保存
              </Button>
            )}
            <Button variant="secondary" onClick={hide}>
              隠す
            </Button>
          </div>
        </>
      ) : (
        <div style={{ display: "flex", gap: 8 }}>
          <input
            className="text-input"
            type="password"
            aria-label="パスワード"
            placeholder="パスワード"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) {
                void reveal();
              }
            }}
            style={{ flex: 1, minWidth: 0, fontSize: 15, padding: 10 }}
          />
          <Button variant="secondary" disabled={busy || !password} onClick={() => void reveal()}>
            表示
          </Button>
          {canSavePhraseFile() && (
            <Button variant="secondary" disabled={busy || !password} onClick={() => void save()}>
              保存
            </Button>
          )}
        </div>
      )}
    </Section>
  );
}
