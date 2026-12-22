import React from "react";
import { Button } from "../components/Button";
import { Icon } from "../components/Icon";
import { invalidateAutoModerationCache } from "../moderation/imageSafety";
import { Logo } from "../components/Logo";
import { useUiStore } from "../store";
import {
  abandonOnboarding,
  createAccount,
  canSavePhraseFile,
  downloadText,
  exportRecoveryPhrase,
  finalizeAccount,
  recoveryPhraseFileBody,
  runtime,
  linkJoinCancel,
  linkJoinFinish,
  linkJoinPoll,
  linkJoinStart,
  restoreAccount,
  importVaultBackup,
  updateProfile,
  type LinkStatus,
} from "../backend";
import { friendlyError, logFailure } from "../format";
import { clearMediaCache } from "../components/Media";
import { clearPostCache } from "../components/PostCard";
import { DesktopDownloadLink } from "../components/DesktopDownload";
import { PwaInstallHint } from "../components/PwaInstallHint";
import { QrCodeSvg } from "../components/QrCode";

function defaultDeviceLabel(): string {
  const r = runtime();
  if (r === "web") return "ブラウザ";
  if (r === "android") return "Android";
  return "デスクトップ";
}

function formatRemaining(expiresAt: number, nowSec: number): string | null {
  if (!expiresAt) return null;
  const left = Math.max(0, expiresAt - nowSec);
  const m = Math.floor(left / 60);
  const s = left % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

function LinkStepBar({ active }: { active: 1 | 2 | 3 }) {
  const items: [1 | 2 | 3, string][] = [
    [1, "1. コード共有"],
    [2, "2. 検証コード照合"],
    [3, "3. 転送・完了"],
  ];
  return (
    <div style={{ display: "flex", gap: 6, marginBottom: 16 }}>
      {items.map(([n, text]) => {
        const done = active > n;
        const current = active === n;
        return (
          <div
            key={n}
            style={{
              flex: 1,
              fontSize: 12,
              fontWeight: current ? 700 : 500,
              textAlign: "center",
              padding: "6px 4px",
              borderRadius: "var(--radius-control)",
              backgroundColor: current ? "var(--blue)" : "var(--surface)",
              color: current ? "#fff" : done ? "var(--green)" : "var(--text-secondary)",
            }}
          >
            {done ? "✓ " : ""}
            {text}
          </div>
        );
      })}
    </div>
  );
}

// オンボーディング(§13.6/§24): アカウント作成 → リカバリーフレーズ → 確認 → パスワード
type Step = "welcome" | "phrase" | "verify" | "password" | "restore" | "link";

const WORD_COUNT = 24;
const MIN_PASSWORD = 8;

function BackButton({ onClick }: { onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-label="戻る"
      className="nav-item"
      style={{
        background: "none",
        border: "none",
        color: "var(--text-primary)",
        cursor: "pointer",
        padding: 8,
        marginLeft: -8,
        marginBottom: 8,
        display: "flex",
      }}
    >
      <Icon name="back" size={20} />
    </button>
  );
}

const heading: React.CSSProperties = { fontSize: 23, fontWeight: 700, margin: "0 0 8px" };
const lead: React.CSSProperties = {
  color: "var(--text-secondary)",
  fontSize: 15,
  lineHeight: 1.6,
  margin: "0 0 16px",
};

export function OnboardingScreen() {
  const [step, setStep] = React.useState<Step>("welcome");
  const setOnboarded = useUiStore((s) => s.setOnboarded);
  const setUnlocked = useUiStore((s) => s.setUnlocked);
  const addingAccount = useUiStore((s) => s.addingAccount);
  const setAddingAccount = useUiStore((s) => s.setAddingAccount);
  const resetSession = useUiStore((s) => s.resetSession);
  const bumpSessionEpoch = useUiStore((s) => s.bumpSessionEpoch);
  const [password, setPassword] = React.useState("");
  const [confirm, setConfirm] = React.useState("");
  // 表示名。作成時は必須: 名前が無いと身元(ルート鍵・端末リスト)がノードに公開されず、
  // 「みんな」に投稿してもノードが署名を確かめられず載らないため(2026-12-08 に報告)。
  const [name, setName] = React.useState("");
  const [written, setWritten] = React.useState(false);
  const [phrase, setPhrase] = React.useState("");
  const [restoreInput, setRestoreInput] = React.useState("");
  const [mode, setMode] = React.useState<"create" | "restore" | "link">("create");
  // 端末リンク(既存の端末から鍵とデータを受け取る)。
  const [linkLabel, setLinkLabel] = React.useState(defaultDeviceLabel);
  const [linkCode, setLinkCode] = React.useState("");
  const [linkStatus, setLinkStatus] = React.useState<LinkStatus | null>(null);
  const [linkMatched, setLinkMatched] = React.useState(false);
  const [linkCopied, setLinkCopied] = React.useState(false);
  const [nowSec, setNowSec] = React.useState(() => Math.floor(Date.now() / 1000));
  const linkReqIdRef = React.useRef(0);
  const copyTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const [verifyInput, setVerifyInput] = React.useState<Record<number, string>>({});
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  // Web 版: 設定画面で保存した暗号化 Vault バックアップからの復元。
  const [backupFile, setBackupFile] = React.useState<File | null>(null);
  const [backupPassword, setBackupPassword] = React.useState("");
  const [backupBusy, setBackupBusy] = React.useState(false);
  const [backupError, setBackupError] = React.useState("");
  const backupFileRef = React.useRef<HTMLInputElement>(null);

  const words = React.useMemo(() => phrase.split(/\s+/).filter(Boolean), [phrase]);

  const restoreFromBackup = async () => {
    if (!backupFile || !backupPassword || backupBusy) return;
    if (backupFile.size < 12 || backupFile.size > 24 * 1024 * 1024) {
      setBackupError("バックアップファイルの大きさが正しくありません（最大 24 MB）");
      return;
    }
    setBackupBusy(true);
    setBackupError("");
    try {
      const bytes = new Uint8Array(await backupFile.arrayBuffer());
      await importVaultBackup(bytes, backupPassword);
      setBackupPassword("");
      window.location.reload();
    } catch (e) {
      setBackupError(friendlyError(e, "バックアップを復元できませんでした"));
      setBackupBusy(false);
    }
  };

  // リカバリーフレーズの txt エクスポート(作成中のこの画面でのみ可能)。
  // Tauri では保存ダイアログで場所を選び、ホストが pending の正本から書き出す。
  // finalize 後はホスト側にフレーズが残らないため再エクスポートはできない。
  const [exportState, setExportState] = React.useState<"idle" | "done" | "error">("idle");
  const [exportError, setExportError] = React.useState("");
  const exportPhrase = async () => {
    try {
      if (runtime() === "desktop") {
        const { save } = await import("@tauri-apps/plugin-dialog");
        const path = await save({
          defaultPath: "kamelio-recovery-phrase.txt",
          filters: [{ name: "テキスト", extensions: ["txt"] }],
        });
        if (!path) return;
        await exportRecoveryPhrase(path);
      } else {
        // ブラウザ版(とブラウザ開発): ダウンロード。フレーズはこの画面に表示中のもの。
        downloadText("kamelio-recovery-phrase.txt", recoveryPhraseFileBody(phrase));
      }
      setExportState("done");
    } catch (e) {
      setExportError(friendlyError(e, "リカバリーフレーズを保存できませんでした"));
      setExportState("error");
    }
  };
  const restoreWords = restoreInput.trim().split(/\s+/).filter(Boolean);
  const verifyPositions = [3, 11, 20];

  const go = (s: Step) => {
    setError("");
    if (s === "welcome") {
      // 最初の画面に戻るときは、フレーズ・パスワードなどの秘密を画面状態から消す。
      setPhrase("");
      setVerifyInput({});
      setRestoreInput("");
      setPassword("");
      setConfirm("");
      setName("");
      setWritten(false);
      setExportState("idle");
      setExportError("");
      setBackupFile(null);
      setBackupPassword("");
      setBackupError("");
      // ホスト側に残っている作成途中のアカウント・リンクの手続きも破棄する。
      linkReqIdRef.current += 1;
      setBusy(false);
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
      void abandonOnboarding().catch(logFailure("abandonOnboarding"));
      void linkJoinCancel().catch(logFailure("linkJoinCancel"));
      setLinkCode("");
      setLinkStatus(null);
      setLinkMatched(false);
      setLinkCopied(false);
    }
    setStep(s);
  };

  React.useEffect(() => {
    return () => {
      linkReqIdRef.current += 1;
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, []);

  // リンク画面を開く(端末名を確認してからコードを発行する)。
  const openLinkStep = () => {
    linkReqIdRef.current += 1;
    setMode("link");
    setError("");
    setLinkCode("");
    setLinkStatus(null);
    setLinkMatched(false);
    setLinkCopied(false);
    setStep("link");
  };

  // リンクの手続きを始め、既存の端末に入力してもらうコードを得る。
  const beginLink = async () => {
    if (busy) return;
    const reqId = ++linkReqIdRef.current;
    setBusy(true);
    setError("");
    try {
      setMode("link");
      setLinkMatched(false);
      setLinkCopied(false);
      const startedNow = Math.floor(Date.now() / 1000);
      setNowSec(startedNow);
      const issued = await linkJoinStart(linkLabel.trim() || undefined);
      if (reqId !== linkReqIdRef.current) {
        void linkJoinCancel().catch(logFailure("linkJoinCancel"));
        return;
      }
      setLinkCode(issued);
      setLinkStatus({ phase: "waiting", code: [], expires_at: startedNow + 1800, peer_label: "" });
      setStep("link");
    } catch (e) {
      if (reqId === linkReqIdRef.current) {
        setError(friendlyError(e));
      }
    } finally {
      if (reqId === linkReqIdRef.current) {
        setBusy(false);
      }
    }
  };

  // 有効期限カウントダウン表示のため 1 秒ごとに現在時刻を更新し、期限到達時は expired へ遷移する。
  React.useEffect(() => {
    if (step !== "link" || !linkCode || !linkStatus?.expires_at) return;
    if (linkStatus.phase === "expired" || linkStatus.phase === "done" || linkStatus.phase === "ready") return;
    const t = setInterval(() => {
      const cur = Math.floor(Date.now() / 1000);
      setNowSec(cur);
      if (cur >= linkStatus.expires_at) {
        setLinkStatus((prev) =>
          prev && (prev.phase === "waiting" || prev.phase === "verify")
            ? { ...prev, phase: "expired", expires_at: 0 }
            : prev,
        );
      }
    }, 1000);
    return () => clearInterval(t);
  }, [step, linkCode, linkStatus?.expires_at, linkStatus?.phase]);

  // 既存の端末からの応答を数秒ごとに確かめる(多重実行を防ぎ、成功時は一時エラーを消す)。
  React.useEffect(() => {
    if (step !== "link" || !linkCode) return;
    if (linkStatus?.phase === "ready" || linkStatus?.phase === "expired") return;
    let alive = true;
    let inFlight = false;
    const t = setInterval(() => {
      if (inFlight) return;
      inFlight = true;
      linkJoinPoll()
        .then((st) => {
          if (!alive) return;
          setError("");
          setLinkStatus(st);
        })
        .catch((e) => {
          if (alive) setError(friendlyError(e));
        })
        .finally(() => {
          inFlight = false;
        });
    }, 3000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [step, linkCode, linkStatus?.phase]);

  const copyLinkCode = async () => {
    try {
      await navigator.clipboard.writeText(linkCode);
      setError("");
      setLinkCopied(true);
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => {
        copyTimerRef.current = null;
        setLinkCopied(false);
      }, 2500);
    } catch {
      setError("コピーできませんでした。表示されたコードを手で入力してください");
    }
  };

  // アカウント作成: Rust コアで鍵を生成し、実際のフレーズを受け取る。
  // フレーズは state に一時保持するのみで、永続化・送信はしない。
  const beginCreate = async () => {
    setBusy(true);
    setError("");
    try {
      const p = await createAccount();
      setPhrase(p);
      setVerifyInput({});
      setWritten(false);
      setMode("create");
      setStep("phrase");

    } catch (e) {
      setError(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const verifyOk = verifyPositions.every(
    (pos) => (verifyInput[pos] ?? "").trim().toLowerCase() === (words[pos - 1] ?? "").toLowerCase(),
  );
  const verifyTouched = verifyPositions.every((pos) => (verifyInput[pos] ?? "").trim().length > 0);
  const passwordOk = password.length >= MIN_PASSWORD && password === confirm;
  // 作成時は名前が必須。復元は任意(空なら公開済みのプロフィールを上書きしない)。
  // リンクは既存の端末からプロフィールごと移るので入力しない。
  const nameOk = mode !== "create" || name.trim().length > 0;

  const finish = async () => {
    if (!passwordOk || !nameOk || busy) return;
    setBusy(true);
    setError("");
    try {
      if (mode === "create") {
        await finalizeAccount(password);
      } else if (mode === "link") {
        await linkJoinFinish(password);
        invalidateAutoModerationCache();
      } else {
        await restoreAccount(restoreWords.join(" ").toLowerCase(), password);
        invalidateAutoModerationCache();
      }
      // 名前があればプロフィールとして公開する。公開に失敗してもアカウント
      // 自体はできているので進める(名前は保存済みとなり、通信が戻れば
      // エンジンの周期処理が出し直す)。
      if (name.trim() && mode !== "link") {
        // 復元時に自己紹介を空で上書きしない(名前だけを設定する)。
        await updateProfile(name.trim(), "", undefined, mode === "restore").catch(
          logFailure("updateProfile"),
        );
      }
      setName("");
      // 秘密情報を state から除去してから遷移。
      setPhrase("");
      setRestoreInput("");
      setPassword("");
      setConfirm("");
      // 作成・復元の直後はホスト側の鍵が読み込み済み(ロック解除状態)。
      // サブアカウント追加では新しいアカウントに切り替わっているので、
      // 前のアカウントの画面状態とキャッシュを破棄する。
      clearMediaCache();
      clearPostCache();
      resetSession();
      bumpSessionEpoch();
      setUnlocked(true);
      setOnboarded(true);
      setAddingAccount(false);
    } catch (e) {
      setError(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      style={{
        minHeight: "100dvh",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        background: "var(--black)",
        padding: "calc(24px + env(safe-area-inset-top, 0px)) 24px calc(24px + env(safe-area-inset-bottom, 0px))",
      }}
    >
      <div style={{ width: "100%", maxWidth: 480 }}>
        {step === "welcome" && (
          <div style={{ textAlign: "center" }}>
            <div style={{ display: "flex", justifyContent: "center" }}>
              <Logo size={72} />
            </div>
            <h1 style={{ fontSize: 31, fontWeight: 700, lineHeight: 1.2, margin: "24px 0 8px" }}>kamelio</h1>
            <p style={{ ...lead, textAlign: "center" }}>
              投稿もメッセージも、あなたと相手の間だけ暗号化。
              <br />
              アカウントを管理できるのは、あなただけです。
            </p>
            {window.location.hash.includes("/add?") && (
              <p style={{ ...lead, textAlign: "center", color: "var(--blue)" }}>
                招待リンクから開きました。ここでアカウントを作る(または復元する)と、そのまま相手のページに進みます。
                デスクトップアプリをお持ちなら、アプリの検索欄にこのリンクを貼り付けることもできます。
              </p>
            )}
            <div style={{ display: "flex", flexDirection: "column", gap: 12, marginTop: 32 }}>
              <Button variant="large" disabled={busy} onClick={beginCreate}>
                {busy ? "鍵を生成しています…" : "新しいアカウントを作成"}
              </Button>
              <Button
                variant="secondary"
                style={{ height: 44 }}
                disabled={busy}
                onClick={() => {
                  setMode("restore");
                  go("restore");
                }}
              >
                リカバリーフレーズで復元
              </Button>
              <Button variant="secondary" style={{ height: 44 }} disabled={busy} onClick={openLinkStep}>
                既存の端末とリンク
              </Button>
              {addingAccount && (
                <Button
                  variant="secondary"
                  style={{ height: 44 }}
                  onClick={() => {
                    void abandonOnboarding().catch(logFailure("abandonOnboarding"));
                    setAddingAccount(false);
                  }}
                >
                  キャンセル
                </Button>
              )}
              {error && (
                <div role="alert" style={{ color: "var(--red)", fontSize: 13 }}>
                  {error}
                </div>
              )}
            </div>
            {runtime() === "web" && (
              <div
                style={{
                  marginTop: 20,
                  padding: 12,
                  borderRadius: "var(--radius-card)",
                  border: "1px solid var(--border)",
                  textAlign: "left",
                }}
              >
                <div style={{ fontWeight: 700, fontSize: 13, marginBottom: 4 }}>
                  バックアップファイルから復元（ブラウザ版）
                </div>
                <p style={{ fontSize: 12, color: "var(--text-secondary)", margin: "0 0 8px", lineHeight: 1.5 }}>
                  設定画面で保存した暗号化バックアップ（.bin）から、アカウントとデータを復元します。
                </p>
                <input
                  ref={backupFileRef}
                  type="file"
                  accept=".bin,application/octet-stream"
                  style={{ display: "none" }}
                  onChange={(e) => {
                    const f = e.target.files?.[0] ?? null;
                    setBackupFile(f);
                    setBackupError("");
                    e.target.value = "";
                  }}
                />
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                  <Button
                    variant="secondary"
                    style={{ height: 36, fontSize: 13 }}
                    disabled={backupBusy}
                    onClick={() => backupFileRef.current?.click()}
                  >
                    {backupFile ? `${backupFile.name} (${Math.max(1, Math.round(backupFile.size / 1024))} KB)` : "バックアップファイルを選択"}
                  </Button>
                </div>
                <div style={{ display: "flex", gap: 8, marginTop: 8, flexWrap: "wrap" }}>
                  <input
                    className="text-input"
                    type="password"
                    aria-label="バックアップのパスワード"
                    placeholder="パスワード"
                    autoComplete="current-password"
                    value={backupPassword}
                    disabled={backupBusy}
                    onChange={(e) => setBackupPassword(e.target.value)}
                    style={{ flex: "1 1 140px", minWidth: 0, fontSize: 14 }}
                  />
                  <Button
                    variant="secondary"
                    style={{ height: 36, fontSize: 13 }}
                    disabled={backupBusy || !backupFile || !backupPassword}
                    onClick={() => void restoreFromBackup()}
                  >
                    {backupBusy ? "復元中…" : "復元"}
                  </Button>
                </div>
                {backupError && (
                  <div role="alert" style={{ color: "var(--red)", fontSize: 12, marginTop: 6 }}>
                    {backupError}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {step === "phrase" && (
          <div>
            <BackButton onClick={() => go("welcome")} />
            <h2 style={heading}>リカバリーフレーズを控える</h2>
            <p style={lead}>
              この {WORD_COUNT} 語が、アカウントを復元する唯一の手段です。
              <strong style={{ color: "var(--text-primary)" }}>紙に書き写し、安全な場所に保管してください。</strong>
              スクリーンショットやクラウドへの保存は避けてください。
            </p>
            <ol
              style={{
                backgroundColor: "var(--surface)",
                borderRadius: "var(--radius-card)",
                padding: 16,
                display: "grid",
                gridTemplateColumns: "repeat(3, minmax(0, 1fr))",
                gap: "8px 12px",
                fontSize: 14,
                fontFamily: "ui-monospace, Consolas, monospace",
                margin: "0 0 16px",
                listStyle: "none",
              }}
            >
              {words.map((w, i) => (
                <li key={i} style={{ whiteSpace: "nowrap" }}>
                  <span style={{ color: "var(--text-secondary)", display: "inline-block", minWidth: "2.2em" }}>
                    {i + 1}.
                  </span>
                  {w}
                </li>
              ))}
            </ol>
            <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 16 }}>
              {canSavePhraseFile() && (
                <Button variant="secondary" onClick={() => void exportPhrase()}>
                  テキストファイルに保存
                </Button>
              )}
              {exportState === "done" && (
                <span style={{ color: "var(--green)", fontSize: 13 }}>
                  保存しました。安全な場所に移してください
                </span>
              )}
              {exportState === "error" && (
                <span style={{ color: "var(--red)", fontSize: 13 }}>
                  保存できませんでした{exportError ? `: ${exportError}` : ""}
                </span>
              )}
            </div>
            <label style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 15, marginBottom: 16, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={written}
                onChange={(e) => setWritten(e.target.checked)}
                style={{ accentColor: "var(--blue)", width: 18, height: 18 }}
              />
              {WORD_COUNT} 語すべてを書き留めました
            </label>
            <Button variant="large" disabled={!written} onClick={() => go("verify")}>
              次へ
            </Button>
          </div>
        )}

        {step === "verify" && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (verifyOk) go("password");
            }}
          >
            <BackButton onClick={() => go("phrase")} />
            <h2 style={heading}>書き留めた内容の確認</h2>
            <p style={lead}>書き留めたフレーズを見ながら、指定された番号の単語を入力してください。</p>
            {verifyPositions.map((pos, i) => (
              <label key={pos} style={{ display: "block", marginBottom: 12 }}>
                <div style={{ color: "var(--text-secondary)", fontSize: 13, marginBottom: 4 }}>{pos} 番目の単語</div>
                <input
                  className="text-input"
                  value={verifyInput[pos] ?? ""}
                  onChange={(e) => setVerifyInput((v) => ({ ...v, [pos]: e.target.value }))}
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  autoFocus={i === 0}
                />
              </label>
            ))}
            <Button variant="large" type="submit" disabled={!verifyOk}>
              確認して次へ
            </Button>
            {!verifyOk && verifyTouched && (
              <div role="alert" style={{ color: "var(--red)", fontSize: 13, marginTop: 8 }}>
                書き留めた単語と一致しません。つづりを確認してください
              </div>
            )}
          </form>
        )}

        {step === "password" && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              finish();
            }}
          >
            <BackButton onClick={() => go(mode === "create" ? "verify" : mode === "link" ? "link" : "restore")} />
            <h2 style={heading}>パスワードの設定</h2>
            <p style={lead}>
              {"この端末に保存する鍵を守るパスワードです。アプリを開くたびに入力します。" +
                "リカバリーフレーズとは別のものを設定してください。"}
            </p>
            {mode !== "link" && (
              <label style={{ display: "block", marginBottom: 12 }}>
                <div style={{ color: "var(--text-secondary)", fontSize: 13, marginBottom: 4 }}>
                  名前(表示名){mode === "create" ? " — 必須" : "(任意)"}
                </div>
                <input
                  className="text-input"
                  autoComplete="nickname"
                  maxLength={50}
                  autoFocus
                  placeholder="例: たろう"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
                {mode === "create" && (
                  <div style={{ color: "var(--text-secondary)", fontSize: 12, marginTop: 4 }}>
                    投稿を「みんな」に表示するには表示名が必要です(プロフィールの公開に使われます)
                  </div>
                )}
              </label>
            )}
            <label style={{ display: "block", marginBottom: 12 }}>
              <div style={{ color: "var(--text-secondary)", fontSize: 13, marginBottom: 4 }}>
                パスワード({MIN_PASSWORD} 文字以上)
              </div>
              <input
                className="text-input"
                type="password"
                autoComplete="new-password"
                autoFocus={mode === "link"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </label>
            <label style={{ display: "block", marginBottom: 12 }}>
              <div style={{ color: "var(--text-secondary)", fontSize: 13, marginBottom: 4 }}>
                パスワード(確認のためもう一度)
              </div>
              <input
                className="text-input"
                type="password"
                autoComplete="new-password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
              />
            </label>
            <div style={{ minHeight: 20, fontSize: 13, color: "var(--red)", marginBottom: 8 }} aria-live="polite">
              {password.length > 0 && password.length < MIN_PASSWORD
                ? `あと ${MIN_PASSWORD - password.length} 文字必要です`
                : confirm.length > 0 && password !== confirm
                  ? "パスワードが一致しません"
                  : ""}
            </div>
            <Button variant="large" type="submit" disabled={busy || !passwordOk || !nameOk}>
              {busy ? "保存しています…" : mode === "create" ? "アカウントを作成" : mode === "link" ? "リンクして始める" : "復元して始める"}
            </Button>
            {error && (
              <div role="alert" style={{ color: "var(--red)", fontSize: 13, marginTop: 8 }}>
                {error}
              </div>
            )}
          </form>
        )}

        {step === "link" && (
          <div>
            <BackButton onClick={() => go("welcome")} />
            <h2 style={heading}>既存の端末とリンク</h2>
            <LinkStepBar
              active={
                linkStatus?.phase === "ready"
                  ? 3
                  : linkStatus?.phase === "verify"
                    ? 2
                    : 1
              }
            />
            {!linkCode && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void beginLink();
                }}
              >
                <p style={lead}>
                  すでに kamelio を使っている端末から、アカウントの鍵や設定・連絡先・最近のメッセージを安全に引き継ぎます。
                </p>
                <label style={{ display: "block", marginBottom: 16 }}>
                  <div style={{ color: "var(--text-secondary)", fontSize: 13, marginBottom: 4 }}>
                    この端末の名前(任意・最大 40 文字)
                  </div>
                  <input
                    className="text-input"
                    maxLength={40}
                    placeholder="例: 自宅 PC / スマホ / ブラウザ"
                    value={linkLabel}
                    onChange={(e) => setLinkLabel(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && (e.nativeEvent.isComposing || e.keyCode === 229)) e.preventDefault();
                    }}
                    autoFocus
                  />
                  <div style={{ color: "var(--text-secondary)", fontSize: 12, marginTop: 4 }}>
                    既存の端末の「リンク済みの端末」一覧で区別しやすくするための名前です。あとから変更できます。
                  </div>
                </label>
                <Button variant="large" type="submit" disabled={busy}>
                  {busy ? "リンクコードを準備しています…" : "リンクコードを発行"}
                </Button>
              </form>
            )}
            {linkCode && linkStatus?.phase === "waiting" && (
              <>
                <p style={lead}>
                  既存の端末で「設定 → リンク済みの端末 → 新しい端末をリンク」を開き、
                  下の QR コードを読み取るか、リンクコードを入力してください。この画面は開いたままにしてください。
                </p>
                <div style={{ display: "flex", justifyContent: "center", marginBottom: 12 }}>
                  <QrCodeSvg value={linkCode} size={184} label="端末リンクの QR コード" />
                </div>
                <div style={{ backgroundColor: "var(--surface)", borderRadius: "var(--radius-card)", padding: 12, fontFamily: "ui-monospace, Consolas, monospace", fontSize: 13, overflowWrap: "anywhere", userSelect: "all" }}>
                  {linkCode}
                </div>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8, margin: "12px 0" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                    <Button variant="secondary" disabled={!linkCode} onClick={() => void copyLinkCode()}>
                      {linkCopied ? "コピーしました" : "コードをコピー"}
                    </Button>
                    <span style={{ color: "var(--text-secondary)", fontSize: 13 }}>応答を待っています…</span>
                  </div>
                  {formatRemaining(linkStatus.expires_at, nowSec) && (
                    <span style={{ color: "var(--text-secondary)", fontSize: 12, fontFamily: "ui-monospace, Consolas, monospace" }}>
                      残り {formatRemaining(linkStatus.expires_at, nowSec)}
                    </span>
                  )}
                </div>
                <p style={{ ...lead, fontSize: 13 }}>
                  このコードはリンクの手続きにだけ使い、30 分で無効になります。他人に見られても、次の画面の検証コードを
                  照合すれば乗っ取りは防げます。
                </p>
              </>
            )}
            {(linkStatus?.phase === "verify" || linkStatus?.phase === "ready") && (
              <>
                <p style={lead}>
                  既存の端末に表示された検証コードと、下のコードが 12 組すべて一致することを確かめてください。
                  一致しない場合は、第三者が割り込んでいます。この画面を閉じて中止してください。
                </p>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: "8px 12px", fontFamily: "ui-monospace, Consolas, monospace", fontSize: 20, fontWeight: 700, textAlign: "center", backgroundColor: "var(--surface)", borderRadius: "var(--radius-card)", padding: 16, marginBottom: 12 }}>
                  {linkStatus.code.map((g, i) => (
                    <span key={i}>{g}</span>
                  ))}
                </div>
                {linkStatus.phase === "ready" && (
                  <p style={{ color: "var(--green)", fontSize: 13, margin: "0 0 12px" }}>
                    既存の端末から暗号化データを受け取りました。検証コードの一致を確かめて次へ進んでください。
                  </p>
                )}
                <label style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 15, marginBottom: 16, cursor: "pointer" }}>
                  <input type="checkbox" checked={linkMatched} onChange={(e) => setLinkMatched(e.target.checked)} style={{ accentColor: "var(--blue)", width: 18, height: 18 }} />
                  12 組すべて一致しました
                </label>
                <Button variant="large" disabled={!linkMatched || linkStatus.phase !== "ready"} onClick={() => go("password")}>
                  {linkStatus.phase === "ready" ? "次へ(パスワード設定)" : "既存の端末で「リンクする」を押してください…"}
                </Button>
              </>
            )}
            {linkStatus?.phase === "expired" && (
              <div>
                <p role="alert" style={{ ...lead, color: "var(--red)" }}>
                  リンクコードの有効期限が切れました。もう一度コードを発行してください。
                </p>
                <Button variant="secondary" disabled={busy} onClick={() => void beginLink()}>
                  {busy ? "準備しています…" : "もう一度リンクコードを発行"}
                </Button>
              </div>
            )}
            {error && (
              <div role="alert" style={{ color: "var(--red)", fontSize: 13, marginTop: 8 }}>
                {error}
              </div>
            )}
          </div>
        )}

        {step === "restore" && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (restoreWords.length === WORD_COUNT) go("password");
            }}
          >
            <BackButton onClick={() => go("welcome")} />
            <h2 style={heading}>アカウントの復元</h2>
            <p style={lead}>控えておいた {WORD_COUNT} 語のリカバリーフレーズを、スペースで区切って入力してください。</p>
            <textarea
              rows={4}
              aria-label="リカバリーフレーズ"
              placeholder="例: apple banana cherry …"
              value={restoreInput}
              onChange={(e) => setRestoreInput(e.target.value)}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              autoFocus
              className="text-input"
              style={{ fontSize: 15, fontFamily: "ui-monospace, Consolas, monospace", resize: "none" }}
            />
            <div
              aria-live="polite"
              style={{
                fontSize: 13,
                margin: "6px 0 16px",
                color:
                  restoreWords.length > WORD_COUNT
                    ? "var(--red)"
                    : restoreWords.length === WORD_COUNT
                      ? "var(--green)"
                      : "var(--text-secondary)",
              }}
            >
              {restoreWords.length} / {WORD_COUNT} 語
              {restoreWords.length > WORD_COUNT && "(多すぎます)"}
            </div>
            <Button variant="large" type="submit" disabled={restoreWords.length !== WORD_COUNT}>
              次へ
            </Button>
          </form>
        )}
        {step === "welcome" && (
          <>
            <PwaInstallHint />
            <DesktopDownloadLink />
          </>
        )}
      </div>
    </div>
  );
}
