import React from "react";
import { Button } from "../components/Button";
import { Icon } from "../components/Icon";
import { useUiStore } from "../store";
import { abandonOnboarding, createAccount, exportRecoveryPhrase, finalizeAccount, inTauri, restoreAccount } from "../backend";
import { friendlyError } from "../format";

// オンボーディング(§13.6/§24): アカウント作成 → リカバリーフレーズ → 確認 → パスワード
type Step = "welcome" | "phrase" | "verify" | "password" | "restore";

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

const heading: React.CSSProperties = { fontSize: 23, fontWeight: 800, margin: "0 0 8px" };
const lead: React.CSSProperties = {
  color: "var(--text-secondary)",
  fontSize: 15,
  lineHeight: "22px",
  margin: "0 0 16px",
};

export function OnboardingScreen() {
  const [step, setStep] = React.useState<Step>("welcome");
  const setOnboarded = useUiStore((s) => s.setOnboarded);
  const setUnlocked = useUiStore((s) => s.setUnlocked);
  const addingAccount = useUiStore((s) => s.addingAccount);
  const setAddingAccount = useUiStore((s) => s.setAddingAccount);
  const resetSession = useUiStore((s) => s.resetSession);
  const [password, setPassword] = React.useState("");
  const [confirm, setConfirm] = React.useState("");
  const [written, setWritten] = React.useState(false);
  const [phrase, setPhrase] = React.useState("");
  const [restoreInput, setRestoreInput] = React.useState("");
  const [mode, setMode] = React.useState<"create" | "restore">("create");
  const [verifyInput, setVerifyInput] = React.useState<Record<number, string>>({});
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const words = React.useMemo(() => phrase.split(/\s+/).filter(Boolean), [phrase]);

  // リカバリーフレーズの txt エクスポート(作成中のこの画面でのみ可能)。
  // Tauri では保存ダイアログで場所を選び、ホストが pending の正本から書き出す。
  // finalize 後はホスト側にフレーズが残らないため再エクスポートはできない。
  const [exportState, setExportState] = React.useState<"idle" | "done" | "error">("idle");
  const exportPhrase = async () => {
    try {
      if (inTauri()) {
        const { save } = await import("@tauri-apps/plugin-dialog");
        const path = await save({
          defaultPath: "kamelio-recovery-phrase.txt",
          filters: [{ name: "テキスト", extensions: ["txt"] }],
        });
        if (!path) return;
        await exportRecoveryPhrase(path);
      } else {
        // ブラウザ開発のフォールバック: ダウンロード。
        const blob = new Blob([`kamelio リカバリーフレーズ

${phrase}
`], {
          type: "text/plain",
        });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "kamelio-recovery-phrase.txt";
        a.click();
        URL.revokeObjectURL(a.href);
      }
      setExportState("done");
    } catch {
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
      setWritten(false);
      // ホスト側に残っている作成途中のアカウントも破棄する。
      void abandonOnboarding().catch(() => {});
    }
    setStep(s);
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

  const finish = async () => {
    if (!passwordOk || busy) return;
    setBusy(true);
    setError("");
    try {
      if (mode === "create") {
        await finalizeAccount(password);
      } else {
        await restoreAccount(restoreWords.join(" ").toLowerCase(), password);
      }
      // 秘密情報を state から除去してから遷移。
      setPhrase("");
      setRestoreInput("");
      setPassword("");
      setConfirm("");
      // 作成・復元の直後はホスト側の鍵が読み込み済み(ロック解除状態)。
      // サブアカウント追加では新しいアカウントに切り替わっているので、
      // 前のアカウントの画面状態を破棄する。
      resetSession();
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
        minHeight: "100vh",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        background: "var(--black)",
        padding: 24,
      }}
    >
      <div style={{ width: "100%", maxWidth: 480 }}>
        {step === "welcome" && (
          <div style={{ textAlign: "center" }}>
            <div style={{ color: "var(--blue)", display: "flex", justifyContent: "center" }}>
              <Icon name="logo" size={64} />
            </div>
            <h1 style={{ fontSize: 31, fontWeight: 800, margin: "24px 0 8px" }}>kamelio</h1>
            <p style={{ ...lead, textAlign: "center" }}>
              分散型でエンドツーエンド暗号化された SNS。
              <br />
              アカウントを管理できるのは、あなただけです。
            </p>
            <div style={{ display: "flex", flexDirection: "column", gap: 12, marginTop: 32 }}>
              <Button variant="large" disabled={busy} onClick={beginCreate}>
                {busy ? "鍵を生成しています…" : "新しいアカウントを作成"}
              </Button>
              <Button
                variant="secondary"
                style={{ height: 44 }}
                onClick={() => {
                  setMode("restore");
                  go("restore");
                }}
              >
                リカバリーフレーズで復元
              </Button>
              {addingAccount && (
                <Button
                  variant="secondary"
                  style={{ height: 44 }}
                  onClick={() => {
                    void abandonOnboarding().catch(() => {});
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
              <Button variant="secondary" onClick={() => void exportPhrase()}>
                テキストファイルに保存
              </Button>
              {exportState === "done" && (
                <span style={{ color: "var(--green)", fontSize: 13 }}>
                  保存しました。安全な場所に移してください
                </span>
              )}
              {exportState === "error" && (
                <span style={{ color: "var(--red)", fontSize: 13 }}>保存できませんでした</span>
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
            <BackButton onClick={() => go(mode === "create" ? "verify" : "restore")} />
            <h2 style={heading}>パスワードの設定</h2>
            <p style={lead}>
              {"この端末に保存する鍵を守るパスワードです。アプリを開くたびに入力します。" +
                "リカバリーフレーズとは別のものを設定してください。"}
            </p>
            <label style={{ display: "block", marginBottom: 12 }}>
              <div style={{ color: "var(--text-secondary)", fontSize: 13, marginBottom: 4 }}>
                パスワード({MIN_PASSWORD} 文字以上)
              </div>
              <input
                className="text-input"
                type="password"
                autoComplete="new-password"
                autoFocus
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
            <Button variant="large" type="submit" disabled={busy || !passwordOk}>
              {busy ? "保存しています…" : mode === "create" ? "アカウントを作成" : "復元して始める"}
            </Button>
            {error && (
              <div role="alert" style={{ color: "var(--red)", fontSize: 13, marginTop: 8 }}>
                {error}
              </div>
            )}
          </form>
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
      </div>
    </div>
  );
}
