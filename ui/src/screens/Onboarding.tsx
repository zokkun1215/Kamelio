import React from "react";
import { Button } from "../components/Button";
import { Icon } from "../components/Icon";
import { useUiStore } from "../store";
import { createAccount, finalizeAccount, restoreAccount } from "../backend";

// オンボーディング(§13.6/§24): アカウント作成 → リカバリーフレーズ → Vault 設定
// スキャフォールドではステップ遷移と UI のみ。実配線で Rust コアと接続。
type Step = "welcome" | "phrase" | "verify" | "password" | "restore";

export function OnboardingScreen() {
  const [step, setStep] = React.useState<Step>("welcome");
  const setOnboarded = useUiStore((s) => s.setOnboarded);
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
  const verifyPositions = [3, 11, 20];

  // アカウント作成: Rust コアで鍵を生成し、実際のフレーズを受け取る。
  // フレーズは state に一時保持するのみで、永続化・送信はしない。
  const beginCreate = async () => {
    setBusy(true);
    setError("");
    try {
      const p = await createAccount();
      setPhrase(p);
      setMode("create");
      setStep("phrase");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const verifyOk = verifyPositions.every(
    (pos) => (verifyInput[pos] ?? "").trim().toLowerCase() === (words[pos - 1] ?? "").toLowerCase(),
  );

  const finish = async () => {
    setBusy(true);
    setError("");
    try {
      if (mode === "create") {
        await finalizeAccount(password);
      } else {
        await restoreAccount(restoreInput.trim(), password);
      }
      // 秘密情報を state から除去してから遷移。
      setPhrase("");
      setRestoreInput("");
      setPassword("");
      setConfirm("");
      setOnboarded(true);
    } catch (e) {
      setError(String(e));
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
            <p style={{ color: "var(--text-secondary)", fontSize: 15, lineHeight: "22px" }}>
              分散型のエンドツーエンド暗号化 SNS。
              <br />
              アカウントの管理権はあなただけにあります。
            </p>
            <div style={{ display: "flex", flexDirection: "column", gap: 12, marginTop: 32 }}>
              <Button variant="large" disabled={busy} onClick={beginCreate}>
                新しいアカウントを作成
              </Button>
              <Button
                variant="secondary"
                onClick={() => {
                  setMode("restore");
                  setStep("restore");
                }}
              >
                リカバリーフレーズで復元
              </Button>
              {error && <div style={{ color: "var(--red)", fontSize: 13 }}>{error}</div>}
            </div>
          </div>
        )}

        {step === "phrase" && (
          <div>
            <h2 style={{ fontSize: 23, fontWeight: 800 }}>リカバリーフレーズ</h2>
            <p style={{ color: "var(--text-secondary)", fontSize: 15 }}>
              この 24 個の単語がアカウントの唯一の復元手段です。
              <strong style={{ color: "var(--text-primary)" }}>
                紙に書いて安全な場所に保管してください。
              </strong>
              スクリーンショットやクラウド保存はしないでください。
            </p>
            <div
              style={{
                backgroundColor: "var(--surface)",
                borderRadius: "var(--radius-card)",
                padding: 16,
                display: "grid",
                gridTemplateColumns: "1fr 1fr 1fr",
                gap: "8px 12px",
                fontSize: 13,
                fontFamily: "monospace",
                margin: "16px 0",
              }}
            >
              {words.map((w, i) => (
                <div key={i}>
                  <span style={{ color: "var(--text-secondary)" }}>{i + 1}. </span>
                  {w}
                </div>
              ))}
            </div>
            <label style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 15, marginBottom: 16 }}>
              <input
                type="checkbox"
                checked={written}
                onChange={(e) => setWritten(e.target.checked)}
                style={{ accentColor: "var(--blue)" }}
              />
              安全な場所に書き留めました
            </label>
            <Button variant="large" disabled={!written} onClick={() => setStep("verify")}>
              次へ
            </Button>
          </div>
        )}

        {step === "verify" && (
          <div>
            <h2 style={{ fontSize: 23, fontWeight: 800 }}>確認</h2>
            <p style={{ color: "var(--text-secondary)", fontSize: 15 }}>
              書き留めたフレーズから、指定された位置の単語を入力してください。
            </p>
            {verifyPositions.map((pos) => (
              <div key={pos} style={{ marginBottom: 12 }}>
                <div style={{ color: "var(--text-secondary)", fontSize: 13, marginBottom: 4 }}>
                  {pos} 番目の単語
                </div>
                <input
                  value={verifyInput[pos] ?? ""}
                  onChange={(e) =>
                    setVerifyInput((v) => ({ ...v, [pos]: e.target.value }))
                  }
                  autoComplete="off"
                  style={{
                    width: "100%",
                    backgroundColor: "transparent",
                    border: "1px solid var(--input-border)",
                    borderRadius: "var(--radius-input)",
                    padding: 12,
                    fontSize: 17,
                    color: "var(--text-primary)",
                    outline: "none",
                    fontFamily: "inherit",
                  }}
                />
              </div>
            ))}
            <Button variant="large" disabled={!verifyOk} onClick={() => setStep("password")}>
              確認して次へ
            </Button>
            {!verifyOk && Object.keys(verifyInput).length > 0 && (
              <div style={{ color: "var(--text-secondary)", fontSize: 13, marginTop: 8 }}>
                書き留めた単語と一致しません
              </div>
            )}
          </div>
        )}

        {step === "password" && (
          <div>
            <h2 style={{ fontSize: 23, fontWeight: 800 }}>Vault のパスワード</h2>
            <p style={{ color: "var(--text-secondary)", fontSize: 15 }}>
              この端末上で鍵を守るパスワードを設定します(Argon2id で暗号化されます)。
              リカバリーフレーズとは別のものです。
            </p>
            {[
              ["パスワード", password, setPassword],
              ["パスワード(確認)", confirm, setConfirm],
            ].map(([label, value, setter]) => (
              <div key={label as string} style={{ marginBottom: 12 }}>
                <div style={{ color: "var(--text-secondary)", fontSize: 13, marginBottom: 4 }}>
                  {label as string}
                </div>
                <input
                  type="password"
                  value={value as string}
                  onChange={(e) => (setter as React.Dispatch<string>)(e.target.value)}
                  style={{
                    width: "100%",
                    backgroundColor: "transparent",
                    border: "1px solid var(--input-border)",
                    borderRadius: "var(--radius-input)",
                    padding: 12,
                    fontSize: 17,
                    color: "var(--text-primary)",
                    outline: "none",
                    fontFamily: "inherit",
                  }}
                />
              </div>
            ))}
            <Button
              variant="large"
              disabled={busy || password.length < 8 || password !== confirm}
              onClick={finish}
            >
              {mode === "create" ? "アカウントを作成" : "復元して開始"}
            </Button>
            {error && <div style={{ color: "var(--red)", fontSize: 13, marginTop: 8 }}>{error}</div>}
            {password.length > 0 && password.length < 8 && (
              <div style={{ color: "var(--red)", fontSize: 13, marginTop: 8 }}>
                8 文字以上にしてください
              </div>
            )}
          </div>
        )}

        {step === "restore" && (
          <div>
            <h2 style={{ fontSize: 23, fontWeight: 800 }}>アカウントの復元</h2>
            <p style={{ color: "var(--text-secondary)", fontSize: 15 }}>
              24 個の単語をスペース区切りで入力してください。
            </p>
            <textarea
              rows={4}
              placeholder="単語をスペース区切りで入力"
              value={restoreInput}
              onChange={(e) => setRestoreInput(e.target.value)}
              autoComplete="off"
              style={{
                width: "100%",
                backgroundColor: "transparent",
                border: "1px solid var(--input-border)",
                borderRadius: "var(--radius-input)",
                padding: 12,
                fontSize: 15,
                color: "var(--text-primary)",
                outline: "none",
                fontFamily: "monospace",
                resize: "none",
                marginBottom: 16,
              }}
            />
            <Button
              variant="large"
              disabled={restoreInput.trim().split(/\s+/).filter(Boolean).length < 12}
              onClick={() => setStep("password")}
            >
              復元
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}
