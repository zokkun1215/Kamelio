import React from "react";
import { Button } from "../components/Button";
import { Icon } from "../components/Icon";
import { useUiStore } from "../store";
import { resetDevice, unlock } from "../backend";
import { friendlyError } from "../format";

// ロック解除画面(§24.4)
export function UnlockScreen() {
  const setUnlocked = useUiStore((s) => s.setUnlocked);
  const setOnboarded = useUiStore((s) => s.setOnboarded);
  const [password, setPassword] = React.useState("");
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [missing, setMissing] = React.useState(false);
  const [resetOpen, setResetOpen] = React.useState(false);
  const [resetting, setResetting] = React.useState(false);

  const reset = async () => {
    setResetting(true);
    setError("");
    try {
      await resetDevice();
      setOnboarded(false);
    } catch (e) {
      setError(friendlyError(e));
    } finally {
      setResetting(false);
    }
  };

  const submit = async () => {
    if (!password || busy) return;
    setBusy(true);
    setError("");
    try {
      const ok = await unlock(password);
      setPassword("");
      if (ok) {
        setUnlocked(true);
      } else {
        setError("パスワードが違います");
      }
    } catch (e) {
      setPassword("");
      setError(friendlyError(e));
      // データが無いなら、最初の設定(作成・復元)に進めるようにする。
      setMissing(String(e).includes("vault not found"));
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
      }}
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
        style={{ width: "100%", maxWidth: 360, textAlign: "center", padding: 24 }}
      >
        <div style={{ color: "var(--blue)", display: "flex", justifyContent: "center" }}>
          <Icon name="lock" size={48} />
        </div>
        <h1 style={{ fontSize: 23, fontWeight: 800, margin: "16px 0 8px", lineHeight: 1.3 }}>kamelio はロックされています</h1>
        <p style={{ color: "var(--text-secondary)", fontSize: 15, margin: "0 0 24px" }}>
          この端末で設定したパスワードを入力してください
        </p>
        <input
          className="text-input"
          type="password"
          aria-label="パスワード"
          autoComplete="current-password"
          autoFocus
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="パスワード"
          style={{ marginBottom: 16 }}
        />
        <Button variant="large" type="submit" disabled={password.length === 0 || busy}>
          {busy ? "確認しています…" : "ロックを解除"}
        </Button>
        {error && (
          <div role="alert" style={{ color: "var(--red)", fontSize: 13, marginTop: 12 }}>
            {error}
          </div>
        )}
        {missing && (
          <Button variant="secondary" style={{ marginTop: 12 }} onClick={() => setOnboarded(false)}>
            アカウントを作成・復元する
          </Button>
        )}
        {!resetOpen ? (
          <button
            type="button"
            onClick={() => setResetOpen(true)}
            style={{
              background: "none",
              border: "none",
              color: "var(--blue)",
              fontSize: 13,
              marginTop: 24,
              cursor: "pointer",
            }}
          >
            パスワードを忘れた場合
          </button>
        ) : (
          <div
            role="alertdialog"
            aria-label="この端末のデータを消去"
            style={{
              marginTop: 24,
              padding: 16,
              borderRadius: 12,
              backgroundColor: "var(--surface)",
              textAlign: "left",
              fontSize: 13,
              lineHeight: "18px",
            }}
          >
            <p style={{ margin: "0 0 8px" }}>
              パスワードは復元できません。この端末のデータを消去し、リカバリーフレーズからアカウントを復元してください。
            </p>
            <p style={{ margin: "0 0 12px", color: "var(--text-secondary)" }}>
              アカウント・フォローは復元されますが、この端末にだけ保存されていたメッセージの履歴は失われます。リカバリーフレーズが手元にあることを確認してから進めてください。
            </p>
            <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
              <Button variant="secondary" style={{ height: 32 }} onClick={() => setResetOpen(false)}>
                キャンセル
              </Button>
              <Button variant="danger" style={{ height: 32 }} disabled={resetting || busy} onClick={reset}>
                {resetting ? "消去しています…" : "消去して復元に進む"}
              </Button>
            </div>
          </div>
        )}
      </form>
    </div>
  );
}
