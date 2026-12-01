import React from "react";
import { Button } from "../components/Button";
import { Icon } from "../components/Icon";
import { useUiStore } from "../store";
import { unlock } from "../backend";

// Vault アンロック画面(§24.4)
export function UnlockScreen() {
  const setUnlocked = useUiStore((s) => s.setUnlocked);
  const [password, setPassword] = React.useState("");
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);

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
    } catch {
      setError("パスワードが違います");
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
      <div style={{ width: "100%", maxWidth: 360, textAlign: "center", padding: 24 }}>
        <div style={{ color: "var(--blue)", display: "flex", justifyContent: "center" }}>
          <Icon name="lock" size={48} />
        </div>
        <h1 style={{ fontSize: 23, fontWeight: 800, margin: "16px 0 8px" }}>
          kamelio のロックを解除
        </h1>
        <p style={{ color: "var(--text-secondary)", fontSize: 15, marginBottom: 24 }}>
          Vault のパスワードを入力してください
        </p>
        <input
          type="password"
          autoFocus
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && submit()}
          placeholder="パスワード"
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
            marginBottom: 16,
          }}
        />
        <Button variant="large" disabled={password.length === 0 || busy} onClick={submit}>
          ロック解除
        </Button>
        {error && <div style={{ color: "var(--red)", fontSize: 13, marginTop: 12 }}>{error}</div>}
      </div>
    </div>
  );
}
