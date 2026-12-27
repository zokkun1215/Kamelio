import React from "react";
import { Button } from "../components/Button";
import { DesktopDownloadLink } from "../components/DesktopDownload";
import { PwaInstallHint } from "../components/PwaInstallHint";
import { Icon } from "../components/Icon";
import { Toggle } from "../components/Toggle";
import { useUiStore } from "../store";
import { disableAutoUnlock, enableAutoUnlock, getAutoUnlockStatus, getStatus, listAccounts, resetDevice, supportsAutoUnlock, switchAccount, unlock, unlockWithSavedAutoUnlock, type AccountInfo } from "../backend";
import { clearMediaCache } from "../components/Media";
import { clearPostCache } from "../components/PostCard";
import { friendlyError, logFailure } from "../format";

// ロック解除画面(§24.4)
export function UnlockScreen() {
  const setUnlocked = useUiStore((s) => s.setUnlocked);
  const setOnboarded = useUiStore((s) => s.setOnboarded);
  const resetSession = useUiStore((s) => s.resetSession);
  const bumpSessionEpoch = useUiStore((s) => s.bumpSessionEpoch);
  const showToast = useUiStore((s) => s.showToast);
  const [password, setPassword] = React.useState("");
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [missing, setMissing] = React.useState(false);
  const [resetOpen, setResetOpen] = React.useState(false);
  const [resetting, setResetting] = React.useState(false);
  // ロック画面でのアカウント切り替え。アクティブなものを最初の選択にする。
  const [accounts, setAccounts] = React.useState<AccountInfo[]>([]);
  const [selected, setSelected] = React.useState("");
  React.useEffect(() => {
    let alive = true;
    listAccounts()
      .then((list) => {
        if (!alive) return;
        setAccounts(list);
        const active = list.find((a) => a.active) ?? list[0];
        if (active) setSelected(active.file);
      })
      .catch(logFailure("listAccounts"));
    // アプリ起動時の自動解除をスキップしてロック画面に来た場合や、
    // 別のアカウントを選び直した場合にも使えるよう「自動解除で開く」ボタンを出す。
    if (supportsAutoUnlock()) {
      getAutoUnlockStatus("")
        .then((s) => {
          if (alive) setAutoUnlockFiles(s.vaultFiles ?? []);
        })
        .catch(logFailure("getAutoUnlockStatus"));
    }
    return () => {
      alive = false;
    };
  }, []);
  const [autoUnlockFiles, setAutoUnlockFiles] = React.useState<string[]>([]);
  const [autoBusy, setAutoBusy] = React.useState(false);
  // パスワードでロック解除するときに自動ログインを有効にしたいアカウントのファイル名。
  // 実際の保存はパスワード解除に成功してから行う(ロック中は Vault 鍵を取り出せないため)。
  const [autoUnlockPending, setAutoUnlockPending] = React.useState("");
  const [autoUnlockBusy, setAutoUnlockBusy] = React.useState(false);
  // 選択中のアカウントを変えたら、前のアカウントへの保留中の選択は持ち越さない。
  React.useEffect(() => {
    setAutoUnlockPending("");
  }, [selected]);
  const savedAutoUnlock = Boolean(selected) && autoUnlockFiles.includes(selected);
  const autoUnlockChecked = savedAutoUnlock || (Boolean(selected) && autoUnlockPending === selected);
  const canAutoUnlockSelected = savedAutoUnlock;

  const changeAutoUnlock = async (next: boolean) => {
    if (autoUnlockBusy || autoBusy || busy || resetting || !selected) return;
    setError("");
    if (next) {
      // 有効化はパスワードでのロック解除に成功したときに行う。
      setAutoUnlockPending(selected);
      return;
    }
    if (!savedAutoUnlock) {
      setAutoUnlockPending("");
      return;
    }
    const targetFile = selected;
    setAutoUnlockBusy(true);
    try {
      await disableAutoUnlock(targetFile);
      setAutoUnlockFiles((prev) => prev.filter((f) => f !== targetFile));
      setAutoUnlockPending("");
    } catch (e) {
      setError(friendlyError(e, "パスワード入力の省略をオフにできませんでした"));
    } finally {
      setAutoUnlockBusy(false);
    }
  };

  const enableAutoUnlockAfterPassword = async (
    wantEnable: boolean,
  ): Promise<{ enabled: boolean; error: string }> => {
    if (!wantEnable) return { enabled: false, error: "" };
    try {
      await enableAutoUnlock();
      return { enabled: true, error: "" };
    } catch (e) {
      logFailure("enableAutoUnlock")(e);
      return { enabled: false, error: friendlyError(e, "パスワード入力の省略を有効にできませんでした") };
    }
  };

  const notifyAutoUnlockOutcome = (outcome: { enabled: boolean; error: string }) => {
    if (outcome.enabled) {
      showToast("この端末ではパスワードなしでロックを解除します");
    } else if (outcome.error) {
      showToast(outcome.error);
    }
  };

  const tryAutoUnlock = async () => {
    if (autoBusy || !selected) return;
    setAutoBusy(true);
    setError("");
    const targetFile = selected;
    try {
      const res = await unlockWithSavedAutoUnlock(targetFile);
      if (res.ok) {
        clearMediaCache();
        clearPostCache();
        resetSession();
        bumpSessionEpoch();
        setUnlocked(true);
        return;
      }
      setError(
        friendlyError(
          res.reason,
          "保存された鍵では自動でロックを解除できませんでした。パスワードを入力してください。",
        ),
      );
      // 一時的な失敗では保存済みラップが残っているため、ボタンを出したまま再試行できるようにする。
      if (!res.retryable) {
        setAutoUnlockFiles((prev) => prev.filter((f) => f !== targetFile));
      }
    } catch (e) {
      setError(
        friendlyError(
          e,
          "保存された鍵では自動でロックを解除できませんでした。パスワードを入力してください。",
        ),
      );
      setAutoUnlockFiles((prev) => prev.filter((f) => f !== targetFile));
    } finally {
      setAutoBusy(false);
    }
  };

  const reset = async () => {
    setResetting(true);
    setError("");
    const targetFile = selected || undefined;
    try {
      await resetDevice(targetFile);
      if (targetFile) {
        setAutoUnlockFiles((prev) => prev.filter((f) => f !== targetFile));
      } else {
        setAutoUnlockFiles([]);
      }
      const [st, rest] = await Promise.all([getStatus(), listAccounts()]);
      setAccounts(rest);
      const active = rest.find((a) => a.active) ?? rest[0];
      setSelected(active?.file ?? "");
      setResetOpen(false);
      setOnboarded(st.onboarded);
    } catch (e) {
      setError(friendlyError(e));
    } finally {
      setResetting(false);
    }
  };

  const submit = async () => {
    if (!password || busy || autoUnlockBusy) return;
    setBusy(true);
    setError("");
    try {
      // アクティブでないアカウントが選ばれているときは切り替え(開けることを
      // 確かめてから入れ替わる)。Worker/ページを壊さずキャッシュを消して遷移する。
      const target = accounts.find((a) => a.file === selected);
      if (target && !target.active) {
        const wantEnable =
          autoUnlockPending === target.file && !autoUnlockFiles.includes(target.file);
        await switchAccount(target.file, password);
        setPassword("");
        const autoOutcome = await enableAutoUnlockAfterPassword(wantEnable);
        clearMediaCache();
        clearPostCache();
        resetSession();
        bumpSessionEpoch();
        setUnlocked(true);
        notifyAutoUnlockOutcome(autoOutcome);
        return;
      }
      const wantEnable =
        selected !== "" && autoUnlockPending === selected && !autoUnlockFiles.includes(selected);
      const ok = await unlock(password);
      setPassword("");
      if (ok) {
        const autoOutcome = await enableAutoUnlockAfterPassword(wantEnable);
        setUnlocked(true);
        notifyAutoUnlockOutcome(autoOutcome);
      } else {
        setError("パスワードが違います");
      }
    } catch (e) {
      setPassword("");
      setError(friendlyError(e, "パスワードを確認してください"));
      // データが無いなら、最初の設定(作成・復元)に進めるようにする。
      setMissing(String(e).includes("vault not found"));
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
        padding: "env(safe-area-inset-top, 0px) 0 env(safe-area-inset-bottom, 0px)",
        boxSizing: "border-box",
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
        <h1 style={{ fontSize: 23, fontWeight: 700, margin: "16px 0 8px", lineHeight: 1.3 }}>kamelio はロックされています</h1>
        <p style={{ color: "var(--text-secondary)", fontSize: 15, margin: "0 0 24px" }}>
          この端末で設定したパスワードを入力してください
        </p>
        {accounts.length > 1 && (
          <div style={{ marginBottom: 16, textAlign: "left" }}>
            <div style={{ color: "var(--text-secondary)", fontSize: 13, marginBottom: 6 }}>
              アカウント(切り替える場合は選んでからパスワードを入力)
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {accounts.map((a) => {
                const on = a.file === selected;
                return (
                  <button
                    type="button"
                    key={a.file}
                    onClick={() => {
                      setSelected(a.file);
                      setError("");
                    }}
                    aria-pressed={on}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 8,
                      padding: "8px 12px",
                      borderRadius: "var(--radius-card)",
                      border: on ? "1px solid var(--blue)" : "1px solid var(--border)",
                      backgroundColor: on ? "var(--surface)" : "transparent",
                      color: "var(--text-primary)",
                      cursor: "pointer",
                      fontSize: 14,
                      fontFamily: "ui-monospace, Consolas, monospace",
                    }}
                  >
                    <span
                      aria-hidden
                      style={{
                        width: 8,
                        height: 8,
                        borderRadius: "50%",
                        flexShrink: 0,
                        backgroundColor: on ? "var(--blue)" : "var(--text-secondary)",
                      }}
                    />
                    <span style={{ display: "flex", flexDirection: "column", alignItems: "flex-start", minWidth: 0 }}>
                      {a.name && (
                        <span
                          style={{
                            fontFamily: "inherit",
                            fontWeight: 600,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            maxWidth: "100%",
                          }}
                        >
                          {a.name}
                        </span>
                      )}
                      <span style={{ color: a.name ? "var(--text-secondary)" : "inherit", fontSize: a.name ? 12 : 14 }}>
                        {a.account ? `${a.account.slice(0, 12)}…` : "(パスワード確認前)"}
                      </span>
                    </span>
                    {a.active && (
                      <span style={{ color: "var(--text-secondary)", fontSize: 12, marginLeft: "auto", flexShrink: 0 }}>
                        現在
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        )}
        <input
          className="text-input"
          type="password"
          aria-label="パスワード"
          autoComplete="current-password"
          autoFocus
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="パスワード"
          style={{ marginBottom: supportsAutoUnlock() ? 12 : 16 }}
        />
        {supportsAutoUnlock() && (
          <div style={{ textAlign: "left", marginBottom: 16 }}>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
              }}
            >
              <span style={{ fontSize: 14, fontWeight: 600, color: "var(--text-primary)" }}>
                この端末ではパスワード入力を省略する
              </span>
              <Toggle
                checked={autoUnlockChecked}
                label="この端末ではパスワード入力を省略する"
                disabled={!selected || busy || autoBusy || resetting}
                busy={autoUnlockBusy}
                onChange={(next) => void changeAutoUnlock(next)}
              />
            </div>
            <p
              style={{
                color: "var(--text-secondary)",
                fontSize: 12,
                margin: "6px 0 0",
                lineHeight: 1.5,
              }}
            >
              {autoUnlockChecked && !savedAutoUnlock
                ? "パスワードでロックを解除すると、この端末で有効になります。"
                : "パスワード自体は保存しません。共用の端末では有効にしないでください。手動ロック・ログアウト・自動ロックの時間経過で保存した鍵は破棄されます。"}
            </p>
          </div>
        )}
        <Button
          variant="large"
          type="submit"
          disabled={password.length === 0 || busy || autoUnlockBusy}
        >
          {busy ? "確認しています…" : "ロックを解除"}
        </Button>
        {canAutoUnlockSelected && (
          <Button
            variant="secondary"
            style={{ marginTop: 10 }}
            disabled={autoBusy || busy || autoUnlockBusy}
            onClick={() => void tryAutoUnlock()}
          >
            {autoBusy ? "ロックを解除しています…" : "パスワードなしでロック解除"}
          </Button>
        )}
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
              borderRadius: "var(--radius-card)",
              backgroundColor: "var(--surface)",
              textAlign: "left",
              fontSize: 13,
              lineHeight: 1.5,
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
              <Button
                variant="danger"
                style={{ height: 32 }}
                disabled={resetting || busy || autoUnlockBusy}
                onClick={reset}
              >

                {resetting ? "消去しています…" : "消去して復元に進む"}
              </Button>
            </div>
          </div>
        )}
        <PwaInstallHint />
        <DesktopDownloadLink />
      </form>
    </div>
  );
}
