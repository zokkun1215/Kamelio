import React from "react";
import { Button } from "./Button";
import { Icon } from "./Icon";
import {
  dismissUpdate,
  installDownloadedUpdate,
  openUpdateDownload,
  retryUpdateDownload,
  useUpdateStore,
} from "../updates";
import { runtime } from "../backend";
import { logFailure } from "../format";
import { useDialogFocus } from "../dialogFocus";

function progressText(downloaded: number, total: number | null): string {
  const mb = (n: number) => `${(n / (1024 * 1024)).toFixed(1)} MB`;
  if (!total) return mb(downloaded);
  const pct = Math.min(100, Math.floor((downloaded / total) * 100));
  return `${pct}% (${mb(downloaded)} / ${mb(total)})`;
}

export function UpdateNotice() {
  const state = useUpdateStore();
  const [detailsOpen, setDetailsOpen] = React.useState(false);
  const dialogRef = React.useRef<HTMLDivElement>(null);
  useDialogFocus(detailsOpen, dialogRef);
  const rt = runtime();
  React.useEffect(() => setDetailsOpen(false), [state.version]);
  // インストール失敗はバナー下段と詳細ダイアログの両方で知らせる。
  React.useEffect(() => {
    if (state.error === "install failed") setDetailsOpen(true);
  }, [state.error]);
  React.useEffect(() => {
    if (!detailsOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setDetailsOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [detailsOpen]);

  if (!state.version || state.dismissed || rt === "web" || rt === "mock") return null;
  const desktop = rt === "desktop";
  const autoInstallable = desktop && !state.manualOnly && state.update !== null;
  const ready = autoInstallable && state.phase === "ready";
  const downloading = autoInstallable && state.phase === "downloading";
  const installing = autoInstallable && state.phase === "installing";
  const title = ready
    ? `新しいバージョン ${state.version} をインストールする準備ができました`
    : `新しいバージョン ${state.version} があります`;

  return (
    <>
      <div
        role="region"
        aria-label="アプリの更新"
        className="update-notice"
        style={{
          position: "fixed",
          left: "50%",
          transform: "translateX(-50%)",
          width: "min(560px, calc(100vw - 32px))",
          zIndex: 500,
          backgroundColor: "var(--elevated)",
          border: "1px solid var(--border)",
          borderRadius: "var(--radius-card)",
          boxShadow: "var(--shadow-menu)",
          padding: 12,
          display: "flex",
          alignItems: "center",
          gap: 10,
        }}
      >
        <span style={{ color: "var(--blue)", display: "inline-flex", flexShrink: 0 }}>
          <Icon name="refresh" size={20} />
        </span>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ fontWeight: 700, fontSize: 14 }}>{title}</div>
          <div style={{ color: "var(--text-secondary)", fontSize: 13 }}>
            {downloading
              ? `ダウンロードしています… ${progressText(state.downloaded, state.total)}`
              : installing
                ? "インストーラーを起動しています…"
                : ready
                  ? state.error === "install failed"
                    ? "インストールに失敗しました。詳細を確認してください"
                    : "再起動すると更新が適用されます"
                  : autoInstallable
                    ? state.error === "tor blocked"
                      ? "Tor 接続中のため自動ダウンロードを停止しています"
                      : state.error === "download failed"
                        ? "ダウンロードに失敗しました"
                        : "バックグラウンドで準備します"
                    : "ダウンロードページから入手できます"}
          </div>
        </div>
        <Button variant="secondary" size="sm" style={{ flexShrink: 0 }} onClick={() => setDetailsOpen(true)}>
          詳細
        </Button>
        {ready && (
          <Button size="sm" style={{ flexShrink: 0 }} onClick={() => void installDownloadedUpdate().catch(logFailure("install update"))}>
            再起動して適用
          </Button>
        )}
        {!autoInstallable && (
          <Button size="sm" style={{ flexShrink: 0 }} onClick={() => void openUpdateDownload().catch(logFailure("open update download"))}>
            ダウンロード
          </Button>
        )}
        <button
          type="button"
          aria-label="更新の案内を閉じる"
          onClick={dismissUpdate}
          style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer", display: "flex", padding: 4, flexShrink: 0 }}
        >
          <Icon name="close" size={16} />
        </button>
      </div>

      {detailsOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="アプリの更新"
          style={{ position: "fixed", inset: 0, zIndex: 700, backgroundColor: "rgba(91,112,131,0.4)", display: "flex", alignItems: "center", justifyContent: "center", padding: 20 }}
          onClick={() => setDetailsOpen(false)}
        >
          <div
            ref={dialogRef}
            tabIndex={-1}
            style={{ backgroundColor: "var(--black)", borderRadius: "var(--radius-card)", width: "100%", maxWidth: 520, padding: 16, boxShadow: "var(--shadow-overlay)", animation: "modal-enter 0.15s ease-out" }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, marginBottom: 12 }}>
              <h2 style={{ fontSize: 17, fontWeight: 700, margin: 0 }}>アプリの更新</h2>
              <button type="button" aria-label="閉じる" onClick={() => setDetailsOpen(false)} style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer", display: "flex" }}>
                <Icon name="close" size={18} />
              </button>
            </div>
            <p style={{ margin: "0 0 12px", fontSize: 15 }}>
              バージョン {state.version}
              {state.date ? ` (${state.date})` : ""}
            </p>
            {state.notes && (
              <div style={{ maxHeight: 220, overflowY: "auto", border: "1px solid var(--border)", borderRadius: "var(--radius-card)", padding: 12, marginBottom: 12, whiteSpace: "pre-wrap", overflowWrap: "anywhere", color: "var(--text-secondary)", fontSize: 14 }}>
                {state.notes}
              </div>
            )}
            {autoInstallable ? (
              <>
                <p style={{ color: "var(--text-secondary)", fontSize: 13, margin: "0 0 12px" }}>
                  ダウンロードと署名の検証は自動で行われます。インストールは「再起動して適用」を押したときだけ実行されます。
                </p>
                {downloading && (
                  <div style={{ marginBottom: 12 }}>
                    <div style={{ height: 6, borderRadius: "var(--radius-pill)", backgroundColor: "var(--surface)", overflow: "hidden" }}>
                      <div style={{ height: "100%", width: state.total ? `${Math.min(100, (state.downloaded / state.total) * 100)}%` : "30%", backgroundColor: "var(--blue)", transition: "width 0.2s" }} />
                    </div>
                    <div style={{ color: "var(--text-secondary)", fontSize: 13, marginTop: 6 }}>{progressText(state.downloaded, state.total)}</div>
                  </div>
                )}
                {state.error === "download failed" && (
                  <p role="alert" style={{ color: "var(--red)", fontSize: 13, margin: "0 0 12px" }}>
                    ダウンロードできませんでした。ネットワークを確認して再試行するか、ダウンロードページから入手してください。
                  </p>
                )}
                {state.error === "tor blocked" && (
                  <p role="alert" style={{ color: "var(--red)", fontSize: 13, margin: "0 0 12px" }}>
                    Tor 接続中は更新の自動ダウンロードを停止しています。Tor 接続をオフにして再試行するか、ダウンロードページから入手してください。
                  </p>
                )}
                {state.error === "install failed" && (
                  <p role="alert" style={{ color: "var(--red)", fontSize: 13, margin: "0 0 12px" }}>
                    自動インストールできませんでした（管理者認証をキャンセルした場合や、Flatpak など手動更新が必要な形式ではインストールできません）。ダウンロードページから新しいバージョンを入手してください。
                  </p>
                )}
                <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, flexWrap: "wrap" }}>
                  {(state.error === "download failed" ||
                    state.error === "install failed" ||
                    state.error === "tor blocked") && (
                    <Button variant="secondary" onClick={() => void openUpdateDownload().catch(logFailure("open update download"))}>
                      ダウンロードページを開く
                    </Button>
                  )}
                  {(state.error === "download failed" || state.error === "tor blocked") && (
                    <Button variant="secondary" onClick={() => void retryUpdateDownload()}>
                      再試行
                    </Button>
                  )}
                  <Button variant="secondary" onClick={() => {
                      setDetailsOpen(false);
                      dismissUpdate();
                    }}>
                    後で
                  </Button>
                  <Button disabled={!ready || installing} onClick={() => void installDownloadedUpdate().catch(logFailure("install update"))}>
                    {installing ? "起動中…" : "再起動して適用"}
                  </Button>
                </div>
              </>
            ) : (
              <>
                <p style={{ color: "var(--text-secondary)", fontSize: 13, margin: "0 0 12px" }}>
                  {desktop
                    ? "お使いのインストール形式（Flatpak / macOS など）ではアプリ内からの自動更新に対応していません。ダウンロードページから新しいバージョンを入手して更新してください。"
                    : "Android 版はアプリ内からの自動インストールに対応していません。ブラウザでダウンロードページを開き、新しいアプリ（APK）をダウンロードしてインストールしてください。"}
                </p>
                <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
                  <Button variant="secondary" onClick={() => {
                      setDetailsOpen(false);
                      dismissUpdate();
                    }}>
                    後で
                  </Button>
                  <Button onClick={() => void openUpdateDownload().catch(logFailure("open update download"))}>ダウンロードページを開く</Button>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </>
  );
}
