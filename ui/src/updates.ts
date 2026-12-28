import { create } from "zustand";
import { invoke, listenEngineEvent, runtime } from "./transport";
import { reportQuiet } from "./format";
import { canAutoInstallBundle } from "./updateBundle";
import { torBlocksUpdate } from "./updateGate";
import { getTorEnabled, restartApp } from "./backend";
import { onSessionReset } from "./store";

export const UPDATE_PAGE_URL = "https://kamelio.top/updates/";
export const UPDATE_MANIFEST_URL = `${UPDATE_PAGE_URL}latest.json`;
export const UPDATE_CHECK_INTERVAL_MS = 60 * 60 * 1000;

export type UpdatePhase =
  | "idle"
  | "checking"
  | "available"
  | "downloading"
  | "ready"
  | "installing";

export type UpdateCheckResult = "update" | "latest" | "failed" | "unsupported" | "locked";

interface UpdateMetadata {
  version: string;
  body: string | null;
  date: string | null;
}

type UpdateProgressEvent =
  | { event: "Started"; data?: { contentLength?: number } }
  | { event: "Progress"; data?: { chunkLength?: number } }
  | { event: "Finished" };

interface UpdateState {
  phase: UpdatePhase;
  version: string;
  notes: string;
  date: string;
  downloaded: number;
  total: number | null;
  error: string;
  androidUrl: string | null;
  update: UpdateMetadata | null;
  /** 自動差し替え非対応(Flatpak / macOS 未署名 / Android 等)のため手動ダウンロード案内のみ。 */
  manualOnly: boolean;
  dismissed: boolean;
  lastResult: UpdateCheckResult | null;
  lastCheckedAt: number | null;
}

const initialUpdateState: UpdateState = {
  phase: "idle",
  version: "",
  notes: "",
  date: "",
  downloaded: 0,
  total: null,
  error: "",
  androidUrl: null,
  update: null,
  manualOnly: false,
  dismissed: false,
  lastResult: null,
  lastCheckedAt: null,
};

export const useUpdateStore = create<UpdateState>(() => initialUpdateState);

export function dismissUpdate(): void {
  useUpdateStore.setState({ dismissed: true });
}

export function showUpdateNotice(): void {
  useUpdateStore.setState({ dismissed: false });
}

function numericPart(s: string): number | null {
  if (!/^\d+$/.test(s)) return null;
  const n = Number(s);
  return Number.isSafeInteger(n) ? n : null;
}

export function compareSemver(a: string, b: string): number {
  const parse = (v: string) => {
    const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(v.trim());
    if (!m) throw new Error(`invalid semver: ${v}`);
    return {
      core: [Number(m[1]), Number(m[2]), Number(m[3])],
      pre: m[4] ? m[4].split(".") : null,
    };
  };
  const x = parse(a);
  const y = parse(b);
  for (let i = 0; i < 3; i += 1) {
    if (x.core[i] !== y.core[i]) return x.core[i] < y.core[i] ? -1 : 1;
  }
  if (!x.pre && !y.pre) return 0;
  if (!x.pre) return 1;
  if (!y.pre) return -1;
  const len = Math.max(x.pre.length, y.pre.length);
  for (let i = 0; i < len; i += 1) {
    const xp = x.pre[i];
    const yp = y.pre[i];
    if (xp === undefined) return -1;
    if (yp === undefined) return 1;
    if (xp === yp) continue;
    const xn = numericPart(xp);
    const yn = numericPart(yp);
    if (xn !== null && yn !== null) return xn < yn ? -1 : 1;
    if (xn !== null) return -1;
    if (yn !== null) return 1;
    return xp < yp ? -1 : 1;
  }
  return 0;
}

interface UpdateManifest {
  version?: unknown;
  notes?: unknown;
  pub_date?: unknown;
  android_url?: unknown;
}

function manifestUpdate(manifest: UpdateManifest): { version: string; notes: string; date: string; androidUrl: string | null } | null {
  if (typeof manifest.version !== "string") return null;
  const androidUrl =
    typeof manifest.android_url === "string" && manifest.android_url.startsWith(UPDATE_PAGE_URL)
      ? manifest.android_url
      : null;
  return {
    version: manifest.version,
    notes: typeof manifest.notes === "string" ? manifest.notes : "",
    date: typeof manifest.pub_date === "string" ? manifest.pub_date : "",
    androidUrl,
  };
}

let inflight: Promise<UpdateCheckResult> | null = null;
let downloading = false;
let sessionGeneration = 0;
let manifestAbort: AbortController | null = null;

function abortManifestFetch(): void {
  manifestAbort?.abort();
  manifestAbort = null;
}

// ロック・アカウント切り替えでは Rust 側の保持中更新情報も破棄されるため、
// 画面側の更新状態もセッションに合わせて破棄する(古い ready 表示を残さない)。
onSessionReset(() => {
  sessionGeneration += 1;
  abortManifestFetch();
  inflight = null;
  downloading = false;
  useUpdateStore.setState({ ...initialUpdateState });
});

function sessionChanged(gen: number): boolean {
  return gen !== sessionGeneration;
}

/** Tor 接続を切り替えたときに、Rust 側の保留更新の破棄へ画面状態を同期させる。 */
export function resetUpdatesAfterTorChange(): void {
  sessionGeneration += 1;
  abortManifestFetch();
  inflight = null;
  downloading = false;
  useUpdateStore.setState({ ...initialUpdateState });
}

function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function finishCheck(result: UpdateCheckResult, gen: number): UpdateCheckResult {
  if (!sessionChanged(gen) && result !== "unsupported" && result !== "locked") {
    useUpdateStore.setState({ lastResult: result, lastCheckedAt: Date.now() });
  }
  return result;
}

async function desktopTorEnabled(): Promise<boolean> {
  return torBlocksUpdate(runtime(), async () => {
    try {
      return await getTorEnabled();
    } catch (e) {
      reportQuiet("get tor enabled for update", e, "debug");
      throw e;
    }
  });
}

function skipUpdateForTor(gen = sessionGeneration): UpdateCheckResult {
  // 最後に確認できた時刻は進めない(Tor をオフにして戻ったとき、次に画面が
  // 表示された機会にすぐ確認できるようにする)。
  if (sessionChanged(gen)) return "locked";
  useUpdateStore.setState((s) => ({
    lastResult: "unsupported",
    phase: s.phase === "checking" ? "idle" : s.phase,
  }));
  return "unsupported";
}

function skipUpdateForLocked(gen = sessionGeneration): UpdateCheckResult {
  // ロック中は最後に確認できた時刻も結果も進めない(解除後にすぐ再確認する)。
  if (sessionChanged(gen)) return "locked";
  useUpdateStore.setState((s) => ({
    phase: s.phase === "checking" ? "idle" : s.phase,
  }));
  return "locked";
}

async function startDesktopDownload(expectedGen = sessionGeneration): Promise<void> {
  if (downloading || sessionChanged(expectedGen)) return;
  const gen = expectedGen;
  downloading = true;
  try {
    if (await desktopTorEnabled()) {
      // Tor 接続中は自動ダウンロード(https://kamelio.top への直接通信)を行わない。
      if (!sessionChanged(gen)) {
        useUpdateStore.setState({
          phase: "available",
          downloaded: 0,
          total: null,
          error: "tor blocked",
        });
      }
      return;
    }
    if (sessionChanged(gen)) return;
    useUpdateStore.setState({ phase: "downloading", downloaded: 0, total: null, error: "" });
    let unlisten: (() => void) | null = null;
    try {
      // Rust 側が Tor/ロック/対応形式を再確認してからダウンロードする。
      // 進捗は専用イベントで受け取る。完了(ready)は invoke の成功後にだけ
      // 反映する(Rust は Finished を出した後で署名検証と bytes 保存を行う)。
      unlisten = await listenEngineEvent<UpdateProgressEvent>("update-download-progress", (event) => {
        if (sessionChanged(gen)) return;
        if (event.event === "Started") {
          useUpdateStore.setState({
            total: typeof event.data?.contentLength === "number" ? event.data.contentLength : null,
          });
        } else if (event.event === "Progress") {
          const chunk = typeof event.data?.chunkLength === "number" ? event.data.chunkLength : 0;
          useUpdateStore.setState((s) => ({ downloaded: s.downloaded + chunk }));
        }
      });
      if (sessionChanged(gen)) return;
      await invoke("updater_download");
      if (sessionChanged(gen)) return;
      useUpdateStore.setState({ phase: "ready" });
    } catch (e) {
      if (sessionChanged(gen)) return;
      reportQuiet("update download", e, "debug");
      const message = errorMessage(e);
      // Tor 有効化で中断した場合は、ダウンロード失敗ではなく Tor 接続中として案内する。
      const torBlocked =
        message.includes("tor blocked") ||
        (message.includes("update cancelled") && (await desktopTorEnabled().catch(() => true)));
      if (sessionChanged(gen)) return;
      useUpdateStore.setState({
        phase: "available",
        error: torBlocked ? "tor blocked" : "download failed",
      });
    } finally {
      unlisten?.();
    }
  } finally {
    if (!sessionChanged(gen)) downloading = false;
  }
}

async function checkManifestFallback(includeAndroidUrl: boolean, gen: number): Promise<UpdateCheckResult> {
  if (runtime() === "desktop" && (await desktopTorEnabled())) return skipUpdateForTor(gen);
  if (sessionChanged(gen)) return "locked";
  // 直接 HTTPS の取得は Tor 有効化・ロックで中断できるよう AbortController を持つ。
  const ctl = new AbortController();
  manifestAbort = ctl;
  const timeoutId = setTimeout(() => ctl.abort(), 15000);
  try {
    const [{ getVersion }, response] = await Promise.all([
      import("@tauri-apps/api/app"),
      fetch(UPDATE_MANIFEST_URL, { cache: "no-store", signal: ctl.signal }),
    ]);
    if (sessionChanged(gen)) return "locked";
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const manifest = (await response.json()) as UpdateManifest;
    const remote = manifestUpdate(manifest);
    if (!remote) throw new Error("invalid update manifest");
    const current = await getVersion();
    if (sessionChanged(gen)) return "locked";
    // 取得中に Tor 接続やロック・アカウント切り替えが起きていたら、結果を画面に出さない。
    if (runtime() === "desktop" && (await desktopTorEnabled())) return skipUpdateForTor(gen);
    if (sessionChanged(gen)) return "locked";
    if (compareSemver(remote.version, current) <= 0) {
      useUpdateStore.setState({ ...initialUpdateState, lastResult: "latest", lastCheckedAt: Date.now() });
      return "latest";
    }
    useUpdateStore.setState({
      ...initialUpdateState,
      phase: "available",
      version: remote.version,
      notes: remote.notes,
      date: remote.date,
      androidUrl: includeAndroidUrl ? remote.androidUrl : null,
      manualOnly: true,
    });
    return "update";
  } finally {
    clearTimeout(timeoutId);
    if (manifestAbort === ctl) manifestAbort = null;
  }
}

async function canAutoInstallDesktop(): Promise<boolean> {
  try {
    const { getBundleType } = await import("@tauri-apps/api/app");
    return canAutoInstallBundle(await getBundleType());
  } catch (e) {
    reportQuiet("desktop bundle type check", e, "debug");
    return false;
  }
}

async function checkDesktop(gen: number): Promise<UpdateCheckResult> {
  // Flatpak など専用の updater エントリが無い形式では、プラグインが
  // latest.json の linux-x86_64(AppImage)を拾って失敗するため、自動更新が
  // 対応する形式のときだけプラグインを使う。
  if (!(await canAutoInstallDesktop())) {
    if (sessionChanged(gen)) return "locked";
    return checkManifestFallback(false, gen);
  }
  if (await desktopTorEnabled()) return skipUpdateForTor(gen);
  if (sessionChanged(gen)) return "locked";
  try {
    // plugin:updater の JS 権限は与えず、Rust 側のコマンド経由でだけ確認する。
    // Rust 側でもロック・Tor・対応形式を確認し、拒否時はエラーを返す。
    const meta = await invoke<UpdateMetadata | null>("updater_check");
    if (sessionChanged(gen)) return "locked";
    if (meta && meta.version) {
      // 確認中に Tor 接続へ切り替わっていたら、ダウンロードを始めない。
      if (await desktopTorEnabled()) return skipUpdateForTor(gen);
      if (sessionChanged(gen)) return "locked";
      useUpdateStore.setState({
        ...initialUpdateState,
        phase: "available",
        version: meta.version,
        notes: meta.body ?? "",
        date: meta.date ?? "",
        update: meta,
        manualOnly: false,
      });
      void startDesktopDownload(gen);
      return "update";
    }
  } catch (e) {
    const message = errorMessage(e);
    if (sessionChanged(gen)) return "locked";
    // Rust 側のロック拒否はマニフェストへフォールバックせず、そのまま中断する。
    if (message === "locked") return skipUpdateForLocked(gen);
    if (message.includes("tor blocked")) return skipUpdateForTor(gen);
    // 自動更新非対応のインストール形式・macOS 未署名などはマニフェスト確認へフォールバック。
    reportQuiet("desktop updater check fallback", e, "debug");
  }
  if (sessionChanged(gen)) return "locked";
  return checkManifestFallback(false, gen);
}

async function checkAndroid(gen: number): Promise<UpdateCheckResult> {
  return checkManifestFallback(true, gen);
}

export async function checkForUpdates(): Promise<UpdateCheckResult> {
  const rt = runtime();
  if (rt !== "desktop" && rt !== "android") return "unsupported";
  const gen = sessionGeneration;
  // Tor 接続中は更新確認(https://kamelio.top)を直接叩くと IP が漏れるため行わない。
  // 読み取りに失敗したときも Tor 有効として扱い、直接通信しない(フェイルクローズ)。
  // 解除後または直接接続へ切り替えた後に再開する。Android/Web には Tor 接続がない。
  if (rt === "desktop" && (await desktopTorEnabled())) return skipUpdateForTor(gen);
  if (sessionChanged(gen)) return "locked";
  const state = useUpdateStore.getState();
  if (state.phase === "downloading" || state.phase === "ready" || state.phase === "installing") {
    return "update";
  }
  if (inflight) return inflight;
  useUpdateStore.setState({ phase: "checking", error: "" });
  inflight = (async () => {
    try {
      const result = rt === "desktop" ? await checkDesktop(gen) : await checkAndroid(gen);
      return finishCheck(result, gen);
    } catch (e) {
      if (sessionChanged(gen)) return "locked";
      reportQuiet("update check", e, "debug");
      useUpdateStore.setState({ phase: "idle", error: "check failed" });
      return finishCheck("failed", gen);
    } finally {
      if (!sessionChanged(gen)) inflight = null;
    }
  })();
  return inflight;
}

export async function retryUpdateDownload(): Promise<void> {
  // Tor 接続の切り替えやロックで Rust 側の保留更新が破棄されている場合があるため、
  // 古い保留情報へ直接ダウンロードを頼まず、更新確認からやり直して保留を作り直す。
  await checkForUpdates();
}

export async function installDownloadedUpdate(): Promise<void> {
  const { update, phase } = useUpdateStore.getState();
  if (!update || phase !== "ready") return;
  const gen = sessionGeneration;
  useUpdateStore.setState({ phase: "installing", error: "" });
  try {
    await invoke("updater_install");
    if (sessionChanged(gen)) return;
    // Windows はインストーラー起動後にプロセスが終了する。Linux の
    // AppImage / .deb / .rpm はインストール後にアプリを再起動しないと
    // 新しいバイナリが反映されないため、ここで再起動する。
    if (runtime() === "desktop" && /Linux/i.test(navigator.userAgent)) {
      try {
        await restartApp();
      } catch (e) {
        reportQuiet("restart after update install", e, "debug");
        if (!sessionChanged(gen)) useUpdateStore.setState({ phase: "ready" });
      }
    }
  } catch (e) {
    reportQuiet("update install", e);
    if (!sessionChanged(gen)) {
      useUpdateStore.setState({ phase: "ready", error: "install failed" });
    }
    throw e;
  }
}

export async function openUpdateDownload(): Promise<void> {
  const { androidUrl } = useUpdateStore.getState();
  const url =
    runtime() === "android" && androidUrl && androidUrl.startsWith(UPDATE_PAGE_URL)
      ? androidUrl
      : UPDATE_PAGE_URL;
  if (runtime() === "desktop" || runtime() === "android") {
    const { openUrl } = await import("@tauri-apps/plugin-opener");
    await openUrl(url);
    return;
  }
  window.open(url, "_blank", "noopener,noreferrer");
}

export async function getCurrentAppVersion(): Promise<string | null> {
  if (runtime() !== "desktop" && runtime() !== "android") return null;
  const { getVersion } = await import("@tauri-apps/api/app");
  return getVersion();
}
