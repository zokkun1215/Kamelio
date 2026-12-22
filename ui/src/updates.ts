import { create } from "zustand";
import { invoke, listenEngineEvent, runtime } from "./transport";
import { reportQuiet } from "./format";
import { canAutoInstallBundle } from "./updateBundle";
import { torBlocksUpdate } from "./updateGate";
import { getTorEnabled, restartApp } from "./backend";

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

export type UpdateCheckResult = "update" | "latest" | "failed" | "unsupported";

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

function finishCheck(result: UpdateCheckResult): UpdateCheckResult {
  if (result !== "unsupported") {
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

function skipUpdateForTor(): UpdateCheckResult {
  // 最後に確認できた時刻は進めない(Tor をオフにして戻ったとき、次に画面が
  // 表示された機会にすぐ確認できるようにする)。
  useUpdateStore.setState((s) => ({
    lastResult: "unsupported",
    phase: s.phase === "checking" ? "idle" : s.phase,
  }));
  return "unsupported";
}

async function startDesktopDownload(): Promise<void> {
  if (downloading) return;
  downloading = true;
  try {
    if (await desktopTorEnabled()) {
      // Tor 接続中は自動ダウンロード(https://kamelio.top への直接通信)を行わない。
      useUpdateStore.setState({
        phase: "available",
        downloaded: 0,
        total: null,
        error: "tor blocked",
      });
      return;
    }
    useUpdateStore.setState({ phase: "downloading", downloaded: 0, total: null, error: "" });
    let unlisten: (() => void) | null = null;
    try {
      // Rust 側が Tor/ロック/対応形式を再確認してからダウンロードする。
      // 進捗は専用イベントで受け取る。
      unlisten = await listenEngineEvent<UpdateProgressEvent>("update-download-progress", (event) => {
        if (event.event === "Started") {
          useUpdateStore.setState({
            total: typeof event.data?.contentLength === "number" ? event.data.contentLength : null,
          });
        } else if (event.event === "Progress") {
          const chunk = typeof event.data?.chunkLength === "number" ? event.data.chunkLength : 0;
          useUpdateStore.setState((s) => ({ downloaded: s.downloaded + chunk }));
        } else {
          useUpdateStore.setState({ phase: "ready" });
        }
      });
      await invoke("updater_download");
      useUpdateStore.setState({ phase: "ready" });
    } catch (e) {
      reportQuiet("update download", e, "debug");
      const message = e instanceof Error ? e.message : String(e);
      useUpdateStore.setState({
        phase: "available",
        error: message.includes("tor blocked") ? "tor blocked" : "download failed",
      });
    } finally {
      unlisten?.();
    }
  } finally {
    downloading = false;
  }
}

async function checkManifestFallback(includeAndroidUrl: boolean): Promise<UpdateCheckResult> {
  if (runtime() === "desktop" && (await desktopTorEnabled())) return skipUpdateForTor();
  const [{ getVersion }, response] = await Promise.all([
    import("@tauri-apps/api/app"),
    fetch(UPDATE_MANIFEST_URL, { cache: "no-store", signal: AbortSignal.timeout(15000) }),
  ]);
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const manifest = (await response.json()) as UpdateManifest;
  const remote = manifestUpdate(manifest);
  if (!remote) throw new Error("invalid update manifest");
  const current = await getVersion();
  // 取得中に Tor 接続へ切り替わっていたら、結果を画面に出さない。
  if (runtime() === "desktop" && (await desktopTorEnabled())) return skipUpdateForTor();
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

async function checkDesktop(): Promise<UpdateCheckResult> {
  // Flatpak など専用の updater エントリが無い形式では、プラグインが
  // latest.json の linux-x86_64(AppImage)を拾って失敗するため、自動更新が
  // 対応する形式のときだけプラグインを使う。
  if (!(await canAutoInstallDesktop())) {
    return checkManifestFallback(false);
  }
  if (await desktopTorEnabled()) return skipUpdateForTor();
  try {
    // plugin:updater の JS 権限は与えず、Rust 側のコマンド経由でだけ確認する。
    // Rust 側でもロック・Tor・対応形式を確認し、拒否時はエラーを返す。
    const meta = await invoke<UpdateMetadata | null>("updater_check");
    if (meta && meta.version) {
      // 確認中に Tor 接続へ切り替わっていたら、ダウンロードを始めない。
      if (await desktopTorEnabled()) {
        return skipUpdateForTor();
      }
      useUpdateStore.setState({
        ...initialUpdateState,
        phase: "available",
        version: meta.version,
        notes: meta.body ?? "",
        date: meta.date ?? "",
        update: meta,
        manualOnly: false,
      });
      void startDesktopDownload();
      return "update";
    }
  } catch (e) {
    // 自動更新非対応のインストール形式・macOS 未署名などはマニフェスト確認へフォールバック。
    reportQuiet("desktop updater check fallback", e, "debug");
  }
  return checkManifestFallback(false);
}

async function checkAndroid(): Promise<UpdateCheckResult> {
  return checkManifestFallback(true);
}

export async function checkForUpdates(): Promise<UpdateCheckResult> {
  const rt = runtime();
  if (rt !== "desktop" && rt !== "android") return "unsupported";
  // Tor 接続中は更新確認(https://kamelio.top)を直接叩くと IP が漏れるため行わない。
  // 読み取りに失敗したときも Tor 有効として扱い、直接通信しない(フェイルクローズ)。
  // 解除後または直接接続へ切り替えた後に再開する。Android/Web には Tor 接続がない。
  if (rt === "desktop" && (await desktopTorEnabled())) return skipUpdateForTor();
  const state = useUpdateStore.getState();
  if (state.phase === "downloading" || state.phase === "ready" || state.phase === "installing") {
    return "update";
  }
  if (inflight) return inflight;
  useUpdateStore.setState({ phase: "checking", error: "" });
  inflight = (async () => {
    try {
      const result = rt === "desktop" ? await checkDesktop() : await checkAndroid();
      return finishCheck(result);
    } catch (e) {
      reportQuiet("update check", e, "debug");
      useUpdateStore.setState({ phase: "idle", error: "check failed" });
      return finishCheck("failed");
    } finally {
      inflight = null;
    }
  })();
  return inflight;
}

export async function retryUpdateDownload(): Promise<void> {
  if (useUpdateStore.getState().update) await startDesktopDownload();
}

export async function installDownloadedUpdate(): Promise<void> {
  const { update, phase } = useUpdateStore.getState();
  if (!update || phase !== "ready") return;
  useUpdateStore.setState({ phase: "installing", error: "" });
  try {
    await invoke("updater_install");
    // Windows はインストーラー起動後にプロセスが終了する。Linux の
    // AppImage / .deb / .rpm はインストール後にアプリを再起動しないと
    // 新しいバイナリが反映されないため、ここで再起動する。
    if (runtime() === "desktop" && /Linux/i.test(navigator.userAgent)) {
      try {
        await restartApp();
      } catch (e) {
        reportQuiet("restart after update install", e, "debug");
        useUpdateStore.setState({ phase: "ready" });
      }
    }
  } catch (e) {
    reportQuiet("update install", e);
    useUpdateStore.setState({ phase: "ready", error: "install failed" });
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
