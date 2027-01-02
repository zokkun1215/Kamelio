// ローカル画像自動モデレーション:
// 1. PDQ (256-bit 知覚ハッシュ) による署名付き ModList ブラックリスト照合
// 2. OwenElliott/image-safety-classifier-xs (同梱 ONNX, 3クラス: NSFL / NSFW / SFW)
//
// 外部通信は一切行わず、すべて端末内の WASM + Canvas で完結する。

import type * as OrtModule from "onnxruntime-web/wasm";
import modelOnnxUrl from "../assets/models/image-safety-classifier-xs.onnx?url";
import {
  getModerationPolicy,
  listBlockedPdqHashes,
  type ModerationPolicyInfo,
} from "../backend";
import {
  computePdqFromImageData,
  matchPdqBlacklist,
  pdqHexToBytes,
  type PdqResult,
} from "./pdq";
import { decideSafetyHit, type SafetyScores } from "./safetyDecision";

export type { SafetyScores } from "./safetyDecision";

export type ImageScreenVerdict =
  | { action: "allow" }
  | { action: "fold" | "hide"; reason: "pdq"; distance: number }
  | { action: "fold" | "hide"; reason: "nsfl" | "nsfw"; score: number };

const MODEL_INPUT_SIZE = 224;
const PDQ_MAX_DIM = 512;
/** この品質スコア未満(近単色など)の画像はハッシュが不安定なため照合・登録の対象外。 */
export const PDQ_MIN_QUALITY = 10;
const POLICY_TTL_MS = 60_000;
const SESSION_RETRY_COOLDOWN_MS = 60_000;
const MAX_VERDICT_CACHE = 500;

interface CachedPolicyState {
  version: number;
  fetchedAt: number;
  /** ブラックリスト内容と判定パラメータのダイジェスト。バックグラウンド同期で
      購読リストが変わったときに verdict キャッシュを実効的に無効化するため
      キーに含める(version は手動無効化でしか増えない)。 */
  fingerprint: string;
  policy: ModerationPolicyInfo;
  pdqBlacklist: Uint8Array[];
  pdqBlacklistHex: string[];
}

/** 53bit の文字列ダイジェスト(cyrb53)。キャッシュキー用の安い指紋で、
    暗号強度は不要(元データは公開ハッシュ)。 */
function digest53(s: string): string {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (h2 >>> 0).toString(36) + (h1 >>> 0).toString(36);
}

let policyVersion = 1;
let cachedPolicy: CachedPolicyState | null = null;
let policyInflight: Promise<CachedPolicyState> | null = null;
const verdictCache = new Map<string, ImageScreenVerdict>();
// 同じ画像の進行中の判定。タイムラインで同じアバターが並ぶと、キャッシュに
// 載る前の初回だけで同一画像への推論が直列キューに重複して積まれるため。
const verdictInflight = new Map<string, Promise<ImageScreenVerdict>>();
const verdictListeners = new Set<() => void>();

/** 設定変更や ModList 更新時にキャッシュを無効化し、表示中の画像へ再評価を通知する。 */
export function invalidateAutoModerationCache(): void {
  policyVersion += 1;
  cachedPolicy = null;
  policyInflight = null;
  verdictCache.clear();
  // 無効化前の判定を待っている呼び出しに古い Promise を共有させない。
  verdictInflight.clear();
  // 無効な設定で warmUp が走った場合に warmStarted が立ったままになり、
  // 設定を有効化しても暖機が二度と走らなかった。設定変更時に必ずやり直せるようにする。
  warmStarted = false;
  for (const fn of verdictListeners) {
    try {
      fn();
    } catch {
      // ignore listener errors
    }
  }
}

/** 自動モデレーション設定・ブラックリスト更新の購読(Media/Avatar 再評価用)。 */
export function subscribeAutoModerationInvalidation(fn: () => void): () => void {
  verdictListeners.add(fn);
  return () => {
    verdictListeners.delete(fn);
  };
}

async function getPolicyState(): Promise<CachedPolicyState> {
  const now = Date.now();
  if (cachedPolicy && now - cachedPolicy.fetchedAt < POLICY_TTL_MS) {
    return cachedPolicy;
  }
  if (policyInflight) return policyInflight;
  const ver = policyVersion;
  const p = (async () => {
    const [policy, hashes] = await Promise.all([
      getModerationPolicy().catch((): ModerationPolicyInfo => ({
        account_threshold: 2,
        sensitive_mode: "fold",
        image_safety_enabled: false,
        image_nsfw_enabled: true,
        image_nsfl_enabled: true,
        pdq_enabled: true,
        pdq_threshold: 31,
      })),
      listBlockedPdqHashes().catch((): string[] => []),
    ]);
    const pdqBlacklist: Uint8Array[] = [];
    const pdqBlacklistHex: string[] = [];
    for (const h of hashes) {
      const b = pdqHexToBytes(h);
      if (b) {
        pdqBlacklist.push(b);
        pdqBlacklistHex.push(h);
      }
    }
    const state: CachedPolicyState = {
      version: ver,
      fetchedAt: Date.now(),
      fingerprint: digest53(
        `${policy.pdq_enabled}|${policy.image_safety_enabled}|${policy.image_nsfw_enabled}|${policy.image_nsfl_enabled}|${policy.pdq_threshold}|${policy.sensitive_mode}|${hashes.join(",")}`,
      ),
      policy,
      pdqBlacklist,
      pdqBlacklistHex,
    };
    if (ver === policyVersion) {
      cachedPolicy = state;
    }
    return state;
  })().finally(() => {
    if (policyInflight === p) policyInflight = null;
  });
  policyInflight = p;
  return p;
}

let ortRuntimePromise: Promise<{
  ort: typeof OrtModule;
  session: OrtModule.InferenceSession;
}> | null = null;
let sessionFailedAt = 0;
let inferQueue: Promise<void> = Promise.resolve();

/** 同梱 ONNX モデルの URL。vite が内容ハッシュつきの assets/ に出力するので、
 *  ノードは immutable で配りブラウザは二度目以降ネットワークに出ない
 *  (public/ 配下の素のパスだと no-cache で毎回 13 MiB を取り直していた)。 */
function modelAssetUrl(): string {
  return new URL(modelOnnxUrl, document.baseURI).href;
}

function getSession(): Promise<{
  ort: typeof OrtModule;
  session: OrtModule.InferenceSession;
}> {
  if (ortRuntimePromise) return ortRuntimePromise;
  if (sessionFailedAt > 0 && Date.now() - sessionFailedAt < SESSION_RETRY_COOLDOWN_MS) {
    return Promise.reject(new Error("onnx session retry cooldown"));
  }
  ortRuntimePromise = (async () => {
    const ort = await import("onnxruntime-web/wasm");
    ort.env.wasm.numThreads = 1;
    ort.env.wasm.proxy = false;
    const modelUrl = modelAssetUrl();
    const session = await ort.InferenceSession.create(modelUrl, {
      executionProviders: ["wasm"],
      graphOptimizationLevel: "all",
    });
    sessionFailedAt = 0;
    return { ort, session };
  })().catch((err) => {
    ortRuntimePromise = null;
    sessionFailedAt = Date.now();
    throw err;
  });
  return ortRuntimePromise;
}

function loadImageElement(src: string): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.decoding = "async";
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error("image decode failed"));
    img.src = src;
  });
}

function imageToPdqData(img: HTMLImageElement): ImageData {
  const natW = img.naturalWidth || img.width;
  const natH = img.naturalHeight || img.height;
  if (natW <= 0 || natH <= 0) {
    throw new Error("empty image");
  }
  const scale = Math.min(1, PDQ_MAX_DIM / Math.max(natW, natH));
  const w = Math.max(1, Math.round(natW * scale));
  const h = Math.max(1, Math.round(natH * scale));
  const canvas = document.createElement("canvas");
  canvas.width = w;
  canvas.height = h;
  try {
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) throw new Error("canvas 2d unavailable");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, w, h);
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(img, 0, 0, w, h);
    return ctx.getImageData(0, 0, w, h);
  } finally {
    canvas.width = 0;
    canvas.height = 0;
  }
}

function imageToModelTensor(img: HTMLImageElement): Float32Array {
  const canvas = document.createElement("canvas");
  canvas.width = MODEL_INPUT_SIZE;
  canvas.height = MODEL_INPUT_SIZE;
  let data: Uint8ClampedArray;
  try {
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) throw new Error("canvas 2d unavailable");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE);
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(img, 0, 0, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE);
    data = ctx.getImageData(0, 0, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE).data;
  } finally {
    canvas.width = 0;
    canvas.height = 0;
  }

  // OwenElliott/image-safety-classifier-xs expects [1, 3, 224, 224] float32 RGB in 0..255
  // (normalization and softmax are baked into the ONNX graph).
  const plane = MODEL_INPUT_SIZE * MODEL_INPUT_SIZE;
  const out = new Float32Array(3 * plane);
  for (let i = 0; i < plane; i++) {
    const o = i * 4;
    out[i] = data[o];
    out[plane + i] = data[o + 1];
    out[2 * plane + i] = data[o + 2];
  }
  return out;
}

let safetyWorker: Worker | null = null;
let safetyWorkerBroken = false;
let workerSeq = 0;
const workerPending = new Map<number, { resolve: (v: unknown) => void; reject: (e: unknown) => void }>();
/** 最後の判定・暖機からこの時間使われなければ ONNX セッションと Worker を解放する。 */
const MODEL_IDLE_UNLOAD_MS = 2 * 60_000;
let modelIdleTimer: ReturnType<typeof setTimeout> | undefined;
let activeModelOperations = 0;
/// ロック・画面破棄のたびに進める世代。解放後に待機中の判定が Worker/モデルを
/// 作り直さないようにする。
let safetyReleaseEpoch = 0;

function clearModelIdleTimer() {
  if (modelIdleTimer !== undefined) {
    clearTimeout(modelIdleTimer);
    modelIdleTimer = undefined;
  }
}

function disposeSafetyWorker() {
  const w = safetyWorker;
  safetyWorker = null;
  if (w) {
    try {
      w.terminate();
    } catch {
      // 終了済みなら無視。
    }
  }
  if (workerPending.size > 0) {
    const pending = [...workerPending.values()];
    workerPending.clear();
    for (const p of pending) p.reject(new Error("safety worker released"));
  }
}

function releaseDirectModelSession() {
  const p = ortRuntimePromise;
  ortRuntimePromise = null;
  if (!p) return;
  void p
    .then(({ session }) => Promise.resolve(session.release()).catch(() => undefined))
    .catch(() => undefined);
}

function beginModelOperation() {
  activeModelOperations += 1;
  clearModelIdleTimer();
}

function endModelOperation() {
  activeModelOperations = Math.max(0, activeModelOperations - 1);
  if (activeModelOperations > 0) return;
  clearModelIdleTimer();
  modelIdleTimer = setTimeout(() => {
    modelIdleTimer = undefined;
    if (activeModelOperations > 0) return;
    // 推論がしばらく走らないときは Worker ごと終了し、ONNX Runtime の WASM メモリと
    // モデルを OS へ返す。次に必要になったら getSafetyWorker/getSession で再作成する。
    disposeSafetyWorker();
    releaseDirectModelSession();
  }, MODEL_IDLE_UNLOAD_MS);
}

/** ロック・画面破棄時に ONNX のセッション・Worker を直ちに解放する。 */
export function releaseImageSafetySession(): void {
  safetyReleaseEpoch += 1;
  // 解放前の判定を待っている呼び出しに古い Promise を共有させない。
  verdictInflight.clear();
  clearModelIdleTimer();
  disposeSafetyWorker();
  releaseDirectModelSession();
  warmStarted = false;
}

function getSafetyWorker(): Worker | null {
  if (safetyWorkerBroken || typeof Worker === "undefined") return null;
  if (!safetyWorker) {
    try {
      const w = new Worker(new URL("./imageSafety.worker.ts", import.meta.url), { type: "module" });
      w.onmessage = (e: MessageEvent) => {
        const m = e.data;
        const p = workerPending.get(m?.id);
        if (!p) return;
        workerPending.delete(m.id);
        if (m.ok) p.resolve(m.value);
        else p.reject(new Error(String(m.error || "worker error")));
      };
      w.onerror = () => {
        safetyWorkerBroken = true;
        safetyWorker = null;
        for (const p of workerPending.values()) p.reject(new Error("safety worker failed"));
        workerPending.clear();
      };
      safetyWorker = w;
    } catch {
      safetyWorkerBroken = true;
      return null;
    }
  }
  return safetyWorker;
}

function callSafetyWorker<T>(msg: Record<string, unknown>, transfer: Transferable[]): Promise<T> {
  const w = getSafetyWorker();
  if (!w) return Promise.reject(new Error("worker unavailable"));
  beginModelOperation();
  const id = ++workerSeq;
  return new Promise<T>((resolve, reject) => {
    workerPending.set(id, {
      resolve: resolve as (v: unknown) => void,
      reject,
    });
    w.postMessage({ ...msg, id }, transfer);
  }).finally(() => endModelOperation());
}

function yieldToMain(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

async function classifyImageElement(
  img: HTMLImageElement,
  releaseEpoch: number,
): Promise<SafetyScores> {
  await yieldToMain();
  if (releaseEpoch !== safetyReleaseEpoch) return { nsfl: 0, nsfw: 0, sfw: 1 };
  const inputData = imageToModelTensor(img);
  if (releaseEpoch !== safetyReleaseEpoch) return { nsfl: 0, nsfw: 0, sfw: 1 };
  const w = getSafetyWorker();
  if (w) {
    let result: SafetyScores = { nsfl: 0, nsfw: 0, sfw: 1 };
    const run = inferQueue.then(async () => {
      if (releaseEpoch !== safetyReleaseEpoch) return;
      const modelUrl = modelAssetUrl();
      result = await callSafetyWorker<SafetyScores>(
        { type: "classify", modelUrl, inputData },
        [inputData.buffer],
      );
    });
    inferQueue = run.catch(() => {});
    await run;
    return result;
  }
  beginModelOperation();
  try {
    let result: SafetyScores = { nsfl: 0, nsfw: 0, sfw: 1 };
    const run = inferQueue.then(async () => {
      if (releaseEpoch !== safetyReleaseEpoch) return;
      const { ort, session } = await getSession();
      if (releaseEpoch !== safetyReleaseEpoch) return;
      const inputName = session.inputNames[0] ?? "image";
      const tensor = new ort.Tensor("float32", inputData, [1, 3, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE]);
      let outputs: OrtModule.InferenceSession.OnnxValueMapType | null = null;
      try {
        outputs = await session.run({ [inputName]: tensor });
        const outputName = session.outputNames[0];
        const outTensor = outputs[outputName];
        const probs = outTensor?.data;
        if (probs && probs.length >= 3) {
          result = {
            nsfl: Number(probs[0]) || 0,
            nsfw: Number(probs[1]) || 0,
            sfw: Number(probs[2]) || 0,
          };
        }
      } finally {
        tensor.dispose();
        if (outputs) {
          for (const t of Object.values(outputs)) {
            t?.dispose();
          }
        }
      }
    });
    inferQueue = run.catch(() => {});
    await run;
    return result;
  } finally {
    endModelOperation();
  }
}

/** 復号済み data: / blob: URL から 256-bit PDQ ハッシュを計算する(ModList 登録用)。 */
export async function computePdqForImageUrl(src: string): Promise<PdqResult> {
  const img = await loadImageElement(src);
  const imageData = imageToPdqData(img);
  return computePdqFromImageData(imageData);
}

function putVerdictCache(
  key: string,
  stateVersion: number,
  releaseEpoch: number,
  verdict: ImageScreenVerdict,
): void {
  if (stateVersion !== policyVersion || releaseEpoch !== safetyReleaseEpoch) return;
  if (verdictCache.has(key)) {
    verdictCache.delete(key);
  } else if (verdictCache.size >= MAX_VERDICT_CACHE) {
    const oldest = verdictCache.keys().next().value;
    if (oldest !== undefined) verdictCache.delete(oldest);
  }
  verdictCache.set(key, verdict);
}

let warmStarted = false;

/** 判定系(ワーカー・ONNX ランタイム・モデル)を先に立てる。
 *  初めて画像を表示するときに 1〜2 秒の初期化が直列で挟まるのを防ぐ。
 *  ポリシーが ONNX を走らせない設定なら何もしない(通信量を無駄にしない)。 */
export function warmUpImageSafety(): void {
  if (warmStarted) return;
  warmStarted = true;
  const releaseEpoch = safetyReleaseEpoch;
  void (async () => {
    const state = await getPolicyState().catch(() => null);
    if (!state || releaseEpoch !== safetyReleaseEpoch) return;
    const { policy } = state;
    const runOnnx =
      policy.image_safety_enabled &&
      policy.sensitive_mode !== "show" &&
      ((policy.image_nsfl_enabled ?? true) || (policy.image_nsfw_enabled ?? true));
    if (!runOnnx) return;
    if (releaseEpoch !== safetyReleaseEpoch || !getSafetyWorker()) return;
    await callSafetyWorker({ type: "init", modelUrl: modelAssetUrl() }, []).catch(() => {});
  })();
}

class PolicyChangedError extends Error {
  constructor() {
    super("auto moderation policy changed");
    this.name = "PolicyChangedError";
  }
}

/**
 * 公開画像(投稿添付・アバター・バナー)をローカルで検査する。
 * DM 添付には呼ばないこと。
 */
export async function screenPublicImage(
  refKey: string,
  imageUrl: string,
): Promise<ImageScreenVerdict> {
  return screenPublicImageWithEpoch(refKey, imageUrl, safetyReleaseEpoch);
}

async function screenPublicImageWithEpoch(
  refKey: string,
  imageUrl: string,
  releaseEpoch: number,
): Promise<ImageScreenVerdict> {
  // ポリシー取得の失敗でも fail-open(表示側に倒す)。遮断は利用者の意思で
  // 個別に行うもので、判定系の故障で画像全体が見えなくなる方が害になる。
  for (;;) {
    const state = await getPolicyState().catch(() => null);
    if (!state || releaseEpoch !== safetyReleaseEpoch) return { action: "allow" };
    // 取得中に無効化された古いポリシーでは判定しない(新しい版で取り直す)。
    if (state.version !== policyVersion) continue;
    const { policy, pdqBlacklist, pdqBlacklistHex } = state;

    const runPdq = policy.pdq_enabled && pdqBlacklist.length > 0;
    const checkNsfl = policy.image_nsfl_enabled ?? true;
    const checkNsfw = policy.image_nsfw_enabled ?? true;
    const runOnnx =
      policy.image_safety_enabled &&
      policy.sensitive_mode !== "show" &&
      (checkNsfl || checkNsfw);
    if (!runPdq && !runOnnx) {
      return { action: "allow" };
    }

    const cacheKey = `${refKey}|v${state.version}|${state.fingerprint}|e${releaseEpoch}`;
    const cached = verdictCache.get(cacheKey);
    if (cached) {
      verdictCache.delete(cacheKey);
      verdictCache.set(cacheKey, cached);
      return cached;
    }

    const shared = verdictInflight.get(cacheKey);
    if (shared) return shared;

    const stateVersion = state.version;
    const running = screenImageInner(
      cacheKey,
      stateVersion,
      imageUrl,
      policy,
      pdqBlacklist,
      pdqBlacklistHex,
      runPdq,
      runOnnx,
      releaseEpoch,
    )
      .catch((err) => {
        if (err instanceof PolicyChangedError) {
          // 無効化をまたいだ古い判定結果は返さず、現行ポリシーで判定し直す。
          if (releaseEpoch !== safetyReleaseEpoch) return { action: "allow" } as ImageScreenVerdict;
          return screenPublicImageWithEpoch(refKey, imageUrl, releaseEpoch);
        }
        throw err;
      })
      .finally(() => {
        if (verdictInflight.get(cacheKey) === running) verdictInflight.delete(cacheKey);
      });
    verdictInflight.set(cacheKey, running);
    return running;
  }
}

async function screenImageInner(
  cacheKey: string,
  stateVersion: number,
  imageUrl: string,
  policy: ModerationPolicyInfo,
  pdqBlacklist: Uint8Array[],
  pdqBlacklistHex: string[],
  runPdq: boolean,
  runOnnx: boolean,
  releaseEpoch: number,
): Promise<ImageScreenVerdict> {
  const staleRelease = (): boolean => releaseEpoch !== safetyReleaseEpoch;
  const checkStale = (): ImageScreenVerdict | null => {
    // 解放後は fail-open。ポリシー無効化は古い結果を返さず判定し直す。
    if (staleRelease()) return { action: "allow" };
    if (stateVersion !== policyVersion) throw new PolicyChangedError();
    return null;
  };
  try {
    const img = await loadImageElement(imageUrl);
    const staleAfterLoad = checkStale();
    if (staleAfterLoad) return staleAfterLoad;

    // 1. PDQ 知覚ハッシュのブラックリスト照合(高速・明確な一致を優先)
    if (runPdq) {
      await yieldToMain();
      const staleBeforePdq = checkStale();
      if (staleBeforePdq) return staleBeforePdq;
      const imgData = imageToPdqData(img);
      let matched = false;
      let distance = 256;
      if (getSafetyWorker()) {
        const rgba = new Uint8ClampedArray(imgData.data);
        const res = await callSafetyWorker<{ matched: boolean; distance: number }>(
          {
            type: "pdq",
            width: imgData.width,
            height: imgData.height,
            rgba,
            blacklistHex: pdqBlacklistHex,
            threshold: policy.pdq_threshold,
            minQuality: PDQ_MIN_QUALITY,
          },
          [rgba.buffer],
        );
        const staleAfterPdq = checkStale();
        if (staleAfterPdq) return staleAfterPdq;
        matched = res.matched;
        distance = res.distance;
      } else {
        const pdq = computePdqFromImageData(imgData);
        if (pdq.quality >= PDQ_MIN_QUALITY) {
          const hit = matchPdqBlacklist(pdq.hashHex, pdqBlacklist, policy.pdq_threshold);
          matched = hit.matched;
          distance = hit.distance;
        }
      }
      if (matched) {
        const staleBeforeReturn = checkStale();
        if (staleBeforeReturn) return staleBeforeReturn;
        const verdict: ImageScreenVerdict = {
          action: policy.sensitive_mode === "hide" ? "hide" : "fold",
          reason: "pdq",
          distance,
        };
        putVerdictCache(cacheKey, stateVersion, releaseEpoch, verdict);
        return verdict;
      }
    }

    // 2. image-safety-classifier-xs によるローカル ONNX 分類。
    // 統計的な推測なので NSFL/NSFW とも表示ポリシーに従う(show なら推論自体を省略)。
    if (runOnnx) {
      const staleBeforeOnnx = checkStale();
      if (staleBeforeOnnx) return staleBeforeOnnx;
      const scores = await classifyImageElement(img, releaseEpoch);
      const staleAfterOnnx = checkStale();
      if (staleAfterOnnx) return staleAfterOnnx;
      const checkNsfl = policy.image_nsfl_enabled ?? true;
      const checkNsfw = policy.image_nsfw_enabled ?? true;
      const hit = decideSafetyHit(scores, { checkNsfl, checkNsfw });
      if (hit) {
        const staleBeforeReturn = checkStale();
        if (staleBeforeReturn) return staleBeforeReturn;
        const verdict: ImageScreenVerdict = {
          action: policy.sensitive_mode === "hide" ? "hide" : "fold",
          reason: hit.reason,
          score: hit.score,
        };
        putVerdictCache(cacheKey, stateVersion, releaseEpoch, verdict);
        return verdict;
      }
    }

    const staleBeforeAllow = checkStale();
    if (staleBeforeAllow) return staleBeforeAllow;
    const allow: ImageScreenVerdict = { action: "allow" };
    putVerdictCache(cacheKey, stateVersion, releaseEpoch, allow);
    return allow;
  } catch (err) {
    if (err instanceof PolicyChangedError) throw err;
    console.warn("[image-safety] screening skipped:", err);
    return { action: "allow" };
  }
}

export function verdictSummaryText(verdict: ImageScreenVerdict): string {
  if (verdict.action === "allow") return "";
  if (verdict.reason === "pdq") {
    return "共有ブロックリストに登録された画像と一致しました";
  }
  if (verdict.reason === "nsfl") {
    return "グロテスク・衝撃的な画像の可能性があります";
  }
  return "性的な画像の可能性があります";
}
