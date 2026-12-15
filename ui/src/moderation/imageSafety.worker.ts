// ローカル画像自動モデレーション用 Web Worker。
// 重い ONNX 推論 (image-safety-classifier-xs) と 256-bit PDQ 計算をメインスレッドから
// 完全に切り離し、タイムラインのスクロールやタップ操作の引っかかりを防ぐ。
// 外部通信は一切行わない(同梱モデルと WASM のみ)。

import type * as OrtModule from "onnxruntime-web/wasm";
import { computePdqFromImageData, matchPdqBlacklist, pdqHexToBytes } from "./pdq";

const MODEL_INPUT_SIZE = 224;
const SESSION_RETRY_COOLDOWN_MS = 60_000;

interface PdqReq {
  type: "pdq";
  id: number;
  width: number;
  height: number;
  rgba: Uint8ClampedArray<ArrayBuffer>;
  blacklistHex: string[];
  threshold: number;
  minQuality: number;
}

interface ClassifyReq {
  type: "classify";
  id: number;
  modelUrl: string;
  inputData: Float32Array;
}

interface InitReq {
  type: "init";
  id: number;
  modelUrl: string;
}

type WorkerReq = PdqReq | ClassifyReq | InitReq;

let ortRuntimePromise: Promise<{
  ort: typeof OrtModule;
  session: OrtModule.InferenceSession;
}> | null = null;
let sessionFailedAt = 0;

function getSession(modelUrl: string): Promise<{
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

const post = (m: unknown) => (self as unknown as Worker).postMessage(m);

self.onmessage = async (e: MessageEvent<WorkerReq>) => {
  const req = e.data;
  if (!req) return;
  try {
    if (req.type === "init") {
      // 事前にランタイムとモデルだけ読んでおく(利用者の初回表示を待たせない)。
      await getSession(req.modelUrl);
      post({ id: req.id, ok: true, value: null });
      return;
    }
    if (req.type === "pdq") {
      const pdq = computePdqFromImageData({
        data: req.rgba,
        width: req.width,
        height: req.height,
        colorSpace: "srgb",
      });
      if (pdq.quality < req.minQuality) {
        post({ id: req.id, ok: true, value: { matched: false, distance: 256, quality: pdq.quality, hashHex: pdq.hashHex } });
        return;
      }
      const blacklist: Uint8Array[] = [];
      for (const h of req.blacklistHex) {
        const b = pdqHexToBytes(h);
        if (b) blacklist.push(b);
      }
      const hit = matchPdqBlacklist(pdq.hashHex, blacklist, req.threshold);
      post({ id: req.id, ok: true, value: { matched: hit.matched, distance: hit.distance, quality: pdq.quality, hashHex: pdq.hashHex } });
      return;
    }

    if (req.type === "classify") {
      const { ort, session } = await getSession(req.modelUrl);
      const inputName = session.inputNames[0] ?? "image";
      const tensor = new ort.Tensor("float32", req.inputData, [1, 3, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE]);
      let outputs: OrtModule.InferenceSession.OnnxValueMapType | null = null;
      let result = { nsfl: 0, nsfw: 0, sfw: 1 };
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
      post({ id: req.id, ok: true, value: result });
    }
  } catch (err) {
    post({ id: req.id, ok: false, error: err instanceof Error ? err.message : String(err) });
  }
};
