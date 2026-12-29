// 配信元ノードの `/kamelio-node.json` の応答分類と、配信元設定のフォールバック。
// - node: 配信元が kamelio ノード(中継・isolated・シードの設定を反映する)
// - none: 静的ホスティング等でノードではない(再試行しても変わらない)
// - retry: 一時的な失敗(オフライン・タイムアウト・5xx・途中で切れた応答)。再試行する

export type GatewayResponseClass =
  | { kind: "node"; relay: boolean; isolated: boolean; advertise: string | null }
  | { kind: "none" }
  | { kind: "retry" };

/**
 * Rust の `BUILTIN_SEEDS` と同じ組み込みシード。
 * `/kamelio-node.json` を取得できない間や、配信元が別ノードのミラーである場合の
 * フォールバックにも使う(`ui/src-tauri/src/engine.rs` と一致させる)。
 */
export const BUILTIN_SEEDS = [
  "168.138.222.165:9393",
  "34.4.210.94:9393",
  "220.145.130.173:9393",
] as const;

const DEFAULT_KAMELIO_TOP_SEED = "168.138.222.165:9393";
const IP_PORT = /^(\d{1,3}(\.\d{1,3}){3}|\[[0-9a-fA-F:]+\]):\d{1,5}$/;

/** 配信元ノードの `/kamelio-node.json` から作るキャッシュ(公開情報のみ)。 */
export interface NodeGatewayCache {
  advertise: string | null;
  relay: boolean;
  isolated: boolean;
}

/** 配信元ノードの設定。client.ts の GatewayConfig と同じ形。 */
export interface GatewayConfig {
  /** 配信元ノードの基底 URL(末尾 /)。ノードから配信されていなければ null。 */
  base: string | null;
  /** 配信元ノードが他ノードへの中継を許すか。 */
  relay: boolean;
  /** 公式シードを使わない(配信元ノードの --web-isolated、または開発時の VITE_KAMELIO_ISOLATED=1)。 */
  isolated: boolean;
  /** 配信元ノード自身のアドレス(IP:ポート)。同じオリジンへ直接 `/rpc` を呼ぶ判定に使う。 */
  selfAddr: string | null;
  /** エンジンに追加シードとして渡す候補。配信元自身と複数の組み込みシードを含む。 */
  seeds: string[];
}

function uniqueSeeds(selfAddr: string | null, isolated: boolean): string[] {
  const out: string[] = [];
  const add = (addr: string | null | undefined) => {
    if (addr && IP_PORT.test(addr) && !out.includes(addr)) out.push(addr);
  };
  add(selfAddr);
  if (!isolated) {
    for (const addr of BUILTIN_SEEDS) add(addr);
  }
  return out;
}

function normalizedAdvertise(advertise: string | null): string | null {
  return advertise && IP_PORT.test(advertise) ? advertise : null;
}

/** 正常に取得できた `/kamelio-node.json` から配信元設定を作る。 */
export function nodeGatewayConfig(
  href: string,
  devIsolated: boolean,
  node: { relay: boolean; isolated: boolean; advertise: string | null },
): GatewayConfig {
  const u = new URL(href);
  const hostSeed = IP_PORT.test(u.host) ? u.host : null;
  const selfAddr = normalizedAdvertise(node.advertise) ?? hostSeed;
  const isolated = node.isolated || devIsolated;
  return {
    base: new URL(".", u.href).href,
    relay: node.relay,
    isolated,
    selfAddr,
    seeds: uniqueSeeds(selfAddr, isolated),
  };
}

/** `/kamelio-node.json` の応答からキャッシュする値を取り出す。 */
export function nodeGatewayCache(node: {
  relay: boolean;
  isolated: boolean;
  advertise: string | null;
}): NodeGatewayCache {
  return {
    advertise: normalizedAdvertise(node.advertise),
    relay: node.relay,
    isolated: node.isolated,
  };
}

/**
 * `/kamelio-node.json` を取得できない間の暫定設定。
 *
 * ページを配信しているのが kamelio ノードなら、設定の取得が一時的に失敗・時間切れになっても
 * 同じオリジンの `/rpc`(中継)と `/obj` はそのまま使える。以前は取得できるまで通信経路を
 * 持たず、モバイル回線の遅い初回取得や一時的な失敗でノードが一切使えなくなっていた。
 * 最近取得できた配信元設定(`cached`)があればそれを優先し、配信元が別ノードのミラーでも
 * 自分自身への不要な中継を避ける。静的ホスティングでは `/rpc` が 404 になるだけなので、
 * 確定で `none` と分かった時点で解除する。
 */
export function provisionalGatewayConfig(
  href: string,
  devIsolated: boolean,
  cached: NodeGatewayCache | null = null,
): GatewayConfig {
  let base: string | null = null;
  let hostSeed: string | null = null;
  let hostname = "";
  try {
    const u = new URL(href);
    hostname = u.hostname;
    if (u.protocol === "http:" || u.protocol === "https:") {
      base = new URL(".", u.href).href;
      if (IP_PORT.test(u.host)) hostSeed = u.host;
    }
  } catch {
    // 不正な URL では経路なし
  }
  const cachedAdvertise = cached ? normalizedAdvertise(cached.advertise) : null;
  // kamelio.top の暫定設定で配信元アドレスが無いと、公式ノード自身宛まで `?to=` 中継になり、
  // ゲートウェイの自己中継(先方の同時接続枠の消費)が起きる。
  const fallbackSelf = hostSeed ?? (hostname === "kamelio.top" ? DEFAULT_KAMELIO_TOP_SEED : null);
  const isolated = cached?.isolated === true || devIsolated;
  const selfAddr = cachedAdvertise ?? fallbackSelf;
  return {
    base,
    relay: cached?.relay ?? base !== null,
    isolated,
    selfAddr,
    seeds: uniqueSeeds(selfAddr, isolated),
  };
}

/** 配信元が kamelio ノードではないと確定したときの設定(静的ホスティング等)。 */
export function fallbackGatewayConfig(devIsolated: boolean): GatewayConfig {
  return {
    base: null,
    relay: false,
    isolated: devIsolated,
    selfAddr: null,
    seeds: uniqueSeeds(null, devIsolated),
  };
}

export function parseGatewayCache(raw: string | null): NodeGatewayCache | null {
  if (!raw) return null;
  try {
    const j = JSON.parse(raw) as { advertise?: unknown; relay?: unknown; isolated?: unknown } | null;
    if (!j || typeof j.relay !== "boolean" || typeof j.isolated !== "boolean") return null;
    if (j.advertise !== null && j.advertise !== undefined && typeof j.advertise !== "string") {
      return null;
    }
    const advertise =
      typeof j.advertise === "string" ? normalizedAdvertise(j.advertise) : null;
    if (typeof j.advertise === "string" && advertise === null) return null;
    return { advertise, relay: j.relay, isolated: j.isolated };
  } catch {
    return null;
  }
}

export function serializeGatewayCache(cache: NodeGatewayCache): string {
  return JSON.stringify({
    advertise: normalizedAdvertise(cache.advertise),
    relay: cache.relay,
    isolated: cache.isolated,
  });
}

export function classifyGatewayResponse(status: number, ok: boolean, text: string): GatewayResponseClass {
  if (ok) {
    try {
      const j = JSON.parse(text) as {
        kamelio?: unknown;
        gateway?: unknown;
        isolated?: unknown;
        advertise?: unknown;
      } | null;
      if (j && j.kamelio === 1) {
        return {
          kind: "node",
          relay: j.gateway === true,
          isolated: j.isolated === true,
          advertise: typeof j.advertise === "string" ? j.advertise : null,
        };
      }
    } catch {
      // 2xx でも空・途中で切れた JSON は一時障害(プロキシ・回線断)の可能性がある。
      // 静的ホスティングの SPA フォールバック(index.html)は確定してノードではない。
      const t = text.trim();
      if (t === "" || t.startsWith("{")) return { kind: "retry" };
      // HTML は kamelio の SPA シェル(#root と /assets/ 参照がある)と確認できたときだけ
      // 確定の none にする。プロキシ・回線事業者・WAF などが返す HTML(200)を
      // 静的ホスティングと誤認して再試行を止め、通信経路を永久に失わないため。
      const head = t.slice(0, 4096);
      const looksHtml = /^<!doctype\s+html/i.test(head) || /^<html[\s>]/i.test(head);
      const isAppShell =
        looksHtml && /id=["']root["']/i.test(head) && /(?:^|["'(])(?:\.\/|\/)?assets\//i.test(head);
      if (!isAppShell) return { kind: "retry" };
    }
    return { kind: "none" };
  }
  if (status >= 500 || status === 408 || status === 429 || status === 403 || status === 0) {
    // 403 は Cloudflare の Browser Integrity Check(1010)や一時的な WAF 拒否のことがある。
    // 恒久的な「ノードではない」と確定して再試行を止めない。
    return { kind: "retry" };
  }
  return { kind: "none" };
}
