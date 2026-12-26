// 配信元ノードの `/kamelio-node.json` の応答分類。
// - node: 配信元が kamelio ノード(中継・isolated・シードの設定を反映する)
// - none: 静的ホスティング等でノードではない(再試行しても変わらない)
// - retry: 一時的な失敗(オフライン・タイムアウト・5xx・途中で切れた応答)。再試行する

export type GatewayResponseClass =
  | { kind: "node"; relay: boolean; isolated: boolean; advertise: string | null }
  | { kind: "none" }
  | { kind: "retry" };

/** 配信元ノードの設定。client.ts の GatewayConfig と同じ形。 */
export interface GatewayConfig {
  /** 配信元ノードの基底 URL(末尾 /)。ノードから配信されていなければ null。 */
  base: string | null;
  /** 配信元ノードが他ノードへの中継を許すか。 */
  relay: boolean;
  /** 公式シードを使わない(配信元ノードの --web-isolated、または開発時の VITE_KAMELIO_ISOLATED=1)。 */
  isolated: boolean;
  /** 配信元ノードのアドレス(IP:ポート)。シードとして使う。 */
  seed: string | null;
}

const IP_PORT = /^(\d{1,3}(\.\d{1,3}){3}|\[[0-9a-fA-F:]+\]):\d{1,5}$/;

/**
 * `/kamelio-node.json` を取得できない間の暫定設定。
 *
 * ページを配信しているのが kamelio ノードなら、設定の取得が一時的に失敗・時間切れになっても
 * 同じオリジンの `/rpc`(中継)と `/obj` はそのまま使える。以前は取得できるまで通信経路を
 * 持たず、モバイル回線の遅い初回取得や一時的な失敗でノードが一切使えなくなっていた。
 * 静的ホスティングでは `/rpc` が 404 になるだけなので、確定で `none` と分かった時点で解除する。
 */
export function provisionalGatewayConfig(href: string, isolated: boolean): GatewayConfig {
  let base: string | null = null;
  let seed: string | null = null;
  try {
    const u = new URL(href);
    if (u.protocol === "http:" || u.protocol === "https:") {
      base = new URL(".", u.href).href;
      if (IP_PORT.test(u.host)) seed = u.host;
      // kamelio.top の暫定設定で seed が null だと、配信元の公式ノード自身宛まで
      // `?to=` 中継になり、ゲートウェイの自己中継(先方の同時接続枠の消費)が起きる。
      if (!seed && u.hostname === "kamelio.top") seed = "168.138.222.165:9393";
    }
  } catch {
    // 不正な URL では経路なし
  }
  return { base, relay: base !== null, isolated, seed };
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
