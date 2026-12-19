// 配信元ノードの `/kamelio-node.json` の応答分類。
// - node: 配信元が kamelio ノード(中継・isolated・シードの設定を反映する)
// - none: 静的ホスティング等でノードではない(再試行しても変わらない)
// - retry: 一時的な失敗(オフライン・タイムアウト・5xx・途中で切れた応答)。再試行する

export type GatewayResponseClass =
  | { kind: "node"; relay: boolean; isolated: boolean; advertise: string | null }
  | { kind: "none" }
  | { kind: "retry" };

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
    }
    return { kind: "none" };
  }
  if (status >= 500 || status === 408 || status === 429 || status === 0) {
    return { kind: "retry" };
  }
  return { kind: "none" };
}
