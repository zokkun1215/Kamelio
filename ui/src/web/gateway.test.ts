import { describe, expect, it } from "vitest";
import { classifyGatewayResponse, provisionalGatewayConfig } from "./gateway";

describe("classifyGatewayResponse", () => {
  it("recognizes a kamelio node config", () => {
    expect(
      classifyGatewayResponse(
        200,
        true,
        JSON.stringify({ kamelio: 1, gateway: true, isolated: false, advertise: "168.138.222.165:9393" }),
      ),
    ).toEqual({
      kind: "node",
      relay: true,
      isolated: false,
      advertise: "168.138.222.165:9393",
    });
  });

  it("treats static hosting and 404 as a definitive non-node", () => {
    const shell =
      '<!doctype html><html><head><title>kamelio</title><script type="module" src="./assets/index-abc.js"></script></head><body><div id="root"></div></body></html>';
    expect(classifyGatewayResponse(200, true, shell)).toEqual({ kind: "none" });
    expect(classifyGatewayResponse(404, false, "not found")).toEqual({ kind: "none" });
    expect(classifyGatewayResponse(403, false, "error code: 1010")).toEqual({ kind: "retry" });
    expect(classifyGatewayResponse(200, true, JSON.stringify({ kamelio: 0 }))).toEqual({ kind: "none" });
  });

  it("does not settle on proxy or WAF HTML pages", () => {
    expect(
      classifyGatewayResponse(200, true, "<!doctype html><html><head><title>kamelio.top</title></head><body>Just a moment...</body></html>"),
    ).toEqual({ kind: "retry" });
    expect(
      classifyGatewayResponse(200, true, '<!doctype html><html><body><div id="root">blocked</div></body></html>'),
    ).toEqual({ kind: "retry" });
  });

  it("retries transient failures and truncated JSON", () => {
    expect(classifyGatewayResponse(502, false, "bad gateway")).toEqual({ kind: "retry" });
    expect(classifyGatewayResponse(503, false, "")).toEqual({ kind: "retry" });
    expect(classifyGatewayResponse(429, false, "slow down")).toEqual({ kind: "retry" });
    expect(classifyGatewayResponse(200, true, "")).toEqual({ kind: "retry" });
    expect(classifyGatewayResponse(200, true, '{"kamelio":1,"gat')).toEqual({ kind: "retry" });
    // 回線事業者・プロキシ・WAF の HTML を静的ホスティングと誤認しない
    expect(classifyGatewayResponse(200, true, "<!doctype html><html><body>checking your browser</body></html>")).toEqual({
      kind: "retry",
    });
  });

  it("provisional gateway keeps same-origin relay available until metadata arrives", () => {
    expect(provisionalGatewayConfig("https://kamelio.top/#/settings", false)).toEqual({
      base: "https://kamelio.top/",
      relay: true,
      isolated: false,
      seed: "168.138.222.165:9393",
    });
    expect(provisionalGatewayConfig("https://kamelio.top/web/", true)).toEqual({
      base: "https://kamelio.top/web/",
      relay: true,
      isolated: true,
      seed: "168.138.222.165:9393",
    });
    expect(provisionalGatewayConfig("http://168.138.222.165:9393/", false)).toEqual({
      base: "http://168.138.222.165:9393/",
      relay: true,
      isolated: false,
      seed: "168.138.222.165:9393",
    });
  });
});
