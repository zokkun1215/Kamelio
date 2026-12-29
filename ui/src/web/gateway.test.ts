import { describe, expect, it } from "vitest";
import {
  BUILTIN_SEEDS,
  classifyGatewayResponse,
  fallbackGatewayConfig,
  nodeGatewayCache,
  nodeGatewayConfig,
  parseGatewayCache,
  provisionalGatewayConfig,
  serializeGatewayCache,
} from "./gateway";

const ALL_SEEDS = [...BUILTIN_SEEDS];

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
    // プロキシ・WAF が返す HTML を確定の静的ホスティングと誤認しない
    expect(classifyGatewayResponse(200, true, "<!doctype html><html><body>checking your browser</body></html>")).toEqual({
      kind: "retry",
    });
  });
});

describe("gateway fallback with multiple seeds", () => {
  it("exposes the Rust BUILTIN_SEEDS as the multi-seed fallback list", () => {
    expect(BUILTIN_SEEDS).toEqual([
      "168.138.222.165:9393",
      "34.4.210.94:9393",
      "220.145.130.173:9393",
    ]);
  });

  it("keeps same-origin relay and all built-in seeds until metadata arrives", () => {
    expect(provisionalGatewayConfig("https://kamelio.top/#/settings", false)).toEqual({
      base: "https://kamelio.top/",
      relay: true,
      isolated: false,
      selfAddr: "168.138.222.165:9393",
      seeds: ALL_SEEDS,
    });
    expect(provisionalGatewayConfig("https://kamelio.top/web/", true)).toEqual({
      base: "https://kamelio.top/web/",
      relay: true,
      isolated: true,
      selfAddr: "168.138.222.165:9393",
      seeds: ["168.138.222.165:9393"],
    });
    expect(provisionalGatewayConfig("http://168.138.222.165:9393/", false)).toEqual({
      base: "http://168.138.222.165:9393/",
      relay: true,
      isolated: false,
      selfAddr: "168.138.222.165:9393",
      seeds: ALL_SEEDS,
    });
  });

  it("uses a cached serving-node config before metadata arrives", () => {
    const cached = {
      advertise: "34.4.210.94:9393",
      relay: false,
      isolated: false,
    };
    expect(provisionalGatewayConfig("https://mirror.example/", false, cached)).toEqual({
      base: "https://mirror.example/",
      relay: false,
      isolated: false,
      selfAddr: "34.4.210.94:9393",
      seeds: ["34.4.210.94:9393", "168.138.222.165:9393", "220.145.130.173:9393"],
    });
    // isolated を宣言していた配信元のキャッシュでは公式シードへフォールバックしない。
    expect(
      provisionalGatewayConfig("https://mirror.example/", false, {
        advertise: "34.4.210.94:9393",
        relay: true,
        isolated: true,
      }),
    ).toEqual({
      base: "https://mirror.example/",
      relay: true,
      isolated: true,
      selfAddr: "34.4.210.94:9393",
      seeds: ["34.4.210.94:9393"],
    });
  });

  it("falls back to all built-in seeds on a non-node HTTPS origin", () => {
    expect(provisionalGatewayConfig("https://example.com/", false)).toEqual({
      base: "https://example.com/",
      relay: true,
      isolated: false,
      selfAddr: null,
      seeds: ALL_SEEDS,
    });
    expect(fallbackGatewayConfig(false)).toEqual({
      base: null,
      relay: false,
      isolated: false,
      selfAddr: null,
      seeds: ALL_SEEDS,
    });
  });

  it("builds serving-node config and cache from a node response", () => {
    const node = { relay: true, isolated: false, advertise: "34.4.210.94:9393" };
    expect(nodeGatewayConfig("https://mirror.example/", false, node)).toEqual({
      base: "https://mirror.example/",
      relay: true,
      isolated: false,
      selfAddr: "34.4.210.94:9393",
      seeds: ["34.4.210.94:9393", "168.138.222.165:9393", "220.145.130.173:9393"],
    });
    expect(nodeGatewayConfig("http://127.0.0.1:9494/", true, { relay: false, isolated: false, advertise: null })).toEqual({
      base: "http://127.0.0.1:9494/",
      relay: false,
      isolated: true,
      selfAddr: "127.0.0.1:9494",
      seeds: ["127.0.0.1:9494"],
    });
    expect(nodeGatewayCache(node)).toEqual({
      advertise: "34.4.210.94:9393",
      relay: true,
      isolated: false,
    });
  });

  it("rejects malformed cached gateway metadata", () => {
    const good = serializeGatewayCache({
      advertise: "34.4.210.94:9393",
      relay: true,
      isolated: false,
    });
    expect(parseGatewayCache(good)).toEqual({
      advertise: "34.4.210.94:9393",
      relay: true,
      isolated: false,
    });
    expect(parseGatewayCache("not json")).toBeNull();
    expect(parseGatewayCache('{"relay":true,"isolated":false,"advertise":"not-an-ip"}')).toBeNull();
    expect(parseGatewayCache('{"relay":"yes","isolated":false}')).toBeNull();
  });
});
