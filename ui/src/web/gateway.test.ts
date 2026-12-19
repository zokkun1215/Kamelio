import { describe, expect, it } from "vitest";
import { classifyGatewayResponse } from "./gateway";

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
    expect(classifyGatewayResponse(200, true, "<!doctype html><html></html>")).toEqual({ kind: "none" });
    expect(classifyGatewayResponse(404, false, "not found")).toEqual({ kind: "none" });
    expect(classifyGatewayResponse(200, true, JSON.stringify({ kamelio: 0 }))).toEqual({ kind: "none" });
  });

  it("retries transient failures and truncated JSON", () => {
    expect(classifyGatewayResponse(502, false, "bad gateway")).toEqual({ kind: "retry" });
    expect(classifyGatewayResponse(503, false, "")).toEqual({ kind: "retry" });
    expect(classifyGatewayResponse(429, false, "slow down")).toEqual({ kind: "retry" });
    expect(classifyGatewayResponse(200, true, "")).toEqual({ kind: "retry" });
    expect(classifyGatewayResponse(200, true, '{"kamelio":1,"gat')).toEqual({ kind: "retry" });
  });
});
