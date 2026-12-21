import { describe, expect, it } from "vitest";
import { spaceRouteFromUrl } from "./spaceLink";

const ORIGIN = "https://kamelio.top";

describe("spaceRouteFromUrl", () => {
  it("turns same-origin space share and invite URLs into in-app routes", () => {
    expect(
      spaceRouteFromUrl(
        `https://kamelio.top/#/spaces/room-a?link=${"a".repeat(48)}&k=${"b".repeat(64)}`,
        ORIGIN,
      ),
    ).toBe(`/spaces/room-a?link=${"a".repeat(48)}&k=${"b".repeat(64)}`);
    expect(spaceRouteFromUrl("https://kamelio.top/#/spaces/room-b?invite=inv123", ORIGIN)).toBe(
      "/spaces/room-b?invite=inv123",
    );
    expect(
      spaceRouteFromUrl("http://127.0.0.1:9494/#/spaces/room-c?link=t&k=s", "http://127.0.0.1:9494"),
    ).toBe("/spaces/room-c?link=t&k=s");
  });

  it("rejects other origins, other routes, and malformed space paths", () => {
    expect(
      spaceRouteFromUrl(`https://evil.example/#/spaces/room-a?link=${"a".repeat(48)}&k=b`, ORIGIN),
    ).toBeNull();
    expect(spaceRouteFromUrl("https://kamelio.top/#/spaces/room-a?x=1", "http://kamelio.top")).toBeNull();
    expect(spaceRouteFromUrl("https://kamelio.top/#/spaces", ORIGIN)).toBeNull();
    expect(spaceRouteFromUrl("https://kamelio.top/#/spaces/a/b", ORIGIN)).toBeNull();
    expect(spaceRouteFromUrl("https://kamelio.top/#/u/abc", ORIGIN)).toBeNull();
    expect(spaceRouteFromUrl("https://kamelio.top/#/spaces/%E0%A4%A", ORIGIN)).toBeNull();
    expect(spaceRouteFromUrl("https://kamelio.top/#/spaces/room-a?link=a#extra", ORIGIN)).toBeNull();
  });

  it("keeps only the supported space parameters", () => {
    expect(
      spaceRouteFromUrl("https://kamelio.top/#/spaces/room-a?link=t&k=s&evil=1&invite=i", ORIGIN),
    ).toBe("/spaces/room-a?invite=i&link=t&k=s");
    expect(spaceRouteFromUrl("https://kamelio.top/#/spaces/room-a", ORIGIN)).toBe("/spaces/room-a");
  });
});
