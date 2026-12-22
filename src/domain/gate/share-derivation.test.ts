import { describe, expect, it } from "vitest";
import { deriveDocShare, deriveGateShare, deriveGateShareV2 } from "./share-derivation";

const KEY = Buffer.alloc(32, 7);
const PORTAL = "0x00000000000000000000000000000000000000aa";
const ANCHOR = { chainId: 100, portalAddress: PORTAL, fileId: 7 };

describe("share derivation v2 (TEC-3404)", () => {
  it("v1 is unchanged for a doc with no derivation field", () => {
    const direct = deriveGateShare(KEY, ANCHOR, 3, "view");
    expect(deriveDocShare(KEY, { docId: "doc-1", anchorRef: ANCHOR }, 3, "view")).toBe(direct);
  });

  it("v2 derives from the docId and never from the file id", () => {
    const withFile = deriveGateShareV2(KEY, ANCHOR, "doc-1", 3, "view");
    const withoutFile = deriveGateShareV2(KEY, { chainId: 100, portalAddress: PORTAL }, "doc-1", 3, "view");
    expect(withFile).toBe(withoutFile);
    expect(withFile).not.toBe(deriveGateShare(KEY, ANCHOR, 3, "view"));
    expect(deriveDocShare(KEY, { docId: "doc-1", anchorRef: ANCHOR, derivation: "v2" }, 3, "view")).toBe(withFile);
  });

  it("v2 separates docIds, portals, epochs and roles", () => {
    const base = deriveGateShareV2(KEY, ANCHOR, "doc-1", 3, "view");
    expect(deriveGateShareV2(KEY, ANCHOR, "doc-2", 3, "view")).not.toBe(base);
    expect(deriveGateShareV2(KEY, { ...ANCHOR, portalAddress: "0x00000000000000000000000000000000000000bb" }, "doc-1", 3, "view")).not.toBe(base);
    expect(deriveGateShareV2(KEY, ANCHOR, "doc-1", 4, "view")).not.toBe(base);
    expect(deriveGateShareV2(KEY, ANCHOR, "doc-1", 3, "comment")).not.toBe(base);
  });

  it("v1 refuses a doc with no file id", () => {
    expect(() => deriveGateShare(KEY, { chainId: 100, portalAddress: PORTAL }, 0, "view")).toThrow(/file id/);
    expect(() => deriveGateShareV2(KEY, ANCHOR, "", 0, "view")).toThrow(/empty/);
  });
});
