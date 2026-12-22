import { describe, it, expect, vi, beforeEach } from "vitest";

const findOneLean = vi.fn();
const findOne = vi.fn(() => ({ lean: findOneLean }));
const updateOne = vi.fn();

vi.mock("../../infra/database/models", () => ({
  GateDoc: {
    findOne: (...a: unknown[]) => findOne(...a),
    updateOne: (...a: unknown[]) => updateOne(...a),
  },
}));

import { reinstateGateMember } from "./reinstate";
import { revokeGateMember } from "./revoke";

const doc = (over: Record<string, unknown> = {}) => ({
  docId: "doc-1",
  currentEpoch: 5,
  members: [],
  bindings: [],
  revokedIdHashes: [],
  ...over,
});

describe("reinstate records its epoch and a denylisting revoke at or below it is refused (the stored-pair replay)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    updateOne.mockResolvedValue({ matchedCount: 1 });
  });

  it("reinstate lifts the denylist and records the doc's current epoch for that idHash", async () => {
    findOneLean.mockResolvedValue(doc({ revokedIdHashes: ["h1"] }));
    expect(await reinstateGateMember("doc-1", "h1")).toEqual({ kind: "ok" });
    expect(updateOne).toHaveBeenCalledWith(
      { docId: "doc-1" },
      { $pull: { revokedIdHashes: "h1" }, $set: { "reinstatedAtEpoch.h1": 5 } }
    );
  });

  it.each([0, 5])("lets the owner remove an enrolled member at the re-invite epoch %i", async (epoch) => {
    findOneLean.mockResolvedValue(
      doc({
        currentEpoch: epoch,
        reinstatedAtEpoch: { h1: epoch },
        members: ["123"],
        bindings: [{ idHash: "h1", commitment: "123", role: "view" }],
      })
    );
    expect(await revokeGateMember("doc-1", "h1", epoch, true, "ADMIN")).toEqual({
      kind: "ok",
      wasEdit: false,
      evictedHandles: [],
      commitment: "123",
    });
    expect(updateOne).toHaveBeenCalledWith(
      {
        docId: "doc-1",
        currentEpoch: { $lte: epoch },
        bindings: { $elemMatch: { idHash: "h1", commitment: "123" } },
      },
      {
        $set: { currentEpoch: epoch },
        $pull: { members: "123", bindings: { commitment: "123" } },
        $addToSet: { revokedIdHashes: "h1" },
      }
    );
  });

  it("refuses a denylisting worker revoke at the re-invite epoch without touching the doc", async () => {
    findOneLean.mockResolvedValue(doc({ reinstatedAtEpoch: { h1: 5 } }));
    expect(await revokeGateMember("doc-1", "h1", 5, true, "REVOKE")).toEqual({
      kind: "reinstated-since",
      reinstatedAtEpoch: 5,
    });
    expect(updateOne).not.toHaveBeenCalled();
  });

  it("refuses the pair at an epoch below the reinstate too, and reads a Map the way lean() would not give it", async () => {
    findOneLean.mockResolvedValue(
      doc({ currentEpoch: 3, reinstatedAtEpoch: new Map([["h1", 4]]) })
    );
    expect(await revokeGateMember("doc-1", "h1", 4, true)).toEqual({
      kind: "reinstated-since",
      reinstatedAtEpoch: 4,
    });
  });

  it("accepts a new removal minted after the re-invite (epoch above the reinstate), and pins the reinstate record in the atomic write", async () => {
    findOneLean.mockResolvedValue(doc({ reinstatedAtEpoch: { h1: 5 } }));
    expect(await revokeGateMember("doc-1", "h1", 6, true)).toEqual({
      kind: "ok",
      wasEdit: false,
      evictedHandles: [],
      commitment: undefined,
    });
    const [filter, update] = updateOne.mock.calls[0];
    expect(filter.$or).toEqual([
      { "reinstatedAtEpoch.h1": { $exists: false } },
      { "reinstatedAtEpoch.h1": { $lt: 6 } },
    ]);
    expect(update.$addToSet).toEqual({ revokedIdHashes: "h1" });
  });

  it("leaves the mechanical epoch bump (no denylist) alone: it is not a removal of anyone", async () => {
    findOneLean.mockResolvedValue(doc({ reinstatedAtEpoch: { ghost: 5 } }));
    expect(await revokeGateMember("doc-1", "ghost", 5, false)).toEqual({
      kind: "ok",
      wasEdit: false,
      evictedHandles: [],
      commitment: undefined,
    });
    const [filter] = updateOne.mock.calls[0];
    expect(filter.$or).toBeUndefined();
  });

  it("records an editor's handles under the epoch it moved to, in the same atomic write (TEC-3404 M2)", async () => {
    findOneLean.mockResolvedValue(
      doc({ members: ["123"], bindings: [{ idHash: "h1", commitment: "123", role: "edit" }] })
    );
    const outcome = await revokeGateMember("doc-1", "h1", 5, true, "ADMIN");
    expect(outcome.kind).toBe("ok");
    if (outcome.kind !== "ok") throw new Error("unreachable");
    expect(outcome.evictedHandles).toHaveLength(2);
    expect(updateOne).toHaveBeenCalledWith(
      expect.objectContaining({ docId: "doc-1" }),
      expect.objectContaining({
        $push: { evictions: { $each: [{ epoch: 5, handles: outcome.evictedHandles }], $slice: -20 } },
        $pull: { members: "123", bindings: { commitment: "123" } },
      })
    );
  });

  it("an idHash never reinstated is unaffected", async () => {
    findOneLean.mockResolvedValue(doc());
    expect(await revokeGateMember("doc-1", "h2", 5, true)).toEqual({
      kind: "ok",
      wasEdit: false,
      evictedHandles: [],
      commitment: undefined,
    });
  });
});
