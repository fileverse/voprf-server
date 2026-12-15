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

import { unenrollGateMember } from "./unenroll";

const doc = (over: Record<string, unknown> = {}) => ({
  docId: "doc-1",
  currentEpoch: 5,
  members: [],
  bindings: [],
  revokedIdHashes: [],
  ...over,
});

// A pending grant let a member in before the chain write; the write failed.
// The member must leave the gate with no epoch move and be denylisted so the
// still-valid voucher cannot re-enroll. The pair is signed for the idHash's
// reinstate sequence as the add left it; a later reinstate (Retry) refuses it.
describe("unenroll drops a member whose share never landed, without moving the epoch", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    updateOne.mockResolvedValue({ matchedCount: 1 });
  });

  it("pulls the binding and the commitment, denylists, keeps the reinstate record, leaves currentEpoch alone", async () => {
    findOneLean.mockResolvedValue(
      doc({
        members: ["c1", "c2"],
        bindings: [
          { idHash: "h1", commitment: "c1", role: "view" },
          { idHash: "h2", commitment: "c2", role: "edit" },
        ],
        reinstatedAtEpoch: { h1: 5 },
        reinstateSeq: { h1: 1 },
      })
    );
    expect(await unenrollGateMember("doc-1", "h1", 1)).toEqual({
      kind: "ok",
      wasEdit: false,
      commitment: "c1",
    });
    const [filter, update] = updateOne.mock.calls[0] as [Record<string, unknown>, Record<string, unknown>];
    expect(filter).toEqual({
      docId: "doc-1",
      "reinstateSeq.h1": 1,
      bindings: { $elemMatch: { idHash: "h1", commitment: "c1" } },
    });
    expect(update).toEqual({
      $addToSet: { revokedIdHashes: "h1" },
      $pull: { members: "c1", bindings: { commitment: "c1" } },
    });
    expect(JSON.stringify(update)).not.toContain("currentEpoch");
    expect(JSON.stringify(update)).not.toContain("reinstatedAtEpoch");
  });

  it("refuses a pair signed for an older reinstate sequence (the owner's Retry re-admitted the member), writing nothing", async () => {
    findOneLean.mockResolvedValue(
      doc({
        members: ["c1"],
        bindings: [{ idHash: "h1", commitment: "c1", role: "view" }],
        reinstateSeq: { h1: 2 },
      })
    );
    expect(await unenrollGateMember("doc-1", "h1", 1)).toEqual({
      kind: "reinstated-since",
      reinstateSeq: 2,
    });
    expect(updateOne).not.toHaveBeenCalled();
  });

  it("refuses when a reinstate lands between the read and the write", async () => {
    findOneLean
      .mockResolvedValueOnce(doc({ reinstateSeq: { h1: 1 } }))
      .mockResolvedValueOnce(doc({ reinstateSeq: { h1: 2 } }));
    updateOne.mockResolvedValueOnce({ matchedCount: 0 });
    expect(await unenrollGateMember("doc-1", "h1", 1)).toEqual({
      kind: "reinstated-since",
      reinstateSeq: 2,
    });
    expect(updateOne).toHaveBeenCalledTimes(1);
  });

  it("reports wasEdit for an edit binding so the caller can evict the live editor", async () => {
    findOneLean.mockResolvedValue(
      doc({ members: ["c2"], bindings: [{ idHash: "h2", commitment: "c2", role: "edit" }] })
    );
    expect(await unenrollGateMember("doc-1", "h2", 0)).toEqual({
      kind: "ok",
      wasEdit: true,
      commitment: "c2",
    });
  });

  it("denylists a member who never opened (no binding), pinned against a concurrent first enroll", async () => {
    findOneLean.mockResolvedValue(doc());
    expect(await unenrollGateMember("doc-1", "h9", 0)).toEqual({ kind: "ok", wasEdit: false });
    const [filter, update] = updateOne.mock.calls[0] as [Record<string, unknown>, Record<string, unknown>];
    // A member never reinstated has no sequence entry: 0 and absent both match.
    expect(filter).toEqual({
      docId: "doc-1",
      "reinstateSeq.h9": { $in: [0, null] },
      "bindings.idHash": { $ne: "h9" },
    });
    expect(update).toEqual({ $addToSet: { revokedIdHashes: "h9" } });
  });

  it("re-reads and evicts when a first enroll lands between the read and the write", async () => {
    findOneLean
      .mockResolvedValueOnce(doc())
      .mockResolvedValueOnce(
        doc({ members: ["c3"], bindings: [{ idHash: "h3", commitment: "c3", role: "view" }] })
      );
    updateOne.mockResolvedValueOnce({ matchedCount: 0 }).mockResolvedValueOnce({ matchedCount: 1 });
    expect(await unenrollGateMember("doc-1", "h3", 0)).toEqual({
      kind: "ok",
      wasEdit: false,
      commitment: "c3",
    });
    const [, update] = updateOne.mock.calls[1] as [unknown, Record<string, unknown>];
    expect(update.$pull).toEqual({ members: "c3", bindings: { commitment: "c3" } });
  });

  it("answers unknown-doc for an unregistered doc", async () => {
    findOneLean.mockResolvedValue(null);
    expect(await unenrollGateMember("doc-x", "h1", 0)).toEqual({ kind: "unknown-doc" });
    expect(updateOne).not.toHaveBeenCalled();
  });
});
