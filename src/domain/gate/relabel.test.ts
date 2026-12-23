// /relabel and /relabel-bulk domain: a demote off edit records the evicted handles by the current epoch
// in the same write; the bulk relabel refuses a member bound at edit (TEC-3404 M2).
import { beforeEach, describe, expect, it, vi } from "vitest";

const findOneLean = vi.fn();
const findOne = vi.fn(() => ({ lean: findOneLean }));
const updateOne = vi.fn();
vi.mock("../../infra/database/models", () => ({
  GateDoc: { findOne: (...a: unknown[]) => findOne(...a), updateOne: (...a: unknown[]) => updateOne(...a) },
}));

import { deriveAgentEditHandle, deriveEditHandle } from "./edit-signature";
import { relabelMemberRole, relabelMembersRole } from "./relabel";

const C = "12345";
const doc = (role: string, currentEpoch = 3) => ({
  docId: "doc-1",
  currentEpoch,
  bindings: [
    { idHash: "h1", commitment: C, role },
    { idHash: "h2", commitment: "777", role: "view" },
  ],
});

describe("relabelMemberRole", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    updateOne.mockResolvedValue({ matchedCount: 1 });
  });

  it("a demote off edit records the member's handles under the current epoch, in the relabel write", async () => {
    findOneLean.mockResolvedValue(doc("edit"));
    const handles = [deriveEditHandle(C, "doc-1"), deriveAgentEditHandle(C, "doc-1")];
    await expect(relabelMemberRole("doc-1", "h1", "comment")).resolves.toEqual({ kind: "ok", wasEdit: true, commitment: C, evictedHandles: handles });
    expect(updateOne).toHaveBeenCalledWith(
      { docId: "doc-1" },
      { $set: { "bindings.$[elem].role": "comment" }, $push: { evictions: { $each: [{ epoch: 3, handles }], $slice: -20 } } },
      { arrayFilters: [{ "elem.commitment": C }] }
    );
  });

  it("a relabel that keeps or grants edit records nothing", async () => {
    findOneLean.mockResolvedValue(doc("edit"));
    await expect(relabelMemberRole("doc-1", "h1", "edit")).resolves.toMatchObject({ evictedHandles: [] });
    findOneLean.mockResolvedValue(doc("view"));
    await expect(relabelMemberRole("doc-1", "h1", "edit")).resolves.toMatchObject({ wasEdit: false, evictedHandles: [] });
    for (const call of updateOne.mock.calls) expect(call[1]).not.toHaveProperty("$push");
  });
});

describe("relabelMembersRole", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    updateOne.mockResolvedValue({ matchedCount: 1 });
  });

  it("skips a commitment bound at edit (it stays at edit) and relabels the rest", async () => {
    findOneLean.mockResolvedValue(doc("edit"));
    await expect(relabelMembersRole("doc-1", ["h2", "h1"], "view")).resolves.toEqual({ kind: "ok", skipped: ["h1"] });
    expect(updateOne).toHaveBeenCalledWith(
      { docId: "doc-1" },
      { $set: { "bindings.$[elem].role": "view" } },
      { arrayFilters: [{ "elem.commitment": { $in: ["777"] } }] }
    );
  });

  it("a lower identifier of a commitment that also holds an edit binding is skipped too", async () => {
    findOneLean.mockResolvedValue({
      ...doc("edit"),
      bindings: [...doc("edit").bindings, { idHash: "h1-low", commitment: C, role: "comment" }],
    });
    await expect(relabelMembersRole("doc-1", ["h1-low"], "view")).resolves.toEqual({ kind: "ok", skipped: ["h1-low"] });
    expect(updateOne).not.toHaveBeenCalled();
  });

  it("moves readers and commenters, commitment-scoped", async () => {
    findOneLean.mockResolvedValue(doc("comment"));
    await expect(relabelMembersRole("doc-1", ["h1", "h2", "unknown"], "view")).resolves.toEqual({ kind: "ok", skipped: [] });
    expect(updateOne).toHaveBeenCalledWith(
      { docId: "doc-1" },
      { $set: { "bindings.$[elem].role": "view" } },
      { arrayFilters: [{ "elem.commitment": { $in: [C, "777"] } }] }
    );
  });
});
