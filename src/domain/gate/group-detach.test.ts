// /detach domain: an edit group's handles are recorded by the current epoch in the detach write (TEC-3404 M2).
import { beforeEach, describe, expect, it, vi } from "vitest";

const findOneLean = vi.fn();
const findOne = vi.fn(() => ({ lean: findOneLean }));
const updateOne = vi.fn();
vi.mock("../../infra/database/models", () => ({
  GateDoc: { findOne: (...a: unknown[]) => findOne(...a), updateOne: (...a: unknown[]) => updateOne(...a) },
}));

import { detachGroupFromDoc } from "./group-attach";

describe("detachGroupFromDoc", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    updateOne.mockResolvedValue({ matchedCount: 1 });
    findOneLean.mockResolvedValue({ docId: "doc-1", currentEpoch: 2, acceptedRoots: [{ groupRef: "g1", role: "edit" }] });
  });

  it("records the handles it was given under the current epoch, in the same write", async () => {
    await expect(detachGroupFromDoc("doc-1", "g1", ["a", "b"])).resolves.toEqual({ kind: "ok" });
    expect(updateOne).toHaveBeenCalledWith(
      { docId: "doc-1" },
      { $pull: { acceptedRoots: { groupRef: "g1" } }, $push: { evictions: { $each: [{ epoch: 2, handles: ["a", "b"] }], $slice: -20 } } }
    );
  });

  it("records nothing for a group with no edit handles", async () => {
    await detachGroupFromDoc("doc-1", "g1");
    expect(updateOne).toHaveBeenCalledWith({ docId: "doc-1" }, { $pull: { acceptedRoots: { groupRef: "g1" } } });
  });
});
