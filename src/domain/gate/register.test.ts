import { describe, it, expect, vi, beforeEach } from "vitest";

const findOneLean = vi.fn();
const findOne = vi.fn(() => ({ lean: findOneLean }));
const create = vi.fn();
const findOneAndUpdateLean = vi.fn();
const findOneAndUpdate = vi.fn(() => ({ lean: findOneAndUpdateLean }));

vi.mock("../../infra/database/models", () => ({
  GateDoc: {
    findOne: (...a: unknown[]) => findOne(...a),
    create: (...a: unknown[]) => create(...a),
    findOneAndUpdate: (...a: unknown[]) => findOneAndUpdate(...a),
  },
}));

import { registerGateDoc } from "./register";

const anchor = { chainId: 100, portalAddress: "0xabc", fileId: 7 };
const docOwnRoots = [
  { groupRef: "doc-1", role: "view" },
  { groupRef: "doc-1", role: "comment" },
  { groupRef: "doc-1", role: "edit" },
];

describe("registerGateDoc", () => {
  beforeEach(() => vi.clearAllMocks());

  it("re-register preserves /attach-authored group entries (the group-editor kick regression)", async () => {
    findOneLean.mockResolvedValue({
      docId: "doc-1",
      anchorRef: anchor,
      acceptedRoots: [
        { groupRef: "doc-1", role: "view" },
        { groupRef: "grp-9", role: "edit" },
      ],
      currentEpoch: 3,
    });
    findOneAndUpdateLean.mockResolvedValue({ currentEpoch: 3 });

    const out = await registerGateDoc("doc-1", anchor, docOwnRoots);

    expect(out).toEqual({ kind: "ok", currentEpoch: 3 });
    expect(findOneAndUpdate).toHaveBeenCalledWith(
      { docId: "doc-1" },
      { $set: { acceptedRoots: [...docOwnRoots, { groupRef: "grp-9", role: "edit" }] } },
      { new: true }
    );
  });

  it("drops foreign groupRef entries from the caller's list (attach//detach are the sole authors)", async () => {
    findOneLean.mockResolvedValue({
      docId: "doc-1",
      anchorRef: anchor,
      acceptedRoots: [{ groupRef: "doc-1", role: "view" }],
      currentEpoch: 0,
    });
    findOneAndUpdateLean.mockResolvedValue({ currentEpoch: 0 });

    await registerGateDoc("doc-1", anchor, [
      ...docOwnRoots,
      { groupRef: "grp-injected", role: "edit" },
    ]);

    expect(findOneAndUpdate).toHaveBeenCalledWith(
      { docId: "doc-1" },
      { $set: { acceptedRoots: docOwnRoots } },
      { new: true }
    );
  });

  it("creates at epoch 0 with only doc-own roots", async () => {
    findOneLean.mockResolvedValue(null);
    create.mockResolvedValue(undefined);

    const out = await registerGateDoc("doc-1", anchor, [
      ...docOwnRoots,
      { groupRef: "grp-x", role: "edit" },
    ]);

    expect(out).toEqual({ kind: "ok", currentEpoch: 0 });
    expect(create).toHaveBeenCalledWith({
      docId: "doc-1",
      anchorRef: anchor,
      acceptedRoots: docOwnRoots,
      currentEpoch: 0,
      members: [],
      bindings: [],
    });
  });

  it("captures ownerIdentityContract (lowercased) on first create", async () => {
    findOneLean.mockResolvedValue(null);
    create.mockResolvedValue(undefined);

    await registerGateDoc("doc-1", anchor, docOwnRoots, "0xABCdef0000000000000000000000000000000009");

    expect(create).toHaveBeenCalledWith({
      docId: "doc-1",
      anchorRef: anchor,
      acceptedRoots: docOwnRoots,
      currentEpoch: 0,
      members: [],
      bindings: [],
      ownerIdentityContract: "0xabcdef0000000000000000000000000000000009",
    });
  });

  it("does NOT overwrite ownerIdentityContract on a same-anchor re-register (immutable binding)", async () => {
    findOneLean.mockResolvedValue({
      docId: "doc-1",
      anchorRef: anchor,
      acceptedRoots: [{ groupRef: "doc-1", role: "view" }],
      currentEpoch: 2,
      ownerIdentityContract: "0xoriginal000000000000000000000000000000001",
    });
    findOneAndUpdateLean.mockResolvedValue({ currentEpoch: 2 });

    await registerGateDoc("doc-1", anchor, docOwnRoots, "0xATTACKER00000000000000000000000000000000");

    // The $set carries only acceptedRoots — never ownerIdentityContract.
    expect(findOneAndUpdate).toHaveBeenCalledWith(
      { docId: "doc-1" },
      { $set: { acceptedRoots: docOwnRoots } },
      { new: true }
    );
  });

  it("rejects a different anchor (first-writer-wins)", async () => {
    findOneLean.mockResolvedValue({
      docId: "doc-1",
      anchorRef: { ...anchor, fileId: 99 },
      acceptedRoots: docOwnRoots,
      currentEpoch: 1,
    });

    expect(await registerGateDoc("doc-1", anchor, docOwnRoots)).toEqual({
      kind: "anchor-mismatch",
    });
    expect(findOneAndUpdate).not.toHaveBeenCalled();
  });
});

describe("registerGateDoc v2 (no file id, TEC-3404)", () => {
  const v2Anchor = { chainId: 100, portalAddress: "0xabc" };
  const roots = [{ groupRef: "doc-1", role: "view" }];

  beforeEach(() => vi.clearAllMocks());

  it("creates a v2 record without a file id and with the derivation", async () => {
    findOneLean.mockResolvedValue(null);
    create.mockResolvedValue({});
    const out = await registerGateDoc("doc-1", v2Anchor, roots, "0xCreator", { derivation: "v2" });
    expect(out).toEqual({ kind: "ok", currentEpoch: 0 });
    expect(create).toHaveBeenCalledWith(
      expect.objectContaining({ anchorRef: { chainId: 100, portalAddress: "0xabc" }, derivation: "v2", ownerIdentityContract: "0xcreator" })
    );
    expect(create.mock.calls[0][0].anchorRef).not.toHaveProperty("fileId");
  });

  it("a v1 record refuses a v2 request, and a v2 record refuses a v1 request", async () => {
    findOneLean.mockResolvedValue({ docId: "doc-1", anchorRef: anchor, acceptedRoots: [], currentEpoch: 1 });
    expect(await registerGateDoc("doc-1", v2Anchor, roots, undefined, { derivation: "v2" })).toEqual({ kind: "anchor-mismatch" });
    findOneLean.mockResolvedValue({ docId: "doc-1", anchorRef: v2Anchor, acceptedRoots: [], currentEpoch: 1, derivation: "v2" });
    expect(await registerGateDoc("doc-1", anchor, roots)).toEqual({ kind: "anchor-mismatch" });
    expect(findOneAndUpdate).not.toHaveBeenCalled();
  });

  it("a v2 re-register on the same portal refreshes the roots, and the file id lands once", async () => {
    findOneLean.mockResolvedValue({ docId: "doc-1", anchorRef: v2Anchor, acceptedRoots: [{ groupRef: "grp", role: "edit" }], currentEpoch: 2, derivation: "v2" });
    findOneAndUpdateLean.mockResolvedValue({ currentEpoch: 2 });
    const out = await registerGateDoc("doc-1", { ...v2Anchor, fileId: 9 }, roots, undefined, { derivation: "v2" });
    expect(out).toEqual({ kind: "ok", currentEpoch: 2 });
    expect(findOneAndUpdate).toHaveBeenCalledWith(
      { docId: "doc-1", "anchorRef.fileId": { $exists: false } },
      { $set: { acceptedRoots: [...roots, { groupRef: "grp", role: "edit" }], "anchorRef.fileId": 9 } },
      { new: true }
    );
  });

  it("a landing that loses the race is an anchor mismatch, so the caller re-reads the pinned file id", async () => {
    findOneLean.mockResolvedValue({ docId: "doc-1", anchorRef: v2Anchor, acceptedRoots: roots, currentEpoch: 2, derivation: "v2" });
    findOneAndUpdateLean.mockResolvedValue(null);
    expect(await registerGateDoc("doc-1", { ...v2Anchor, fileId: 9 }, roots, undefined, { derivation: "v2" })).toEqual({ kind: "anchor-mismatch" });
  });

  it("ifAbsent on a v2 record still lands the file id, and nothing else", async () => {
    findOneLean.mockResolvedValue({ docId: "doc-1", anchorRef: v2Anchor, acceptedRoots: roots, currentEpoch: 2, derivation: "v2" });
    findOneAndUpdateLean.mockResolvedValue({ currentEpoch: 2 });
    await registerGateDoc("doc-1", { ...v2Anchor, fileId: 9 }, roots, undefined, { derivation: "v2", ifAbsent: true });
    expect(findOneAndUpdate).toHaveBeenCalledWith({ docId: "doc-1", "anchorRef.fileId": { $exists: false } }, { $set: { "anchorRef.fileId": 9 } }, { new: true });
  });

  it("a landed file id is pinned: another file id is an anchor mismatch", async () => {
    findOneLean.mockResolvedValue({ docId: "doc-1", anchorRef: { ...v2Anchor, fileId: 9 }, acceptedRoots: roots, currentEpoch: 2, derivation: "v2" });
    expect(await registerGateDoc("doc-1", { ...v2Anchor, fileId: 10 }, roots, undefined, { derivation: "v2" })).toEqual({ kind: "anchor-mismatch" });
    expect(await registerGateDoc("doc-1", v2Anchor, roots, undefined, { derivation: "v2" })).toMatchObject({ kind: "ok" });
  });

  it("another portal is a mismatch unless the coordinator moved the id there, then the record is replaced whole from the next epoch", async () => {
    const foreign = { docId: "doc-1", anchorRef: { chainId: 100, portalAddress: "0xdef" }, acceptedRoots: roots, currentEpoch: 4, members: ["1"], derivation: "v2", evictions: [{ epoch: 2, handles: ["h"] }] };
    findOneLean.mockResolvedValue(foreign);
    expect(await registerGateDoc("doc-1", v2Anchor, roots, "0xCreator", { derivation: "v2" })).toEqual({ kind: "anchor-mismatch" });
    expect(findOneAndUpdate).not.toHaveBeenCalled();

    findOneAndUpdateLean.mockResolvedValue({ currentEpoch: 5 });
    const out = await registerGateDoc("doc-1", v2Anchor, roots, "0xCreator", { derivation: "v2", replaceForeignAnchor: true });
    // The epoch continues: the collab server's edit floor for the room only goes up.
    expect(out).toEqual({ kind: "ok", currentEpoch: 5 });
    expect(findOneAndUpdate).toHaveBeenCalledWith(
      { docId: "doc-1", "anchorRef.portalAddress": "0xdef", currentEpoch: 4 },
      {
        $set: {
          anchorRef: v2Anchor,
          acceptedRoots: roots,
          currentEpoch: 5,
          members: [],
          bindings: [],
          revokedIdHashes: [],
          reinstatedAtEpoch: {},
          evictions: [],
          derivation: "v2",
          ownerIdentityContract: "0xcreator",
        },
        $unset: { ownerAddress: "" },
      },
      { new: true }
    );
  });

  it("a takeover also replaces a v1 record on another portal, and stores the owning member in a Collaborator workspace", async () => {
    findOneLean.mockResolvedValue({ docId: "doc-1", anchorRef: { chainId: 100, portalAddress: "0xdef", fileId: 7 }, acceptedRoots: roots, currentEpoch: 0, members: [] });
    findOneAndUpdateLean.mockResolvedValue({ currentEpoch: 1 });
    const out = await registerGateDoc("doc-1", v2Anchor, roots, undefined, { derivation: "v2", replaceForeignAnchor: true, ownerAddress: "0xMEMBER" });
    expect(out).toEqual({ kind: "ok", currentEpoch: 1 });
    expect(findOneAndUpdate).toHaveBeenCalledWith(
      { docId: "doc-1", "anchorRef.portalAddress": "0xdef", currentEpoch: 0 },
      expect.objectContaining({
        $set: expect.objectContaining({ currentEpoch: 1, derivation: "v2", ownerAddress: "0xmember" }),
        $unset: { ownerIdentityContract: "" },
      }),
      { new: true }
    );
    // Without the takeover flag a v1 record still refuses a v2 request.
    findOneAndUpdate.mockClear();
    expect(await registerGateDoc("doc-1", v2Anchor, roots, undefined, { derivation: "v2" })).toEqual({ kind: "anchor-mismatch" });
    expect(findOneAndUpdate).not.toHaveBeenCalled();
  });
});
