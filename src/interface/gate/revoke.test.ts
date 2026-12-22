import type { Request, RequestHandler, Response } from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { GateErrorCode } from "../../infra/gate-errors";

const gate = vi.hoisted(() => ({
  assertRevokeAuthorized: vi.fn(),
  assertDocOwnerIdentity: vi.fn(),
  getGateDoc: vi.fn(),
  updateOne: vi.fn(),
}));

vi.mock("../../domain/gate/get", () => ({ getGateDoc: gate.getGateDoc }));
vi.mock("../../infra/database/models", () => ({ GateDoc: { updateOne: gate.updateOne } }));
vi.mock("../../domain/gate", async () => ({
  ...gate,
  ...(await vi.importActual<typeof import("../../domain/gate/revoke")>("../../domain/gate/revoke")),
  ...(await vi.importActual<typeof import("../../domain/gate/edit-signature")>("../../domain/gate/edit-signature")),
}));

import revoke from "./revoke";
import { deriveAgentEditHandle, deriveEditHandle } from "../../domain/gate/edit-signature";

describe("gate revoke", () => {
  const docId = "doc-1";
  const idHash = `0x${"a".repeat(64)}`;
  const anchorRef = { chainId: 100, portalAddress: "portal", fileId: 1 };
  const gateDoc = (currentEpoch: number) => ({ anchorRef, currentEpoch, bindings: [] });
  const json = vi.fn();

  async function runRevoke(epoch: unknown) {
    const req = { body: { docId, idHash, epoch, ownerUcan: "owner-token", identityUcan: "identity-proof" } } as Request;
    const res = { json } as unknown as Response;
    await new Promise<void>((resolve, reject) => {
      (revoke[0] as RequestHandler)(req, res, (error) => (error ? reject(error) : resolve()));
    });
    await (revoke[1] as (req: Request, res: Response) => Promise<void>)(req, res);
  }

  beforeEach(() => {
    vi.resetAllMocks();
    gate.getGateDoc.mockResolvedValue(gateDoc(0));
    gate.updateOne.mockResolvedValue({ matchedCount: 1 });
    gate.assertRevokeAuthorized.mockResolvedValue({ capability: "ADMIN", proxy: null });
  });

  it("removes access at epoch zero without advancing the gate", async () => {
    await runRevoke(0);
    expect(gate.assertRevokeAuthorized).toHaveBeenCalledWith(
      "owner-token",
      docId,
      anchorRef,
      { idHash, epoch: 0, addToDenylist: true },
      undefined
    );
    expect(gate.assertDocOwnerIdentity).toHaveBeenCalled();
    expect(gate.updateOne).toHaveBeenCalledWith(expect.objectContaining({ currentEpoch: { $lte: 0 } }), {
      $set: { currentEpoch: 0 },
      $addToSet: { revokedIdHashes: idHash },
    });
    expect(json).toHaveBeenCalledWith({ evictedHandles: [] });
  });

  it("evicts an edit member's handle and its agent's handle", async () => {
    const commitment = "12345";
    gate.getGateDoc.mockResolvedValue({
      ...gateDoc(0),
      members: [commitment],
      bindings: [{ idHash, commitment, role: "edit" }],
    });
    await runRevoke(1);
    expect(json).toHaveBeenCalledWith({
      evictedHandles: [deriveEditHandle(commitment, docId), deriveAgentEditHandle(commitment, docId)],
    });
  });

  it("rejects epoch zero once the gate has advanced", async () => {
    gate.getGateDoc.mockResolvedValue(gateDoc(1));
    await expect(runRevoke(0)).rejects.toMatchObject({ code: 409, message: GateErrorCode.STALE_EPOCH });
    expect(gate.updateOne).not.toHaveBeenCalled();
  });

  it("still requires owner authorization at epoch zero", async () => {
    gate.assertRevokeAuthorized.mockRejectedValue({ code: 403 });
    await expect(runRevoke(0)).rejects.toMatchObject({ code: 403 });
    expect(gate.updateOne).not.toHaveBeenCalled();
  });

  it.each([-1, "0"])("rejects an invalid epoch (%j)", async (epoch) => {
    await expect(runRevoke(epoch)).rejects.toMatchObject({ statusCode: 400 });
    expect(gate.getGateDoc).not.toHaveBeenCalled();
  });
});
