// POST /gate/release: the previous epoch's read shares ride along (TEC-3404 grace).
import type { Request, Response } from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";

const gate = vi.hoisted(() => ({
  assertProofScope: vi.fn(),
  assertProofValid: vi.fn(),
  assertRootInSet: vi.fn(),
  consumeGateNonce: vi.fn(),
  deriveDocShare: vi.fn(),
  deriveEditHandle: vi.fn(),
  getGateDoc: vi.fn(),
  isEditMember: vi.fn(),
  listLiveNonces: vi.fn(),
  matchNonceByEncodedMessage: vi.fn(),
  mintEditUcan: vi.fn(),
  parseProofShape: vi.fn(),
  resolveAcceptedRoots: vi.fn(),
  verifyEditSignatureAndDeriveCommitment: vi.fn(),
}));
vi.mock("../../domain/gate", () => gate);
vi.mock("../../infra/gate-keys", () => ({ getGateMasterKey: () => Buffer.alloc(32) }));

import release from "./release";

describe("release previous-epoch read shares", () => {
  const handle = release[1] as (req: Request, res: Response) => Promise<void>;
  const json = vi.fn();
  const response = { json } as unknown as Response;
  const proofRequest = { body: { docId: "doc", proof: {} } } as unknown as Request;
  const editRequest = {
    body: { docId: "doc", nonce: "n", publicKey: ["1", "2"], signature: { R8: ["1", "2"], S: "3" } },
  } as unknown as Request;

  beforeEach(() => {
    vi.resetAllMocks();
    gate.deriveDocShare.mockImplementation((_k: unknown, _d: unknown, epoch: number, role: string) => `${role}@${epoch}`);
    gate.parseProofShape.mockReturnValue({ message: "m", merkleTreeRoot: "root" });
    gate.listLiveNonces.mockResolvedValue(["n"]);
    gate.matchNonceByEncodedMessage.mockReturnValue("n");
    gate.consumeGateNonce.mockResolvedValue(true);
    gate.verifyEditSignatureAndDeriveCommitment.mockReturnValue("7");
    gate.isEditMember.mockResolvedValue(true);
    gate.deriveEditHandle.mockReturnValue("h");
    gate.mintEditUcan.mockResolvedValue(null);
  });

  it("a comment member at epoch 2 also gets view and comment for epoch 1", async () => {
    gate.getGateDoc.mockResolvedValue({ docId: "doc", anchorRef: {}, currentEpoch: 2 });
    gate.resolveAcceptedRoots.mockResolvedValue([{ root: "root", role: "comment" }]);
    await handle(proofRequest, response);
    expect(json).toHaveBeenCalledWith({
      shares: { view: "view@2", comment: "comment@2" },
      previous: { epoch: 1, shares: { view: "view@1", comment: "comment@1" } },
    });
  });

  it("a view member gets only the view share for the previous epoch", async () => {
    gate.getGateDoc.mockResolvedValue({ docId: "doc", anchorRef: {}, currentEpoch: 5 });
    gate.resolveAcceptedRoots.mockResolvedValue([{ root: "root", role: "view" }]);
    await handle(proofRequest, response);
    expect(json).toHaveBeenCalledWith({ shares: { view: "view@5" }, previous: { epoch: 4, shares: { view: "view@4" } } });
  });

  it("an edit member never gets a previous edit share", async () => {
    gate.getGateDoc.mockResolvedValue({ docId: "doc", anchorRef: {}, currentEpoch: 1 });
    gate.resolveAcceptedRoots.mockResolvedValue([{ root: "root", role: "edit" }]);
    await handle(proofRequest, response);
    expect(json).toHaveBeenCalledWith({
      shares: { view: "view@1", comment: "comment@1", edit: "edit@1" },
      previous: { epoch: 0, shares: { view: "view@0", comment: "comment@0" } },
    });
    json.mockClear();
    await handle(editRequest, response);
    expect(json).toHaveBeenCalledWith({
      shares: { view: "view@1", comment: "comment@1", edit: "edit@1" },
      previous: { epoch: 0, shares: { view: "view@0", comment: "comment@0" } },
    });
  });

  it("at epoch 0 there is no previous epoch", async () => {
    gate.getGateDoc.mockResolvedValue({ docId: "doc", anchorRef: {}, currentEpoch: 0 });
    gate.resolveAcceptedRoots.mockResolvedValue([{ root: "root", role: "view" }]);
    await handle(proofRequest, response);
    expect(json).toHaveBeenCalledWith({ shares: { view: "view@0" } });
  });
});
