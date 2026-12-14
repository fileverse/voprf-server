import type { Request, Response } from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { GateErrorCode } from "../../infra/gate-errors";

const gate = vi.hoisted(() => ({
  assertDocOwnerIdentity: vi.fn(),
  assertUnenrollAuthorized: vi.fn(),
  deriveEditHandle: vi.fn(),
  getGateDoc: vi.fn(),
  unenrollGateMember: vi.fn(),
}));
vi.mock("../../domain/gate", () => gate);

import unenroll from "./unenroll";

describe("POST /gate/unenroll", () => {
  const handle = unenroll[1] as (req: Request, res: Response) => Promise<void>;
  const json = vi.fn();
  const idHash = `0x${"ab".repeat(32)}`;
  const request = () =>
    ({
      body: { docId: "doc-1", idHash, ownerUcan: "u", identityUcan: "i", reinstateSeq: 2 },
    }) as unknown as Request;
  const response = { json } as unknown as Response;

  beforeEach(() => {
    vi.resetAllMocks();
    gate.getGateDoc.mockResolvedValue({ anchorRef: { chainId: 1 } });
  });

  it("binds the identity proof to an unenroll op for this idHash, and the owner token to the body", async () => {
    gate.unenrollGateMember.mockResolvedValue({ kind: "ok", wasEdit: false, commitment: "c1" });
    await handle(request(), response);
    expect(gate.assertUnenrollAuthorized).toHaveBeenCalledWith("u", "doc-1", { chainId: 1 }, {
      idHash,
      reinstateSeq: 2,
    });
    expect(gate.assertDocOwnerIdentity).toHaveBeenCalledWith("i", { anchorRef: { chainId: 1 } }, {
      docId: "doc-1",
      idHash,
      call: "unenroll",
      reinstateSeq: 2,
    });
    expect(gate.unenrollGateMember).toHaveBeenCalledWith("doc-1", idHash, 2);
    expect(json).toHaveBeenCalledWith({ evictedHandles: [] });
  });

  it("answers 409 REINSTATED_SINCE when the owner re-admitted the member after the pair was minted", async () => {
    gate.unenrollGateMember.mockResolvedValue({ kind: "reinstated-since", reinstateSeq: 3 });
    await expect(handle(request(), response)).rejects.toMatchObject({
      code: 409,
      message: GateErrorCode.REINSTATED_SINCE,
    });
    expect(json).not.toHaveBeenCalled();
  });

  it("returns the evicted edit handle for an edit member", async () => {
    gate.unenrollGateMember.mockResolvedValue({ kind: "ok", wasEdit: true, commitment: "c2" });
    gate.deriveEditHandle.mockReturnValue("handle-2");
    await handle(request(), response);
    expect(gate.deriveEditHandle).toHaveBeenCalledWith("c2", "doc-1");
    expect(json).toHaveBeenCalledWith({ evictedHandles: ["handle-2"] });
  });

  it("answers 404 for an unregistered doc before any auth", async () => {
    gate.getGateDoc.mockResolvedValue(null);
    await expect(handle(request(), response)).rejects.toMatchObject({
      code: 404,
      message: GateErrorCode.DOC_NOT_REGISTERED,
    });
    expect(gate.assertUnenrollAuthorized).not.toHaveBeenCalled();
    expect(gate.unenrollGateMember).not.toHaveBeenCalled();
  });

  it("does not run the removal when the owner token is refused", async () => {
    gate.assertUnenrollAuthorized.mockRejectedValue({ code: 403, message: GateErrorCode.OP_SCOPE_MISMATCH });
    await expect(handle(request(), response)).rejects.toMatchObject({ code: 403 });
    expect(gate.unenrollGateMember).not.toHaveBeenCalled();
  });
});
