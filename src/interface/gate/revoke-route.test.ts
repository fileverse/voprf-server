import type { Request, Response } from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { GateErrorCode } from "../../infra/gate-errors";

const gate = vi.hoisted(() => ({
  assertDocOwnerIdentity: vi.fn(),
  assertRevokeAuthorized: vi.fn(),
  deriveEditHandle: vi.fn(),
  deriveAgentEditHandle: vi.fn(),
  getGateDoc: vi.fn(),
  revokeGateMember: vi.fn(),
}));
vi.mock("../../domain/gate", () => gate);

import revoke from "./revoke";

// The route maps each domain outcome to its own answer. A replayed pair after
// a re-invite must be a refusal with its own code: a 200 would read as a
// removal, and STALE_EPOCH is what the callers retry.
describe("POST /gate/revoke outcomes", () => {
  const handle = revoke[1] as (req: Request, res: Response) => Promise<void>;
  const json = vi.fn();
  const request = () =>
    ({
      body: {
        docId: "doc-1",
        idHash: `0x${"ab".repeat(32)}`,
        ownerUcan: "u",
        epoch: 2,
        addToDenylist: true,
      },
    }) as unknown as Request;
  const response = { json } as unknown as Response;

  beforeEach(() => {
    vi.resetAllMocks();
    gate.getGateDoc.mockResolvedValue({ anchorRef: {} });
    gate.assertRevokeAuthorized.mockResolvedValue({ capability: "REVOKE", proxy: null });
  });

  it("answers 409 REINSTATED_SINCE for a replay after a re-invite", async () => {
    gate.revokeGateMember.mockResolvedValue({ kind: "reinstated-since" });
    await expect(handle(request(), response)).rejects.toMatchObject({
      code: 409,
      message: GateErrorCode.REINSTATED_SINCE,
    });
    expect(gate.revokeGateMember).toHaveBeenCalledWith(
      "doc-1", request().body.idHash, 2, true, "REVOKE"
    );
    expect(json).not.toHaveBeenCalled();
  });

  it("still answers 409 STALE_EPOCH for a backwards owner removal", async () => {
    gate.assertRevokeAuthorized.mockResolvedValue({ capability: "ADMIN", proxy: null });
    gate.revokeGateMember.mockResolvedValue({ kind: "stale-epoch" });
    await expect(handle(request(), response)).rejects.toMatchObject({
      code: 409,
      message: GateErrorCode.STALE_EPOCH,
    });
  });

  it("passes the verified owner capability and returns the member's and its agent's handles", async () => {
    gate.assertRevokeAuthorized.mockResolvedValue({ capability: "ADMIN", proxy: null });
    gate.revokeGateMember.mockResolvedValue({
      kind: "ok",
      wasEdit: true,
      commitment: "c",
    });
    gate.deriveEditHandle.mockReturnValue("h");
    gate.deriveAgentEditHandle.mockReturnValue("ah");
    await handle(request(), response);
    expect(gate.revokeGateMember).toHaveBeenCalledWith(
      "doc-1", request().body.idHash, 2, true, "ADMIN"
    );
    expect(gate.deriveEditHandle).toHaveBeenCalledWith("c", "doc-1");
    expect(gate.deriveAgentEditHandle).toHaveBeenCalledWith("c", "doc-1");
    expect(json).toHaveBeenCalledWith({ evictedHandles: ["h", "ah"] });
  });
});
