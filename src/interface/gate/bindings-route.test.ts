import type { Request, Response } from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { GateErrorCode } from "../../infra/gate-errors";

const gate = vi.hoisted(() => ({
  assertCollaboratorAuthorized: vi.fn(),
  assertDocOwnerIdentity: vi.fn(),
  getGateDoc: vi.fn(),
}));
vi.mock("../../domain/gate", () => gate);

import bindings from "./bindings";

describe("POST /gate/doc/:docId/bindings", () => {
  const handle = bindings[1] as (req: Request, res: Response) => Promise<void>;
  const json = vi.fn();
  const request = () =>
    ({ params: { docId: "doc-1" }, body: { ownerUcan: "u", identityUcan: "i" } }) as unknown as Request;
  const response = { json } as unknown as Response;

  beforeEach(() => {
    vi.resetAllMocks();
  });

  it("lists idHash and role per binding, never the commitment, under owner auth", async () => {
    const doc = {
      anchorRef: { chainId: 1 },
      currentEpoch: 4,
      bindings: [
        { idHash: "h1", commitment: "c1", role: "view" },
        { idHash: "h2", commitment: "c2", role: "edit" },
      ],
    };
    gate.getGateDoc.mockResolvedValue(doc);
    await handle(request(), response);
    expect(gate.assertCollaboratorAuthorized).toHaveBeenCalledWith("u", "doc-1", { chainId: 1 });
    expect(gate.assertDocOwnerIdentity).toHaveBeenCalledWith("i", doc);
    expect(json).toHaveBeenCalledWith({
      currentEpoch: 4,
      bindings: [
        { idHash: "h1", role: "view" },
        { idHash: "h2", role: "edit" },
      ],
    });
  });

  it("answers 404 for an unregistered doc", async () => {
    gate.getGateDoc.mockResolvedValue(null);
    await expect(handle(request(), response)).rejects.toMatchObject({
      code: 404,
      message: GateErrorCode.DOC_NOT_REGISTERED,
    });
    expect(json).not.toHaveBeenCalled();
  });

  it("returns nothing when the owner token is refused", async () => {
    gate.getGateDoc.mockResolvedValue({ anchorRef: {}, currentEpoch: 0, bindings: [] });
    gate.assertCollaboratorAuthorized.mockRejectedValue({ code: 403, message: GateErrorCode.NOT_DOC_OWNER });
    await expect(handle(request(), response)).rejects.toMatchObject({ code: 403 });
    expect(json).not.toHaveBeenCalled();
  });
});
