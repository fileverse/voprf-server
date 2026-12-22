import type { Request, Response } from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";

const gate = vi.hoisted(() => ({
  assertCollaboratorAuthorized: vi.fn(),
  assertDocOwnerIdentity: vi.fn(),
  getGateDoc: vi.fn(),
  relabelMemberRole: vi.fn(),
}));
vi.mock("../../domain/gate", async () => ({
  ...gate,
  ...(await vi.importActual<typeof import("../../domain/gate/edit-signature")>("../../domain/gate/edit-signature")),
}));

import relabel from "./relabel";
import { deriveAgentEditHandle, deriveEditHandle } from "../../domain/gate/edit-signature";

describe("POST /gate/relabel eviction", () => {
  const handle = relabel[1] as (req: Request, res: Response) => Promise<void>;
  const json = vi.fn();
  const response = { json } as unknown as Response;
  const C = "12345";
  const request = (newRole: string) =>
    ({ body: { docId: "doc-1", idHash: "h", newRole, ownerUcan: "u" } }) as unknown as Request;

  beforeEach(() => {
    vi.resetAllMocks();
    gate.getGateDoc.mockResolvedValue({ anchorRef: {} });
    gate.assertCollaboratorAuthorized.mockResolvedValue(null);
  });

  it("returns the handles the domain evicted on a demotion from edit, and passes the doc's owner to the admin check", async () => {
    const evictedHandles = [deriveEditHandle(C, "doc-1"), deriveAgentEditHandle(C, "doc-1")];
    gate.getGateDoc.mockResolvedValue({ anchorRef: {}, ownerAddress: "0xmember" });
    gate.relabelMemberRole.mockResolvedValue({ kind: "ok", wasEdit: true, commitment: C, evictedHandles });
    await handle(request("comment"), response);
    expect(gate.assertCollaboratorAuthorized).toHaveBeenCalledWith("u", "doc-1", {}, "0xmember");
    expect(json).toHaveBeenCalledWith({ evictedHandles });
  });

  it("returns no handles when the member stays an editor", async () => {
    gate.relabelMemberRole.mockResolvedValue({ kind: "ok", wasEdit: true, commitment: C, evictedHandles: [] });
    await handle(request("edit"), response);
    expect(json).toHaveBeenCalledWith({ evictedHandles: [] });
  });
});
