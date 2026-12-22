import type { Request, Response } from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";

const gate = vi.hoisted(() => ({
  assertCollaboratorAuthorized: vi.fn(),
  assertDocOwnerIdentity: vi.fn(),
  attachGroupToDoc: vi.fn(),
  detachGroupFromDoc: vi.fn(),
  getGateDoc: vi.fn(),
  getGateGroup: vi.fn(),
}));
vi.mock("../../domain/gate", async () => ({
  ...gate,
  ...(await vi.importActual<typeof import("../../domain/gate/edit-signature")>("../../domain/gate/edit-signature")),
}));

import { detach } from "./attach";
import { deriveAgentEditHandle, deriveEditHandle } from "../../domain/gate/edit-signature";

describe("POST /gate/doc/:docId/detach eviction", () => {
  const handle = detach[1] as (req: Request, res: Response) => Promise<void>;
  const json = vi.fn();
  const response = { json } as unknown as Response;
  const request = () =>
    ({ params: { docId: "doc-1" }, body: { groupRef: "g1", ownerUcan: "u" } }) as unknown as Request;
  const attachedAs = (role: string) => ({ anchorRef: {}, acceptedRoots: [{ groupRef: "g1", role }] });

  beforeEach(() => {
    vi.resetAllMocks();
    gate.assertCollaboratorAuthorized.mockResolvedValue(null);
    gate.detachGroupFromDoc.mockResolvedValue({ kind: "ok" });
    gate.getGateGroup.mockResolvedValue({ members: ["111", "222"] });
  });

  it("returns each member's handle then its agent's handle for an edit group, and hands them to the detach write", async () => {
    gate.getGateDoc.mockResolvedValue(attachedAs("edit"));
    await handle(request(), response);
    const evictedHandles = [
      deriveEditHandle("111", "doc-1"),
      deriveAgentEditHandle("111", "doc-1"),
      deriveEditHandle("222", "doc-1"),
      deriveAgentEditHandle("222", "doc-1"),
    ];
    expect(gate.detachGroupFromDoc).toHaveBeenCalledWith("doc-1", "g1", evictedHandles);
    expect(json).toHaveBeenCalledWith({ evictedHandles });
  });

  it("returns no handles for a comment group", async () => {
    gate.getGateDoc.mockResolvedValue(attachedAs("comment"));
    await handle(request(), response);
    expect(json).toHaveBeenCalledWith({ evictedHandles: [] });
  });
});
