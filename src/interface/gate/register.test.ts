import type { Request, Response } from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";

const gate = vi.hoisted(() => ({
  assertRegisterAuthorized: vi.fn(),
  getGateDoc: vi.fn(),
  getGateGroup: vi.fn(),
  registerGateDoc: vi.fn(),
  verifyIdentityUcan: vi.fn(),
}));
vi.mock("../../domain/gate", () => gate);
vi.mock("../../infra/gate-keys", () => ({ getGateMasterKey: () => new Uint8Array(32) }));

import register from "./register";

describe("register identity binding", () => {
  const handle = register[1] as (req: Request, res: Response) => Promise<void>;
  const json = vi.fn();
  const response = { json } as unknown as Response;
  const request = {
    body: {
      docId: "doc",
      anchorRef: { chainId: 1, portalAddress: "0xPortal", fileId: 3 },
      acceptedRoots: [{ groupRef: "doc", role: "edit" }],
      ownerUcan: "token",
      identityUcan: "proof",
    },
  } as unknown as Request;

  beforeEach(() => {
    vi.resetAllMocks();
    gate.getGateDoc.mockResolvedValue(null);
    gate.registerGateDoc.mockResolvedValue({ kind: "created", currentEpoch: 0 });
    gate.verifyIdentityUcan.mockResolvedValue({ identityContractAddress: "creator" });
  });

  it("writes no ownerIdentityContract in a Collaborator workspace", async () => {
    gate.assertRegisterAuthorized.mockResolvedValue({ issuerDid: "did", collaborator: true });
    await handle(request, response);
    expect(gate.verifyIdentityUcan).not.toHaveBeenCalled();
    expect(gate.registerGateDoc.mock.calls[0][3]).toBeUndefined();
  });

  it("captures the binding outside Collaborator workspaces", async () => {
    gate.assertRegisterAuthorized.mockResolvedValue({ issuerDid: "did", collaborator: false });
    await handle(request, response);
    expect(gate.registerGateDoc.mock.calls[0][3]).toBe("creator");
  });
});
