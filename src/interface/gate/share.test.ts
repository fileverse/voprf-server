import type { Request, Response } from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";

const gate = vi.hoisted(() => ({
  assertShareAuthorized: vi.fn(),
  deriveGateShare: vi.fn(),
  getGateDoc: vi.fn(),
}));
vi.mock("../../domain/gate", () => gate);
vi.mock("../../infra/gate-keys", () => ({ getGateMasterKey: () => new Uint8Array(32) }));

import share from "./share";

describe("share response", () => {
  const handle = share[1] as (req: Request, res: Response) => Promise<void>;
  const json = vi.fn();
  const request = { body: { docId: "doc", epoch: 1, ownerUcan: "token" } } as unknown as Request;
  const response = { json } as unknown as Response;

  beforeEach(() => {
    vi.resetAllMocks();
    gate.getGateDoc.mockResolvedValue({ anchorRef: {} });
    gate.deriveGateShare.mockImplementation((_k: unknown, _a: unknown, _e: unknown, role: string) => `${role}-share`);
  });

  it("holds only the view share in the publisher lane", async () => {
    gate.assertShareAuthorized.mockResolvedValue("view");
    await handle(request, response);
    expect(json).toHaveBeenCalledWith({ shares: { view: "view-share" } });
  });

  it("holds all three shares for a full admin", async () => {
    gate.assertShareAuthorized.mockResolvedValue("full");
    await handle(request, response);
    expect(json).toHaveBeenCalledWith({
      shares: { view: "view-share", comment: "comment-share", edit: "edit-share" },
    });
  });
});
