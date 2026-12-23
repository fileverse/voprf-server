import type { Request, Response } from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";

const gate = vi.hoisted(() => ({
  assertCollaboratorAuthorized: vi.fn(),
  assertDocOwnerIdentity: vi.fn(),
  getGateDoc: vi.fn(),
  relabelMembersRole: vi.fn(),
}));
vi.mock("../../domain/gate", () => gate);

import relabelBulk, { relabelBulkValidation } from "./relabel-bulk";
import { GateErrorCode } from "../../infra/gate-errors";

describe("POST /gate/relabel-bulk", () => {
  const handle = relabelBulk[1] as (req: Request, res: Response) => Promise<void>;
  const json = vi.fn();
  const response = { json } as unknown as Response;
  const request = () => ({ body: { docId: "doc-1", idHashes: ["h"], newRole: "view", ownerUcan: "u" } }) as unknown as Request;

  beforeEach(() => {
    vi.resetAllMocks();
    gate.getGateDoc.mockResolvedValue({ anchorRef: {} });
    gate.assertCollaboratorAuthorized.mockResolvedValue(null);
  });

  it("names the identifiers it skipped (bound at edit) and an empty eviction list", async () => {
    gate.relabelMembersRole.mockResolvedValue({ kind: "ok", skipped: ["h"] });
    await handle(request(), response);
    expect(json).toHaveBeenCalledWith({ evictedHandles: [], skipped: ["h"] });
  });

  it("404 for a doc the gate does not hold", async () => {
    gate.relabelMembersRole.mockResolvedValue({ kind: "unknown-doc" });
    await expect(handle(request(), response)).rejects.toMatchObject({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });
    expect(json).not.toHaveBeenCalled();
  });
});

// /relabel-bulk is changeTier's bulk role switch. Unlike single /relabel it
// emits no eviction handles and no epoch bump, so accepting "edit" here would
// grant edit with no rotation — the schema must reject it.
describe("relabel-bulk validation", () => {
  const validate = (newRole: string) =>
    relabelBulkValidation.body.validate({
      docId: "doc-1",
      idHashes: ["h"],
      newRole,
      ownerUcan: "u",
    });

  it("rejects newRole:edit", () => {
    expect(validate("edit").error).toBeTruthy();
  });

  it("accepts newRole:comment", () => {
    expect(validate("comment").error).toBeFalsy();
  });

  it("accepts newRole:view", () => {
    expect(validate("view").error).toBeFalsy();
  });
});
