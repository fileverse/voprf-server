import type { Request, Response } from "express";
import { Identity } from "@semaphore-protocol/identity";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { GateErrorCode } from "../../infra/gate-errors";

const getGateDoc = vi.hoisted(() => vi.fn());
const getGateGroup = vi.hoisted(() => vi.fn());
vi.mock("../../domain/gate/get", () => ({ getGateDoc }));
vi.mock("../../domain/gate/group-get", () => ({ getGateGroup }));

import role from "./role";
import { roleMessage } from "../../domain/gate";

const DOC_ID = "doc-1";
const member = new Identity("role-route-member");
const other = new Identity("role-route-other");
const C = member.commitment.toString();

const sign = (identity: Identity, docId: string, timestamp: number) => {
  const sig = identity.signMessage(roleMessage(docId, timestamp));
  return {
    publicKey: identity.publicKey.map(String),
    timestamp,
    signature: { R8: sig.R8.map(String), S: sig.S.toString() },
  };
};

const doc = (over: Record<string, unknown> = {}) => ({
  docId: DOC_ID,
  currentEpoch: 4,
  members: [],
  bindings: [],
  acceptedRoots: [],
  ...over,
});

describe("POST /gate/doc/:docId/role", () => {
  const handle = role[1] as (req: Request, res: Response) => Promise<void>;
  const json = vi.fn();
  const response = { json } as unknown as Response;
  const now = () => Math.floor(Date.now() / 1000);
  const request = (body: unknown) => ({ params: { docId: DOC_ID }, body }) as unknown as Request;

  beforeEach(() => {
    vi.resetAllMocks();
    getGateDoc.mockResolvedValue(doc());
  });

  it.each([-601, 601])("answers 403 STALE_SIGNATURE at %i s of skew", async (skew) => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      await expect(handle(request(sign(member, DOC_ID, now() + skew)), response)).rejects.toMatchObject({
        code: 403,
        message: GateErrorCode.STALE_SIGNATURE,
      });
    } finally {
      vi.useRealTimers();
    }
    expect(json).not.toHaveBeenCalled();
  });

  it.each([-600, 600])("accepts %i s of skew", async (skew) => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      await handle(request(sign(member, DOC_ID, now() + skew)), response);
    } finally {
      vi.useRealTimers();
    }
    expect(json).toHaveBeenCalledWith({ role: null, currentEpoch: 4 });
  });

  it("answers 404 DOC_NOT_REGISTERED for an unknown doc", async () => {
    getGateDoc.mockResolvedValue(null);
    await expect(handle(request(sign(member, DOC_ID, now())), response)).rejects.toMatchObject({
      code: 404,
      message: GateErrorCode.DOC_NOT_REGISTERED,
    });
  });

  it("answers 403 INVALID_SIGNATURE for a signature over another doc id", async () => {
    await expect(handle(request(sign(member, "doc-2", now())), response)).rejects.toMatchObject({
      code: 403,
      message: GateErrorCode.INVALID_SIGNATURE,
    });
  });

  it("answers 403 INVALID_SIGNATURE when the key belongs to another identity", async () => {
    const body = sign(member, DOC_ID, now());
    const forged = { ...body, publicKey: other.publicKey.map(String) };
    await expect(handle(request(forged), response)).rejects.toMatchObject({
      code: 403,
      message: GateErrorCode.INVALID_SIGNATURE,
    });
  });

  it("answers a null role for a valid stranger", async () => {
    await handle(request(sign(member, DOC_ID, now())), response);
    expect(json).toHaveBeenCalledWith({ role: null, currentEpoch: 4 });
  });

  it("answers comment for a direct commenter", async () => {
    getGateDoc.mockResolvedValue(
      doc({ members: [C], bindings: [{ idHash: "h", commitment: C, role: "comment" }] })
    );
    await handle(request(sign(member, DOC_ID, now())), response);
    expect(json).toHaveBeenCalledWith({ role: "comment", currentEpoch: 4 });
  });

  it("answers edit through an edit group", async () => {
    getGateDoc.mockResolvedValue(doc({ acceptedRoots: [{ groupRef: "g1", role: "edit" }] }));
    getGateGroup.mockResolvedValue({ members: [C] });
    await handle(request(sign(member, DOC_ID, now())), response);
    expect(json).toHaveBeenCalledWith({ role: "edit", currentEpoch: 4 });
  });
});
