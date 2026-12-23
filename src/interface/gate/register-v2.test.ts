// POST /gate/register with derivation "v2" (TEC-3404): coordinator cross-check, identity rule, takeover.
import type { Request, Response } from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";

const gate = vi.hoisted(() => ({
  assertRegisterAuthorized: vi.fn(),
  getGateDoc: vi.fn(),
  getGateGroup: vi.fn(),
  registerGateDoc: vi.fn(),
  verifyIdentityUcan: vi.fn(),
}));
const coordinator = vi.hoisted(() => ({ readCoordinatorRegistration: vi.fn() }));
vi.mock("../../domain/gate", () => gate);
vi.mock("../../infra/coordinator/registration-reader", () => coordinator);
vi.mock("../../infra/gate-keys", () => ({ getGateMasterKey: () => new Uint8Array(32) }));

import register from "./register";
import { GateErrorCode } from "../../infra/gate-errors";

const PORTAL = "0x00000000000000000000000000000000000000Aa";
const PORTAL_LC = PORTAL.toLowerCase();
const CREATOR = "0x00000000000000000000000000000000000000c1";
const MEMBER = "0x00000000000000000000000000000000000000d1";
const BY_IDENTITY = { identityContract: CREATOR };
const BY_MEMBER = { address: MEMBER };

describe("register v2", () => {
  const handle = register[1] as (req: Request, res: Response) => Promise<void>;
  const json = vi.fn();
  const response = { json } as unknown as Response;
  const body = (overrides: Record<string, unknown> = {}) =>
    ({
      body: {
        docId: "doc",
        derivation: "v2",
        anchorRef: { chainId: 100, portalAddress: PORTAL },
        acceptedRoots: [{ groupRef: "doc", role: "edit" }],
        ownerUcan: "token",
        identityUcan: "proof",
        ...overrides,
      },
    }) as unknown as Request;

  beforeEach(() => {
    vi.resetAllMocks();
    gate.getGateDoc.mockResolvedValue(null);
    gate.registerGateDoc.mockResolvedValue({ kind: "ok", currentEpoch: 0 });
    gate.verifyIdentityUcan.mockResolvedValue({ identityContractAddress: CREATOR });
    gate.assertRegisterAuthorized.mockResolvedValue({ issuerDid: "did", collaborator: false });
    coordinator.readCoordinatorRegistration.mockResolvedValue({ portal: PORTAL_LC, fileId: null, owner: BY_IDENTITY, claimSettled: true });
  });

  it("registers with no file id, the derivation, and the identity binding", async () => {
    await handle(body(), response);
    expect(coordinator.readCoordinatorRegistration).toHaveBeenCalledWith("doc");
    expect(gate.assertRegisterAuthorized).toHaveBeenCalledWith("token", "doc", { chainId: 100, portalAddress: PORTAL_LC }, false, undefined);
    expect(gate.registerGateDoc).toHaveBeenCalledWith(
      "doc",
      { chainId: 100, portalAddress: PORTAL_LC },
      [{ groupRef: "doc", role: "edit" }],
      CREATOR,
      { ifAbsent: undefined, derivation: "v2", replaceForeignAnchor: false }
    );
    expect(json).toHaveBeenCalledWith({ currentEpoch: 0 });
  });

  it("only the identity the coordinator recorded may register the doc", async () => {
    gate.verifyIdentityUcan.mockResolvedValue({ identityContractAddress: "0x00000000000000000000000000000000000000c2" });
    await expect(handle(body(), response)).rejects.toMatchObject({ code: 403, message: GateErrorCode.NOT_DOC_OWNER });
    expect(gate.registerGateDoc).not.toHaveBeenCalled();
  });

  it("refuses when the coordinator has no record, or names another portal, before any auth", async () => {
    coordinator.readCoordinatorRegistration.mockResolvedValue(null);
    await expect(handle(body(), response)).rejects.toMatchObject({ code: 403, message: GateErrorCode.COORDINATOR_PORTAL_MISMATCH });
    coordinator.readCoordinatorRegistration.mockResolvedValue({ portal: "0x00000000000000000000000000000000000000bb" });
    await expect(handle(body(), response)).rejects.toMatchObject({ code: 403, message: GateErrorCode.COORDINATOR_PORTAL_MISMATCH });
    expect(gate.assertRegisterAuthorized).not.toHaveBeenCalled();
    expect(gate.registerGateDoc).not.toHaveBeenCalled();
  });

  it("a coordinator read failure propagates as the reader's 503", async () => {
    coordinator.readCoordinatorRegistration.mockRejectedValue(Object.assign(new Error(GateErrorCode.UPSTREAM_UNAVAILABLE), { code: 503 }));
    await expect(handle(body(), response)).rejects.toMatchObject({ code: 503 });
    expect(gate.registerGateDoc).not.toHaveBeenCalled();
  });

  it("outside a Collaborator workspace the identity binding is required and must resolve", async () => {
    await expect(handle(body({ identityUcan: undefined }), response)).rejects.toMatchObject({ code: 403, message: GateErrorCode.IDENTITY_REQUIRED });
    gate.verifyIdentityUcan.mockResolvedValue(null);
    await expect(handle(body(), response)).rejects.toMatchObject({ code: 403, message: GateErrorCode.IDENTITY_REQUIRED });
    expect(gate.registerGateDoc).not.toHaveBeenCalled();
  });

  it("in a Collaborator workspace no identity binding is needed; the owning member is pinned and stored", async () => {
    coordinator.readCoordinatorRegistration.mockResolvedValue({ portal: PORTAL_LC, fileId: null, owner: BY_MEMBER });
    gate.assertRegisterAuthorized.mockResolvedValue({ issuerDid: "did", collaborator: true });
    await handle(body({ identityUcan: undefined }), response);
    expect(gate.verifyIdentityUcan).not.toHaveBeenCalled();
    expect(gate.assertRegisterAuthorized).toHaveBeenCalledWith("token", "doc", { chainId: 100, portalAddress: PORTAL_LC }, false, MEMBER);
    expect(gate.registerGateDoc.mock.calls[0][3]).toBeUndefined();
    expect(gate.registerGateDoc.mock.calls[0][4]).toMatchObject({ ownerAddress: MEMBER });
  });

  it("in a Collaborator workspace a record the coordinator bound to no member is refused before the file id lands", async () => {
    gate.assertRegisterAuthorized.mockResolvedValue({ issuerDid: "did", collaborator: true });
    await expect(handle(body({ identityUcan: undefined }), response)).rejects.toMatchObject({ code: 403, message: GateErrorCode.NOT_DOC_OWNER });
    expect(gate.registerGateDoc).not.toHaveBeenCalled();
  });

  it("asks the domain to replace a record pinned to another portal, v2 or v1, since the coordinator names this one", async () => {
    gate.getGateDoc.mockResolvedValue({ docId: "doc", derivation: "v2", anchorRef: { chainId: 100, portalAddress: "0x00000000000000000000000000000000000000bb" } });
    await handle(body(), response);
    expect(gate.registerGateDoc.mock.calls[0][4]).toMatchObject({ replaceForeignAnchor: true });
    gate.registerGateDoc.mockClear();
    gate.getGateDoc.mockResolvedValue({ docId: "doc", anchorRef: { chainId: 100, portalAddress: "0x00000000000000000000000000000000000000bb", fileId: 1 } });
    await handle(body(), response);
    expect(gate.registerGateDoc.mock.calls[0][4]).toMatchObject({ replaceForeignAnchor: true });
  });

  it("a takeover waits for a settled claim: a pending one is a retryable 409, a new record is created regardless", async () => {
    coordinator.readCoordinatorRegistration.mockResolvedValue({ portal: PORTAL_LC, fileId: null, owner: BY_IDENTITY, claimSettled: false });
    gate.getGateDoc.mockResolvedValue({ docId: "doc", anchorRef: { chainId: 100, portalAddress: "0x00000000000000000000000000000000000000bb", fileId: 1 } });
    await expect(handle(body(), response)).rejects.toMatchObject({ code: 409, message: GateErrorCode.CLAIM_PENDING });
    expect(gate.registerGateDoc).not.toHaveBeenCalled();
    gate.getGateDoc.mockResolvedValue(null);
    await handle(body(), response);
    expect(gate.registerGateDoc.mock.calls[0][4]).toMatchObject({ replaceForeignAnchor: false });
  });

  it("a record on the same portal is never a takeover", async () => {
    gate.getGateDoc.mockResolvedValue({ docId: "doc", anchorRef: { chainId: 100, portalAddress: PORTAL_LC, fileId: 1 } });
    await handle(body(), response);
    expect(gate.registerGateDoc.mock.calls[0][4]).toMatchObject({ replaceForeignAnchor: false });
  });

  it("a later re-register may land the file id only when the coordinator names the same one", async () => {
    gate.getGateDoc.mockResolvedValue({ docId: "doc", derivation: "v2", anchorRef: { chainId: 100, portalAddress: PORTAL_LC } });
    await expect(handle(body({ anchorRef: { chainId: 100, portalAddress: PORTAL, fileId: 9 } }), response)).rejects.toMatchObject({
      code: 403,
      message: GateErrorCode.COORDINATOR_PORTAL_MISMATCH,
    });
    coordinator.readCoordinatorRegistration.mockResolvedValue({ portal: PORTAL_LC, fileId: 10, owner: BY_IDENTITY });
    await expect(handle(body({ anchorRef: { chainId: 100, portalAddress: PORTAL, fileId: 9 } }), response)).rejects.toMatchObject({ code: 403 });
    expect(gate.registerGateDoc).not.toHaveBeenCalled();
    coordinator.readCoordinatorRegistration.mockResolvedValue({ portal: PORTAL_LC, fileId: 9, owner: BY_IDENTITY });
    await handle(body({ anchorRef: { chainId: 100, portalAddress: PORTAL, fileId: 9 } }), response);
    expect(gate.registerGateDoc.mock.calls[0][1]).toEqual({ chainId: 100, portalAddress: PORTAL_LC, fileId: 9 });
  });

  it("once the file id has landed, a re-register without it is authorized by the landed file id", async () => {
    gate.getGateDoc.mockResolvedValue({ docId: "doc", derivation: "v2", anchorRef: { chainId: 100, portalAddress: PORTAL_LC, fileId: 9 } });
    await handle(body(), response);
    expect(gate.assertRegisterAuthorized).toHaveBeenCalledWith("token", "doc", { chainId: 100, portalAddress: PORTAL_LC, fileId: 9 }, false, undefined);
    // The landed file id is stored already; the domain receives the body's anchor and pins nothing new.
    expect(gate.registerGateDoc.mock.calls[0][1]).toEqual({ chainId: 100, portalAddress: PORTAL_LC });
  });

  it("a landed file id restated in the body needs no coordinator agreement", async () => {
    gate.getGateDoc.mockResolvedValue({ docId: "doc", derivation: "v2", anchorRef: { chainId: 100, portalAddress: PORTAL_LC, fileId: 9 } });
    await handle(body({ anchorRef: { chainId: 100, portalAddress: PORTAL, fileId: 9 } }), response);
    expect(gate.registerGateDoc).toHaveBeenCalled();
  });

  it("an old build's v1 request on a v2 record runs the v2 re-register path: the file id lands when the coordinator names it", async () => {
    gate.getGateDoc.mockResolvedValue({ docId: "doc", derivation: "v2", anchorRef: { chainId: 100, portalAddress: PORTAL_LC } });
    coordinator.readCoordinatorRegistration.mockResolvedValue({ portal: PORTAL_LC, fileId: 9, owner: BY_IDENTITY, claimSettled: true });
    await handle(body({ derivation: undefined, anchorRef: { chainId: 100, portalAddress: PORTAL, fileId: 9 } }), response);
    expect(coordinator.readCoordinatorRegistration).toHaveBeenCalledWith("doc");
    expect(gate.registerGateDoc).toHaveBeenCalledWith(
      "doc",
      { chainId: 100, portalAddress: PORTAL_LC, fileId: 9 },
      expect.anything(),
      CREATOR,
      { ifAbsent: undefined, derivation: "v2", replaceForeignAnchor: false }
    );
    expect(json).toHaveBeenCalledWith({ currentEpoch: 0 });
  });

  it("an old build's v1 request on a v2 record keeps the v2 checks: another file id, or no identity proof, is refused", async () => {
    gate.getGateDoc.mockResolvedValue({ docId: "doc", derivation: "v2", anchorRef: { chainId: 100, portalAddress: PORTAL_LC } });
    coordinator.readCoordinatorRegistration.mockResolvedValue({ portal: PORTAL_LC, fileId: 10, owner: BY_IDENTITY, claimSettled: true });
    await expect(handle(body({ derivation: undefined, anchorRef: { chainId: 100, portalAddress: PORTAL, fileId: 9 } }), response)).rejects.toMatchObject({
      code: 403,
      message: GateErrorCode.COORDINATOR_PORTAL_MISMATCH,
    });
    coordinator.readCoordinatorRegistration.mockResolvedValue({ portal: PORTAL_LC, fileId: 9, owner: BY_IDENTITY, claimSettled: true });
    await expect(
      handle(body({ derivation: undefined, identityUcan: undefined, anchorRef: { chainId: 100, portalAddress: PORTAL, fileId: 9 } }), response)
    ).rejects.toMatchObject({ code: 403, message: GateErrorCode.IDENTITY_REQUIRED });
    expect(gate.registerGateDoc).not.toHaveBeenCalled();
  });

  it("a landed v2 record takes an old build's v1 request that restates the landed file id, and refuses another", async () => {
    gate.getGateDoc.mockResolvedValue({ docId: "doc", derivation: "v2", anchorRef: { chainId: 100, portalAddress: PORTAL_LC, fileId: 9 } });
    gate.registerGateDoc.mockResolvedValue({ kind: "anchor-mismatch" });
    await expect(handle(body({ derivation: undefined, anchorRef: { chainId: 100, portalAddress: PORTAL, fileId: 8 } }), response)).rejects.toMatchObject({
      code: 409,
      message: GateErrorCode.ANCHOR_MISMATCH,
    });
    expect(gate.registerGateDoc.mock.calls[0][4]).toMatchObject({ derivation: "v2" });
    gate.registerGateDoc.mockResolvedValue({ kind: "ok", currentEpoch: 2 });
    await handle(body({ derivation: undefined, anchorRef: { chainId: 100, portalAddress: PORTAL, fileId: 9 } }), response);
    expect(gate.assertRegisterAuthorized).toHaveBeenLastCalledWith("token", "doc", { chainId: 100, portalAddress: PORTAL_LC, fileId: 9 }, false, undefined);
    expect(json).toHaveBeenCalledWith({ currentEpoch: 2 });
  });

  it("v1 requests are untouched: no coordinator read, no identity requirement", async () => {
    await handle(body({ derivation: undefined, identityUcan: undefined, anchorRef: { chainId: 100, portalAddress: PORTAL, fileId: 3 } }), response);
    expect(coordinator.readCoordinatorRegistration).not.toHaveBeenCalled();
    expect(gate.registerGateDoc).toHaveBeenCalledWith(
      "doc",
      { chainId: 100, portalAddress: PORTAL_LC, fileId: 3 },
      expect.anything(),
      undefined,
      { ifAbsent: undefined, derivation: undefined, replaceForeignAnchor: false }
    );
  });
});

describe("register v2 validation", () => {
  const validateBody = register[0] as unknown as (req: Request, res: Response, next: (err?: unknown) => void) => void;
  const run = (body: Record<string, unknown>) =>
    new Promise<unknown>((resolve) => validateBody({ body, params: {}, query: {} } as unknown as Request, {} as Response, resolve));
  const base = { docId: "doc", acceptedRoots: [{ groupRef: "doc", role: "edit" }], ownerUcan: "t" };

  it("v1 requires the file id; v2 does not", async () => {
    expect(await run({ ...base, anchorRef: { chainId: 100, portalAddress: PORTAL } })).toBeTruthy();
    expect(await run({ ...base, derivation: "v2", anchorRef: { chainId: 100, portalAddress: PORTAL } })).toBeUndefined();
    expect(await run({ ...base, derivation: "v2", anchorRef: { chainId: 100, portalAddress: PORTAL, fileId: 2 } })).toBeUndefined();
    expect(await run({ ...base, derivation: "v3", anchorRef: { chainId: 100, portalAddress: PORTAL, fileId: 2 } })).toBeTruthy();
  });
});
