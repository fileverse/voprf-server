// Auth for a v2 doc: no file id, so no on-chain file owner to fall back to (TEC-3404).
import { describe, it, expect, vi, beforeEach } from "vitest";
import * as ucans from "@ucans/ucans";
import type { GateDocRecord } from "../../infra/database/models";

const readCollaboratorProxy = vi.fn();
const readCanAdmin = vi.fn();
const readDidOf = vi.fn();
const readIsMember = vi.fn();
vi.mock("../../infra/chain/collaborator-reader", () => ({
  readCollaboratorProxy: (...a: unknown[]) => readCollaboratorProxy(...a),
  readCanAdmin: (...a: unknown[]) => readCanAdmin(...a),
  readCanPublish: vi.fn(),
  readCreatorOf: vi.fn(),
  readDidOf: (...a: unknown[]) => readDidOf(...a),
  readIsMember: (...a: unknown[]) => readIsMember(...a),
}));
const readOnChainOwnerDid = vi.fn();
const readCollaboratorKeyForAddress = vi.fn();
vi.mock("../../infra/chain/portal-reader", () => ({
  readOnChainOwnerDid: (...a: unknown[]) => readOnChainOwnerDid(...a),
  readOnChainPortalOwnerDid: vi.fn(),
  readCollaboratorKeyForAddress: (...a: unknown[]) => readCollaboratorKeyForAddress(...a),
}));
vi.mock("./identity-ucan", () => ({ verifyIdentityUcan: vi.fn() }));

import {
  assertCollaboratorAuthorized,
  assertRegisterAuthorized,
  assertShareAuthorized,
  assertVoucherIssuerAuthorized,
} from "./owner-auth";
import { GateErrorCode } from "../../infra/gate-errors";

const DOC_ID = "doc-1";
const V2_ANCHOR = { chainId: 100, portalAddress: "0xportal" };
const PROXY = "0x0000000000000000000000000000000000000Bb1";
const ACTOR = "0x00000000000000000000000000000000000000A1";
const ACTOR_CHECKSUM = "0x00000000000000000000000000000000000000a1";
const ACTOR_REQUIRED = { code: 403, message: GateErrorCode.ACTOR_ADDRESS_REQUIRED };
const NOT_OWNER = { code: 403, message: GateErrorCode.NOT_DOC_OWNER };

async function mintAdminToken(issuer: ucans.EdKeypair, facts?: Record<string, unknown>): Promise<string> {
  const built = await ucans.build({
    issuer,
    audience: issuer.did(),
    capabilities: [{ with: { scheme: "gate", hierPart: DOC_ID }, can: { namespace: "gate", segments: ["ADMIN"] } }],
    ...(facts ? { facts: [facts] } : {}),
    lifetimeInSeconds: 300,
  });
  return ucans.encode(built);
}

const v2Doc = (): GateDocRecord => ({
  docId: DOC_ID,
  anchorRef: V2_ANCHOR,
  acceptedRoots: [],
  currentEpoch: 0,
  members: [],
  bindings: [],
  revokedIdHashes: [],
  derivation: "v2",
});

beforeEach(() => vi.clearAllMocks());

describe("v2 doc outside a Collaborator workspace", () => {
  beforeEach(() => readCollaboratorProxy.mockResolvedValue(null));

  it("register: a token with no actor fact is refused without any chain read", async () => {
    const owner = await ucans.EdKeypair.create();
    await expect(assertRegisterAuthorized(await mintAdminToken(owner), DOC_ID, V2_ANCHOR, false)).rejects.toMatchObject(ACTOR_REQUIRED);
    expect(readOnChainOwnerDid).not.toHaveBeenCalled();
  });

  it("register: a current portal collaborator with the actor fact passes", async () => {
    const owner = await ucans.EdKeypair.create();
    readCollaboratorKeyForAddress.mockResolvedValue(owner.did());
    await expect(assertRegisterAuthorized(await mintAdminToken(owner, { actorAddress: ACTOR }), DOC_ID, V2_ANCHOR, false)).resolves.toEqual({
      issuerDid: owner.did(),
      collaborator: false,
    });
    expect(readCollaboratorKeyForAddress).toHaveBeenCalledWith(V2_ANCHOR, ACTOR);
  });

  it("admin ops and share: no actor fact is refused, a collaborator passes", async () => {
    const owner = await ucans.EdKeypair.create();
    await expect(assertCollaboratorAuthorized(await mintAdminToken(owner), DOC_ID, V2_ANCHOR)).rejects.toMatchObject(ACTOR_REQUIRED);
    await expect(assertShareAuthorized(await mintAdminToken(owner), DOC_ID, v2Doc(), 0)).rejects.toMatchObject(ACTOR_REQUIRED);
    readCollaboratorKeyForAddress.mockResolvedValue(owner.did());
    await expect(assertShareAuthorized(await mintAdminToken(owner, { actorAddress: ACTOR }), DOC_ID, v2Doc(), 0)).resolves.toBe("full");
  });

  it("voucher: no actor address is refused, a collaborator's passes", async () => {
    const owner = await ucans.EdKeypair.create();
    await expect(assertVoucherIssuerAuthorized(owner.did(), V2_ANCHOR)).rejects.toMatchObject(ACTOR_REQUIRED);
    readCollaboratorKeyForAddress.mockResolvedValue(owner.did());
    await expect(assertVoucherIssuerAuthorized(owner.did(), V2_ANCHOR, ACTOR)).resolves.toBeUndefined();
  });
});

describe("v2 doc in a Collaborator workspace (no file id yet)", () => {
  beforeEach(() => readCollaboratorProxy.mockResolvedValue(PROXY));

  it("register: a live member whose recorded DID is the issuer passes, without reading canAdmin", async () => {
    const member = await ucans.EdKeypair.create();
    readDidOf.mockResolvedValue(member.did());
    readIsMember.mockResolvedValue(true);
    await expect(assertRegisterAuthorized(await mintAdminToken(member, { actorAddress: ACTOR_CHECKSUM }), DOC_ID, V2_ANCHOR, true)).resolves.toEqual({
      issuerDid: member.did(),
      collaborator: true,
    });
    expect(readDidOf).toHaveBeenCalledWith(PROXY, ACTOR);
    expect(readIsMember).toHaveBeenCalledWith(PROXY, ACTOR);
    expect(readCanAdmin).not.toHaveBeenCalled();
  });

  it("register: a removed member, or a DID that is not the member's, is refused", async () => {
    const member = await ucans.EdKeypair.create();
    readDidOf.mockResolvedValue(member.did());
    readIsMember.mockResolvedValue(false);
    await expect(assertRegisterAuthorized(await mintAdminToken(member, { actorAddress: ACTOR }), DOC_ID, V2_ANCHOR, false)).rejects.toMatchObject(NOT_OWNER);
    readDidOf.mockResolvedValue("did:key:other");
    readIsMember.mockResolvedValue(true);
    await expect(assertRegisterAuthorized(await mintAdminToken(member, { actorAddress: ACTOR }), DOC_ID, V2_ANCHOR, false)).rejects.toMatchObject(NOT_OWNER);
  });

  it("register and voucher: no actor address is refused, and a non-address actor too", async () => {
    const member = await ucans.EdKeypair.create();
    await expect(assertRegisterAuthorized(await mintAdminToken(member), DOC_ID, V2_ANCHOR, false)).rejects.toMatchObject(ACTOR_REQUIRED);
    await expect(assertRegisterAuthorized(await mintAdminToken(member, { actorAddress: "not-an-address" }), DOC_ID, V2_ANCHOR, false)).rejects.toMatchObject(ACTOR_REQUIRED);
    await expect(assertVoucherIssuerAuthorized(member.did(), V2_ANCHOR)).rejects.toMatchObject(ACTOR_REQUIRED);
    expect(readDidOf).not.toHaveBeenCalled();
  });

  it("voucher and share: a live member passes by the same rule", async () => {
    const member = await ucans.EdKeypair.create();
    readDidOf.mockResolvedValue(member.did());
    readIsMember.mockResolvedValue(true);
    await expect(assertVoucherIssuerAuthorized(member.did(), V2_ANCHOR, ACTOR)).resolves.toBeUndefined();
    await expect(assertShareAuthorized(await mintAdminToken(member, { actorAddress: ACTOR }), DOC_ID, v2Doc(), 3)).resolves.toBe("full");
    expect(readCanAdmin).not.toHaveBeenCalled();
  });

  it("a record bound to its owning member refuses every other live member until the file id lands", async () => {
    const owner = "0x00000000000000000000000000000000000000E1";
    const member = await ucans.EdKeypair.create();
    readDidOf.mockResolvedValue(member.did());
    readIsMember.mockResolvedValue(true);
    const token = await mintAdminToken(member, { actorAddress: ACTOR });
    // A teammate holding the link: a live member, not the owner.
    await expect(assertRegisterAuthorized(token, DOC_ID, V2_ANCHOR, false, owner)).rejects.toMatchObject(NOT_OWNER);
    await expect(assertCollaboratorAuthorized(token, DOC_ID, V2_ANCHOR, owner)).rejects.toMatchObject(NOT_OWNER);
    await expect(assertShareAuthorized(token, DOC_ID, { ...v2Doc(), ownerAddress: owner.toLowerCase() }, 3)).rejects.toMatchObject(NOT_OWNER);
    await expect(assertVoucherIssuerAuthorized(member.did(), V2_ANCHOR, ACTOR, owner)).rejects.toMatchObject(NOT_OWNER);
    // Refused before any chain read: the pin is on the signed actor address.
    expect(readDidOf).not.toHaveBeenCalled();
    // The owner passes, whatever the address case.
    await expect(assertRegisterAuthorized(token, DOC_ID, V2_ANCHOR, false, ACTOR_CHECKSUM)).resolves.toMatchObject({ collaborator: true });
    await expect(assertCollaboratorAuthorized(token, DOC_ID, V2_ANCHOR, ACTOR)).resolves.toBe(PROXY);
    await expect(assertShareAuthorized(token, DOC_ID, { ...v2Doc(), ownerAddress: ACTOR_CHECKSUM }, 3)).resolves.toBe("full");
    await expect(assertVoucherIssuerAuthorized(member.did(), V2_ANCHOR, ACTOR, ACTOR)).resolves.toBeUndefined();
    // Once the file id lands, canAdmin decides and the pin is not consulted.
    readCanAdmin.mockResolvedValue(true);
    await expect(assertCollaboratorAuthorized(token, DOC_ID, { ...V2_ANCHOR, fileId: 4 }, owner)).resolves.toBe(PROXY);
  });

  it("once the file id lands, canAdmin decides again", async () => {
    const member = await ucans.EdKeypair.create();
    readCanAdmin.mockResolvedValue(false);
    await expect(assertRegisterAuthorized(await mintAdminToken(member, { actorAddress: ACTOR }), DOC_ID, { ...V2_ANCHOR, fileId: 9 }, false)).rejects.toMatchObject(NOT_OWNER);
    expect(readCanAdmin).toHaveBeenCalledWith(PROXY, 9, member.did());
    expect(readIsMember).not.toHaveBeenCalled();
  });
});
