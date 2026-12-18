import { describe, it, expect, vi, beforeEach } from "vitest";
import * as ucans from "@ucans/ucans";
import type { GateDocRecord } from "../../infra/database/models";

const readCollaboratorProxy = vi.fn();
const readCanAdmin = vi.fn();
const readCanPublish = vi.fn();
const readCreatorOf = vi.fn();
const readDidOf = vi.fn();
vi.mock("../../infra/chain/collaborator-reader", () => ({
  readCollaboratorProxy: (...a: unknown[]) => readCollaboratorProxy(...a),
  readCanAdmin: (...a: unknown[]) => readCanAdmin(...a),
  readCanPublish: (...a: unknown[]) => readCanPublish(...a),
  readCreatorOf: (...a: unknown[]) => readCreatorOf(...a),
  readDidOf: (...a: unknown[]) => readDidOf(...a),
}));
const readOnChainOwnerDid = vi.fn();
const readCollaboratorKeyForAddress = vi.fn();
vi.mock("../../infra/chain/portal-reader", () => ({
  readOnChainOwnerDid: (...a: unknown[]) => readOnChainOwnerDid(...a),
  readOnChainPortalOwnerDid: vi.fn(),
  readCollaboratorKeyForAddress: (...a: unknown[]) => readCollaboratorKeyForAddress(...a),
}));
const verifyIdentityUcan = vi.fn();
vi.mock("./identity-ucan", () => ({
  verifyIdentityUcan: (...a: unknown[]) => verifyIdentityUcan(...a),
}));

import {
  assertCollaboratorAuthorized,
  assertDocOwnerIdentity,
  assertRegisterAuthorized,
  assertRevokeAuthorized,
  assertShareAuthorized,
  assertVoucherIssuerAuthorized,
} from "./owner-auth";
import { GateErrorCode } from "../../infra/gate-errors";

const DOC_ID = "doc-1";
const ANCHOR = { chainId: 100, portalAddress: "0xportal", fileId: 7 };
const PROXY = "0x0000000000000000000000000000000000000Bb1";
const ACTOR = "0xactor000000000000000000000000000000000001";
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

beforeEach(() => vi.clearAllMocks());

describe("doc admin checks in a Collaborator workspace", () => {
  it("pass on canAdmin without reading collaboratorKeys", async () => {
    const creator = await ucans.EdKeypair.create();
    readCollaboratorProxy.mockResolvedValue(PROXY);
    readCanAdmin.mockResolvedValue(true);
    await expect(assertCollaboratorAuthorized(await mintAdminToken(creator), DOC_ID, ANCHOR)).resolves.toBe(PROXY);
    expect(readCanAdmin).toHaveBeenCalledWith(PROXY, 7, creator.did());
    expect(readCollaboratorKeyForAddress).not.toHaveBeenCalled();
  });

  it("refuse a member who is not the creator, even with an actor fact naming a collaborator", async () => {
    const member = await ucans.EdKeypair.create();
    readCollaboratorProxy.mockResolvedValue(PROXY);
    readCanAdmin.mockResolvedValue(false);
    readCollaboratorKeyForAddress.mockResolvedValue(member.did());
    const token = await mintAdminToken(member, { actorAddress: ACTOR });
    await expect(assertCollaboratorAuthorized(token, DOC_ID, ANCHOR)).rejects.toMatchObject(NOT_OWNER);
    expect(readCollaboratorKeyForAddress).not.toHaveBeenCalled();
  });

  it("fail closed when proxyOf can't be read", async () => {
    const member = await ucans.EdKeypair.create();
    readCollaboratorProxy.mockRejectedValue(new Error("rpc down"));
    await expect(assertCollaboratorAuthorized(await mintAdminToken(member), DOC_ID, ANCHOR)).rejects.toThrow("rpc down");
    expect(readCollaboratorKeyForAddress).not.toHaveBeenCalled();
    expect(readOnChainOwnerDid).not.toHaveBeenCalled();
  });

  it("use canAdmin for /revoke too", async () => {
    const creator = await ucans.EdKeypair.create();
    readCollaboratorProxy.mockResolvedValue(PROXY);
    readCanAdmin.mockResolvedValue(true);
    const scope = { idHash: "idhash-1", epoch: 4, addToDenylist: true };
    await expect(assertRevokeAuthorized(await mintAdminToken(creator), DOC_ID, ANCHOR, scope)).resolves.toEqual({ capability: "ADMIN", proxy: PROXY });
  });

  it("skip the creator identity binding", async () => {
    readCollaboratorProxy.mockResolvedValue(PROXY);
    const doc: GateDocRecord = {
      docId: DOC_ID,
      anchorRef: ANCHOR,
      acceptedRoots: [],
      currentEpoch: 0,
      members: [],
      bindings: [],
      revokedIdHashes: [],
      ownerIdentityContract: "0xabc0000000000000000000000000000000000001",
    };
    await expect(assertDocOwnerIdentity(undefined, doc, PROXY)).resolves.toBeUndefined();
    expect(verifyIdentityUcan).not.toHaveBeenCalled();
  });

  it("refuse a voucher from a non-admin, whatever its actor fact says", async () => {
    readCollaboratorProxy.mockResolvedValue(PROXY);
    readCanAdmin.mockResolvedValue(false);
    await expect(assertVoucherIssuerAuthorized("did:key:zMember", ANCHOR, ACTOR)).rejects.toMatchObject(NOT_OWNER);
    expect(readCollaboratorKeyForAddress).not.toHaveBeenCalled();
  });
});

describe("Collaborator workspace edge cases", () => {
  const boundDoc = (): GateDocRecord => ({
    docId: DOC_ID,
    anchorRef: ANCHOR,
    acceptedRoots: [],
    currentEpoch: 0,
    members: [],
    bindings: [],
    revokedIdHashes: [],
    ownerIdentityContract: "0xabc0000000000000000000000000000000000001",
  });

  it("deny when canAdmin can't be read", async () => {
    const creator = await ucans.EdKeypair.create();
    readCollaboratorProxy.mockResolvedValue(PROXY);
    readCanAdmin.mockRejectedValue(new Error("rpc down"));
    await expect(assertCollaboratorAuthorized(await mintAdminToken(creator), DOC_ID, ANCHOR)).rejects.toThrow("rpc down");
  });

  it("refuse /revoke from a non-admin and check canAdmin for the issuer", async () => {
    const member = await ucans.EdKeypair.create();
    readCollaboratorProxy.mockResolvedValue(PROXY);
    readCanAdmin.mockResolvedValue(false);
    const scope = { idHash: "idhash-1", epoch: 4, addToDenylist: true };
    await expect(assertRevokeAuthorized(await mintAdminToken(member, { actorAddress: ACTOR }), DOC_ID, ANCHOR, scope)).rejects.toMatchObject(NOT_OWNER);
    expect(readCanAdmin).toHaveBeenCalledWith(PROXY, 7, member.did());
    expect(readCollaboratorKeyForAddress).not.toHaveBeenCalled();
  });

  it("keep the identity binding when the admin check decided there is no proxy, even if proxyOf now answers", async () => {
    const member = await ucans.EdKeypair.create();
    readCollaboratorProxy.mockResolvedValueOnce(null).mockResolvedValue(PROXY);
    readCollaboratorKeyForAddress.mockResolvedValue(member.did());
    const token = await mintAdminToken(member, { actorAddress: ACTOR });
    const doc = boundDoc();
    const mode = await assertCollaboratorAuthorized(token, DOC_ID, ANCHOR);
    expect(mode).toBeNull();
    await expect(assertDocOwnerIdentity(undefined, doc, mode)).rejects.toMatchObject(NOT_OWNER);
    expect(readCollaboratorProxy).toHaveBeenCalledTimes(1);
  });
});

describe("doc admin checks without a proxy", () => {
  it("voucher issuer keeps today's checks", async () => {
    readCollaboratorProxy.mockResolvedValue(null);
    readCollaboratorKeyForAddress.mockResolvedValue("did:key:zMember");
    await expect(assertVoucherIssuerAuthorized("did:key:zMember", ANCHOR, ACTOR)).resolves.toBeUndefined();
    expect(readCollaboratorKeyForAddress).toHaveBeenCalledWith(ANCHOR, ACTOR);
    readOnChainOwnerDid.mockResolvedValue("did:key:zOwner");
    await expect(assertVoucherIssuerAuthorized("did:key:zMember", ANCHOR)).rejects.toMatchObject(NOT_OWNER);
    await expect(assertVoucherIssuerAuthorized("did:key:zOwner", ANCHOR)).resolves.toBeUndefined();
    expect(readCanAdmin).not.toHaveBeenCalled();
  });

  it("keep today's collaboratorKeys check", async () => {
    const member = await ucans.EdKeypair.create();
    readCollaboratorProxy.mockResolvedValue(null);
    readCollaboratorKeyForAddress.mockResolvedValue(member.did());
    const token = await mintAdminToken(member, { actorAddress: ACTOR });
    await expect(assertCollaboratorAuthorized(token, DOC_ID, ANCHOR)).resolves.toBeNull();
    expect(readCollaboratorKeyForAddress).toHaveBeenCalledWith(ANCHOR, ACTOR);
    expect(readCanAdmin).not.toHaveBeenCalled();
  });
});

describe("the publisher lane", () => {
  const AGENT = "0x0000000000000000000000000000000000000A22";
  const MEMBER = "0x0000000000000000000000000000000000000A11";
  const ZERO = "0x0000000000000000000000000000000000000000";
  const doc = (currentEpoch: number): GateDocRecord => ({
    docId: DOC_ID,
    anchorRef: ANCHOR,
    acceptedRoots: [],
    currentEpoch,
    members: [],
    bindings: [],
    revokedIdHashes: [],
  });

  // The file's recorded creator and agent, and the DID each address records.
  const recorded = (creator: { member: string; agent: string }, dids: Record<string, string>) => {
    readCreatorOf.mockResolvedValue(creator);
    readDidOf.mockImplementation(async (_proxy: string, address: string) => dids[address] ?? "");
  };

  beforeEach(() => {
    readCollaboratorProxy.mockResolvedValue(PROXY);
    readCanAdmin.mockResolvedValue(false);
  });

  it("lets the agent that made the file register only a missing record", async () => {
    const agent = await ucans.EdKeypair.create();
    recorded({ member: MEMBER, agent: AGENT }, { [AGENT]: agent.did(), [MEMBER]: "did:key:zCreator" });
    readCanPublish.mockResolvedValue(true);
    const token = await mintAdminToken(agent);
    await expect(assertRegisterAuthorized(token, DOC_ID, ANCHOR, true)).resolves.toEqual({
      issuerDid: agent.did(),
      collaborator: true,
    });
    expect(readCanPublish).toHaveBeenCalledWith(PROXY, 7, AGENT);
    await expect(assertRegisterAuthorized(token, DOC_ID, ANCHOR, false)).rejects.toMatchObject(NOT_OWNER);
  });

  it("gives an admin all three shares", async () => {
    const creator = await ucans.EdKeypair.create();
    readCanAdmin.mockResolvedValue(true);
    await expect(assertShareAuthorized(await mintAdminToken(creator), DOC_ID, doc(2), 9)).resolves.toBe("full");
  });

  it("gives the agent that made the file the view share, up to the current epoch only", async () => {
    const agent = await ucans.EdKeypair.create();
    recorded({ member: MEMBER, agent: AGENT }, { [AGENT]: agent.did(), [MEMBER]: "did:key:zCreator" });
    readCanPublish.mockResolvedValue(true);
    const token = await mintAdminToken(agent);
    await expect(assertShareAuthorized(token, DOC_ID, doc(2), 2)).resolves.toBe("view");
    await expect(assertShareAuthorized(token, DOC_ID, doc(2), 3)).rejects.toMatchObject(NOT_OWNER);
  });

  it("refuses a revoked or paused agent", async () => {
    const agent = await ucans.EdKeypair.create();
    recorded({ member: MEMBER, agent: AGENT }, { [AGENT]: agent.did(), [MEMBER]: "did:key:zCreator" });
    readCanPublish.mockResolvedValue(false);
    await expect(assertShareAuthorized(await mintAdminToken(agent), DOC_ID, doc(2), 2)).rejects.toMatchObject(NOT_OWNER);
    expect(readCanPublish).toHaveBeenCalledWith(PROXY, 7, AGENT);
  });

  it("register refuses the lane with ifAbsent when the agent is inactive or can't publish", async () => {
    const agent = await ucans.EdKeypair.create();
    const token = await mintAdminToken(agent);
    recorded({ member: MEMBER, agent: AGENT }, { [AGENT]: agent.did(), [MEMBER]: "did:key:zCreator" });
    readCanPublish.mockResolvedValue(false);
    await expect(assertRegisterAuthorized(token, DOC_ID, ANCHOR, true)).rejects.toMatchObject(NOT_OWNER);
    expect(readCanPublish).toHaveBeenCalledWith(PROXY, 7, AGENT);
  });

  it("share ignores an actor fact naming a valid collaborator", async () => {
    const member = await ucans.EdKeypair.create();
    readCollaboratorKeyForAddress.mockResolvedValue(member.did());
    recorded({ member: MEMBER, agent: ZERO }, { [MEMBER]: member.did() });
    readCanPublish.mockResolvedValue(false);
    const token = await mintAdminToken(member, { actorAddress: ACTOR });
    await expect(assertShareAuthorized(token, DOC_ID, doc(2), 2)).rejects.toMatchObject(NOT_OWNER);
    expect(readCanPublish).toHaveBeenCalledWith(PROXY, 7, MEMBER);
    expect(readCollaboratorKeyForAddress).not.toHaveBeenCalled();
  });

  it("refuses a member who didn't create the file", async () => {
    const member = await ucans.EdKeypair.create();
    recorded({ member: MEMBER, agent: ZERO }, { [MEMBER]: "did:key:zCreator" });
    await expect(assertShareAuthorized(await mintAdminToken(member), DOC_ID, doc(2), 2)).rejects.toMatchObject(NOT_OWNER);
    expect(readDidOf).toHaveBeenCalledWith(PROXY, MEMBER);
    expect(readDidOf).not.toHaveBeenCalledWith(PROXY, ZERO);
    expect(readCanPublish).not.toHaveBeenCalled();
  });
});

describe("register and share without a proxy", () => {
  const doc: GateDocRecord = {
    docId: DOC_ID,
    anchorRef: ANCHOR,
    acceptedRoots: [],
    currentEpoch: 2,
    members: [],
    bindings: [],
    revokedIdHashes: [],
  };

  beforeEach(() => {
    readCollaboratorProxy.mockResolvedValue(null);
  });

  it("register keeps today's collaboratorKeys check", async () => {
    const member = await ucans.EdKeypair.create();
    readCollaboratorKeyForAddress.mockResolvedValue(member.did());
    const token = await mintAdminToken(member, { actorAddress: ACTOR });
    await expect(assertRegisterAuthorized(token, DOC_ID, ANCHOR, true)).resolves.toEqual({
      issuerDid: member.did(),
      collaborator: false,
    });
    expect(readCollaboratorKeyForAddress).toHaveBeenCalledWith(ANCHOR, ACTOR);
    readCollaboratorKeyForAddress.mockResolvedValue("did:key:zOther");
    await expect(assertRegisterAuthorized(token, DOC_ID, ANCHOR, true)).rejects.toMatchObject(NOT_OWNER);
    expect(readCanAdmin).not.toHaveBeenCalled();
    expect(readCreatorOf).not.toHaveBeenCalled();
  });

  it("share keeps today's collaboratorKeys check and gives all three shares", async () => {
    const member = await ucans.EdKeypair.create();
    readCollaboratorKeyForAddress.mockResolvedValue(member.did());
    const token = await mintAdminToken(member, { actorAddress: ACTOR });
    await expect(assertShareAuthorized(token, DOC_ID, doc, 9)).resolves.toBe("full");
    expect(readCollaboratorKeyForAddress).toHaveBeenCalledWith(ANCHOR, ACTOR);
    readCollaboratorKeyForAddress.mockResolvedValue("did:key:zOther");
    await expect(assertShareAuthorized(token, DOC_ID, doc, 9)).rejects.toMatchObject(NOT_OWNER);
    expect(readCanAdmin).not.toHaveBeenCalled();
    expect(readCreatorOf).not.toHaveBeenCalled();
  });
});

describe("register in a Collaborator workspace when a chain read fails", () => {
  it("denies instead of falling back", async () => {
    const member = await ucans.EdKeypair.create();
    readCollaboratorProxy.mockResolvedValue(PROXY);
    readCanAdmin.mockRejectedValue(new Error("rpc down"));
    const token = await mintAdminToken(member, { actorAddress: ACTOR });
    await expect(assertRegisterAuthorized(token, DOC_ID, ANCHOR, true)).rejects.toThrow("rpc down");
    expect(readCollaboratorKeyForAddress).not.toHaveBeenCalled();
    expect(readCanPublish).not.toHaveBeenCalled();
  });
});
