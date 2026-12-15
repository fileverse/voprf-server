import { describe, it, expect, vi, beforeEach } from "vitest";
import * as ucans from "@ucans/ucans";
import type { GateDocRecord } from "../../infra/database/models";

const verifyIdentityUcan = vi.fn();
vi.mock("./identity-ucan", () => ({
  verifyIdentityUcan: (...a: unknown[]) => verifyIdentityUcan(...a),
}));

const readOnChainOwnerDid = vi.fn();
const readCollaboratorKeyForAddress = vi.fn();
vi.mock("../../infra/chain/portal-reader", () => ({
  readOnChainOwnerDid: (...a: unknown[]) => readOnChainOwnerDid(...a),
  readOnChainPortalOwnerDid: vi.fn(),
  readCollaboratorKeyForAddress: (...a: unknown[]) => readCollaboratorKeyForAddress(...a),
}));

import { assertDocOwnerIdentity, assertRevokeAuthorized, assertUnenrollAuthorized } from "./owner-auth";
import { GateErrorCode } from "../../infra/gate-errors";

const OWNER_CONTRACT = "0xabc0000000000000000000000000000000000001";

function doc(overrides: Partial<GateDocRecord> = {}): GateDocRecord {
  return {
    docId: "doc-1",
    anchorRef: { chainId: 100, portalAddress: "0xportal", fileId: 7 },
    acceptedRoots: [],
    currentEpoch: 0,
    members: [],
    bindings: [],
    revokedIdHashes: [],
    ...overrides,
  };
}

describe("assertDocOwnerIdentity", () => {
  beforeEach(() => vi.clearAllMocks());

  it("passes without checking identity for a legacy doc (no ownerIdentityContract)", async () => {
    await expect(assertDocOwnerIdentity("any-ucan", doc())).resolves.toBeUndefined();
    expect(verifyIdentityUcan).not.toHaveBeenCalled();
  });

  it("passes when the identity UCAN resolves to the bound creator contract", async () => {
    verifyIdentityUcan.mockResolvedValue({ identityContractAddress: OWNER_CONTRACT });
    await expect(
      assertDocOwnerIdentity("owner-ucan", doc({ ownerIdentityContract: OWNER_CONTRACT }))
    ).resolves.toBeUndefined();
  });

  it("rejects 403 when the identity UCAN resolves to a different contract", async () => {
    verifyIdentityUcan.mockResolvedValue({ identityContractAddress: "0xdifferent00000000000000000000000000000009" });
    await expect(
      assertDocOwnerIdentity("collaborator-ucan", doc({ ownerIdentityContract: OWNER_CONTRACT }))
    ).rejects.toMatchObject({ code: 403, message: GateErrorCode.NOT_DOC_OWNER });
  });

  it("rejects 403 when a bound doc receives no identity proof (does not call verify)", async () => {
    await expect(
      assertDocOwnerIdentity(undefined, doc({ ownerIdentityContract: OWNER_CONTRACT }))
    ).rejects.toMatchObject({ code: 403, message: GateErrorCode.NOT_DOC_OWNER });
    expect(verifyIdentityUcan).not.toHaveBeenCalled();
  });

  it("rejects 403 when the identity proof fails to verify (returns null)", async () => {
    verifyIdentityUcan.mockResolvedValue(null);
    await expect(
      assertDocOwnerIdentity("bad-ucan", doc({ ownerIdentityContract: OWNER_CONTRACT }))
    ).rejects.toMatchObject({ code: 403, message: GateErrorCode.NOT_DOC_OWNER });
  });

  it("passes the op through to the identity verifier (the /revoke binding)", async () => {
    verifyIdentityUcan.mockResolvedValue({ identityContractAddress: OWNER_CONTRACT });
    const op = { docId: "doc-1", idHash: "idhash-1", epoch: 4 };
    await assertDocOwnerIdentity("owner-ucan", doc({ ownerIdentityContract: OWNER_CONTRACT }), op);
    expect(verifyIdentityUcan).toHaveBeenCalledWith("owner-ucan", op);
  });
});

// TEC-3404 P2: /revoke takes the owner's session token (gate/ADMIN) or the op-scoped token a
// share intent staged for the collab server's worker (gate/REVOKE, facts = the body).
describe("assertUnenrollAuthorized: the op-scoped pair lives a day at most", () => {
  const DOC_ID = "doc-1";
  const ANCHOR = { chainId: 100, portalAddress: "0xportal", fileId: 7 };
  const ACTOR = "0xactor000000000000000000000000000000000001";
  const SCOPE = { idHash: "idhash-1", reinstateSeq: 2 };
  const now = () => Math.floor(Date.now() / 1000);
  const mint = async (issuer: ucans.EdKeypair, opts: { notBefore?: number; lifetime: number }) =>
    ucans.encode(
      await ucans.build({
        issuer,
        audience: issuer.did(),
        capabilities: [{ with: { scheme: "gate", hierPart: DOC_ID }, can: { namespace: "gate", segments: ["UNENROLL"] } }],
        facts: [{ actorAddress: ACTOR, call: "unenroll", ...SCOPE }],
        lifetimeInSeconds: opts.lifetime,
        ...(opts.notBefore !== undefined ? { notBefore: opts.notBefore } : {}),
      })
    );

  beforeEach(() => vi.clearAllMocks());

  it("accepts a pair minted for a day", async () => {
    const owner = await ucans.EdKeypair.create();
    readCollaboratorKeyForAddress.mockResolvedValue(owner.did());
    const token = await mint(owner, { notBefore: now() - 60, lifetime: 24 * 3600 });
    await expect(assertUnenrollAuthorized(token, DOC_ID, ANCHOR, SCOPE)).resolves.toBe("UNENROLL");
  });

  it("refuses a pair minted for seven days, and one with no start time", async () => {
    const owner = await ucans.EdKeypair.create();
    readCollaboratorKeyForAddress.mockResolvedValue(owner.did());
    const week = await mint(owner, { notBefore: now() - 60, lifetime: 7 * 24 * 3600 });
    await expect(assertUnenrollAuthorized(week, DOC_ID, ANCHOR, SCOPE)).rejects.toMatchObject({
      code: 403,
      message: GateErrorCode.OP_SCOPE_MISMATCH,
    });
    const open = await mint(owner, { lifetime: 3600 });
    await expect(assertUnenrollAuthorized(open, DOC_ID, ANCHOR, SCOPE)).rejects.toMatchObject({ code: 403 });
  });

  it("refuses a pair whose facts name another reinstate sequence", async () => {
    const owner = await ucans.EdKeypair.create();
    readCollaboratorKeyForAddress.mockResolvedValue(owner.did());
    const token = await mint(owner, { notBefore: now() - 60, lifetime: 3600 });
    await expect(
      assertUnenrollAuthorized(token, DOC_ID, ANCHOR, { ...SCOPE, reinstateSeq: 3 })
    ).rejects.toMatchObject({ code: 403, message: GateErrorCode.OP_SCOPE_MISMATCH });
  });
});

describe("assertRevokeAuthorized", () => {
  const DOC_ID = "doc-1";
  const ANCHOR = { chainId: 100, portalAddress: "0xportal", fileId: 7 };
  const ACTOR = "0xactor000000000000000000000000000000000001";
  const SCOPE = { idHash: "idhash-1", epoch: 4, addToDenylist: true };

  async function mintOwnerToken(args: {
    issuer: ucans.EdKeypair;
    segment: string;
    hierPart?: string;
    facts?: Record<string, unknown>;
    audience?: string;
  }): Promise<string> {
    const built = await ucans.build({
      issuer: args.issuer,
      audience: args.audience ?? args.issuer.did(),
      capabilities: [
        {
          with: { scheme: "gate", hierPart: args.hierPart ?? DOC_ID },
          can: { namespace: "gate", segments: [args.segment] },
        },
      ],
      ...(args.facts ? { facts: [args.facts] } : {}),
      lifetimeInSeconds: 300,
    });
    return ucans.encode(built);
  }

  beforeEach(() => vi.clearAllMocks());

  it("accepts the session gate/ADMIN token exactly as the other owner ops do", async () => {
    const owner = await ucans.EdKeypair.create();
    readCollaboratorKeyForAddress.mockResolvedValue(owner.did());
    const token = await mintOwnerToken({ issuer: owner, segment: "ADMIN", facts: { actorAddress: ACTOR } });
    await expect(assertRevokeAuthorized(token, DOC_ID, ANCHOR, SCOPE)).resolves.toBe("ADMIN");
    expect(readCollaboratorKeyForAddress).toHaveBeenCalledWith(ANCHOR, ACTOR);
  });

  it("accepts a gate/REVOKE token whose facts equal the body", async () => {
    const owner = await ucans.EdKeypair.create();
    readCollaboratorKeyForAddress.mockResolvedValue(owner.did());
    const token = await mintOwnerToken({ issuer: owner, segment: "REVOKE", facts: { actorAddress: ACTOR, ...SCOPE } });
    await expect(assertRevokeAuthorized(token, DOC_ID, ANCHOR, SCOPE)).resolves.toBe("REVOKE");
  });

  it("falls back to the on-chain owner check for a gate/REVOKE token without an actor fact", async () => {
    const owner = await ucans.EdKeypair.create();
    readOnChainOwnerDid.mockResolvedValue(owner.did());
    const token = await mintOwnerToken({ issuer: owner, segment: "REVOKE", facts: { ...SCOPE } });
    await expect(assertRevokeAuthorized(token, DOC_ID, ANCHOR, SCOPE)).resolves.toBe("REVOKE");
    expect(readCollaboratorKeyForAddress).not.toHaveBeenCalled();
  });

  it.each([
    ["idHash", { ...SCOPE, idHash: "idhash-2" }],
    ["epoch", { ...SCOPE, epoch: 5 }],
    ["epoch type", { ...SCOPE, epoch: "4" as unknown as number }],
    ["addToDenylist", { ...SCOPE, addToDenylist: false }],
  ])("rejects 403 OP_SCOPE_MISMATCH when the body differs from the facts in %s", async (_field, body) => {
    const owner = await ucans.EdKeypair.create();
    readCollaboratorKeyForAddress.mockResolvedValue(owner.did());
    const token = await mintOwnerToken({ issuer: owner, segment: "REVOKE", facts: { actorAddress: ACTOR, ...SCOPE } });
    await expect(assertRevokeAuthorized(token, DOC_ID, ANCHOR, body)).rejects.toMatchObject({
      code: 403,
      message: GateErrorCode.OP_SCOPE_MISMATCH,
    });
    expect(readCollaboratorKeyForAddress).not.toHaveBeenCalled();
  });

  it("rejects 403 MISSING_CAPABILITY for a gate/REVOKE token minted for another doc", async () => {
    const owner = await ucans.EdKeypair.create();
    const token = await mintOwnerToken({ issuer: owner, segment: "REVOKE", hierPart: "doc-2", facts: { ...SCOPE } });
    await expect(assertRevokeAuthorized(token, DOC_ID, ANCHOR, SCOPE)).rejects.toMatchObject({
      code: 403,
      message: GateErrorCode.MISSING_CAPABILITY,
    });
  });

  it("rejects 403 MISSING_CAPABILITY for an INVITE voucher", async () => {
    const owner = await ucans.EdKeypair.create();
    const token = await mintOwnerToken({ issuer: owner, segment: "INVITE", facts: { ...SCOPE } });
    await expect(assertRevokeAuthorized(token, DOC_ID, ANCHOR, SCOPE)).rejects.toMatchObject({
      code: 403,
      message: GateErrorCode.MISSING_CAPABILITY,
    });
  });

  it("rejects 403 NOT_DOC_OWNER when the gate/REVOKE issuer is no longer a collaborator (live chain check)", async () => {
    const owner = await ucans.EdKeypair.create();
    readCollaboratorKeyForAddress.mockResolvedValue("");
    const token = await mintOwnerToken({ issuer: owner, segment: "REVOKE", facts: { actorAddress: ACTOR, ...SCOPE } });
    await expect(assertRevokeAuthorized(token, DOC_ID, ANCHOR, SCOPE)).rejects.toMatchObject({
      code: 403,
      message: GateErrorCode.NOT_DOC_OWNER,
    });
  });

  it("rejects 401 INVALID_UCAN for a token addressed to another service", async () => {
    const owner = await ucans.EdKeypair.create();
    const token = await mintOwnerToken({
      issuer: owner,
      segment: "REVOKE",
      facts: { ...SCOPE },
      audience: "did:key:z6MkSomeOtherServiceAudience00000000000000000",
    });
    await expect(assertRevokeAuthorized(token, DOC_ID, ANCHOR, SCOPE)).rejects.toMatchObject({
      code: 401,
      message: GateErrorCode.INVALID_UCAN,
    });
  });
});
