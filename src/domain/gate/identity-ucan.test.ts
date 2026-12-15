import { describe, it, expect, vi, beforeEach } from "vitest";
import * as ucans from "@ucans/ucans";

const getIdentitySigningDid = vi.fn();
const getGateSigningDid = vi.fn();

vi.mock("../../infra/chain/identity-reader", () => ({
  getIdentitySigningDid: (...a: unknown[]) => getIdentitySigningDid(...a),
}));
vi.mock("../../infra/gate-keys", () => ({
  getGateSigningDid: (...a: unknown[]) => getGateSigningDid(...a),
}));

import { verifyIdentityUcan } from "./identity-ucan";

const GATE_DID = "did:key:z6MkgateAudienceForTest0000000000000000000000";
const IDENTITY_CONTRACT = "0xAbC0000000000000000000000000000000000001";

// A self-signed identity UCAN: issued by the identity's signing key, audienced to the
// gate, carrying identityContractAddress in facts + capability. verifyIdentityUcan resolves
// the on-chain signingDid and requires the token be rooted there.
async function mintIdentityUcan(args: {
  issuer: ucans.EdKeypair;
  audience: string;
  addressInFacts: string;
  addressInCap: string;
  op?: unknown;
  lifetime?: number;
  notBefore?: number;
}): Promise<string> {
  const built = await ucans.build({
    issuer: args.issuer,
    audience: args.audience,
    capabilities: [
      {
        with: { scheme: "identity", hierPart: args.addressInCap.toLowerCase() },
        can: { namespace: "identity", segments: ["PROVE"] },
      },
    ],
    facts: [{ identityContractAddress: args.addressInFacts, ...(args.op !== undefined ? { op: args.op } : {}) }],
    lifetimeInSeconds: args.lifetime ?? 300,
    ...(args.notBefore !== undefined ? { notBefore: args.notBefore } : {}),
  });
  return ucans.encode(built);
}

describe("verifyIdentityUcan", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getGateSigningDid.mockReturnValue(GATE_DID);
  });

  it("returns the lowercased identityContractAddress for a token rooted at the on-chain signingDid", async () => {
    const idKey = await ucans.EdKeypair.create();
    getIdentitySigningDid.mockResolvedValue(idKey.did());
    const token = await mintIdentityUcan({
      issuer: idKey,
      audience: GATE_DID,
      addressInFacts: IDENTITY_CONTRACT,
      addressInCap: IDENTITY_CONTRACT,
    });

    const result = await verifyIdentityUcan(token);
    expect(result).toEqual({ identityContractAddress: IDENTITY_CONTRACT.toLowerCase() });
    expect(getIdentitySigningDid).toHaveBeenCalledWith(IDENTITY_CONTRACT.toLowerCase());
  });

  it("returns null when the token is not rooted at the on-chain signingDid (forged identity)", async () => {
    const idKey = await ucans.EdKeypair.create();
    const attackerKey = await ucans.EdKeypair.create();
    // The chain says the identity's signingDid is idKey, but the token was signed by attackerKey.
    getIdentitySigningDid.mockResolvedValue(idKey.did());
    const token = await mintIdentityUcan({
      issuer: attackerKey,
      audience: GATE_DID,
      addressInFacts: IDENTITY_CONTRACT,
      addressInCap: IDENTITY_CONTRACT,
    });

    expect(await verifyIdentityUcan(token)).toBeNull();
  });

  it("returns null for a token audienced to a different service (no cross-service replay)", async () => {
    const idKey = await ucans.EdKeypair.create();
    getIdentitySigningDid.mockResolvedValue(idKey.did());
    const token = await mintIdentityUcan({
      issuer: idKey,
      audience: "did:key:z6MkSomeOtherServiceAudience00000000000000000",
      addressInFacts: IDENTITY_CONTRACT,
      addressInCap: IDENTITY_CONTRACT,
    });

    expect(await verifyIdentityUcan(token)).toBeNull();
  });

  it("returns null when the capability scope does not match the facts address", async () => {
    const idKey = await ucans.EdKeypair.create();
    getIdentitySigningDid.mockResolvedValue(idKey.did());
    const token = await mintIdentityUcan({
      issuer: idKey,
      audience: GATE_DID,
      addressInFacts: IDENTITY_CONTRACT,
      addressInCap: "0xdead000000000000000000000000000000000000",
    });

    expect(await verifyIdentityUcan(token)).toBeNull();
  });

  it("returns null when the identity contract has no on-chain signingDid", async () => {
    const idKey = await ucans.EdKeypair.create();
    getIdentitySigningDid.mockResolvedValue(null);
    const token = await mintIdentityUcan({
      issuer: idKey,
      audience: GATE_DID,
      addressInFacts: IDENTITY_CONTRACT,
      addressInCap: IDENTITY_CONTRACT,
    });

    expect(await verifyIdentityUcan(token)).toBeNull();
  });

  it("returns null when the gate has no signing DID configured", async () => {
    getGateSigningDid.mockReturnValue(undefined);
    const idKey = await ucans.EdKeypair.create();
    getIdentitySigningDid.mockResolvedValue(idKey.did());
    const token = await mintIdentityUcan({
      issuer: idKey,
      audience: GATE_DID,
      addressInFacts: IDENTITY_CONTRACT,
      addressInCap: IDENTITY_CONTRACT,
    });

    expect(await verifyIdentityUcan(token)).toBeNull();
  });

  it("returns null when no identityContractAddress is present in facts", async () => {
    const idKey = await ucans.EdKeypair.create();
    getIdentitySigningDid.mockResolvedValue(idKey.did());
    const built = await ucans.build({
      issuer: idKey,
      audience: GATE_DID,
      capabilities: [
        {
          with: { scheme: "identity", hierPart: "0x0" },
          can: { namespace: "identity", segments: ["PROVE"] },
        },
      ],
      lifetimeInSeconds: 300,
    });
    expect(await verifyIdentityUcan(ucans.encode(built))).toBeNull();
  });

  // TEC-3404 P2: a proof the owner's device minted for one revoke, presented later by the
  // collab server's worker. The signed `op` fact pins it to that call.
  describe("op-bound proof", () => {
    const OP = { docId: "doc-1", idHash: "idhash-1", epoch: 4 };

    it("an unenroll proof is accepted for a day and refused for a week or with no start time", async () => {
      const idKey = await ucans.EdKeypair.create();
      getIdentitySigningDid.mockResolvedValue(idKey.did());
      const op = { docId: "doc-1", idHash: "idhash-1", call: "unenroll" as const, reinstateSeq: 2 };
      const nbf = Math.floor(Date.now() / 1000) - 60;
      const base = { issuer: idKey, audience: GATE_DID, addressInFacts: IDENTITY_CONTRACT, addressInCap: IDENTITY_CONTRACT, op };
      expect(await verifyIdentityUcan(await mintIdentityUcan({ ...base, lifetime: 24 * 3600, notBefore: nbf }), op)).toEqual({
        identityContractAddress: IDENTITY_CONTRACT.toLowerCase(),
      });
      expect(await verifyIdentityUcan(await mintIdentityUcan({ ...base, lifetime: 7 * 24 * 3600, notBefore: nbf }), op)).toBeNull();
      expect(await verifyIdentityUcan(await mintIdentityUcan({ ...base, lifetime: 3600 }), op)).toBeNull();
    });

    it("is accepted when the route expects the same op", async () => {
      const idKey = await ucans.EdKeypair.create();
      getIdentitySigningDid.mockResolvedValue(idKey.did());
      const token = await mintIdentityUcan({
        issuer: idKey,
        audience: GATE_DID,
        addressInFacts: IDENTITY_CONTRACT,
        addressInCap: IDENTITY_CONTRACT,
        op: OP,
      });
      expect(await verifyIdentityUcan(token, { ...OP })).toEqual({
        identityContractAddress: IDENTITY_CONTRACT.toLowerCase(),
      });
    });

    it("is refused on a route that expects no op (every route but /revoke)", async () => {
      const idKey = await ucans.EdKeypair.create();
      getIdentitySigningDid.mockResolvedValue(idKey.did());
      const token = await mintIdentityUcan({
        issuer: idKey,
        audience: GATE_DID,
        addressInFacts: IDENTITY_CONTRACT,
        addressInCap: IDENTITY_CONTRACT,
        op: OP,
      });
      expect(await verifyIdentityUcan(token)).toBeNull();
      expect(getIdentitySigningDid).not.toHaveBeenCalled();
    });

    it.each([
      ["docId", { ...OP, docId: "doc-2" }],
      ["idHash", { ...OP, idHash: "idhash-2" }],
      ["epoch", { ...OP, epoch: 5 }],
      ["epoch type", { ...OP, epoch: "4" as unknown as number }],
    ])("is refused when the body differs in %s", async (_field, bodyOp) => {
      const idKey = await ucans.EdKeypair.create();
      getIdentitySigningDid.mockResolvedValue(idKey.did());
      const token = await mintIdentityUcan({
        issuer: idKey,
        audience: GATE_DID,
        addressInFacts: IDENTITY_CONTRACT,
        addressInCap: IDENTITY_CONTRACT,
        op: OP,
      });
      expect(await verifyIdentityUcan(token, bodyOp)).toBeNull();
    });

    it("leaves the session proof (no op fact) accepted on a route that expects an op", async () => {
      const idKey = await ucans.EdKeypair.create();
      getIdentitySigningDid.mockResolvedValue(idKey.did());
      const token = await mintIdentityUcan({
        issuer: idKey,
        audience: GATE_DID,
        addressInFacts: IDENTITY_CONTRACT,
        addressInCap: IDENTITY_CONTRACT,
      });
      expect(await verifyIdentityUcan(token, OP)).toEqual({
        identityContractAddress: IDENTITY_CONTRACT.toLowerCase(),
      });
    });
  });
});
