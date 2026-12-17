// Identity-contract proof for gate owner-ops. A gate-audienced UCAN that proves the caller
// controls a specific on-chain identity module: the signed fact + capability carry the
// identityContractAddress, and the token must be rooted at that module's on-chain signingDid.
// Mirrors the collaboration-server C1 verifier (auth.ts verifyIdentityToken), audienced to the
// gate DID so a collab-audienced identity token cannot replay here. Used to bind a doc to its
// creator's identity (assertDocOwnerIdentity), distinguishing individuals behind a shared
// workspace collaborator credential. See docs/architecture/gp-semaphore.md.
import * as ucans from "@ucans/ucans";
import { getIdentitySigningDid } from "../../infra/chain/identity-reader";
import { getGateSigningDid } from "../../infra/gate-keys";

/**
 * One gate operation an identity proof may be bound to (TEC-3404 P2). The owner's device
 * mints a long-lived proof for the revoke a share intent owes after its anchor, and the
 * collab server's worker presents it later with the owner gone. The signed `op` fact pins
 * the proof to that one call: a route that does not expect an op refuses a token carrying
 * one, and /revoke accepts it only when every field equals the request body.
 */
export interface IdentityUcanOp {
  docId: string;
  idHash: string;
  epoch: number;
}

const opMatches = (fact: unknown, expected: IdentityUcanOp): boolean => {
  if (typeof fact !== "object" || fact === null) return false;
  const op = fact as Record<string, unknown>;
  return op.docId === expected.docId && op.idHash === expected.idHash && op.epoch === expected.epoch;
};

export const verifyIdentityUcan = async (
  token: string,
  expectedOp?: IdentityUcanOp
): Promise<{ identityContractAddress: string } | null> => {
  const gateDid = getGateSigningDid();
  if (!gateDid) return null; // identity binding disabled until GATE_SIGNING_KEY is pinned

  try {
    // Peek the signed fact for the claimed identity contract (validate checks the token's own
    // signature + time + audience shape; the rootIssuer cross-check is enforced by verify below).
    const parsed = await ucans.validate(token);
    const fact = ((parsed.payload.fct ?? [])[0] ?? {}) as {
      identityContractAddress?: string;
      op?: unknown;
    };
    const addr = fact.identityContractAddress?.toLowerCase();
    if (!addr || !addr.startsWith("0x")) return null; // fail closed: no signed address

    // Op binding: a proof minted for one revoke is good for that revoke and nothing else.
    // Carries an op but this route expects none → refused. Carries an op that differs from
    // the body → refused. No op fact → the session-scoped proof, accepted as before.
    if (fact.op !== undefined && (!expectedOp || !opMatches(fact.op, expectedOp))) return null;

    // The on-chain read is the anchor — the token must be rooted at the identity module's
    // signingDid, so a caller cannot claim an identity contract they do not control.
    const signingDid = await getIdentitySigningDid(addr);
    if (!signingDid) return null;

    const result = await ucans.verify(token, {
      audience: gateDid,
      requiredCapabilities: [
        {
          capability: {
            with: { scheme: "identity", hierPart: addr },
            can: { namespace: "identity", segments: ["PROVE"] },
          },
          rootIssuer: signingDid,
        },
      ],
    });
    return result.ok ? { identityContractAddress: addr } : null;
  } catch (error) {
    console.error("gate: identity UCAN verification failed:", error);
    return null;
  }
};
