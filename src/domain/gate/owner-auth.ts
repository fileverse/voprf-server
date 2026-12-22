// UCAN validation for the gate (§5.1). Tokens are self-audience (aud = iss =
// ownerDid; there is no gate DID), so there's no delegation chain to walk. We use
// the library directly: ucans.validate() covers signature + time + self-audience,
// ucans.verify() does the capability match; only the issuer→on-chain-owner check
// stays manual (it's an external fact the UCAN can't carry).
// Capability shape mirrors the client mint: with {scheme:'gate', hierPart:docId},
// can {namespace:'gate', segments:['ADMIN'|'INVITE'|'REVOKE']}. REVOKE is the op-scoped
// variant /revoke accepts from the collab server's worker (TEC-3404 P2): its signed facts
// name the one call it is good for, and the body must equal them.
import * as ucans from "@ucans/ucans";
import type { Hex } from "viem";
import {
  readOnChainOwnerDid,
  readOnChainPortalOwnerDid,
  readCollaboratorKeyForAddress,
} from "../../infra/chain/portal-reader";
import { readCanAdmin, readCollaboratorProxy } from "../../infra/chain/collaborator-reader";
import { throwError } from "../../infra/error-handler";
import { GateErrorCode } from "../../infra/gate-errors";
import type { GateAnchorRef, GateDocRecord } from "../../infra/database/models";
import { assertCollaboratorAdmin, assertCollaboratorMember, isCollaboratorPublisher } from "./collaborator-auth";
import { verifyIdentityUcan, type IdentityUcanOp } from "./identity-ucan";

export type GateAbilitySegment = "ADMIN" | "INVITE" | "REVOKE" | "AGENT_EDIT";

export interface ValidatedGateUcan {
  issuerDid: string;
  facts: Record<string, unknown>[];
}

type ParsedUcan = Awaited<ReturnType<typeof ucans.validate>>;

/** Signature + time (401 on failure) and self-audience: rejects owner-signed tokens addressed to other services. */
const parseSelfAudiencedUcan = async (token: string): Promise<ParsedUcan> => {
  let parsed: ParsedUcan;
  try {
    parsed = await ucans.validate(token);
  } catch {
    return throwError({ code: 401, message: GateErrorCode.INVALID_UCAN });
  }
  if (parsed.payload.aud !== parsed.payload.iss) {
    return throwError({ code: 401, message: GateErrorCode.INVALID_UCAN });
  }
  return parsed;
};

// Capability check — delegated to @ucans/ucans's own matcher rather than hand-walking
// payload.att. The token is self-signed by the owner (no proofs), so the required
// capability is rooted at the token's OWN issuer (rootIssuer = iss). It is deliberately
// NOT rooted at the on-chain owner: that cross-check stays separate (assertIssuerIs*)
// so a valid-cap/wrong-owner token fails with NOT_DOC_OWNER, not a generic cap error.
// Default equalCanDelegate semantics preserve the old strict match (ADMIN ≠ INVITE,
// exact single segment); the scheme/namespace matching is case-insensitive per the lib.
const holdsCapability = async (
  token: string,
  parsed: ParsedUcan,
  hierPart: string,
  segment: GateAbilitySegment
): Promise<boolean> => {
  const verification = await ucans.verify(token, {
    audience: parsed.payload.aud,
    requiredCapabilities: [
      {
        capability: {
          with: { scheme: "gate", hierPart },
          can: { namespace: "gate", segments: [segment] },
        },
        rootIssuer: parsed.payload.iss,
      },
    ],
  });
  return verification.ok;
};

const toValidated = (parsed: ParsedUcan): ValidatedGateUcan => ({
  issuerDid: parsed.payload.iss,
  facts: (parsed.payload.fct ?? []) as Record<string, unknown>[],
});

export const validateGateUcan = async (
  token: string,
  hierPart: string,
  segment: GateAbilitySegment
): Promise<ValidatedGateUcan> => {
  const parsed = await parseSelfAudiencedUcan(token);
  if (!(await holdsCapability(token, parsed, hierPart, segment))) {
    return throwError({ code: 403, message: GateErrorCode.MISSING_CAPABILITY });
  }
  return toValidated(parsed);
};

/** Capability + LIVE on-chain owner cross-check. Never TOFU, never stored. */
export const assertOwnerAuthorized = async (
  token: string,
  docId: string,
  anchorRef: GateAnchorRef
): Promise<string> => {
  const { issuerDid } = await validateGateUcan(token, docId, "ADMIN");
  await assertIssuerIsOnChainOwner(issuerDid, anchorRef, GateErrorCode.NOT_DOC_OWNER);
  return issuerDid;
};

/**
 * INVITE-path owner cross-check: the voucher issuer must be the doc's live
 * on-chain owner. Split from assertOwnerAuthorized so enroll validates the voucher
 * and Privy token before spending the chain read; callers supply the 403 message.
 */
export const assertIssuerIsOnChainOwner = async (
  issuerDid: string,
  anchorRef: GateAnchorRef,
  message: string
): Promise<void> => {
  // A v2 doc before its chain write has no file owner to read (TEC-3404): the token must
  // have carried the actor address. readOnChainOwnerDid refuses too; this keeps the
  // rule visible where the fallback is chosen.
  if (anchorRef.fileId === undefined) {
    return throwError({ code: 403, message: GateErrorCode.ACTOR_ADDRESS_REQUIRED });
  }
  const ownerDid = await readOnChainOwnerDid(anchorRef);
  if (issuerDid !== ownerDid) {
    throwError({ code: 403, message });
  }
};

/**
 * Read the actor's collaborator address from the UCAN facts. The token is signed
 * by the issuer, so this fact is tamper-bound; the address is then cross-checked
 * against on-chain collaboratorKeys, so a forged address can only ever be the
 * caller's own. Returns undefined when absent (old clients → owner-only fallback).
 */
export const extractActorAddress = (
  facts: Record<string, unknown>[]
): string | undefined => {
  for (const fact of facts) {
    if (typeof fact.actorAddress === "string" && fact.actorAddress.length > 0) {
      return fact.actorAddress;
    }
  }
  return undefined;
};

/** Capability + LIVE on-chain check that the issuer is ANY current portal collaborator. */
export const assertIssuerIsPortalCollaborator = async (
  issuerDid: string,
  anchorRef: GateAnchorRef,
  actorAddress: string,
  message: string
): Promise<void> => {
  const did = await readCollaboratorKeyForAddress(anchorRef, actorAddress);
  // Empty (non-collaborator / removed) or mismatched → reject. Owner is a
  // collaborator too, so this subsumes the old owner check.
  if (did === "" || did !== issuerDid) {
    throwError({ code: 403, message });
  }
};

const assertActorIsCollaborator = async (
  issuerDid: string,
  facts: Record<string, unknown>[],
  anchorRef: GateAnchorRef
): Promise<void> => {
  const actorAddress = extractActorAddress(facts);
  if (!actorAddress) {
    // readOnChainOwnerDid refuses with ACTOR_ADDRESS_REQUIRED when there is no file id to
    // read an owner from (a v2 doc before its chain write, TEC-3404).
    await assertIssuerIsOnChainOwner(issuerDid, anchorRef, GateErrorCode.NOT_DOC_OWNER);
    return;
  }
  await assertIssuerIsPortalCollaborator(issuerDid, anchorRef, actorAddress, GateErrorCode.NOT_DOC_OWNER);
};

// `ownerAddress`: the member the record is bound to (v2 on a Collaborator portal, TEC-3404); until
// the file id lands only that member passes, since canAdmin cannot be read yet.
const assertDocAdmin = async (
  issuerDid: string,
  facts: Record<string, unknown>[],
  anchorRef: GateAnchorRef,
  ownerAddress?: string
): Promise<Hex | null> => {
  const proxy = await readCollaboratorProxy(anchorRef);
  if (proxy) {
    await assertCollaboratorAdmin(proxy, issuerDid, anchorRef, extractActorAddress(facts), ownerAddress);
    return proxy;
  }
  await assertActorIsCollaborator(issuerDid, facts, anchorRef);
  return null;
};

/**
 * INVITE voucher issuer: canAdmin in a Collaborator workspace, otherwise today's checks.
 * Without a file id (v2, TEC-3404) the voucher must carry the actor address: the owning member
 * in a Collaborator workspace, a current portal collaborator elsewhere.
 */
export const assertVoucherIssuerAuthorized = async (
  issuerDid: string,
  anchorRef: GateAnchorRef,
  actorAddress?: string,
  ownerAddress?: string
): Promise<void> => {
  const proxy = await readCollaboratorProxy(anchorRef);
  if (proxy) return assertCollaboratorAdmin(proxy, issuerDid, anchorRef, actorAddress, ownerAddress);
  if (actorAddress) {
    return assertIssuerIsPortalCollaborator(issuerDid, anchorRef, actorAddress, GateErrorCode.NOT_DOC_OWNER);
  }
  return assertIssuerIsOnChainOwner(issuerDid, anchorRef, GateErrorCode.NOT_DOC_OWNER);
};

/**
 * Doc-admin authorization broadened to ANY current portal collaborator
 * (relabel, reinstate, attach, detach; register and share use their own checks below).
 * The actor's collaborator address rides in the signed UCAN facts; we verify collaboratorKeys(actorAddress) === issuerDid.
 * Backward-compat: a token with no actor fact falls back to the owner-only check
 * so pre-rollout clients keep working.
 * In a Collaborator workspace only canAdmin decides and the actor fact is ignored.
 * Returns the proxy that decided the mode (null: not a Collaborator workspace).
 */
export const assertCollaboratorAuthorized = async (
  token: string,
  docId: string,
  anchorRef: GateAnchorRef,
  ownerAddress?: string
): Promise<Hex | null> => {
  const { issuerDid, facts } = await validateGateUcan(token, docId, "ADMIN");
  return assertDocAdmin(issuerDid, facts, anchorRef, ownerAddress);
};

/** Register: canAdmin, or the publisher lane when it only creates a missing record. */
export const assertRegisterAuthorized = async (
  token: string,
  docId: string,
  anchorRef: GateAnchorRef,
  ifAbsent: boolean,
  ownerAddress?: string
): Promise<{ issuerDid: string; collaborator: boolean }> => {
  const { issuerDid, facts } = await validateGateUcan(token, docId, "ADMIN");
  const proxy = await readCollaboratorProxy(anchorRef);
  if (!proxy) {
    await assertActorIsCollaborator(issuerDid, facts, anchorRef);
    return { issuerDid, collaborator: false };
  }
  if (anchorRef.fileId === undefined) {
    // v2 before the chain write: the member the coordinator named as owner (the publisher lane is per file).
    await assertCollaboratorMember(proxy, issuerDid, extractActorAddress(facts), ownerAddress);
    return { issuerDid, collaborator: true };
  }
  if (await readCanAdmin(proxy, anchorRef.fileId, issuerDid)) return { issuerDid, collaborator: true };
  if (ifAbsent && (await isCollaboratorPublisher(proxy, issuerDid, anchorRef))) {
    return { issuerDid, collaborator: true };
  }
  return throwError({ code: 403, message: GateErrorCode.NOT_DOC_OWNER });
};

export type ShareAccess = "full" | "view";

/** Share: all three shares for canAdmin; the publisher lane gets the view share up to the current epoch. */
export const assertShareAuthorized = async (
  token: string,
  docId: string,
  doc: GateDocRecord,
  epoch: number
): Promise<ShareAccess> => {
  const { issuerDid, facts } = await validateGateUcan(token, docId, "ADMIN");
  const proxy = await readCollaboratorProxy(doc.anchorRef);
  if (!proxy) {
    await assertActorIsCollaborator(issuerDid, facts, doc.anchorRef);
    return "full";
  }
  if (doc.anchorRef.fileId === undefined) {
    await assertCollaboratorMember(proxy, issuerDid, extractActorAddress(facts), doc.ownerAddress);
    return "full";
  }
  if (await readCanAdmin(proxy, doc.anchorRef.fileId, issuerDid)) return "full";
  if (epoch <= doc.currentEpoch && (await isCollaboratorPublisher(proxy, issuerDid, doc.anchorRef))) {
    return "view";
  }
  return throwError({ code: 403, message: GateErrorCode.NOT_DOC_OWNER });
};

/** The body of one /revoke, as the op-scoped token's facts must restate it. */
export interface RevokeCallScope {
  idHash: string;
  epoch: number;
  addToDenylist: boolean;
}

const factsBindRevoke = (facts: Record<string, unknown>[], scope: RevokeCallScope): boolean =>
  facts.some(
    (fact) =>
      fact.idHash === scope.idHash && fact.epoch === scope.epoch && fact.addToDenylist === scope.addToDenylist
  );

/**
 * /revoke authorization (TEC-3404 P2). Two token shapes are accepted on one parse:
 *  - gate/ADMIN: the session token the owner's tab mints today; authorized exactly as
 *    assertCollaboratorAuthorized.
 *  - gate/REVOKE: the op-scoped token the owner's device staged on a share intent for the
 *    collab server's worker to present after the anchor. Its signed facts (idHash, epoch,
 *    addToDenylist) must equal the request body; the capability's hierPart already pins the
 *    docId. A mismatch is 403 OP_SCOPE_MISMATCH: the token is real, it is just not for this call.
 * Both shapes then pass the same LIVE on-chain collaborator/owner cross-check, so a staged
 * token stops working the moment its issuer is no longer a collaborator (in a Collaborator
 * workspace: no longer passes canAdmin). Returns the token's capability and the proxy that
 * decided the mode (null: not a Collaborator workspace).
 */
export const assertRevokeAuthorized = async (
  token: string,
  docId: string,
  anchorRef: GateAnchorRef,
  scope: RevokeCallScope,
  ownerAddress?: string
): Promise<{ capability: "ADMIN" | "REVOKE"; proxy: Hex | null }> => {
  const parsed = await parseSelfAudiencedUcan(token);
  const capability = (await holdsCapability(token, parsed, docId, "ADMIN"))
    ? "ADMIN"
    : "REVOKE";
  if (capability === "REVOKE") {
    if (!(await holdsCapability(token, parsed, docId, "REVOKE"))) {
      return throwError({ code: 403, message: GateErrorCode.MISSING_CAPABILITY });
    }
    if (!factsBindRevoke(toValidated(parsed).facts, scope)) {
      return throwError({ code: 403, message: GateErrorCode.OP_SCOPE_MISMATCH });
    }
  }
  const { issuerDid, facts } = toValidated(parsed);
  const proxy = await assertDocAdmin(issuerDid, facts, anchorRef, ownerAddress);
  return { capability, proxy };
};

/**
 * Group-INVITE-path owner cross-check: the group voucher issuer must be the live
 * on-chain PORTAL owner (personal: the user; team: the workspace ASA). Mirrors
 * assertIssuerIsOnChainOwner but reads the portal owner, not a file owner.
 */
export const assertIssuerIsOnChainPortalOwner = async (
  issuerDid: string,
  anchorRef: GateAnchorRef,
  message: string
): Promise<void> => {
  const ownerDid = await readOnChainPortalOwnerDid(anchorRef);
  if (issuerDid !== ownerDid) {
    throwError({ code: 403, message });
  }
};

/**
 * Doc-CREATOR identity cross-check, layered on top of assertCollaboratorAuthorized. A
 * team's collaborators share one on-chain credential, so collaborator-auth alone lets ANY
 * member run a doc's owner-ops; this narrows the doc-scoped ops to the individual whose
 * identity contract was bound at first register. The caller proves control of that contract
 * with a gate-audienced identity UCAN (verifyIdentityUcan).
 *
 * Legacy docs (registered before the binding, ownerIdentityContract absent) pass on
 * collaborator-auth alone — no regression. Both addresses are lowercase-canonical
 * (register stores lowercased; verifyIdentityUcan returns lowercased).
 *
 * NOTE: creator-only outside Collaborator workspaces. In one (non-null proxy from the
 * preceding admin check) this binding is skipped, because canAdmin already names the caller.
 *
 * `op` is the one call an op-scoped proof may be bound to (TEC-3404 P2). Only /revoke
 * passes it; every other route leaves it out and so refuses a proof that carries an op.
 */
export const assertDocOwnerIdentity = async (
  identityUcan: string | undefined,
  doc: GateDocRecord,
  collaboratorProxy: Hex | null,
  op?: IdentityUcanOp
): Promise<void> => {
  if (!doc.ownerIdentityContract) return; // legacy doc: collaborator-auth only
  if (collaboratorProxy) return; // canAdmin already named the caller
  const identity = identityUcan ? await verifyIdentityUcan(identityUcan, op) : null;
  if (identity?.identityContractAddress !== doc.ownerIdentityContract) {
    throwError({ code: 403, message: GateErrorCode.NOT_DOC_OWNER });
  }
};

/**
 * Group admin (register/revoke) authorization: capability (gate/ADMIN on the
 * groupRef hierPart) + LIVE on-chain PORTAL owner cross-check. The validateGateUcan
 * `docId` param is really the hierPart resource-id — for groups it's the groupRef.
 */
export const assertGroupOwnerAuthorized = async (
  token: string,
  groupRef: string,
  anchorRef: GateAnchorRef
): Promise<string> => {
  const { issuerDid } = await validateGateUcan(token, groupRef, "ADMIN");
  await assertIssuerIsOnChainPortalOwner(issuerDid, anchorRef, GateErrorCode.NOT_DOC_OWNER);
  return issuerDid;
};
