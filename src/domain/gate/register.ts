// /register upsert. Returns a discriminated RegisterOutcome (the controller maps
// it to a status); no throwError here.
import { GateDoc } from "../../infra/database/models";
import type { GateAnchorRef, GateAcceptedRoot, GateDerivation, GateDocRecord } from "../../infra/database/models";
import { getGateDoc } from "./get";

export type RegisterOutcome =
  | { kind: "ok"; currentEpoch: number }
  | { kind: "anchor-mismatch" };

export interface RegisterOptions {
  ifAbsent?: boolean;
  /** "v2": shares derive from the docId, so the anchor pin is (chainId, portal) and the
   *  file id may arrive later (TEC-3404). Absent: v1, the anchor pin includes the file id. */
  derivation?: GateDerivation;
  /** v2 only: the apps coordinator names the CALLER's portal for this docId, so a stored
   *  record on another portal (v1 or v2) was a squat, or the coordinator moved the id after a
   *  freeze, and is replaced whole: new anchor, the caller's roots, no members, no evictions.
   *  The epoch continues from the old one plus one: the collab server's edit floor for the
   *  room only goes up, so a restart at 0 would have every new edit token refused. */
  replaceForeignAnchor?: boolean;
  /** v2 on a Collaborator portal: the owning member the coordinator named (lowercase). Written
   *  at create and on a takeover; never on a refresh. */
  ownerAddress?: string;
}

const sameAnchor = (a: GateAnchorRef, b: GateAnchorRef): boolean =>
  a.chainId === b.chainId && a.portalAddress === b.portalAddress && a.fileId === b.fileId;

// v2: the file id is not part of the pin. It may be absent on both sides, set once by a
// re-register after the chain write, and from then on must match.
const sameAnchorV2 = (stored: GateAnchorRef, incoming: GateAnchorRef): boolean =>
  stored.chainId === incoming.chainId &&
  stored.portalAddress === incoming.portalAddress &&
  (stored.fileId === undefined || incoming.fileId === undefined || stored.fileId === incoming.fileId);

/**
 * Upsert: create at epoch 0, or refresh acceptedRoots for an existing SAME-anchor
 * doc while preserving group/bindings/currentEpoch (idempotent on replay). A
 * DIFFERENT anchor is first-writer-wins → 409 (anti-squatting, D-1).
 *
 * The derivation is fixed at create: a v1 record never becomes v2 and vice versa
 * (a request with the other derivation is an anchor mismatch; no migration).
 *
 * Register owns ONLY the doc's own role roots (groupRef === docId). Attached-group
 * entries are authored exclusively by /attach and /detach and are carried over on a
 * re-register: a client re-anchor ($set of the doc-own roots) must never silently
 * detach groups, since a wiped group root drops every live group editor mid-session.
 * Foreign entries in the CALLER's list are dropped for the same single-writer reason.
 */
export const registerGateDoc = async (
  docId: string,
  anchorRef: GateAnchorRef,
  acceptedRoots: GateAcceptedRoot[],
  ownerIdentityContract?: string,
  { ifAbsent = false, derivation, replaceForeignAnchor = false, ownerAddress }: RegisterOptions = {}
): Promise<RegisterOutcome> => {
  const docOwnRoots = acceptedRoots.filter((r) => r.groupRef === docId);
  const storedAnchor: GateAnchorRef = {
    chainId: anchorRef.chainId,
    portalAddress: anchorRef.portalAddress,
    ...(anchorRef.fileId === undefined ? {} : { fileId: anchorRef.fileId }),
  };
  const identity = ownerIdentityContract ? { ownerIdentityContract: ownerIdentityContract.toLowerCase() } : {};
  const owner = ownerAddress ? { ownerAddress: ownerAddress.toLowerCase() } : {};
  let existing = await getGateDoc(docId);
  if (!existing) {
    try {
      // ownerIdentityContract is written ONCE at create and never on refresh (see below), so
      // the creator's identity binding is immutable — a later re-register cannot rebind it.
      await GateDoc.create({
        docId,
        anchorRef: storedAnchor,
        acceptedRoots: docOwnRoots,
        currentEpoch: 0,
        members: [],
        bindings: [],
        ...identity,
        ...owner,
        ...(derivation ? { derivation } : {}),
      });
      return { kind: "ok", currentEpoch: 0 };
    } catch (error) {
      // E11000 — lost a create race; fall through to the existing-doc path.
      existing = await getGateDoc(docId);
      if (!existing) throw error;
    }
  }
  // Takeover (v2): the coordinator names the caller's portal, so a record pinned to another portal,
  // whatever its derivation, is replaced whole. Pinned to the old portal and epoch so two takeovers
  // cannot both win.
  if (derivation === "v2" && replaceForeignAnchor && existing.anchorRef.portalAddress !== anchorRef.portalAddress) {
    const nextEpoch = existing.currentEpoch + 1;
    const unset = { ...(ownerIdentityContract ? {} : { ownerIdentityContract: "" }), ...(ownerAddress ? {} : { ownerAddress: "" }) };
    const replaced = await GateDoc.findOneAndUpdate(
      { docId, "anchorRef.portalAddress": existing.anchorRef.portalAddress, currentEpoch: existing.currentEpoch },
      {
        $set: {
          anchorRef: storedAnchor,
          acceptedRoots: docOwnRoots,
          currentEpoch: nextEpoch,
          members: [],
          bindings: [],
          revokedIdHashes: [],
          reinstatedAtEpoch: {},
          evictions: [],
          derivation: "v2",
          ...identity,
          ...owner,
        },
        ...(Object.keys(unset).length ? { $unset: unset } : {}),
      },
      { new: true }
    ).lean<GateDocRecord | null>();
    // Lost a race with another replacement: the caller retries and reads the new pin.
    if (!replaced) return { kind: "anchor-mismatch" };
    return { kind: "ok", currentEpoch: nextEpoch };
  }
  if ((existing.derivation ?? undefined) !== derivation) return { kind: "anchor-mismatch" };
  if (derivation !== "v2") {
    if (!sameAnchor(existing.anchorRef, anchorRef)) return { kind: "anchor-mismatch" };
  } else if (!sameAnchorV2(existing.anchorRef, anchorRef)) {
    return { kind: "anchor-mismatch" };
  }
  // v2: the file id lands once, on the first re-register after the chain write.
  const fileIdLanding =
    derivation === "v2" && existing.anchorRef.fileId === undefined && anchorRef.fileId !== undefined
      ? { "anchorRef.fileId": anchorRef.fileId }
      : {};
  if (ifAbsent && Object.keys(fileIdLanding).length === 0) {
    // ifAbsent pins without refreshing: the stored roots may already be narrowed.
    return { kind: "ok", currentEpoch: existing.currentEpoch };
  }
  const groupEntries = existing.acceptedRoots.filter((r) => r.groupRef !== docId);
  const landing = Object.keys(fileIdLanding).length > 0;
  const updated = await GateDoc.findOneAndUpdate(
    // A landing is pinned to "no file id yet", so two concurrent landings cannot both win.
    { docId, ...(landing ? { "anchorRef.fileId": { $exists: false } } : {}) },
    { $set: { ...(ifAbsent ? {} : { acceptedRoots: [...docOwnRoots, ...groupEntries] }), ...fileIdLanding } },
    { new: true }
  ).lean<GateDocRecord | null>();
  // Lost the landing race: the caller re-reads and must match the file id that landed.
  if (landing && !updated) return { kind: "anchor-mismatch" };
  return { kind: "ok", currentEpoch: updated ? updated.currentEpoch : existing.currentEpoch };
};
