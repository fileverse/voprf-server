// /revoke: forward-only epoch advance + member removal. Returns a discriminated
// RevokeOutcome (the controller maps it to a status); no throwError here.
import { GateDoc } from "../../infra/database/models";
import type { GateDocRecord } from "../../infra/database/models";
import { getGateDoc } from "./get";

/** The epoch /reinstate last lifted this idHash at, if ever (lean() gives a plain object). */
const reinstatedEpochOf = (
  doc: GateDocRecord,
  idHash: string
): number | undefined => {
  const map = doc.reinstatedAtEpoch as
    Record<string, number> | Map<string, number> | undefined;
  if (!map) return undefined;
  return map instanceof Map ? map.get(idHash) : map[idHash];
};

export type RevokeOutcome =
  | { kind: "ok"; wasEdit: boolean; commitment?: string }
  | { kind: "stale-epoch"; currentEpoch: number }
  /** the idHash was reinstated at or after the target epoch: this pair predates the re-invite */
  | { kind: "reinstated-since"; reinstatedAtEpoch: number }
  | { kind: "unknown-doc" };

/**
 * Forward-only epoch advance + best-effort member removal + denylist write in one
 * atomic update. A never-enrolled idHash still advances the epoch (the blob is already
 * re-wrapped at targetEpoch — refusing would lock everyone out) and is denylisted so it
 * can't re-enroll later. Bounded CAS retries; the $elemMatch / no-binding $ne pins stop
 * a concurrent enroll or commitment swap from slipping a member past the eviction.
 * addToDenylist=false is the mechanical epoch-bump (changeTier ghost-revoke): no denylist.
 */
export const revokeGateMember = async (
  docId: string,
  idHash: string,
  targetEpoch: number,
  addToDenylist: boolean = true
): Promise<RevokeOutcome> => {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const doc = await getGateDoc(docId);
    if (!doc) return { kind: "unknown-doc" };
    if (targetEpoch < doc.currentEpoch)
      return { kind: "stale-epoch", currentEpoch: doc.currentEpoch };
    // A denylisting revoke minted before this idHash was reinstated is a replay, not a
    // removal: the re-invite made no epoch move, so the forward-only check alone would
    // let it through at the same epoch and evict the re-invited member. Equal-epoch
    // revokes stay allowed in general (a composed cut makes several at one epoch).
    // Its own outcome, not stale-epoch: a caller re-running a revoke it lost the
    // answer to must read this as "nothing to cut", never as a failure to retry.
    const reinstatedAt = reinstatedEpochOf(doc, idHash);
    if (
      addToDenylist &&
      reinstatedAt !== undefined &&
      targetEpoch <= reinstatedAt
    )
      return { kind: "reinstated-since", reinstatedAtEpoch: reinstatedAt };

    const binding = doc.bindings.find((b) => b.idHash === idHash);
    const wasEdit = binding?.role === "edit";
    const filter: Record<string, unknown> = {
      docId,
      currentEpoch: { $lte: targetEpoch },
    };
    const update: Record<string, unknown> = {
      $set: { currentEpoch: targetEpoch },
    };
    if (binding) {
      // Pin the exact snapshot binding: a concurrent commitment swap misses → re-read.
      filter.bindings = {
        $elemMatch: { idHash, commitment: binding.commitment },
      };
      // Pull every binding sharing this commitment, not just this idHash: a sibling
      // identifier's dangling binding would otherwise block future re-enroll.
      update.$pull = {
        members: binding.commitment,
        bindings: { commitment: binding.commitment },
      };
    } else {
      // No binding at read time. Pin that: if a concurrent first-enroll added a binding
      // for this idHash between the read and this write, the filter misses → matchedCount
      // 0 → we retry, re-read, find the binding, and take the pull path (evicting them).
      // Without this pin the revoke would "succeed" (epoch bump only) and leave the
      // just-enrolled member in the tree but denylisted — never evicted.
      filter["bindings.idHash"] = { $ne: idHash };
    }
    // Record the revocation so /enroll refuses re-entry (the sole revocation backstop).
    // Covers the never-enrolled-then-removed case: a binding may be absent, but the
    // epoch $set still runs, so the $addToSet lands on the same atomic update.
    // addToDenylist=false is the mechanical epoch-bump (changeTier ghost-revoke).
    if (addToDenylist) {
      update.$addToSet = { revokedIdHashes: idHash };
      // Pin the reinstate record too: a /reinstate that lands between the read and this
      // write must make the filter miss, so the re-read above refuses the pair.
      const key = `reinstatedAtEpoch.${idHash}`;
      filter.$or = [
        { [key]: { $exists: false } },
        { [key]: { $lt: targetEpoch } },
      ];
    }
    const result = await GateDoc.updateOne(filter, update);
    if (result.matchedCount === 1)
      return { kind: "ok", wasEdit, commitment: binding?.commitment };
    // Missed: epoch advanced past target, or the binding drifted — re-read decides.
  }
  throw new Error("gate: revoke contention — retry");
};
