// /relabel — owner-initiated single-member role change (comment ⇄ view ⇄ edit). Resolves
// the idHash to its commitment and relabels EVERY binding under that commitment: /release
// proves per-commitment (resolve-roots membersForRole filters doc.members by commitment),
// so a lone binding left at the old role keeps the member in that role-filtered set.
// Same commitment-scoping the revoke $pull uses. No currentEpoch bump — a relabel is not
// a re-key. wasEdit tells the controller whether this was a demote off edit.
import { GateDoc } from "../../infra/database/models";
import { deriveAgentEditHandle, deriveEditHandle } from "./edit-signature";
import { evictionPush } from "./evictions";
import { getGateDoc } from "./get";

export type RelabelOutcome =
  | { kind: "ok"; wasEdit: boolean; commitment?: string; evictedHandles: string[] }
  | { kind: "unknown-doc" };

export const relabelMemberRole = async (
  docId: string,
  idHash: string,
  newRole: string
): Promise<RelabelOutcome> => {
  const doc = await getGateDoc(docId);
  if (!doc) return { kind: "unknown-doc" };

  const binding = doc.bindings.find((b) => b.idHash === idHash);
  // Not enrolled: nothing live to relabel. The client re-voucher already forces their
  // future enroll to the new role — idempotent no-op, not an error.
  if (!binding) return { kind: "ok", wasEdit: false, evictedHandles: [] };

  const wasEdit = binding.role === "edit";
  // A demote off edit evicts the member's edit handles; keep them by the current epoch (a relabel
  // is not a re-key) so a tab that dies before relaying them can read them back.
  const evictedHandles =
    wasEdit && newRole !== "edit" ? [deriveEditHandle(binding.commitment, docId), deriveAgentEditHandle(binding.commitment, docId)] : [];
  await GateDoc.updateOne(
    { docId },
    { $set: { "bindings.$[elem].role": newRole }, ...(evictedHandles.length ? evictionPush(doc.currentEpoch, evictedHandles) : {}) },
    { arrayFilters: [{ "elem.commitment": binding.commitment }] }
  );
  return { kind: "ok", wasEdit, commitment: binding.commitment, evictedHandles };
};

export type RelabelBulkOutcome = { kind: "ok"; skipped: string[] } | { kind: "unknown-doc" };

/** Owner bulk relabel (changeTier WIDEN/NARROW): relabel every binding under the
 *  commitment of each given idHash to newRole. Commitment-scoped, same as the single
 *  relabel — a member with multiple identifiers moves entirely. A commitment bound at
 *  edit is skipped and stays at edit: a demote off edit evicts, which only the single
 *  /relabel does. (One commitment can hold an edit binding next to a lower one, since a
 *  second identifier enrolls capped at the commitment's role, so a caller filtering by
 *  voucher role may send that member's lower identifier; and the caller has re-anchored
 *  by now, so a refusal would leave the tier change half done.) */
export const relabelMembersRole = async (
  docId: string,
  idHashes: string[],
  newRole: string
): Promise<RelabelBulkOutcome> => {
  const doc = await getGateDoc(docId);
  if (!doc) return { kind: "unknown-doc" };

  const commitments = new Set<string>();
  const skipped: string[] = [];
  for (const idHash of idHashes) {
    const binding = doc.bindings.find((b) => b.idHash === idHash);
    if (!binding) continue;
    if (doc.bindings.some((b) => b.commitment === binding.commitment && b.role === "edit")) {
      skipped.push(idHash);
      continue;
    }
    commitments.add(binding.commitment);
  }
  if (commitments.size === 0) return { kind: "ok", skipped };

  await GateDoc.updateOne(
    { docId },
    { $set: { "bindings.$[elem].role": newRole } },
    { arrayFilters: [{ "elem.commitment": { $in: [...commitments] } }] }
  );
  return { kind: "ok", skipped };
};
