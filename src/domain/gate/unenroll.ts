// /unenroll: drop a member the chain never confirmed, with no epoch move.
//
// A share intent can hand a recipient a pending grant before its anchor lands
// (the staged blob holds their voucher and the gate admits them on /enroll).
// When that anchor then fails, the member has to leave the gate although the
// chain never listed them. /revoke cannot do it: at the current epoch a
// non-denylisting revoke leaves the still-valid voucher free to re-enroll on
// the next open, and a denylisting one is refused as REINSTATED_SINCE because
// the add itself reinstated the idHash at this epoch. So this call pulls the
// binding and the commitment from the root, denylists the idHash, clears its
// reinstate record, and leaves the epoch where it is: every other member's
// shares stay valid, and the owner's Retry (whose add reinstates) re-admits.
import { GateDoc } from "../../infra/database/models";
import { getGateDoc } from "./get";

export type UnenrollOutcome =
  | { kind: "ok"; wasEdit: boolean; commitment?: string }
  | { kind: "unknown-doc" };

export const unenrollGateMember = async (
  docId: string,
  idHash: string
): Promise<UnenrollOutcome> => {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const doc = await getGateDoc(docId);
    if (!doc) return { kind: "unknown-doc" };

    const binding = doc.bindings.find((b) => b.idHash === idHash);
    const wasEdit = binding?.role === "edit";
    const filter: Record<string, unknown> = { docId };
    const update: Record<string, unknown> = {
      // Denylisted so the voucher the pending grant handed out cannot re-enroll;
      // the reinstate record is cleared so this is never read as a replay of a
      // pair minted before the add. Retry's add reinstates afresh.
      $addToSet: { revokedIdHashes: idHash },
      $unset: { [`reinstatedAtEpoch.${idHash}`]: "" },
    };
    if (binding) {
      // Pin the exact snapshot binding: a concurrent commitment swap misses → re-read.
      filter.bindings = {
        $elemMatch: { idHash, commitment: binding.commitment },
      };
      // Every binding on this commitment goes, as /revoke does: a sibling
      // identifier's binding would otherwise keep the commitment in the root.
      update.$pull = {
        members: binding.commitment,
        bindings: { commitment: binding.commitment },
      };
    } else {
      // Never enrolled (the recipient did not open before the failure): the
      // denylist write alone, pinned so a first-enroll landing between the read
      // and this write makes the filter miss and the re-read evicts them.
      filter["bindings.idHash"] = { $ne: idHash };
    }
    const result = await GateDoc.updateOne(filter, update);
    if (result.matchedCount === 1)
      return { kind: "ok", wasEdit, commitment: binding?.commitment };
  }
  throw new Error("gate: unenroll contention — retry");
};
