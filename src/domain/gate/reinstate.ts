// /reinstate — lift a revocation so a re-invited identity can enroll again.
// $pull of the idHash from the denylist, idempotent (absent → no-op), and a
// record of the epoch it ran at: the add path makes no epoch move, so without
// it a revoke pair minted for this idHash before the re-invite (one the
// collab server stored for its worker, TEC-3404 P2) would still pass the
// forward-only check at the same epoch and evict the re-invited member.
import { GateDoc } from "../../infra/database/models";
import { getGateDoc } from "./get";

export type ReinstateOutcome = { kind: "ok" } | { kind: "unknown-doc" };

export const reinstateGateMember = async (
  docId: string,
  idHash: string
): Promise<ReinstateOutcome> => {
  const doc = await getGateDoc(docId);
  if (!doc) return { kind: "unknown-doc" };
  await GateDoc.updateOne(
    { docId },
    {
      $pull: { revokedIdHashes: idHash },
      $set: { [`reinstatedAtEpoch.${idHash}`]: doc.currentEpoch },
    }
  );
  return { kind: "ok" };
};
