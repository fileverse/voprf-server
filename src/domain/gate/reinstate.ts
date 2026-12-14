// /reinstate — lift a revocation so a re-invited identity can enroll again.
// $pull of the idHash from the denylist, idempotent (absent → no-op), and a
// record of the epoch it ran at: the add path makes no epoch move, so without
// it a revoke pair minted for this idHash before the re-invite (one the
// collab server stored for its worker, TEC-3404 P2) would still pass the
// forward-only check at the same epoch and evict the re-invited member.
//
// It also moves the idHash's reinstate sequence on and returns it. The add
// path signs that value into the /unenroll pair it stages for a pending
// grant; a pair minted before a later reinstate (the owner's Retry) names an
// older value and is refused there, so a stored or captured pair cannot drop
// a member the owner has since re-admitted.
import { GateDoc } from "../../infra/database/models";
import type { GateDocRecord } from "../../infra/database/models";
import { getGateDoc } from "./get";

export type ReinstateOutcome =
  | { kind: "ok"; reinstateSeq: number }
  | { kind: "unknown-doc" };

export const reinstateSeqOf = (doc: GateDocRecord, idHash: string): number => {
  const map = doc.reinstateSeq as
    Record<string, number> | Map<string, number> | undefined;
  if (!map) return 0;
  const value = map instanceof Map ? map.get(idHash) : map[idHash];
  return typeof value === "number" ? value : 0;
};

export const reinstateGateMember = async (
  docId: string,
  idHash: string
): Promise<ReinstateOutcome> => {
  const doc = await getGateDoc(docId);
  if (!doc) return { kind: "unknown-doc" };
  const updated = (await GateDoc.findOneAndUpdate(
    { docId },
    {
      $pull: { revokedIdHashes: idHash },
      $set: { [`reinstatedAtEpoch.${idHash}`]: doc.currentEpoch },
      $inc: { [`reinstateSeq.${idHash}`]: 1 },
    },
    { new: true }
  ).lean()) as GateDocRecord | null;
  if (!updated) return { kind: "unknown-doc" };
  return { kind: "ok", reinstateSeq: reinstateSeqOf(updated, idHash) };
};
