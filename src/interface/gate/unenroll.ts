// POST /gate/unenroll — owner-asserted removal of a member whose share never
// landed on chain (a pending grant whose anchor failed). No epoch move: see
// domain/gate/unenroll.ts. Accepts the owner's session tokens (gate/ADMIN +
// session identity proof) and the op-scoped pair a share intent stages for the
// collab server's worker (gate/UNENROLL + op-bound identity proof), both bound
// to this exact body, the idHash's reinstate sequence included: a pair the
// owner's Retry has since outdated is refused as REINSTATED_SINCE.
import { Request, Response } from "express";
import { validate, Joi } from "../middleware";
import { throwError } from "../../infra/error-handler";
import { GateErrorCode } from "../../infra/gate-errors";
import {
  assertDocOwnerIdentity,
  assertUnenrollAuthorized,
  deriveEditHandle,
  getGateDoc,
  unenrollGateMember,
} from "../../domain/gate";
import { docIdField, idHashField } from "./validation";

export const unenrollValidation = {
  body: Joi.object({
    docId: docIdField(),
    idHash: idHashField(),
    ownerUcan: Joi.string().required(),
    identityUcan: Joi.string(),
    reinstateSeq: Joi.number().integer().min(0).max(Number.MAX_SAFE_INTEGER).required(),
  }),
};

async function unenrollMember(req: Request, res: Response): Promise<void> {
  const { docId, idHash, ownerUcan, identityUcan, reinstateSeq } = req.body as {
    docId: string;
    idHash: string;
    ownerUcan: string;
    identityUcan?: string;
    reinstateSeq: number;
  };

  const doc = await getGateDoc(docId);
  if (!doc)
    return throwError({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });

  await assertUnenrollAuthorized(ownerUcan, docId, doc.anchorRef, { idHash, reinstateSeq });
  await assertDocOwnerIdentity(identityUcan, doc, {
    docId,
    idHash,
    call: "unenroll",
    reinstateSeq,
  });

  const outcome = await unenrollGateMember(docId, idHash, reinstateSeq);
  if (outcome.kind === "unknown-doc")
    return throwError({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });
  // The owner re-admitted this member after the pair was minted: the pair is
  // a replay now, whoever presents it. Nothing was written.
  if (outcome.kind === "reinstated-since")
    return throwError({ code: 409, message: GateErrorCode.REINSTATED_SINCE });
  const evictedHandles =
    outcome.wasEdit && outcome.commitment
      ? [deriveEditHandle(outcome.commitment, docId)]
      : [];
  res.json({ evictedHandles });
}

// convert:false: uniform with the other gate schemas.
export default [
  validate(unenrollValidation, {}, { convert: false }),
  unenrollMember,
];
