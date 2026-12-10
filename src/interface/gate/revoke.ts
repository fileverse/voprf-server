// POST /gate/revoke — owner-asserted forward-only epoch advance + member removal.
// epoch ≥ 1 (400, via Joi) is checked before the stale-epoch (409) test.
// Accepts the owner's session tokens (gate/ADMIN + session identity proof) and, since
// TEC-3404 P2, the op-scoped pair a share intent staged for the collab server's worker
// (gate/REVOKE + op-bound identity proof), both bound to this exact body.
import { Request, Response } from "express";
import { validate, Joi } from "../middleware";
import { throwError } from "../../infra/error-handler";
import { GateErrorCode } from "../../infra/gate-errors";
import {
  assertDocOwnerIdentity,
  assertRevokeAuthorized,
  deriveEditHandle,
  getGateDoc,
  revokeGateMember,
} from "../../domain/gate";
import { docIdField, idHashField } from "./validation";

export const revokeValidation = {
  body: Joi.object({
    docId: docIdField(),
    idHash: idHashField(),
    ownerUcan: Joi.string().required(),
    identityUcan: Joi.string(),
    epoch: Joi.number()
      .integer()
      .min(1)
      .max(Number.MAX_SAFE_INTEGER)
      .required(),
    addToDenylist: Joi.boolean().optional(),
  }),
};

async function revokeMember(req: Request, res: Response): Promise<void> {
  const { docId, idHash, ownerUcan, identityUcan, epoch, addToDenylist } =
    req.body as {
      docId: string;
      idHash: string;
      ownerUcan: string;
      identityUcan?: string;
      epoch: number;
      addToDenylist?: boolean;
    };

  const doc = await getGateDoc(docId);
  if (!doc)
    return throwError({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });

  // The gate's default when the flag is absent; the op-scoped facts restate the resolved value.
  const denylist = addToDenylist ?? true;
  const capability = await assertRevokeAuthorized(ownerUcan, docId, doc.anchorRef, {
    idHash,
    epoch,
    addToDenylist: denylist,
  });
  await assertDocOwnerIdentity(identityUcan, doc, { docId, idHash, epoch });

  const outcome = await revokeGateMember(docId, idHash, epoch, denylist, capability);
  if (outcome.kind === "unknown-doc")
    return throwError({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });
  if (outcome.kind === "stale-epoch") {
    return throwError({
      code: 409,
      message: GateErrorCode.STALE_EPOCH,
    });
  }
  // The member was reinstated since this pair was minted: a replay, not a
  // removal. A refusal the callers read as done, never a 200 (which would
  // read as a removal), never STALE_EPOCH (which they retry).
  if (outcome.kind === "reinstated-since") {
    return throwError({
      code: 409,
      message: GateErrorCode.REINSTATED_SINCE,
    });
  }
  const evictedHandles =
    outcome.kind === "ok" && outcome.wasEdit && outcome.commitment
      ? [deriveEditHandle(outcome.commitment, docId)]
      : [];
  res.json({ evictedHandles });
}

// convert:false: epoch must arrive as a JSON number.
export default [
  validate(revokeValidation, {}, { convert: false }),
  revokeMember,
];
