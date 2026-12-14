// POST /gate/reinstate — owner-asserted lift of an idHash revocation.
import { Request, Response } from "express";
import { validate, Joi } from "../middleware";
import { throwError } from "../../infra/error-handler";
import { GateErrorCode } from "../../infra/gate-errors";
import {
  assertCollaboratorAuthorized,
  assertDocOwnerIdentity,
  getGateDoc,
  reinstateGateMember,
} from "../../domain/gate";
import { docIdField, idHashField } from "./validation";

export const reinstateValidation = {
  body: Joi.object({
    docId: docIdField(),
    idHash: idHashField(),
    ownerUcan: Joi.string().required(),
    identityUcan: Joi.string(),
  }),
};

async function reinstateMember(req: Request, res: Response): Promise<void> {
  const { docId, idHash, ownerUcan, identityUcan } = req.body as {
    docId: string;
    idHash: string;
    ownerUcan: string;
    identityUcan?: string;
  };

  const doc = await getGateDoc(docId);
  if (!doc)
    return throwError({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });

  await assertCollaboratorAuthorized(ownerUcan, docId, doc.anchorRef);
  await assertDocOwnerIdentity(identityUcan, doc);

  const outcome = await reinstateGateMember(docId, idHash);
  if (outcome.kind === "unknown-doc")
    return throwError({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });
  // The caller signs this into the /unenroll pair it stages for a pending grant.
  res.json({ reinstateSeq: outcome.reinstateSeq });
}

export default [
  validate(reinstateValidation, {}, { convert: false }),
  reinstateMember,
];
