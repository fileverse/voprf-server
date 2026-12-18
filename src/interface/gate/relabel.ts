// POST /gate/relabel — owner-asserted single-member role change (view/comment/edit).
// A doc-op: same collaborator auth as revoke/reinstate. No denylist.
import { Request, Response } from "express";
import { validate, Joi } from "../middleware";
import { throwError } from "../../infra/error-handler";
import { GateErrorCode } from "../../infra/gate-errors";
import {
  assertCollaboratorAuthorized,
  assertDocOwnerIdentity,
  deriveAgentEditHandle,
  deriveEditHandle,
  getGateDoc,
  relabelMemberRole,
} from "../../domain/gate";
import { docIdField } from "./validation";

const relabelValidation = {
  body: Joi.object({
    docId: docIdField(),
    idHash: Joi.string().required(),
    newRole: Joi.string().valid("view", "comment", "edit").required(),
    ownerUcan: Joi.string().required(),
    identityUcan: Joi.string(),
  }),
};

async function relabelMember(req: Request, res: Response): Promise<void> {
  const { docId, idHash, newRole, ownerUcan, identityUcan } = req.body as {
    docId: string;
    idHash: string;
    newRole: string;
    ownerUcan: string;
    identityUcan?: string;
  };

  const doc = await getGateDoc(docId);
  if (!doc) return throwError({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });

  const collaboratorProxy = await assertCollaboratorAuthorized(ownerUcan, docId, doc.anchorRef);
  await assertDocOwnerIdentity(identityUcan, doc, collaboratorProxy);

  const outcome = await relabelMemberRole(docId, idHash, newRole);
  if (outcome.kind === "unknown-doc") return throwError({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });
  const evictedHandles =
    outcome.wasEdit && newRole !== "edit" && outcome.commitment
      ? [deriveEditHandle(outcome.commitment, docId), deriveAgentEditHandle(outcome.commitment, docId)]
      : [];
  res.json({ evictedHandles });
}

export default [validate(relabelValidation, {}, { convert: false }), relabelMember];
