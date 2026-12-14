// POST /gate/doc/:docId/bindings — owner-authed read of who the gate holds and
// at which role, by idHash. GET /doc/:docId/group lists commitments only, which
// the owner cannot map back to a person; a cut that has to know whether a
// member held edit at the gate (a pending grant the chain never listed, or a
// promote relabelled before its anchor) reads it here. Owner proof is a UCAN in
// the body, so this is POST not GET, as with group attached-docs.
import { Request, Response } from "express";
import { validate, Joi } from "../middleware";
import { throwError } from "../../infra/error-handler";
import { GateErrorCode } from "../../infra/gate-errors";
import {
  assertCollaboratorAuthorized,
  assertDocOwnerIdentity,
  getGateDoc,
} from "../../domain/gate";

const bindingsValidation = {
  body: Joi.object({
    ownerUcan: Joi.string().required(),
    identityUcan: Joi.string(),
  }),
};

async function listBindings(req: Request, res: Response): Promise<void> {
  const docId = req.params.docId;
  const { ownerUcan, identityUcan } = req.body as {
    ownerUcan: string;
    identityUcan?: string;
  };

  const doc = await getGateDoc(docId);
  if (!doc)
    return throwError({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });

  await assertCollaboratorAuthorized(ownerUcan, docId, doc.anchorRef);
  await assertDocOwnerIdentity(identityUcan, doc);

  res.json({
    currentEpoch: doc.currentEpoch,
    bindings: doc.bindings.map((b) => ({ idHash: b.idHash, role: b.role })),
  });
}

// convert:false: uniform with the other gate schemas.
export default [validate(bindingsValidation, {}, { convert: false }), listBindings];
