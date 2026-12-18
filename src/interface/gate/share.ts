// POST /gate/share: derive shares for a doc admin, who may pull ANY epoch (that's how
// revoke pre-wraps epoch n+1). In a Collaborator workspace the publisher lane gets the
// view share only, up to the current epoch.
import { Request, Response } from "express";
import { validate, Joi } from "../middleware";
import { throwError } from "../../infra/error-handler";
import { GateErrorCode } from "../../infra/gate-errors";
import { getGateMasterKey } from "../../infra/gate-keys";
import { assertShareAuthorized, deriveGateShare, getGateDoc } from "../../domain/gate";
import { docIdField } from "./validation";

const shareValidation = {
  body: Joi.object({
    docId: docIdField(),
    epoch: Joi.number().integer().min(0).max(Number.MAX_SAFE_INTEGER).required(),
    ownerUcan: Joi.string().required(),
  }),
};

async function shareGateShare(req: Request, res: Response): Promise<void> {
  const { docId, epoch, ownerUcan } = req.body as {
    docId: string;
    epoch: number;
    ownerUcan: string;
  };

  const masterKey = getGateMasterKey();
  if (!masterKey) return throwError({ code: 503, message: GateErrorCode.MASTER_KEY_NOT_CONFIGURED });

  const doc = await getGateDoc(docId);
  if (!doc) return throwError({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });

  const access = await assertShareAuthorized(ownerUcan, docId, doc, epoch);
  const view = deriveGateShare(masterKey, doc.anchorRef, epoch, "view");
  if (access === "view") {
    res.json({ shares: { view } });
    return;
  }
  // The owner receives all three shares so publish can wrap the roomKey under the
  // edit share (wrappedRoomKey) alongside fileKey/commentKey.
  res.json({
    shares: {
      view,
      comment: deriveGateShare(masterKey, doc.anchorRef, epoch, "comment"),
      edit: deriveGateShare(masterKey, doc.anchorRef, epoch, "edit"),
    },
  });
}

// convert:false: epoch must arrive as a JSON number.
export default [validate(shareValidation, {}, { convert: false }), shareGateShare];
