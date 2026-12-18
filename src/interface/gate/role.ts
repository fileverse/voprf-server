// POST /gate/doc/:docId/role: a member asks, by signature, which role they hold on a doc.
import { Request, Response } from "express";
import { validate, Joi } from "../middleware";
import { throwError } from "../../infra/error-handler";
import { GateErrorCode } from "../../infra/gate-errors";
import {
  effectiveRole,
  getGateDoc,
  roleMessage,
  verifySignedMessage,
} from "../../domain/gate";
import type { EddsaSignature } from "../../domain/gate";
import { docIdField } from "./validation";

const MAX_SKEW_SECONDS = 600;

const roleValidation = {
  params: Joi.object({ docId: docIdField() }),
  body: Joi.object({
    publicKey: Joi.array().items(Joi.string()).length(2).required(),
    timestamp: Joi.number().integer().required(),
    signature: Joi.object({
      R8: Joi.array().items(Joi.string()).length(2).required(),
      S: Joi.string().required(),
    }).required(),
  }),
};

async function role(req: Request, res: Response): Promise<void> {
  const { docId } = req.params as { docId: string };
  const { publicKey, timestamp, signature } = req.body as {
    publicKey: [string, string];
    timestamp: number;
    signature: EddsaSignature;
  };

  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - timestamp) > MAX_SKEW_SECONDS) {
    return throwError({ code: 403, message: GateErrorCode.STALE_SIGNATURE });
  }

  const doc = await getGateDoc(docId);
  if (!doc) return throwError({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });

  const commitment = verifySignedMessage(roleMessage(docId, timestamp), publicKey, signature);
  if (!commitment) return throwError({ code: 403, message: GateErrorCode.INVALID_SIGNATURE });

  res.json({ role: await effectiveRole(doc, commitment), currentEpoch: doc.currentEpoch });
}

export default [validate(roleValidation, {}, { convert: false }), role];
