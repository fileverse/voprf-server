// POST /gate/doc/:docId/agent-edit: a member's agent trades the member's grant and its own proof for an edit token.
import { Request, Response } from "express";
import { validate, Joi } from "../middleware";
import { issueAgentEditToken } from "../../domain/gate";
import type { AgentEditGrant } from "../../domain/gate";
import { docIdField } from "./validation";

const ADDRESS = /^0x[0-9a-f]{40}$/;

export const agentEditValidation = {
  params: Joi.object({ docId: docIdField() }),
  body: Joi.object({
    grant: Joi.object({
      member: Joi.string().pattern(ADDRESS).required(),
      workspace: Joi.string().pattern(ADDRESS).required(),
      expiresAt: Joi.number().integer().required(),
      publicKey: Joi.array().items(Joi.string()).length(2).required(),
      signature: Joi.object({
        R8: Joi.array().items(Joi.string()).length(2).required(),
        S: Joi.string().required(),
      }).required(),
    }).required(),
    agent: Joi.string().pattern(ADDRESS).required(),
    proof: Joi.string().required(),
  }),
};

async function agentEdit(req: Request, res: Response): Promise<void> {
  const { docId } = req.params as { docId: string };
  const { grant, agent, proof } = req.body as { grant: AgentEditGrant; agent: string; proof: string };
  res.json(await issueAgentEditToken({ docId, grant, agent, proof }));
}

export default [validate(agentEditValidation, {}, { convert: false }), agentEdit];
