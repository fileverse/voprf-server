// A member's agent gets a short edit token on a doc the member edits; every check runs live, in order.
import * as ucans from "@ucans/ucans";
import type { Hex } from "viem";
import { throwError } from "../../infra/error-handler";
import { GateErrorCode } from "../../infra/gate-errors";
import { readAgentOf, readCollaboratorProxy, readDidOf } from "../../infra/chain/collaborator-reader";
import { getGateDoc } from "./get";
import { effectiveRole } from "./roles";
import { agentGrantMessage, deriveAgentEditHandle, verifySignedMessage } from "./edit-signature";
import type { EddsaSignature } from "./edit-signature";
import { validateGateUcan } from "./owner-auth";
import { mintEditUcan } from "./mint-edit-ucan";

const GRANT_MAX_SECONDS = 7 * 86400;
const GRANT_SKEW_SECONDS = 3600;
const PROOF_MAX_SECONDS = 130;
const TOKEN_LIFETIME_SECONDS = 300;

export interface AgentEditGrant {
  member: string;
  workspace: string;
  expiresAt: number;
  publicKey: [string, string];
  signature: EddsaSignature;
}

const refuse = (message: string): never => throwError({ code: 403, message });

/** The proof's issuer DID and expiry; any malformed, mis-scoped or unsigned token is INVALID_AGENT_PROOF. */
const readAgentProof = async (proof: string, docId: string): Promise<{ issuerDid: string; exp: number }> => {
  try {
    const { issuerDid } = await validateGateUcan(proof, docId, "AGENT_EDIT");
    return { issuerDid, exp: ucans.parse(proof).payload.exp };
  } catch {
    return refuse(GateErrorCode.INVALID_AGENT_PROOF);
  }
};

export const issueAgentEditToken = async (input: {
  docId: string;
  grant: AgentEditGrant;
  agent: string;
  proof: string;
  nowSeconds?: number;
}): Promise<{ editUcan: string; editHandle: string; epoch: number }> => {
  const { docId, grant, agent, proof } = input;
  const now = input.nowSeconds ?? Math.floor(Date.now() / 1000);

  const doc = await getGateDoc(docId);
  if (!doc) return throwError({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });

  if (!(grant.expiresAt > now)) return refuse(GateErrorCode.GRANT_EXPIRED);
  if (!(grant.expiresAt <= now + GRANT_MAX_SECONDS + GRANT_SKEW_SECONDS)) {
    return refuse(GateErrorCode.INVALID_GRANT);
  }

  const message = agentGrantMessage(docId, grant.member, grant.workspace, grant.expiresAt);
  const commitment = verifySignedMessage(message, grant.publicKey, grant.signature);
  if (!commitment) return refuse(GateErrorCode.INVALID_GRANT);

  if ((await effectiveRole(doc, commitment)) !== "edit") return refuse(GateErrorCode.NOT_AN_EDITOR);

  if (grant.workspace !== doc.anchorRef.portalAddress.toLowerCase()) {
    return refuse(GateErrorCode.WORKSPACE_MISMATCH);
  }

  const proxy = await readCollaboratorProxy(doc.anchorRef);
  if (!proxy) return refuse(GateErrorCode.AGENT_NOT_ACTIVE);
  const seat = await readAgentOf(proxy, agent as Hex);
  if (!seat.active || !seat.canWrite || seat.member.toLowerCase() !== grant.member) {
    return refuse(GateErrorCode.AGENT_NOT_ACTIVE);
  }

  const { issuerDid, exp } = await readAgentProof(proof, docId);
  if (!(exp - now <= PROOF_MAX_SECONDS)) return refuse(GateErrorCode.INVALID_AGENT_PROOF);
  if (issuerDid !== (await readDidOf(proxy, agent as Hex))) return refuse(GateErrorCode.INVALID_AGENT_PROOF);

  const editHandle = deriveAgentEditHandle(commitment, docId);
  const epoch = doc.currentEpoch;
  const editUcan = await mintEditUcan({ docId, editHandle, epoch, lifetimeSeconds: TOKEN_LIFETIME_SECONDS, agent });
  if (!editUcan) return throwError({ code: 503, message: GateErrorCode.EDIT_MINT_NOT_CONFIGURED });
  return { editUcan, editHandle, epoch };
};
