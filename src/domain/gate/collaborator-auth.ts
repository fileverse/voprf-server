import { zeroAddress, type Hex } from "viem";
import { readCanAdmin, readCanPublish, readResolveDid } from "../../infra/chain/collaborator-reader";
import { throwError } from "../../infra/error-handler";
import { GateErrorCode } from "../../infra/gate-errors";
import type { GateAnchorRef } from "../../infra/database/models";

/** The file creator's DID or the Portal owner's DID; never an agent's. */
export const assertCollaboratorAdmin = async (
  proxy: Hex,
  issuerDid: string,
  anchorRef: GateAnchorRef
): Promise<void> => {
  if (!(await readCanAdmin(proxy, anchorRef.fileId, issuerDid))) {
    throwError({ code: 403, message: GateErrorCode.NOT_DOC_OWNER });
  }
};

/** Whoever may publish the file while active: its creator, or the agent that made it. */
export const isCollaboratorPublisher = async (
  proxy: Hex,
  issuerDid: string,
  anchorRef: GateAnchorRef
): Promise<boolean> => {
  const { member, agent, active } = await readResolveDid(proxy, issuerDid);
  if (!active) return false;
  return readCanPublish(proxy, anchorRef.fileId, agent === zeroAddress ? member : agent);
};
