import { zeroAddress, type Hex } from "viem";
import { readCanAdmin, readCanPublish, readCreatorOf, readDidOf } from "../../infra/chain/collaborator-reader";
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

/** The agent that made the file or its creator, signing with the DID recorded at that address, while it may publish. */
export const isCollaboratorPublisher = async (
  proxy: Hex,
  issuerDid: string,
  anchorRef: GateAnchorRef
): Promise<boolean> => {
  const { member, agent } = await readCreatorOf(proxy, anchorRef.fileId);
  if (agent !== zeroAddress && (await readDidOf(proxy, agent)) === issuerDid) {
    return readCanPublish(proxy, anchorRef.fileId, agent);
  }
  if (member !== zeroAddress && (await readDidOf(proxy, member)) === issuerDid) {
    return readCanPublish(proxy, anchorRef.fileId, member);
  }
  return false;
};
