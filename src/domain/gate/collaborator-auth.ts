import { getAddress, isAddress, zeroAddress, type Hex } from "viem";
import { readCanAdmin, readCanPublish, readCreatorOf, readDidOf, readIsMember } from "../../infra/chain/collaborator-reader";
import { throwError } from "../../infra/error-handler";
import { GateErrorCode } from "../../infra/gate-errors";
import type { GateAnchorRef } from "../../infra/database/models";

/**
 * Before a doc has a file id (a v2 doc registered ahead of its chain write, TEC-3404) the
 * per-file canAdmin cannot be read. The check is then the one the apps coordinator runs for
 * the same case: the actor address in the signed facts is a live member whose recorded DID
 * is the issuer, and, when the record names its owner, that member. Every member holds the
 * link, so without the owner pin a teammate could invite themselves as editor, relabel or
 * revoke until the chain write lands. Once the file id lands, canAdmin decides again.
 */
export const assertCollaboratorMember = async (
  proxy: Hex,
  issuerDid: string,
  actorAddress: string | undefined,
  ownerAddress?: string
): Promise<void> => {
  if (!actorAddress || !isAddress(actorAddress, { strict: false })) {
    throwError({ code: 403, message: GateErrorCode.ACTOR_ADDRESS_REQUIRED });
    return;
  }
  const actor = getAddress(actorAddress);
  if (ownerAddress !== undefined && actor.toLowerCase() !== ownerAddress.toLowerCase()) {
    throwError({ code: 403, message: GateErrorCode.NOT_DOC_OWNER });
    return;
  }
  if ((await readDidOf(proxy, actor)) !== issuerDid || !(await readIsMember(proxy, actor))) {
    throwError({ code: 403, message: GateErrorCode.NOT_DOC_OWNER });
  }
};

/** The file creator's DID or the Portal owner's DID; never an agent's. Without a file id: the owning member (see above). */
export const assertCollaboratorAdmin = async (
  proxy: Hex,
  issuerDid: string,
  anchorRef: GateAnchorRef,
  actorAddress?: string,
  ownerAddress?: string
): Promise<void> => {
  if (anchorRef.fileId === undefined) return assertCollaboratorMember(proxy, issuerDid, actorAddress, ownerAddress);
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
  // The publisher lane is per file: nothing to read before the chain write.
  if (anchorRef.fileId === undefined) return false;
  const { member, agent } = await readCreatorOf(proxy, anchorRef.fileId);
  if (agent !== zeroAddress && (await readDidOf(proxy, agent)) === issuerDid) {
    return readCanPublish(proxy, anchorRef.fileId, agent);
  }
  if (member !== zeroAddress && (await readDidOf(proxy, member)) === issuerDid) {
    return readCanPublish(proxy, anchorRef.fileId, member);
  }
  return false;
};
