// domain/gate barrel — the interface controllers consume gate logic only through here.
export { getGateDoc } from "./get";
export { registerGateDoc } from "./register";
export type { RegisterOutcome } from "./register";
export { verifyIdentityUcan } from "./identity-ucan";
export type { IdentityUcanOp } from "./identity-ucan";
export { appendEnrollment } from "./enroll";
export type { EnrollOutcome } from "./enroll";
export { revokeGateMember } from "./revoke";
export type { RevokeOutcome } from "./revoke";
export { reinstateGateMember } from "./reinstate";
export type { ReinstateOutcome } from "./reinstate";
export { relabelMemberRole, relabelMembersRole } from "./relabel";
export type { RelabelOutcome, RelabelBulkOutcome } from "./relabel";
export { computeGroupRoot } from "./group";
export { createGateNonce, listLiveNonces, consumeGateNonce } from "./nonce";
export { deriveGateShare, deriveGateShareV2, deriveDocShare } from "./share-derivation";
export type { GateRole } from "./share-derivation";
export {
  isCanonicalDecimalBigInt,
  parseProofShape,
  assertProofScope,
  matchNonceByEncodedMessage,
  assertCurrentRoot,
  assertRootInSet,
  assertProofValid,
} from "./proof-verification";
export type { SemaphoreProofShape } from "./proof-verification";

// Standalone reusable groups (groups-semaphore Phase 1).
export { getGateGroup } from "./group-get";
export { registerGateGroup } from "./group-register";
export type { GroupRegisterOutcome } from "./group-register";
export { appendGroupEnrollment } from "./group-enroll";
export { revokeGateGroupMember } from "./group-revoke";
export type { GroupRevokeOutcome } from "./group-revoke";
export { reinstateGateGroupMember } from "./group-reinstate";
export type { GroupReinstateOutcome } from "./group-reinstate";
export { deleteGateGroup } from "./group-delete";
export type { GroupDeleteOutcome } from "./group-delete";
export { attachGroupToDoc, detachGroupFromDoc } from "./group-attach";
export type { AttachOutcome } from "./group-attach";
export { resolveAcceptedRoots } from "./resolve-roots";
export type { AcceptedRootEntry } from "./resolve-roots";
export * from "./roles";
export {
  validateGateUcan,
  assertCollaboratorAuthorized,
  assertRegisterAuthorized,
  assertShareAuthorized,
  assertRevokeAuthorized,
  assertDocOwnerIdentity,
  assertVoucherIssuerAuthorized,
  assertIssuerIsOnChainPortalOwner,
  assertGroupOwnerAuthorized,
} from "./owner-auth";
export type { GateAbilitySegment, ValidatedGateUcan, RevokeCallScope, ShareAccess } from "./owner-auth";
export { validateVoucherClaims, validateGroupVoucherClaims, bindsToAttestedIdentifier } from "./enroll-verification";
export type { VoucherClaims } from "./enroll-verification";
export {
  deriveEditHandle,
  deriveAgentEditHandle,
  roleMessage,
  agentGrantMessage,
  verifySignedMessage,
  verifyEditSignatureAndDeriveCommitment,
} from "./edit-signature";
export type { EddsaSignature } from "./edit-signature";
export { mintEditUcan } from "./mint-edit-ucan";
export { issueAgentEditToken } from "./agent-edit";
export type { AgentEditGrant } from "./agent-edit";
export { listEditAttachedDocIds, listGroupAttachments } from "./attached-docs";
