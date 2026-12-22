// gate-errors.ts — short, stable error codes returned verbatim in the { message }
// body. The ddocs.new client switches on HTTP status only, so these are for humans
// and logs reading the response. Server-internal throws (bad config, CAS contention)
// and logger lines stay descriptive — they only ever surface as a logged 500.
export const GateErrorCode = {
  // 400 — malformed request
  INVALID_PROOF_SHAPE: "INVALID_PROOF_SHAPE",
  UNENCODABLE_SIGNAL: "UNENCODABLE_SIGNAL",
  INVALID_ACCEPTED_ROOTS: "INVALID_ACCEPTED_ROOTS",
  CHAIN_ID_MISMATCH: "CHAIN_ID_MISMATCH",
  INVALID_DOC_ID: "INVALID_DOC_ID",
  INVALID_COMMITMENT: "INVALID_COMMITMENT",
  INVALID_GROUP_REF: "INVALID_GROUP_REF",

  // 401 — authentication
  INVALID_UCAN: "INVALID_UCAN",
  INVALID_PRIVY_TOKEN: "INVALID_PRIVY_TOKEN",

  // 403 — authorization
  PROOF_SCOPE_MISMATCH: "PROOF_SCOPE_MISMATCH",
  INVALID_PROOF: "INVALID_PROOF",
  NONCE_NOT_LIVE: "NONCE_NOT_LIVE",
  NOT_DOC_OWNER: "NOT_DOC_OWNER",
  MISSING_CAPABILITY: "MISSING_CAPABILITY",
  OP_SCOPE_MISMATCH: "OP_SCOPE_MISMATCH",
  INVALID_VOUCHER: "INVALID_VOUCHER",
  VOUCHER_DOC_MISMATCH: "VOUCHER_DOC_MISMATCH",
  VOUCHER_GROUP_MISMATCH: "VOUCHER_GROUP_MISMATCH",
  INVALID_VOUCHER_ROLE: "INVALID_VOUCHER_ROLE",
  BIND_MISMATCH: "BIND_MISMATCH",
  CROSS_PORTAL_ATTACH: "CROSS_PORTAL_ATTACH",
  IDENTITY_REVOKED: "IDENTITY_REVOKED",
  STALE_SIGNATURE: "STALE_SIGNATURE",
  INVALID_SIGNATURE: "INVALID_SIGNATURE",
  GRANT_EXPIRED: "GRANT_EXPIRED",
  INVALID_GRANT: "INVALID_GRANT",
  NOT_AN_EDITOR: "NOT_AN_EDITOR",
  WORKSPACE_MISMATCH: "WORKSPACE_MISMATCH",
  AGENT_NOT_ACTIVE: "AGENT_NOT_ACTIVE",
  INVALID_AGENT_PROOF: "INVALID_AGENT_PROOF",
  /** a v2 doc (no file id) has no on-chain file owner to fall back to: the token or
   *  voucher must carry the actor address (TEC-3404). */
  ACTOR_ADDRESS_REQUIRED: "ACTOR_ADDRESS_REQUIRED",
  /** a v2 registration outside a Collaborator workspace must bind the creator's identity. */
  IDENTITY_REQUIRED: "IDENTITY_REQUIRED",
  /** the apps coordinator has no record for this docId on the caller's portal, so a v2
   *  registration (keyed by docId alone) could be a squat. Register there first. */
  COORDINATOR_PORTAL_MISMATCH: "COORDINATOR_PORTAL_MISMATCH",
  /** the apps coordinator refused the registration read (a 400): the id is not one it serves. */
  COORDINATOR_REFUSED: "COORDINATOR_REFUSED",
  /** /relabel-bulk names a member bound at edit: a demote off edit needs /relabel, which evicts. */
  BULK_RELABEL_OF_EDITOR: "BULK_RELABEL_OF_EDITOR",

  // 404
  DOC_NOT_REGISTERED: "DOC_NOT_REGISTERED",
  GROUP_NOT_REGISTERED: "GROUP_NOT_REGISTERED",
  GROUP_NOT_ATTACHED: "GROUP_NOT_ATTACHED",

  // 409 — conflict
  ANCHOR_MISMATCH: "ANCHOR_MISMATCH",
  GROUP_ANCHOR_MISMATCH: "GROUP_ANCHOR_MISMATCH",
  STALE_GROUP_ROOT: "STALE_GROUP_ROOT",
  COMMITMENT_PINNED: "COMMITMENT_PINNED",
  STALE_EPOCH: "STALE_EPOCH",
  /** a denylisting /revoke minted before this idHash was reinstated: a replay, not a removal.
   *  Callers treat it as done (nothing to cut), never as a failure to retry. */
  REINSTATED_SINCE: "REINSTATED_SINCE",

  // 503 — unavailable
  GATE_NOT_READY: "GATE_NOT_READY",
  MASTER_KEY_NOT_CONFIGURED: "MASTER_KEY_NOT_CONFIGURED",
  EDIT_MINT_NOT_CONFIGURED: "EDIT_MINT_NOT_CONFIGURED",
  UPSTREAM_UNAVAILABLE: "UPSTREAM_UNAVAILABLE",
  /** COORDINATOR_URL is unset, so a v2 registration cannot be cross-checked. */
  COORDINATOR_NOT_CONFIGURED: "COORDINATOR_NOT_CONFIGURED",

  // 500
  SOMETHING_WENT_WRONG: "SOMETHING_WENT_WRONG",
} as const;
