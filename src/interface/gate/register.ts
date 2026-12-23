// POST /gate/register — owner-auth against the SUPPLIED anchor (no stored row
// yet), first-writer-wins anchor pin.
//
// derivation "v2" (TEC-3404 server-first sharing): the doc registers with no file id
// (shares derive from the docId), so it can hold members before its first chain write.
// The pin is then (chainId, portal, docId), and since a docId alone could be claimed
// from any portal, a v2 registration is accepted only when the apps coordinator's record
// for the docId names the same portal (the app registers there first). The owner token
// must carry the actor address (there is no file owner to fall back to), and outside a
// Collaborator workspace the creator's identity must bind, or the call fails.
import { Request, Response } from "express";
import { validate, Joi } from "../middleware";
import { throwError } from "../../infra/error-handler";
import { GateErrorCode } from "../../infra/gate-errors";
import { logger } from "../../logger";
import { getGateMasterKey } from "../../infra/gate-keys";
import { readCoordinatorRegistration } from "../../infra/coordinator/registration-reader";
import { assertRegisterAuthorized, getGateDoc, getGateGroup, registerGateDoc, verifyIdentityUcan } from "../../domain/gate";
import type { GateAcceptedRoot, GateAnchorRef, GateDerivation } from "../../infra/database/models";
import { docIdField } from "./validation";

const registerValidation = {
  body: Joi.object({
    docId: docIdField(),
    derivation: Joi.string().valid("v2"),
    // .lowercase() is omitted on purpose: under convert:false it would REJECT a
    // mixed-case address rather than coerce it; the controller lowercases instead.
    anchorRef: Joi.object({
      chainId: Joi.number().integer().min(1).max(Number.MAX_SAFE_INTEGER).required(),
      portalAddress: Joi.string()
        .pattern(/^0x[0-9a-fA-F]{40}$/)
        .required(),
      // v1: required. v2: absent before the chain write, set once by a later re-register.
      fileId: Joi.number()
        .integer()
        .min(0)
        .max(Number.MAX_SAFE_INTEGER)
        .when("/derivation", { is: "v2", then: Joi.optional(), otherwise: Joi.required() }),
    }).required(),
    acceptedRoots: Joi.array()
      .items(
        Joi.object({
          groupRef: Joi.string().required(),
          role: Joi.string().valid("view", "comment", "edit").required(),
        })
      )
      .min(1)
      .required(),
    ownerUcan: Joi.string().required(),
    // Optional: binds the doc to the creator's identity contract (immutable). Legacy
    // clients omit it → the doc stays collaborator-auth only (no identity enforcement).
    // v2 outside a Collaborator workspace: required.
    identityUcan: Joi.string(),
    // Create the row if missing; an existing same-anchor row is left untouched.
    ifAbsent: Joi.boolean(),
  }),
};

async function registerDoc(req: Request, res: Response): Promise<void> {
  const { docId, acceptedRoots, ownerUcan, anchorRef, identityUcan, ifAbsent, derivation } = req.body as {
    docId: string;
    acceptedRoots: GateAcceptedRoot[];
    ownerUcan: string;
    anchorRef: GateAnchorRef;
    identityUcan?: string;
    ifAbsent?: boolean;
    derivation?: GateDerivation;
  };

  // Fail closed: every accepted root must reference THIS doc's own implicit group
  // (groupRef === docId, always allowed) OR a previously-registered named group on the
  // SAME host portal (cross-portal rule, mirroring attach.ts — otherwise the owner could
  // route a foreign portal's group root onto their doc).
  const nonSelfRefs = [...new Set(acceptedRoots.map((root) => root.groupRef).filter((ref) => ref !== docId))];
  for (const groupRef of nonSelfRefs) {
    const group = await getGateGroup(groupRef);
    if (!group) {
      return throwError({
        code: 400,
        message: GateErrorCode.INVALID_ACCEPTED_ROOTS,
      });
    }
    // Stored portals are lowercased at group-register; lowercase the incoming side so the
    // comparison is byte-canonical (the body's portalAddress is not yet normalized here).
    if (group.anchorRef.portalAddress !== anchorRef.portalAddress.toLowerCase()) {
      return throwError({ code: 403, message: GateErrorCode.CROSS_PORTAL_ATTACH });
    }
  }

  if (!getGateMasterKey()) {
    return throwError({ code: 503, message: GateErrorCode.MASTER_KEY_NOT_CONFIGURED });
  }

  // Lowercase the portal before storage/owner-auth so the anchor pin compares canonical bytes.
  const anchor: GateAnchorRef = {
    chainId: anchorRef.chainId,
    portalAddress: anchorRef.portalAddress.toLowerCase(),
    ...(anchorRef.fileId === undefined ? {} : { fileId: anchorRef.fileId }),
  };

  // v2: the coordinator must already name this portal for the docId. Read before any chain
  // read, so a squat attempt costs nothing on chain. Decides, below, whether a record pinned
  // to another portal is replaced (the coordinator moved the id to this portal).
  let replaceForeignAnchor = false;
  // The anchor the admin check runs against: the supplied one, except that a v2 record whose file id has
  // landed is checked by that file id even when the body omits it (a member is not an admin after landing).
  let authAnchor: GateAnchorRef = anchor;
  // v2: the registrant the coordinator recorded. On a Collaborator portal the member address, which the
  // admin check pins the actor to; elsewhere the identity contract, checked against the proof below.
  let registrant: { identityContract?: string; address?: string } | undefined;
  // An old build (mobile, the API: a v1 request, the file id in the anchor and no derivation) on a
  // record that registered as v2 runs the v2 re-register path with every check it carries, so the old
  // build keeps managing the doc's sharing after the chain write. A v2 request on a v1 record stays a
  // mismatch (no migration).
  const stored = await getGateDoc(docId);
  const effective: GateDerivation | undefined = derivation ?? (stored?.derivation === "v2" ? "v2" : undefined);
  if (effective === "v2") {
    const registration = await readCoordinatorRegistration(docId);
    if (!registration || registration.portal !== anchor.portalAddress) {
      return throwError({ code: 403, message: GateErrorCode.COORDINATOR_PORTAL_MISMATCH });
    }
    registrant = registration.owner;
    const sameRecord = Boolean(stored && stored.derivation === "v2" && stored.anchorRef.portalAddress === anchor.portalAddress);
    // A record on another portal, v1 or v2, is replaced: the coordinator names this one. Only once its
    // claim is settled: while the re-check is pending, a doc an old client wrote moments ago (not yet
    // indexed) could be registered elsewhere and take the real record. Real takeovers (an old doc on
    // its own portal, or after a freeze) are settled already, so nothing legitimate waits.
    replaceForeignAnchor = Boolean(stored && stored.anchorRef.portalAddress !== anchor.portalAddress);
    if (replaceForeignAnchor && !registration.claimSettled) {
      return throwError({ code: 409, message: GateErrorCode.CLAIM_PENDING });
    }
    if (sameRecord && stored?.anchorRef.fileId !== undefined) authAnchor = { ...anchor, fileId: stored.anchorRef.fileId };
    // A file id lands only when the coordinator, which watched the chain write, names the same one:
    // otherwise any admin could pin a file of their own and own the doc for good.
    if (anchor.fileId !== undefined && (sameRecord ? stored?.anchorRef.fileId === undefined : true) && registration.fileId !== anchor.fileId) {
      return throwError({ code: 403, message: GateErrorCode.COORDINATOR_PORTAL_MISMATCH });
    }
  }

  // Admin auth (or the publisher lane when ifAbsent) against the SUPPLIED anchor (no stored row yet).
  const { collaborator } = await assertRegisterAuthorized(ownerUcan, docId, authAnchor, ifAbsent === true, registrant?.address);
  // v2 on a Collaborator portal: the coordinator must have named a member, and the admin check above
  // pinned the actor to it. (After the file id lands canAdmin decides, as for v1.)
  if (collaborator && effective === "v2" && authAnchor.fileId === undefined && !registrant?.address) {
    return throwError({ code: 403, message: GateErrorCode.NOT_DOC_OWNER });
  }

  // Outside Collaborator workspaces, capture the creator's identity binding at first-write (immutable in registerGateDoc). A
  // present-but-invalid proof fails safe to no binding (the doc stays legacy) rather than
  // blocking doc creation — the creator owns the anchor, so a captured value is genuinely theirs.
  // v2 is the exception: with no file owner on chain, the binding is the only creator proof,
  // so a missing or unresolved one refuses the call.
  const identity = !collaborator && identityUcan ? await verifyIdentityUcan(identityUcan) : null;
  if (!collaborator && !identity && effective === "v2") {
    return throwError({ code: 403, message: GateErrorCode.IDENTITY_REQUIRED });
  }
  // v2 outside a Collaborator workspace: only the identity the coordinator recorded registers the doc.
  if (!collaborator && effective === "v2" && identity && identity.identityContractAddress !== registrant?.identityContract) {
    return throwError({ code: 403, message: GateErrorCode.NOT_DOC_OWNER });
  }
  if (!collaborator && identityUcan && !identity) {
    // A present-but-unresolved proof means either an invalid UCAN or a transient on-chain
    // read failure. Either way the doc registers UNBOUND and the binding is immutable, so the
    // gap is permanent — log it so a silent "enforces nothing forever" doc is observable.
    logger.warn({ docId }, "gate/register: identityUcan present but not captured — doc registers unbound");
  }

  const outcome = await registerGateDoc(docId, anchor, acceptedRoots, identity?.identityContractAddress, {
    ifAbsent,
    derivation: effective,
    replaceForeignAnchor,
    ...(collaborator && effective === "v2" && registrant?.address ? { ownerAddress: registrant.address } : {}),
  });
  if (outcome.kind === "anchor-mismatch") {
    return throwError({
      code: 409,
      message: GateErrorCode.ANCHOR_MISMATCH,
    });
  }

  res.json({ currentEpoch: outcome.currentEpoch });
}

// convert:false: reject string-encoded numbers instead of coercing them.
export default [validate(registerValidation, {}, { convert: false }), registerDoc];
