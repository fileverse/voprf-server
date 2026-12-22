// POST /gate/release. LOAD-BEARING pipeline (do NOT reorder): shape → scope →
// nonce match+consume (BEFORE the verify outcome) → exact-current-root (409) →
// verifyProof (403) → derive at the gate's OWN currentEpoch.
// proof is intentionally Joi.any: parseProofShape owns ALL proof validation (incl.
// a missing/non-object proof), so its 400 messages and their position are preserved.
import { Request, Response } from "express";
import { validate, Joi } from "../middleware";
import { throwError } from "../../infra/error-handler";
import { GateErrorCode } from "../../infra/gate-errors";
import { getGateMasterKey } from "../../infra/gate-keys";
import {
  assertProofScope,
  assertProofValid,
  assertRootInSet,
  consumeGateNonce,
  deriveDocShare,
  deriveEditHandle,
  getGateDoc,
  isEditMember,
  listLiveNonces,
  matchNonceByEncodedMessage,
  mintEditUcan,
  parseProofShape,
  resolveAcceptedRoots,
  verifyEditSignatureAndDeriveCommitment,
} from "../../domain/gate";
import type { EddsaSignature, GateRole } from "../../domain/gate";
import type { GateDocRecord } from "../../infra/database/models";
import { docIdField } from "./validation";

// TEC-3404 grace: an owner's removal moves the epoch at the gate before the re-encrypted
// blob is pushed, and a tab that dies in between leaves members on the previous epoch's
// blob. So a member who proves membership of the CURRENT group also gets the previous
// epoch's READ shares (view, comment), capped at their role. The removed member is pulled
// from the group in the same update as the epoch move, so they never reach this. Edit
// stays current-epoch only: the collab server's edit floor is unchanged.
// A member removed at an earlier epoch and re-invited later gets the previous epoch's read
// shares too, so they can read the blob written while they were out: a re-invite is taken
// as trust restored. (The anonymous proof path cannot tell members apart, so the gate
// could only narrow this by time-bounding the grace.)
const previousEpochShares = (
  masterKey: Buffer,
  doc: GateDocRecord,
  role: GateRole
): { previous: { epoch: number; shares: { view: string; comment?: string } } } | Record<string, never> => {
  if (doc.currentEpoch === 0) return {};
  const epoch = doc.currentEpoch - 1;
  const shares: { view: string; comment?: string } = { view: deriveDocShare(masterKey, doc, epoch, "view") };
  if (role === "comment" || role === "edit") shares.comment = deriveDocShare(masterKey, doc, epoch, "comment");
  return { previous: { epoch, shares } };
};

const releaseValidation = {
  body: Joi.object({
    docId: docIdField(),
    proof: Joi.any(),
    // Optional signature-identified edit path — additive alongside `proof`.
    nonce: Joi.string(),
    publicKey: Joi.array().items(Joi.string()).length(2),
    signature: Joi.object({
      R8: Joi.array().items(Joi.string()).length(2).required(),
      S: Joi.string().required(),
    }),
  }),
};

async function releaseGateShare(req: Request, res: Response): Promise<void> {
  const { docId, proof, nonce, publicKey, signature } = req.body as {
    docId: string;
    proof: unknown;
    nonce?: string;
    publicKey?: [string, string];
    signature?: EddsaSignature;
  };

  const masterKey = getGateMasterKey();
  if (!masterKey) return throwError({ code: 503, message: GateErrorCode.MASTER_KEY_NOT_CONFIGURED });

  const doc = await getGateDoc(docId);
  if (!doc) return throwError({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });

  // Signature-identified edit path: commitment-identified, no Semaphore proof.
  if (signature && publicKey && nonce) {
    const liveNonces = await listLiveNonces(docId);
    if (!liveNonces.includes(nonce) || !(await consumeGateNonce(docId, nonce))) {
      return throwError({ code: 403, message: GateErrorCode.NONCE_NOT_LIVE });
    }
    const commitment = verifyEditSignatureAndDeriveCommitment(docId, nonce, publicKey, signature);
    if (!commitment) return throwError({ code: 403, message: GateErrorCode.INVALID_PROOF });
    if (!(await isEditMember(doc, commitment))) {
      return throwError({ code: 403, message: GateErrorCode.INVALID_PROOF });
    }

    const shares = {
      view: deriveDocShare(masterKey, doc, doc.currentEpoch, "view"),
      comment: deriveDocShare(masterKey, doc, doc.currentEpoch, "comment"),
      edit: deriveDocShare(masterKey, doc, doc.currentEpoch, "edit"),
    };
    const editHandle = deriveEditHandle(commitment, docId);

    const editUcan = await mintEditUcan({ docId, editHandle, epoch: doc.currentEpoch });

    res.json({ shares, ...(editUcan ? { editUcan, editHandle } : {}), ...previousEpochShares(masterKey, doc, "edit") });
    return;
  }

  const shape = parseProofShape(proof);
  assertProofScope(shape, docId);

  // Single-use nonce, consumed BEFORE the verify outcome — a failed proof burns its challenge (anti-grinding).
  const liveNonces = await listLiveNonces(docId);
  const matched = matchNonceByEncodedMessage(shape.message, liveNonces);
  if (!matched || !(await consumeGateNonce(docId, matched))) {
    return throwError({ code: 403, message: GateErrorCode.NONCE_NOT_LIVE });
  }

  // Additive implicit group + per-role roots: accept the proof if its root is in the
  // union of role-filtered roots; the matched entry's role decides the share bundle.
  const acceptedEntries = await resolveAcceptedRoots(doc);
  assertRootInSet(shape, acceptedEntries.map((e) => e.root));
  await assertProofValid(shape);

  // Which accepted entry did the proof match? (assertRootInSet already guaranteed one.)
  const matchedEntry = acceptedEntries.find((e) => e.root === shape.merkleTreeRoot);
  if (!matchedEntry) return throwError({ code: 409, message: GateErrorCode.STALE_GROUP_ROOT });

  // Bundle by hierarchy (edit ⊇ comment ⊇ view), derived at the gate's OWN currentEpoch.
  const shares: { view: string; comment?: string; edit?: string } = {
    view: deriveDocShare(masterKey, doc, doc.currentEpoch, "view"),
  };
  if (matchedEntry.role === "comment" || matchedEntry.role === "edit") {
    shares.comment = deriveDocShare(masterKey, doc, doc.currentEpoch, "comment");
  }

  // Edit match: derive the edit share (roomKey unwrap). No admission UCAN on the anonymous
  // path — collab write admission requires the signature-identified /release, which mints
  // the per-actor editHandle UCAN.
  if (matchedEntry.role === "edit") {
    shares.edit = deriveDocShare(masterKey, doc, doc.currentEpoch, "edit");
  }

  res.json({ shares, ...previousEpochShares(masterKey, doc, matchedEntry.role) });
}

// convert:false: uniform with the other gate schemas.
export default [validate(releaseValidation, {}, { convert: false }), releaseGateShare];
