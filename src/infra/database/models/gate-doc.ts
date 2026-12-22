// The gate's per-doc state: routing/group/bindings. All non-secret.
import { Schema, model } from "mongoose";

export interface GateAnchorRef {
  chainId: number;
  /** lowercase 0x-prefixed hex — normalized at the route boundary */
  portalAddress: string;
  /** The on-chain file id. Absent on a v2 doc registered before its first chain write
   *  (TEC-3404); a later re-register may set it once, never change it. */
  fileId?: number;
}

/** Share derivation of a doc, fixed at register: absent = v1 (keyed by the file id), "v2" = keyed by docId. */
export type GateDerivation = "v2";

export interface GateAcceptedRoot {
  groupRef: string;
  role: "view" | "comment" | "edit";
}

export interface GateBinding {
  idHash: string;
  commitment: string;
  role: string;
}

export interface GateDocRecord {
  docId: string;
  anchorRef: GateAnchorRef;
  acceptedRoots: GateAcceptedRoot[];
  currentEpoch: number;
  /** decimal commitment strings, APPEND ORDER (clients rebuild the LeanIMT from this) */
  members: string[];
  bindings: GateBinding[];
  /** idHashes evicted by /revoke; refused at /enroll until /reinstate lifts them. */
  revokedIdHashes: string[];
  /** idHash → the doc's currentEpoch when /reinstate last lifted it. A denylisting
   *  /revoke for that idHash at or below this epoch is refused: it is a pair minted
   *  before the re-invite (a replay), not a new removal. Plain object under lean(). */
  reinstatedAtEpoch?: Record<string, number>;
  /** lowercase 0x identity-module address of the doc CREATOR, captured immutably at first
   *  register. When set, doc-scoped owner-ops additionally require a matching identity UCAN
   *  (assertDocOwnerIdentity); absent ⇒ legacy doc, collaborator-auth only. */
  ownerIdentityContract?: string;
  /** "v2": shares derive from (chainId, portal, docId), so the doc registers with no file id
   *  (TEC-3404 server-first sharing). Absent: v1, exactly as before. Immutable. */
  derivation?: GateDerivation;
  /** v2 on a Collaborator portal: the lowercase member address the apps coordinator named as the
   *  doc's owner at registration. Until the file id lands there is no per-file canAdmin to read, so
   *  every owner action must come from this member; a teammate holding the link is not enough. */
  ownerAddress?: string;
  /** The edit handles each /revoke evicted, by the epoch it moved to (TEC-3404 M2). The revoke
   *  pulls the member's commitment, so this is the only place the handles survive: an owner
   *  tab that dies after the revoke reads them back and sends them to the collab server. */
  evictions?: GateEviction[];
}

export interface GateEviction {
  epoch: number;
  handles: string[];
}

const AnchorRefSchema = new Schema<GateAnchorRef>(
  {
    chainId: { type: Number, required: true },
    portalAddress: { type: String, required: true },
    fileId: { type: Number, required: false },
  },
  { _id: false }
);

const GateDocSchema = new Schema<GateDocRecord>(
  {
    docId: { type: String, required: true, unique: true },
    anchorRef: { type: AnchorRefSchema, required: true },
    acceptedRoots: [
      {
        groupRef: { type: String, required: true },
        role: { type: String, required: true },
        _id: false,
      },
    ],
    currentEpoch: { type: Number, required: true, default: 0 },
    members: { type: [{ type: String, match: /^\d+$/ }], default: [] },
    bindings: [
      {
        idHash: { type: String, required: true },
        commitment: { type: String, required: true, match: /^\d+$/ },
        role: { type: String, required: true },
        _id: false,
      },
    ],
    revokedIdHashes: { type: [String], default: [] },
    reinstatedAtEpoch: { type: Map, of: Number, default: {} },
    ownerIdentityContract: { type: String, required: false },
    derivation: { type: String, enum: ["v2"], required: false },
    ownerAddress: { type: String, required: false },
    evictions: {
      type: [{ epoch: { type: Number, required: true }, handles: { type: [String], default: [] }, _id: false }],
      default: [],
    },
  },
  { collection: "gate_docs", minimize: false }
);

const GateDoc = model<GateDocRecord>("GateDoc", GateDocSchema);

export default GateDoc;
