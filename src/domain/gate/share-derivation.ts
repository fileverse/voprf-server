// gateShare = HMAC-SHA256(k_gate[v], framed anchor‖epoch) (§4). Derived on demand,
// never stored. v1: the PRF input is the on-chain ANCHOR, not docId — a squatter who
// registers the same docId on their own portal must derive different bytes (D-1).
// v2 (below): the input is (chainId, portal, docId); the squat is refused at register.
import { createHmac } from "crypto";
import type { GateAnchorRef, GateDocRecord } from "../../infra/database/models";

const DOMAIN_TAG = "fv-gate-share-v1";
// v2 (TEC-3404): keyed by the docId instead of the file id, so a doc can register and
// release shares before its first chain write. The docId is length-framed, so the
// encoding stays injective. The anti-squat property moves to registration: a v2 doc is
// accepted only when the apps coordinator names the same portal for the docId.
const DOMAIN_TAG_V2 = "fv-gate-share-v2";

const uint64BE = (value: number, label: string): Buffer => {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`gate share derivation: ${label} out of range: ${value}`);
  }
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(value));
  return buf;
};

const portalAddressBytes = (portalAddress: string): Buffer => {
  const hex = portalAddress.toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40}$/.test(hex)) {
    throw new Error("gate share derivation: portalAddress is not a 20-byte hex address");
  }
  return Buffer.from(hex, "hex");
};

export type GateRole = "view" | "comment" | "edit";

const ROLE_BYTE: Record<GateRole, number> = { view: 0x01, comment: 0x02, edit: 0x03 };

// Fixed-width fields after the NUL-terminated tag make the encoding injective: no
// two distinct (chainId, portal, fileId, epoch, role) tuples collide on the PRF input.
export const deriveGateShare = (
  masterKey: Buffer,
  anchorRef: GateAnchorRef,
  epoch: number,
  role: GateRole
): string => {
  if (masterKey.length !== 32) {
    throw new Error("gate share derivation: master key must be exactly 32 bytes");
  }
  if (anchorRef.fileId === undefined) {
    throw new Error("gate share derivation: v1 needs the file id");
  }
  const input = Buffer.concat([
    Buffer.from(DOMAIN_TAG, "utf8"),
    Buffer.from([0]),
    uint64BE(anchorRef.chainId, "chainId"),
    portalAddressBytes(anchorRef.portalAddress),
    uint64BE(anchorRef.fileId, "fileId"),
    uint64BE(epoch, "epoch"),
    Buffer.from([ROLE_BYTE[role]]),
  ]);
  return createHmac("sha256", masterKey).update(input).digest("base64");
};

/** v2: HMAC(k_gate, "fv-gate-share-v2" | chainId | portal | len(docId) | docId | epoch | role). */
export const deriveGateShareV2 = (
  masterKey: Buffer,
  anchorRef: Pick<GateAnchorRef, "chainId" | "portalAddress">,
  docId: string,
  epoch: number,
  role: GateRole
): string => {
  if (masterKey.length !== 32) {
    throw new Error("gate share derivation: master key must be exactly 32 bytes");
  }
  const docIdBytes = Buffer.from(docId, "utf8");
  if (docIdBytes.length === 0) throw new Error("gate share derivation: docId is empty");
  const input = Buffer.concat([
    Buffer.from(DOMAIN_TAG_V2, "utf8"),
    Buffer.from([0]),
    uint64BE(anchorRef.chainId, "chainId"),
    portalAddressBytes(anchorRef.portalAddress),
    uint64BE(docIdBytes.length, "docId length"),
    docIdBytes,
    uint64BE(epoch, "epoch"),
    Buffer.from([ROLE_BYTE[role]]),
  ]);
  return createHmac("sha256", masterKey).update(input).digest("base64");
};

/** The one entry point for a registered doc: its stored derivation decides v1 or v2. */
export const deriveDocShare = (
  masterKey: Buffer,
  doc: Pick<GateDocRecord, "docId" | "anchorRef" | "derivation">,
  epoch: number,
  role: GateRole
): string =>
  doc.derivation === "v2"
    ? deriveGateShareV2(masterKey, doc.anchorRef, doc.docId, epoch, role)
    : deriveGateShare(masterKey, doc.anchorRef, epoch, role);
