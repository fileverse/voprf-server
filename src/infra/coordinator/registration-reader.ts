// The apps coordinator's registration for a docId (TEC-3404 server-first sharing). A v2 doc
// registers at the gate with no file id, so its record is keyed by docId alone and anyone on
// any portal could claim it first. The app registers at the coordinator first (which checks
// the chain through the indexer), and the gate accepts a v2 registration only when the
// coordinator names the same portal, and only from the owner the coordinator recorded. Read
// live on every v2 register, never cached. The route is gate-only: it names a portal and a
// file id for opaque ids too, so it sits behind a secret the gate and the coordinator share.
import { config } from "../../config";
import { throwError } from "../error-handler";
import { GateErrorCode } from "../gate-errors";
import { logger } from "../../logger";

export interface CoordinatorRegistration {
  /** lowercase 0x portal address */
  portal: string;
  scope?: string;
  /** the doc's on-chain file id once the coordinator has seen its chain write, else null */
  fileId: number | null;
  /** who registered the doc: the identity contract (lowercase), or on a Collaborator portal the
   *  member address (lowercase). A v2 registration at the gate must come from the same one. */
  owner: { identityContract?: string; address?: string };
  /** whether the coordinator's claim re-check has run for this record. A gate record pinned to another
   *  portal is replaced only on a settled claim; absent in the body counts as not settled. */
  claimSettled: boolean;
}

const TIMEOUT_MS = 5_000;
const HEX_ADDRESS = /^0x[0-9a-fA-F]{40}$/;

const baseUrl = (): string | null => {
  const url = config.COORDINATOR_URL?.trim();
  return url ? url.replace(/\/+$/, "") : null;
};

const ownerOf = (raw: unknown): CoordinatorRegistration["owner"] | null => {
  if (!raw || typeof raw !== "object") return null;
  const { identityContract, address } = raw as { identityContract?: unknown; address?: unknown };
  const owner: CoordinatorRegistration["owner"] = {};
  if (typeof identityContract === "string" && HEX_ADDRESS.test(identityContract)) owner.identityContract = identityContract.toLowerCase();
  if (typeof address === "string" && HEX_ADDRESS.test(address)) owner.address = address.toLowerCase();
  return owner.identityContract || owner.address ? owner : null;
};

/**
 * null: the coordinator has no record for this docId. A 400 is the coordinator's refusal (the id is
 * not one it serves): 403. A 401 or 403 means the shared secret is misconfigured on one side, and
 * any other failure is the coordinator being unreachable: both 503, retryable.
 */
export const readCoordinatorRegistration = async (docId: string): Promise<CoordinatorRegistration | null> => {
  const base = baseUrl();
  const secret = config.COORDINATOR_GATE_SECRET?.trim();
  if (!base || !secret) return throwError({ code: 503, message: GateErrorCode.COORDINATOR_NOT_CONFIGURED });
  let response: Response;
  try {
    response = await fetch(`${base}/link/${encodeURIComponent(docId)}/registration`, {
      headers: { "x-coordinator-secret": secret },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (error) {
    logger.warn({ docId, err: (error as Error).message }, "coordinator registration read failed");
    return throwError({ code: 503, message: GateErrorCode.UPSTREAM_UNAVAILABLE });
  }
  if (response.status === 404) return null;
  if (response.status === 400) return throwError({ code: 403, message: GateErrorCode.COORDINATOR_REFUSED });
  if (!response.ok) {
    const why = response.status === 401 || response.status === 403 ? "coordinator registration secret refused" : "coordinator registration read refused";
    logger.warn({ docId, status: response.status }, why);
    return throwError({ code: 503, message: GateErrorCode.UPSTREAM_UNAVAILABLE });
  }
  const body = (await response.json().catch(() => null)) as
    | { portal?: unknown; scope?: unknown; fileId?: unknown; owner?: unknown; claimSettled?: unknown }
    | null;
  const owner = body ? ownerOf(body.owner) : null;
  if (!body || typeof body.portal !== "string" || !HEX_ADDRESS.test(body.portal) || !owner) {
    return throwError({ code: 503, message: GateErrorCode.UPSTREAM_UNAVAILABLE });
  }
  const fileId = Number.isSafeInteger(body.fileId) && (body.fileId as number) >= 0 ? (body.fileId as number) : null;
  return {
    portal: body.portal.toLowerCase(),
    fileId,
    owner,
    claimSettled: body.claimSettled === true,
    ...(typeof body.scope === "string" ? { scope: body.scope } : {}),
  };
};
