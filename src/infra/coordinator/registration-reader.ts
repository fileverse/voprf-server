// The apps coordinator's registration for a docId (TEC-3404 server-first sharing). A v2 doc
// registers at the gate with no file id, so its record is keyed by docId alone and anyone on
// any portal could claim it first. The app registers at the coordinator first (which checks
// the chain through the indexer), and the gate accepts a v2 registration only when the
// coordinator names the same portal. Read live on every v2 register, never cached.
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
}

const TIMEOUT_MS = 5_000;

const baseUrl = (): string | null => {
  const url = config.COORDINATOR_URL?.trim();
  return url ? url.replace(/\/+$/, "") : null;
};

/** null: the coordinator has no record for this docId. 503 when the read cannot be made. */
export const readCoordinatorRegistration = async (docId: string): Promise<CoordinatorRegistration | null> => {
  const base = baseUrl();
  if (!base) return throwError({ code: 503, message: GateErrorCode.COORDINATOR_NOT_CONFIGURED });
  let response: Response;
  try {
    response = await fetch(`${base}/link/${encodeURIComponent(docId)}/registration`, {
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (error) {
    logger.warn({ docId, err: (error as Error).message }, "coordinator registration read failed");
    return throwError({ code: 503, message: GateErrorCode.UPSTREAM_UNAVAILABLE });
  }
  if (response.status === 404) return null;
  if (!response.ok) {
    logger.warn({ docId, status: response.status }, "coordinator registration read refused");
    return throwError({ code: 503, message: GateErrorCode.UPSTREAM_UNAVAILABLE });
  }
  const body = (await response.json().catch(() => null)) as { portal?: unknown; scope?: unknown; fileId?: unknown } | null;
  if (!body || typeof body.portal !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(body.portal)) {
    return throwError({ code: 503, message: GateErrorCode.UPSTREAM_UNAVAILABLE });
  }
  const fileId = Number.isSafeInteger(body.fileId) && (body.fileId as number) >= 0 ? (body.fileId as number) : null;
  return { portal: body.portal.toLowerCase(), fileId, ...(typeof body.scope === "string" ? { scope: body.scope } : {}) };
};
