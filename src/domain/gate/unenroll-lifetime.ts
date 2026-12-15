// The longest an /unenroll pair may be valid for. A pair is staged for a
// pending grant whose anchor may fail; the grant is served for an hour and the
// collab server's worker retries within hours, so a day covers every real
// use. A pair is good until a later /reinstate outdates it, so one that lived
// for days could still evict a member who has since landed on chain from any
// copy kept elsewhere (a backup, a log). The gate refuses one minted longer.
export const UNENROLL_MAX_LIFETIME_SECONDS = 24 * 60 * 60;
// Allowance for the minting device's clock running ahead of the gate's.
const LIFETIME_SKEW_SECONDS = 5 * 60;

/** True when the token names its start (`nbf`) and lives no longer than the cap. */
export const withinUnenrollLifetime = (payload: { nbf?: number; exp?: number | null }): boolean =>
  typeof payload.nbf === "number" &&
  typeof payload.exp === "number" &&
  payload.exp - payload.nbf <= UNENROLL_MAX_LIFETIME_SECONDS + LIFETIME_SKEW_SECONDS;
