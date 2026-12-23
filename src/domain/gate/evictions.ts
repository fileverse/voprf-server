// The edit handles a doc has evicted, kept by epoch (TEC-3404 M2). A revoke, a demote off edit and a
// detach of an edit group all pull the member's or group's handles out of the live set; this is the
// only place they survive, so an owner tab that dies before relaying them to the collab server can
// read them back. Capped: the oldest entries fall off the front.
/** How many eviction entries a doc keeps; older ones fall off the front. */
export const EVICTIONS_CAP = 20;

export const evictionPush = (epoch: number, handles: string[]) => ({
  $push: { evictions: { $each: [{ epoch, handles }], $slice: -EVICTIONS_CAP } },
});
