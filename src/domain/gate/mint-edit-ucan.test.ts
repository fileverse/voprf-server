import { describe, it, expect, vi, beforeEach } from "vitest";
import * as ucans from "@ucans/ucans";

const signingKeypair = await ucans.EdKeypair.create();

vi.mock("../../infra/gate-keys", () => ({
  getGateSigningKeypair: vi.fn(() => signingKeypair),
}));
vi.mock("../../config", () => ({
  config: { COLLAB_SERVER_DID: "did:key:zCollabAudience" },
}));

import { mintEditUcan } from "./mint-edit-ucan";
import { getGateSigningKeypair } from "../../infra/gate-keys";

describe("mintEditUcan", () => {
  beforeEach(() => vi.clearAllMocks());

  it("embeds docId, editHandle AND epoch in the first fact", async () => {
    const token = await mintEditUcan({ docId: "doc-1", editHandle: "h-9", epoch: 4 });
    expect(token).toBeTypeOf("string");
    const parsed = ucans.parse(token as string);
    expect(parsed.payload.fct?.[0]).toEqual({ docId: "doc-1", editHandle: "h-9", epoch: 4 });
  });

  it("adds the agent to the fact and uses the given lifetime", async () => {
    const before = Math.floor(Date.now() / 1000);
    const token = await mintEditUcan({
      docId: "doc-1",
      editHandle: "h-9",
      epoch: 4,
      lifetimeSeconds: 300,
      agent: "0xa9",
    });
    const after = Math.floor(Date.now() / 1000);
    const { payload } = ucans.parse(token as string);
    expect(payload.fct?.[0]).toEqual({ docId: "doc-1", editHandle: "h-9", epoch: 4, agent: "0xa9" });
    expect(payload.exp).toBeGreaterThanOrEqual(before + 300);
    expect(payload.exp).toBeLessThanOrEqual(after + 300);
  });

  it("keeps a 7-day lifetime and no agent by default", async () => {
    const before = Math.floor(Date.now() / 1000);
    const token = await mintEditUcan({ docId: "doc-1", editHandle: "h-9", epoch: 4 });
    const after = Math.floor(Date.now() / 1000);
    const { payload } = ucans.parse(token as string);
    expect(payload.fct?.[0]).not.toHaveProperty("agent");
    expect(payload.exp).toBeGreaterThanOrEqual(before + 7 * 86400);
    expect(payload.exp).toBeLessThanOrEqual(after + 7 * 86400);
  });

  it("returns undefined when the signing keypair is not configured", async () => {
    (getGateSigningKeypair as ReturnType<typeof vi.fn>).mockReturnValueOnce(undefined);
    const token = await mintEditUcan({ docId: "doc-1", editHandle: "h-9", epoch: 4 });
    expect(token).toBeUndefined();
  });
});
