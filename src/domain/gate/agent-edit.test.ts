import { beforeEach, describe, expect, it, vi } from "vitest";
import * as ucans from "@ucans/ucans";
import { Identity } from "@semaphore-protocol/identity";

const getGateDoc = vi.hoisted(() => vi.fn());
const getGateGroup = vi.hoisted(() => vi.fn());
const reader = vi.hoisted(() => ({
  readCollaboratorProxy: vi.fn(),
  readAgentOf: vi.fn(),
  readDidOf: vi.fn(),
  readCanAdmin: vi.fn(),
  readCanPublish: vi.fn(),
  readCreatorOf: vi.fn(),
}));
const getGateSigningKeypair = vi.hoisted(() => vi.fn());
const mockConfig = vi.hoisted(() => ({ COLLAB_SERVER_DID: undefined as string | undefined }));

vi.mock("./get", () => ({ getGateDoc }));
vi.mock("./group-get", () => ({ getGateGroup }));
vi.mock("../../infra/chain/collaborator-reader", () => reader);
vi.mock("../../infra/chain/portal-reader", () => ({
  readOnChainOwnerDid: vi.fn(),
  readOnChainPortalOwnerDid: vi.fn(),
  readCollaboratorKeyForAddress: vi.fn(),
}));
vi.mock("./identity-ucan", () => ({ verifyIdentityUcan: vi.fn() }));
vi.mock("../../infra/gate-keys", () => ({ getGateSigningKeypair }));
vi.mock("../../config", () => ({ config: mockConfig }));

import { issueAgentEditToken } from "./agent-edit";
import { agentGrantMessage, deriveAgentEditHandle, deriveEditHandle } from "./edit-signature";
import { GateErrorCode } from "../../infra/gate-errors";

const DOC_ID = "doc-1";
const WORKSPACE = "0x00000000000000000000000000000000000000b2";
const MEMBER = "0x00000000000000000000000000000000000000a1";
const AGENT = "0x00000000000000000000000000000000000000c3";
const PROXY = "0x0000000000000000000000000000000000000Bb1";
const COLLAB_DID = "did:key:zCollabAudience";
const ANCHOR = { chainId: 100, portalAddress: "0x00000000000000000000000000000000000000B2", fileId: 7 };
const WEEK = 7 * 86400;

const signingKeypair = await ucans.EdKeypair.create();
const agentKey = await ucans.EdKeypair.create();
const memberIdentity = new Identity("agent-edit-member");
const otherIdentity = new Identity("agent-edit-other");
const C = memberIdentity.commitment.toString();

const now = () => Math.floor(Date.now() / 1000);

const doc = (over: Record<string, unknown> = {}) => ({
  docId: DOC_ID,
  anchorRef: ANCHOR,
  currentEpoch: 4,
  members: [C],
  bindings: [{ idHash: "h", commitment: C, role: "edit" }],
  acceptedRoots: [],
  revokedIdHashes: [],
  ...over,
});

const signGrant = (
  over: { member?: string; workspace?: string; expiresAt?: number; signer?: Identity } = {}
) => {
  const { member = MEMBER, workspace = WORKSPACE, expiresAt = now() + WEEK, signer = memberIdentity } = over;
  const sig = signer.signMessage(agentGrantMessage(DOC_ID, member, workspace, expiresAt));
  return {
    member,
    workspace,
    expiresAt,
    publicKey: memberIdentity.publicKey.map(String) as [string, string],
    signature: { R8: sig.R8.map(String) as [string, string], S: sig.S.toString() },
  };
};

const mintProof = async (over: { issuer?: ucans.EdKeypair; docId?: string; lifetime?: number } = {}) => {
  const { issuer = agentKey, docId = DOC_ID, lifetime = 120 } = over;
  const built = await ucans.build({
    issuer,
    audience: issuer.did(),
    capabilities: [{ with: { scheme: "gate", hierPart: docId }, can: { namespace: "gate", segments: ["AGENT_EDIT"] } }],
    lifetimeInSeconds: lifetime,
  });
  return ucans.encode(built);
};

const issue = async (
  over: { grant?: ReturnType<typeof signGrant>; proof?: string; nowSeconds?: number } = {}
) =>
  issueAgentEditToken({
    docId: DOC_ID,
    grant: over.grant ?? signGrant(),
    agent: AGENT,
    proof: over.proof ?? (await mintProof()),
    nowSeconds: over.nowSeconds,
  });

const refused = (message: string) => ({ code: 403, message });

beforeEach(() => {
  vi.resetAllMocks();
  getGateDoc.mockResolvedValue(doc());
  reader.readCollaboratorProxy.mockResolvedValue(PROXY);
  reader.readAgentOf.mockResolvedValue({
    member: "0x00000000000000000000000000000000000000A1",
    canWrite: true,
    active: true,
  });
  reader.readDidOf.mockResolvedValue(agentKey.did());
  getGateSigningKeypair.mockReturnValue(signingKeypair);
  mockConfig.COLLAB_SERVER_DID = COLLAB_DID;
});

describe("issueAgentEditToken", () => {
  it("mints a 5-minute edit token under the agent's own handle", async () => {
    const before = now();
    const result = await issue();
    const after = now();
    const editHandle = deriveAgentEditHandle(C, DOC_ID);
    expect(result.editHandle).toBe(editHandle);
    expect(result.editHandle).not.toBe(deriveEditHandle(C, DOC_ID));
    expect(result.epoch).toBe(4);
    const parsed = await ucans.validate(result.editUcan);
    expect(parsed.payload.iss).toBe(signingKeypair.did());
    expect(parsed.payload.aud).toBe(COLLAB_DID);
    expect(parsed.payload.fct?.[0]).toEqual({ docId: DOC_ID, editHandle, epoch: 4, agent: AGENT });
    expect(parsed.payload.exp).toBeGreaterThanOrEqual(before + 300);
    expect(parsed.payload.exp).toBeLessThanOrEqual(after + 300);
    expect(reader.readAgentOf).toHaveBeenCalledWith(PROXY, AGENT);
    expect(reader.readDidOf).toHaveBeenCalledWith(PROXY, AGENT);
  });

  it("answers 404 DOC_NOT_REGISTERED for an unknown doc", async () => {
    getGateDoc.mockResolvedValue(null);
    await expect(issue()).rejects.toMatchObject({ code: 404, message: GateErrorCode.DOC_NOT_REGISTERED });
  });

  it("answers 403 GRANT_EXPIRED once the grant's expiry is reached", async () => {
    const t = now();
    await expect(issue({ grant: signGrant({ expiresAt: t }), nowSeconds: t })).rejects.toMatchObject(
      refused(GateErrorCode.GRANT_EXPIRED)
    );
  });

  it("answers 403 INVALID_GRANT for a grant more than 7 days and 1 hour ahead", async () => {
    const t = now();
    await expect(
      issue({ grant: signGrant({ expiresAt: t + WEEK + 3601 }), nowSeconds: t })
    ).rejects.toMatchObject(refused(GateErrorCode.INVALID_GRANT));
  });

  it("accepts a grant exactly 7 days and 1 hour ahead", async () => {
    const t = now();
    const result = await issue({ grant: signGrant({ expiresAt: t + WEEK + 3600 }), nowSeconds: t });
    expect(result.editHandle).toBe(deriveAgentEditHandle(C, DOC_ID));
  });

  it("answers 403 INVALID_GRANT for a bad grant signature", async () => {
    await expect(issue({ grant: signGrant({ signer: otherIdentity }) })).rejects.toMatchObject(
      refused(GateErrorCode.INVALID_GRANT)
    );
    expect(reader.readCollaboratorProxy).not.toHaveBeenCalled();
  });

  it("answers 403 INVALID_GRANT for a grant signed for another doc", async () => {
    const base = signGrant();
    const sig = memberIdentity.signMessage(agentGrantMessage("doc-2", MEMBER, WORKSPACE, base.expiresAt));
    const grant = { ...base, signature: { R8: sig.R8.map(String) as [string, string], S: sig.S.toString() } };
    await expect(issue({ grant })).rejects.toMatchObject(refused(GateErrorCode.INVALID_GRANT));
    expect(reader.readCollaboratorProxy).not.toHaveBeenCalled();
  });

  it.each([
    ["member", { member: "0x00000000000000000000000000000000000000a9" }],
    ["workspace", { workspace: "0x00000000000000000000000000000000000000b3" }],
    ["expiresAt", { expiresAt: now() + WEEK - 60 }],
  ])("answers 403 INVALID_GRANT for a grant whose %s changed after signing", async (_name, change) => {
    await expect(issue({ grant: { ...signGrant(), ...change } })).rejects.toMatchObject(
      refused(GateErrorCode.INVALID_GRANT)
    );
    expect(reader.readCollaboratorProxy).not.toHaveBeenCalled();
  });

  it("answers 403 NOT_AN_EDITOR when the signer only comments", async () => {
    getGateDoc.mockResolvedValue(doc({ bindings: [{ idHash: "h", commitment: C, role: "comment" }] }));
    await expect(issue()).rejects.toMatchObject(refused(GateErrorCode.NOT_AN_EDITOR));
    expect(reader.readCollaboratorProxy).not.toHaveBeenCalled();
  });

  it("answers 403 NOT_AN_EDITOR when the signer edited only through a deleted group", async () => {
    getGateDoc.mockResolvedValue(doc({ members: [], bindings: [], acceptedRoots: [{ groupRef: "g1", role: "edit" }] }));
    getGateGroup.mockResolvedValue(null);
    await expect(issue()).rejects.toMatchObject(refused(GateErrorCode.NOT_AN_EDITOR));
    expect(getGateGroup).toHaveBeenCalledWith("g1");
  });

  it("mints for a signer who edits through a live group", async () => {
    getGateDoc.mockResolvedValue(doc({ members: [], bindings: [], acceptedRoots: [{ groupRef: "g1", role: "edit" }] }));
    getGateGroup.mockResolvedValue({ members: [C] });
    const result = await issue();
    expect(result).toMatchObject({ editHandle: deriveAgentEditHandle(C, DOC_ID), epoch: 4 });
  });

  it("answers 403 WORKSPACE_MISMATCH for a grant signed for another workspace", async () => {
    const grant = signGrant({ workspace: "0x00000000000000000000000000000000000000b3" });
    await expect(issue({ grant })).rejects.toMatchObject(refused(GateErrorCode.WORKSPACE_MISMATCH));
    expect(reader.readCollaboratorProxy).not.toHaveBeenCalled();
  });

  it("answers 403 AGENT_NOT_ACTIVE when the workspace has no Collaborator proxy", async () => {
    reader.readCollaboratorProxy.mockResolvedValue(null);
    await expect(issue()).rejects.toMatchObject(refused(GateErrorCode.AGENT_NOT_ACTIVE));
    expect(reader.readAgentOf).not.toHaveBeenCalled();
  });

  it.each([
    ["inactive", { member: MEMBER, canWrite: true, active: false }],
    ["without write rights", { member: MEMBER, canWrite: false, active: true }],
    ["of another member", { member: "0x00000000000000000000000000000000000000a9", canWrite: true, active: true }],
  ])("answers 403 AGENT_NOT_ACTIVE for an agent %s", async (_name, seat) => {
    reader.readAgentOf.mockResolvedValue(seat);
    await expect(issue()).rejects.toMatchObject(refused(GateErrorCode.AGENT_NOT_ACTIVE));
    expect(reader.readDidOf).not.toHaveBeenCalled();
  });

  it("answers 403 INVALID_AGENT_PROOF for a proof signed by a key the agent does not record", async () => {
    const stranger = await ucans.EdKeypair.create();
    await expect(issue({ proof: await mintProof({ issuer: stranger }) })).rejects.toMatchObject(
      refused(GateErrorCode.INVALID_AGENT_PROOF)
    );
  });

  it("answers 403 INVALID_AGENT_PROOF for a proof for another doc", async () => {
    await expect(issue({ proof: await mintProof({ docId: "doc-2" }) })).rejects.toMatchObject(
      refused(GateErrorCode.INVALID_AGENT_PROOF)
    );
    expect(reader.readDidOf).not.toHaveBeenCalled();
  });

  it("answers 403 INVALID_AGENT_PROOF for a proof that lives 600 s", async () => {
    await expect(issue({ proof: await mintProof({ lifetime: 600 }) })).rejects.toMatchObject(
      refused(GateErrorCode.INVALID_AGENT_PROOF)
    );
  });

  it("answers 403 INVALID_AGENT_PROOF for a malformed proof", async () => {
    await expect(issue({ proof: "not-a-ucan" })).rejects.toMatchObject(refused(GateErrorCode.INVALID_AGENT_PROOF));
  });

  it.each(["readAgentOf", "readDidOf"] as const)(
    "lets a failed %s read through as an error, not a refusal",
    async (read) => {
      reader[read].mockRejectedValue(new Error("rpc down"));
      await expect(issue()).rejects.toThrow("rpc down");
    }
  );

  it.each([
    [
      "an unknown doc before an expired grant",
      { code: 404, message: GateErrorCode.DOC_NOT_REGISTERED },
      async () => {
        getGateDoc.mockResolvedValue(null);
        const t = now();
        return issue({ grant: signGrant({ expiresAt: t }), nowSeconds: t });
      },
    ],
    [
      "an expired grant before a bad signature",
      refused(GateErrorCode.GRANT_EXPIRED),
      async () => {
        const t = now();
        return issue({ grant: signGrant({ expiresAt: t, signer: otherIdentity }), nowSeconds: t });
      },
    ],
    [
      "a commenter before a workspace mismatch",
      refused(GateErrorCode.NOT_AN_EDITOR),
      async () => {
        getGateDoc.mockResolvedValue(doc({ bindings: [{ idHash: "h", commitment: C, role: "comment" }] }));
        return issue({ grant: signGrant({ workspace: "0x00000000000000000000000000000000000000b3" }) });
      },
    ],
    [
      "an inactive agent before a malformed proof",
      refused(GateErrorCode.AGENT_NOT_ACTIVE),
      async () => {
        reader.readAgentOf.mockResolvedValue({ member: MEMBER, canWrite: true, active: false });
        return issue({ proof: "not-a-ucan" });
      },
    ],
    [
      "a bad proof before minting off",
      refused(GateErrorCode.INVALID_AGENT_PROOF),
      async () => {
        getGateSigningKeypair.mockReturnValue(undefined);
        return issue({ proof: await mintProof({ issuer: await ucans.EdKeypair.create() }) });
      },
    ],
  ])("refuses %s with the earlier code", async (_name, expected, run) => {
    await expect(run()).rejects.toMatchObject(expected);
  });

  it.each([
    ["no signing key", () => getGateSigningKeypair.mockReturnValue(undefined)],
    ["no collab DID", () => (mockConfig.COLLAB_SERVER_DID = undefined)],
  ])("answers 503 EDIT_MINT_NOT_CONFIGURED with %s", async (_name, turnOff) => {
    turnOff();
    await expect(issue()).rejects.toMatchObject({ code: 503, message: GateErrorCode.EDIT_MINT_NOT_CONFIGURED });
  });
});
