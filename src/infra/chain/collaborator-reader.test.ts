import { describe, it, expect, vi, beforeEach } from "vitest";

const readContract = vi.fn();
const mockConfig = vi.hoisted(() => ({
  COLLABORATOR_FACTORY_ADDRESS: "0x00000000000000000000000000000000000000fa" as string | undefined,
}));
vi.mock("./viem-client", () => ({
  configuredChainId: 100,
  getPublicClient: () => ({ readContract: (...a: unknown[]) => readContract(...a) }),
}));
const loggerError = vi.hoisted(() => vi.fn());
vi.mock("../../logger", () => ({ logger: { error: loggerError } }));
vi.mock("../../config", () => ({ config: mockConfig }));

import { zeroAddress } from "viem";
import { readAgentOf, readCollaboratorProxy } from "./collaborator-reader";
import { GateErrorCode } from "../gate-errors";

const PROXY = "0x0000000000000000000000000000000000000Bb1";
const anchor = (portalAddress: string, chainId = 100) => ({ chainId, portalAddress, fileId: 7 });

describe("readCollaboratorProxy", () => {
  beforeEach(() => {
    readContract.mockReset();
    mockConfig.COLLABORATOR_FACTORY_ADDRESS = "0x00000000000000000000000000000000000000fa";
  });

  it("returns null without a read when the factory address is unset", async () => {
    mockConfig.COLLABORATOR_FACTORY_ADDRESS = undefined;
    await expect(readCollaboratorProxy(anchor("0x00000000000000000000000000000000000000a1"))).resolves.toBeNull();
    expect(readContract).not.toHaveBeenCalled();
  });

  it("logs once and returns null when the factory address is set but invalid", async () => {
    mockConfig.COLLABORATOR_FACTORY_ADDRESS = "0xnot-an-address";
    const portal = anchor("0x00000000000000000000000000000000000000a9");
    await expect(readCollaboratorProxy(portal)).resolves.toBeNull();
    await expect(readCollaboratorProxy(portal)).resolves.toBeNull();
    expect(readContract).not.toHaveBeenCalled();
    expect(loggerError).toHaveBeenCalledTimes(1);
  });

  it("keeps a found proxy", async () => {
    readContract.mockResolvedValue(PROXY);
    const portal = anchor("0x00000000000000000000000000000000000000a2");
    await expect(readCollaboratorProxy(portal)).resolves.toBe(PROXY);
    await expect(readCollaboratorProxy(portal)).resolves.toBe(PROXY);
    expect(readContract).toHaveBeenCalledTimes(1);
  });

  it("does not keep 'no proxy'", async () => {
    readContract.mockResolvedValue(zeroAddress);
    const portal = anchor("0x00000000000000000000000000000000000000a3");
    await expect(readCollaboratorProxy(portal)).resolves.toBeNull();
    await expect(readCollaboratorProxy(portal)).resolves.toBeNull();
    expect(readContract).toHaveBeenCalledTimes(2);
  });

  it("refuses an anchor on another chain", async () => {
    await expect(
      readCollaboratorProxy(anchor("0x00000000000000000000000000000000000000a4", 11155111))
    ).rejects.toMatchObject({ code: 400, message: GateErrorCode.CHAIN_ID_MISMATCH });
  });

  it("rejects when the read fails", async () => {
    readContract.mockRejectedValue(new Error("rpc down"));
    await expect(readCollaboratorProxy(anchor("0x00000000000000000000000000000000000000a5"))).rejects.toThrow("rpc down");
  });
});

describe("readAgentOf", () => {
  it("reads the agent's member, write right and active flag", async () => {
    const MEMBER = "0x00000000000000000000000000000000000000A1";
    const AGENT = "0x00000000000000000000000000000000000000c3";
    readContract.mockReset();
    readContract.mockResolvedValue([MEMBER, true, false]);
    await expect(readAgentOf(PROXY, AGENT)).resolves.toEqual({ member: MEMBER, canWrite: true, active: false });
    expect(readContract).toHaveBeenCalledWith(
      expect.objectContaining({ address: PROXY, functionName: "agentOf", args: [AGENT] })
    );
  });
});
