import { getAddress, isAddress, zeroAddress, type Hex } from "viem";
import { config } from "../../config";
import { configuredChainId, getPublicClient } from "./viem-client";
import { logger } from "../../logger";
import { throwError } from "../error-handler";
import { GateErrorCode } from "../gate-errors";
import type { GateAnchorRef } from "../database/models";
import { COLLABORATOR_ABI, COLLABORATOR_FACTORY_ABI } from "./collaborator-abi";

// A Portal gets at most one proxy and it never changes, so a found proxy is kept.
const proxies = new Map<string, Hex>();

let loggedInvalidFactory = false;

const factoryAddress = (): Hex | null => {
  const factory = config.COLLABORATOR_FACTORY_ADDRESS;
  if (!factory) return null;
  if (!isAddress(factory)) {
    if (!loggedInvalidFactory) {
      loggedInvalidFactory = true;
      logger.error("COLLABORATOR_FACTORY_ADDRESS is set but is not a valid address; Collaborator mode stays off");
    }
    return null;
  }
  if (factory.toLowerCase() === zeroAddress) return null;
  return getAddress(factory);
};

/** The Portal's Collaborator proxy, or null for a Portal on today's path. */
export const readCollaboratorProxy = async (anchorRef: GateAnchorRef): Promise<Hex | null> => {
  const factory = factoryAddress();
  if (!factory) return null;
  if (anchorRef.chainId !== configuredChainId) {
    throwError({ code: 400, message: GateErrorCode.CHAIN_ID_MISMATCH });
  }
  const portal = getAddress(anchorRef.portalAddress);
  const known = proxies.get(portal);
  if (known) return known;
  const proxy = await getPublicClient().readContract({
    address: factory,
    abi: COLLABORATOR_FACTORY_ABI,
    functionName: "proxyOf",
    args: [portal],
  });
  if (proxy === zeroAddress) return null;
  proxies.set(portal, proxy);
  return proxy;
};

export const readCreatorOf = async (proxy: Hex, fileId: number): Promise<{ member: Hex; agent: Hex }> => {
  const [member, agent] = await getPublicClient().readContract({
    address: proxy,
    abi: COLLABORATOR_ABI,
    functionName: "creatorOf",
    args: [BigInt(fileId)],
  });
  return { member, agent };
};

export const readDidOf = (proxy: Hex, memberOrAgent: Hex): Promise<string> =>
  getPublicClient().readContract({
    address: proxy,
    abi: COLLABORATOR_ABI,
    functionName: "didOf",
    args: [memberOrAgent],
  });

/** A live member of the workspace (the per-file canAdmin needs a file id; this is the check before one exists). */
export const readIsMember = (proxy: Hex, member: Hex): Promise<boolean> =>
  getPublicClient().readContract({
    address: proxy,
    abi: COLLABORATOR_ABI,
    functionName: "isMember",
    args: [member],
  });

export const readAgentOf = async (
  proxy: Hex,
  agent: Hex
): Promise<{ member: Hex; canWrite: boolean; active: boolean }> => {
  const [member, canWrite, active] = await getPublicClient().readContract({
    address: proxy,
    abi: COLLABORATOR_ABI,
    functionName: "agentOf",
    args: [agent],
  });
  return { member, canWrite, active };
};

export const readCanAdmin = (proxy: Hex, fileId: number, did: string): Promise<boolean> =>
  getPublicClient().readContract({
    address: proxy,
    abi: COLLABORATOR_ABI,
    functionName: "canAdmin",
    args: [BigInt(fileId), did],
  });

export const readCanPublish = (proxy: Hex, fileId: number, signer: Hex): Promise<boolean> =>
  getPublicClient().readContract({
    address: proxy,
    abi: COLLABORATOR_ABI,
    functionName: "canPublish",
    args: [BigInt(fileId), signer],
  });
