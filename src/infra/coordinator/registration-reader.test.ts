import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { config } from "../../config";
import { GateErrorCode } from "../gate-errors";
import { readCoordinatorRegistration } from "./registration-reader";

const fetchMock = vi.fn();

describe("readCoordinatorRegistration", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockReset();
    config.COORDINATOR_URL = "https://coordinator.test/";
    config.COORDINATOR_GATE_SECRET = "s3cret";
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    delete config.COORDINATOR_URL;
    delete config.COORDINATOR_GATE_SECRET;
  });
  const OWNER = { identityContract: "0x00000000000000000000000000000000000000CC" };
  const MEMBER = { address: "0x00000000000000000000000000000000000000DD" };

  it("returns the lowercased portal and owner from the coordinator's registration route, sending the shared secret", async () => {
    fetchMock.mockResolvedValue({ status: 200, ok: true, json: async () => ({ portal: "0x00000000000000000000000000000000000000AA", scope: "personal", fileId: null, owner: OWNER, claimSettled: true }) });
    await expect(readCoordinatorRegistration("doc/1")).resolves.toEqual({
      portal: "0x00000000000000000000000000000000000000aa",
      scope: "personal",
      fileId: null,
      owner: { identityContract: "0x00000000000000000000000000000000000000cc" },
      claimSettled: true,
    });
    // A body that does not say the claim is settled counts as pending.
    fetchMock.mockResolvedValue({ status: 200, ok: true, json: async () => ({ portal: "0x00000000000000000000000000000000000000aa", fileId: 9, owner: MEMBER }) });
    await expect(readCoordinatorRegistration("doc")).resolves.toEqual({
      portal: "0x00000000000000000000000000000000000000aa",
      fileId: 9,
      owner: { address: "0x00000000000000000000000000000000000000dd" },
      claimSettled: false,
    });
    fetchMock.mockResolvedValue({ status: 200, ok: true, json: async () => ({ portal: "0x00000000000000000000000000000000000000aa", fileId: "9", owner: OWNER }) });
    await expect(readCoordinatorRegistration("doc")).resolves.toMatchObject({ fileId: null });
    expect(fetchMock.mock.calls[0][0]).toBe("https://coordinator.test/link/doc%2F1/registration");
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ headers: { "x-coordinator-secret": "s3cret" } });
  });

  it("404 means no record; 400 is the coordinator's refusal", async () => {
    fetchMock.mockResolvedValue({ status: 404, ok: false, json: async () => ({}) });
    await expect(readCoordinatorRegistration("doc")).resolves.toBeNull();
    fetchMock.mockResolvedValue({ status: 400, ok: false, json: async () => ({ code: "BAD_REQUEST" }) });
    await expect(readCoordinatorRegistration("doc")).rejects.toMatchObject({ code: 403, message: GateErrorCode.COORDINATOR_REFUSED });
  });

  it("a refused secret, any other failure, a body without an owner, or a network error is a 503", async () => {
    fetchMock.mockResolvedValue({ status: 403, ok: false, json: async () => ({}) });
    await expect(readCoordinatorRegistration("doc")).rejects.toMatchObject({ code: 503, message: GateErrorCode.UPSTREAM_UNAVAILABLE });
    fetchMock.mockResolvedValue({ status: 500, ok: false, json: async () => ({}) });
    await expect(readCoordinatorRegistration("doc")).rejects.toMatchObject({ code: 503, message: GateErrorCode.UPSTREAM_UNAVAILABLE });
    fetchMock.mockResolvedValue({ status: 200, ok: true, json: async () => ({ portal: "nope", owner: OWNER }) });
    await expect(readCoordinatorRegistration("doc")).rejects.toMatchObject({ code: 503, message: GateErrorCode.UPSTREAM_UNAVAILABLE });
    fetchMock.mockResolvedValue({ status: 200, ok: true, json: async () => ({ portal: "0x00000000000000000000000000000000000000aa", fileId: null }) });
    await expect(readCoordinatorRegistration("doc")).rejects.toMatchObject({ code: 503, message: GateErrorCode.UPSTREAM_UNAVAILABLE });
    fetchMock.mockRejectedValue(new Error("ECONNREFUSED"));
    await expect(readCoordinatorRegistration("doc")).rejects.toMatchObject({ code: 503, message: GateErrorCode.UPSTREAM_UNAVAILABLE });
  });

  it("refuses when COORDINATOR_URL or the shared secret is unset, without a request", async () => {
    delete config.COORDINATOR_URL;
    await expect(readCoordinatorRegistration("doc")).rejects.toMatchObject({ code: 503, message: GateErrorCode.COORDINATOR_NOT_CONFIGURED });
    config.COORDINATOR_URL = "https://coordinator.test/";
    delete config.COORDINATOR_GATE_SECRET;
    await expect(readCoordinatorRegistration("doc")).rejects.toMatchObject({ code: 503, message: GateErrorCode.COORDINATOR_NOT_CONFIGURED });
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
