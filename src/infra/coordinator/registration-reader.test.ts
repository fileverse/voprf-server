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
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    delete config.COORDINATOR_URL;
  });

  it("returns the lowercased portal from the coordinator's registration route", async () => {
    fetchMock.mockResolvedValue({ status: 200, ok: true, json: async () => ({ portal: "0x00000000000000000000000000000000000000AA", scope: "personal", fileId: null }) });
    await expect(readCoordinatorRegistration("doc/1")).resolves.toEqual({ portal: "0x00000000000000000000000000000000000000aa", scope: "personal", fileId: null });
    fetchMock.mockResolvedValue({ status: 200, ok: true, json: async () => ({ portal: "0x00000000000000000000000000000000000000aa", fileId: 9 }) });
    await expect(readCoordinatorRegistration("doc")).resolves.toEqual({ portal: "0x00000000000000000000000000000000000000aa", fileId: 9 });
    fetchMock.mockResolvedValue({ status: 200, ok: true, json: async () => ({ portal: "0x00000000000000000000000000000000000000aa", fileId: "9" }) });
    await expect(readCoordinatorRegistration("doc")).resolves.toMatchObject({ fileId: null });
    expect(fetchMock.mock.calls[0][0]).toBe("https://coordinator.test/link/doc%2F1/registration");
  });

  it("404 means no record", async () => {
    fetchMock.mockResolvedValue({ status: 404, ok: false, json: async () => ({}) });
    await expect(readCoordinatorRegistration("doc")).resolves.toBeNull();
  });

  it("any other failure, a malformed body, or a network error is a 503", async () => {
    fetchMock.mockResolvedValue({ status: 500, ok: false, json: async () => ({}) });
    await expect(readCoordinatorRegistration("doc")).rejects.toMatchObject({ code: 503, message: GateErrorCode.UPSTREAM_UNAVAILABLE });
    fetchMock.mockResolvedValue({ status: 200, ok: true, json: async () => ({ portal: "nope" }) });
    await expect(readCoordinatorRegistration("doc")).rejects.toMatchObject({ code: 503, message: GateErrorCode.UPSTREAM_UNAVAILABLE });
    fetchMock.mockRejectedValue(new Error("ECONNREFUSED"));
    await expect(readCoordinatorRegistration("doc")).rejects.toMatchObject({ code: 503, message: GateErrorCode.UPSTREAM_UNAVAILABLE });
  });

  it("refuses when COORDINATOR_URL is unset, without a request", async () => {
    delete config.COORDINATOR_URL;
    await expect(readCoordinatorRegistration("doc")).rejects.toMatchObject({ code: 503, message: GateErrorCode.COORDINATOR_NOT_CONFIGURED });
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
