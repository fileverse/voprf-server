import { describe, expect, it } from "vitest";
import { agentEditValidation } from "./agent-edit";

describe("agent-edit validation", () => {
  const body = (over: Record<string, unknown> = {}, grant: Record<string, unknown> = {}) => ({
    grant: {
      member: "0x00000000000000000000000000000000000000a1",
      workspace: "0x00000000000000000000000000000000000000b2",
      expiresAt: 1766600000,
      publicKey: ["1", "2"],
      signature: { R8: ["3", "4"], S: "5" },
      ...grant,
    },
    agent: "0x00000000000000000000000000000000000000c3",
    proof: "ucan",
    ...over,
  });
  const check = (value: unknown) => agentEditValidation.body.validate(value, { convert: false }).error;

  it("accepts a well-formed body", () => {
    expect(check(body())).toBeFalsy();
  });

  it.each([
    ["an upper-case agent", body({ agent: "0x00000000000000000000000000000000000000C3" })],
    ["an upper-case member", body({}, { member: "0x00000000000000000000000000000000000000A1" })],
    ["a short workspace", body({}, { workspace: "0xb2" })],
    ["a string expiry", body({}, { expiresAt: "1766600000" })],
    ["a fractional expiry", body({}, { expiresAt: 1766600000.5 })],
    ["no proof", body({ proof: undefined })],
    ["no signature", body({}, { signature: undefined })],
    ["an extra grant field", body({}, { agent: "0x00000000000000000000000000000000000000c3" })],
    ["an extra body field", body({ editHandle: "h" })],
  ])("rejects %s", (_name, value) => {
    expect(check(value)).toBeTruthy();
  });
});
