import { describe, it, expect } from "vitest";
import { idHashField } from "./validation";
import { revokeValidation } from "./revoke";
import { reinstateValidation } from "./reinstate";

// idHash is a Mongo map key since the reinstate epoch record; the routes that
// take one accept only what the client sends, keccak256 hex.
const GOOD = `0x${"ab".repeat(32)}`;
const BAD = ["a.b", "$set", `0x${"AB".repeat(32)}`, "0xabc", ""];

describe("idHash validation", () => {
  const validate = (idHash: string) => idHashField().validate(idHash);

  it("accepts 0x-prefixed lowercase keccak256 hex", () => {
    expect(validate(GOOD).error).toBeFalsy();
  });

  it("rejects a key with a dot, a leading $, uppercase hex, or the wrong length", () => {
    for (const bad of BAD) {
      expect(validate(bad).error, bad).toBeTruthy();
    }
  });

  it("/revoke applies it", () => {
    const body = (idHash: string) =>
      revokeValidation.body.validate({
        docId: "doc-1",
        idHash,
        ownerUcan: "u",
        epoch: 2,
      });
    expect(body(GOOD).error).toBeFalsy();
    for (const bad of BAD) expect(body(bad).error, bad).toBeTruthy();
  });

  it("/reinstate applies it", () => {
    const body = (idHash: string) =>
      reinstateValidation.body.validate({
        docId: "doc-1",
        idHash,
        ownerUcan: "u",
      });
    expect(body(GOOD).error).toBeFalsy();
    for (const bad of BAD) expect(body(bad).error, bad).toBeTruthy();
  });
});
