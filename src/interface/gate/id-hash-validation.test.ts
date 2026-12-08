import { describe, it, expect } from "vitest";
import { idHashField } from "./validation";

// idHash is a Mongo map key since the reinstate epoch record; the routes that
// take one accept only what the client sends, keccak256 hex.
describe("idHash validation", () => {
  const validate = (idHash: string) => idHashField().validate(idHash);

  it("accepts 0x-prefixed lowercase keccak256 hex", () => {
    expect(validate(`0x${"ab".repeat(32)}`).error).toBeFalsy();
  });

  it("rejects a key with a dot, a leading $, uppercase hex, or the wrong length", () => {
    for (const bad of ["a.b", "$set", `0x${"AB".repeat(32)}`, "0xabc", ""]) {
      expect(validate(bad).error, bad).toBeTruthy();
    }
  });
});
