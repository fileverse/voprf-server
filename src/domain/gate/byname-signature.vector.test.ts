import { describe, expect, it } from "vitest";
import { Identity } from "@semaphore-protocol/identity";
import {
  agentGrantMessage,
  deriveAgentEditHandle,
  roleMessage,
  verifySignedMessage,
} from "./edit-signature";

// Cross-repo vector: the app pins the same decimal values.
const DOC_ID = "0xAbCdEfGhJkMnPqRsTu";
const MEMBER = "0x00000000000000000000000000000000000000a1";
const WORKSPACE = "0x00000000000000000000000000000000000000b2";

const EXPECTED_COMMITMENT =
  "21823773338442809888764473337523391858165084194888806012282193830816453769478";
const EXPECTED_ROLE_MESSAGE =
  "18006730824878145092731898201727685052218058688852012041376049378516723151116";
const EXPECTED_GRANT_MESSAGE =
  "4306477406789043220186941030317471439504664345484858445282267227196016033683";
const EXPECTED_AGENT_HANDLE =
  "7138927239642300744256883610921451788574543156482731750243567315133952338489";

describe("by-name signed message vectors", () => {
  const identity = new Identity("byname-vector-seed");
  const role = roleMessage(DOC_ID, 1766000000);
  const grant = agentGrantMessage(DOC_ID, MEMBER, WORKSPACE, 1766600000);

  it("pins the commitment and both messages", () => {
    expect(identity.commitment.toString()).toBe(EXPECTED_COMMITMENT);
    expect(role.toString()).toBe(EXPECTED_ROLE_MESSAGE);
    expect(grant.toString()).toBe(EXPECTED_GRANT_MESSAGE);
  });

  it("pins the agent edit handle", () => {
    expect(deriveAgentEditHandle(identity.commitment.toString(), DOC_ID)).toBe(EXPECTED_AGENT_HANDLE);
  });

  it.each([
    ["role", role],
    ["grant", grant],
  ])("verifies a signature over the %s message and not a tampered one", (_name, message) => {
    const sig = identity.signMessage(message);
    const publicKey = identity.publicKey.map(String) as [string, string];
    const signature = {
      R8: sig.R8.map(String) as [string, string],
      S: sig.S.toString(),
    };
    expect(verifySignedMessage(message, publicKey, signature)).toBe(identity.commitment.toString());
    expect(verifySignedMessage(message + 1n, publicKey, signature)).toBeNull();
    expect(
      verifySignedMessage(message, publicKey, { ...signature, S: (BigInt(signature.S) + 1n).toString() })
    ).toBeNull();
  });
});
