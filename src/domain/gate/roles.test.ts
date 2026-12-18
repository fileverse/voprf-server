import { beforeEach, describe, expect, it, vi } from "vitest";

const getGateGroup = vi.hoisted(() => vi.fn());
vi.mock("./group-get", () => ({ getGateGroup }));

import { effectiveRole, isEditMember } from "./roles";
import type { GateDocRecord } from "../../infra/database/models";

const C = "111";
const doc = (over: Partial<GateDocRecord> = {}): GateDocRecord =>
  ({
    docId: "doc-1",
    members: [],
    bindings: [],
    acceptedRoots: [],
    ...over,
  }) as unknown as GateDocRecord;
const binding = (commitment: string, role: string) => ({ idHash: `h-${commitment}-${role}`, commitment, role });
const group = (members: string[]) => ({ members });

describe("effectiveRole", () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  const check = async (d: GateDocRecord, expected: string | null) => {
    expect(await effectiveRole(d, C)).toBe(expected);
    expect(await isEditMember(d, C)).toBe(expected === "edit");
  };

  it("is null for a stranger", async () => {
    await check(doc({ members: ["222"], bindings: [binding("222", "edit")] }), null);
  });

  it("is the highest direct binding when C is a member", async () => {
    await check(
      doc({ members: [C], bindings: [binding(C, "view"), binding(C, "comment")] }),
      "comment"
    );
    await check(doc({ members: [C], bindings: [binding(C, "comment"), binding(C, "edit")] }), "edit");
  });

  it("ignores a binding whose commitment is not in members", async () => {
    await check(doc({ members: [], bindings: [binding(C, "edit")] }), null);
  });

  it("reads a group role through acceptedRoots", async () => {
    getGateGroup.mockResolvedValue(group([C]));
    await check(doc({ acceptedRoots: [{ groupRef: "g1", role: "edit" }] }), "edit");
    await check(doc({ acceptedRoots: [{ groupRef: "g1", role: "view" }] }), "view");
  });

  it("is the max of direct and group", async () => {
    getGateGroup.mockResolvedValue(group([C]));
    await check(
      doc({
        members: [C],
        bindings: [binding(C, "comment")],
        acceptedRoots: [{ groupRef: "g1", role: "edit" }],
      }),
      "edit"
    );
    await check(
      doc({
        members: [C],
        bindings: [binding(C, "edit")],
        acceptedRoots: [{ groupRef: "g1", role: "view" }],
      }),
      "edit"
    );
  });

  it("skips a missing group and a group without C", async () => {
    getGateGroup.mockResolvedValueOnce(null).mockResolvedValueOnce(group(["222"]));
    await check(
      doc({
        acceptedRoots: [
          { groupRef: "gone", role: "edit" },
          { groupRef: "other", role: "edit" },
        ],
      }),
      null
    );
  });

  it("does not read a group attached at or below the current best", async () => {
    getGateGroup.mockResolvedValue(group([C]));
    await check(
      doc({
        members: [C],
        bindings: [binding(C, "comment")],
        acceptedRoots: [
          { groupRef: "low", role: "view" },
          { groupRef: "same", role: "comment" },
          { groupRef: "high", role: "edit" },
          { groupRef: "after", role: "edit" },
        ],
      }),
      "edit"
    );
    expect(getGateGroup.mock.calls.map((c) => c[0])).toEqual(["high", "high"]);
  });

  it("ignores the doc's own acceptedRoots entry", async () => {
    getGateGroup.mockResolvedValue(group([C]));
    await check(doc({ acceptedRoots: [{ groupRef: "doc-1", role: "edit" }] }), null);
    expect(getGateGroup).not.toHaveBeenCalled();
  });
});
