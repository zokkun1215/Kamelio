import { describe, expect, it } from "vitest";
import { planJoinRequestApproval } from "./spaceJoinApproval";

const ACCOUNT = "a".repeat(64);

function invite(overrides: Partial<Parameters<typeof planJoinRequestApproval>[0]["invites"][number]> = {}) {
  return {
    account: ACCOUNT,
    role: "listener" as const,
    joined: false,
    hasKey: true,
    inviteToken: "1".repeat(48),
    ...overrides,
  };
}

describe("planJoinRequestApproval", () => {
  it("creates a fresh listener invite when the requester has no existing invite", () => {
    expect(planJoinRequestApproval({ members: [], invites: [] }, ACCOUNT)).toEqual({
      kind: "create-invite",
    });
  });

  it("does not approve an account that is already a member", () => {
    expect(
      planJoinRequestApproval(
        { members: [{ account: ACCOUNT }], invites: [invite()] },
        ACCOUNT,
      ),
    ).toEqual({ kind: "existing-member" });
  });

  it("reuses an unused listener invite instead of denying the public join request", () => {
    const token = "2".repeat(48);
    expect(
      planJoinRequestApproval(
        { members: [], invites: [invite({ inviteToken: token })] },
        ACCOUNT,
      ),
    ).toEqual({ kind: "reuse-listener-invite", inviteToken: token });
  });

  it("does not overwrite a speaker invite or an already joined invite", () => {
    expect(
      planJoinRequestApproval(
        { members: [], invites: [invite({ role: "speaker" })] },
        ACCOUNT,
      ),
    ).toEqual({ kind: "existing-invite-skip" });
    expect(
      planJoinRequestApproval(
        { members: [], invites: [invite({ joined: true })] },
        ACCOUNT,
      ),
    ).toEqual({ kind: "existing-invite-skip" });
    expect(
      planJoinRequestApproval(
        { members: [], invites: [invite({ hasKey: false })] },
        ACCOUNT,
      ),
    ).toEqual({ kind: "existing-invite-skip" });
  });

  it("ignores invites belonging to other accounts", () => {
    expect(
      planJoinRequestApproval(
        { members: [], invites: [invite({ account: "b".repeat(64) })] },
        ACCOUNT,
      ),
    ).toEqual({ kind: "create-invite" });
  });
});
