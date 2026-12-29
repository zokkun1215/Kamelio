// 公開スペースの参加リクエストをホスト側で承認するときの、既存のメンバー・
// 招待との関係を判定する純粋ロジック。

export interface JoinApprovalMember {
  account: string;
}

export interface JoinApprovalInvite {
  account: string;
  role: "speaker" | "listener";
  joined: boolean;
  hasKey: boolean;
  inviteToken: string;
}

export interface JoinApprovalRoster {
  members: readonly JoinApprovalMember[];
  invites: readonly JoinApprovalInvite[];
}

export type JoinRequestApprovalPlan =
  | { kind: "existing-member" }
  | { kind: "existing-invite-skip" }
  | { kind: "reuse-listener-invite"; inviteToken: string }
  | { kind: "create-invite" };

/**
 * 公開参加リクエストのアカウントに対する承認方法を決める。
 * - すでにメンバー: 承認しない(既存メンバーの招待トークンを漏らさない)
 * - 未参加のリスナー招待が残っている: 新規に発行せず既存トークンで承認する
 *   (以前の承認が消費されなかった場合や、ホストがリスナー招待済みの場合)
 * - 話者招待など別の役割の招待がある: 上書きせずホストの操作待ちにする
 */
export function planJoinRequestApproval(
  roster: JoinApprovalRoster,
  account: string,
): JoinRequestApprovalPlan {
  if (roster.members.some((m) => m.account === account)) {
    return { kind: "existing-member" };
  }
  const existing = roster.invites.find((i) => i.account === account);
  if (!existing) return { kind: "create-invite" };
  if (existing.role === "listener" && !existing.joined && existing.hasKey) {
    return { kind: "reuse-listener-invite", inviteToken: existing.inviteToken };
  }
  return { kind: "existing-invite-skip" };
}
