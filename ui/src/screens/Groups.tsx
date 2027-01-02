import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { Button } from "../components/Button";
import { useUiStore } from "../store";
import {
  acceptGroupInvite,
  createGroup,
  declineGroupInvite,
  getAccountId,
  getGroupDisappear,
  getGroupMessages,
  setGroupDisappear,
  groupMembers,
  inviteToGroup,
  leaveGroup,
  listContacts,
  listGroupInvites,
  listGroups,
  markGroupRead,
  removeGroupMember,
  sendGroupMessage,
  type ContactInfo,
  type GroupInfo,
  type GroupInviteInfo,
  type GroupMessageInfo,
  type MemberInfo,
} from "../backend";
import { friendlyError, fullDateTime, logFailure, messageTime } from "../format";
import { countGraphemes, MESSAGE_MAX_GRAPHEMES } from "../graphemes";
import { LinkifiedText } from "../external-link";

function groupTitle(g: GroupInfo | undefined, id: string): string {
  if (g && g.names.length > 0) {
    const rest = g.members - 1 - g.names.length;
    return g.names.join("、") + (rest > 0 ? ` ほか ${rest} 人` : "");
  }
  return `グループ ${id.slice(0, 8)}`;
}

export function GroupsScreen() {
  const showToast = useUiStore((s) => s.showToast);
  const dmVersion = useUiStore((s) => s.dmVersion);
  const setGroupChatOpen = useUiStore((s) => s.setGroupChatOpen);
  const [groups, setGroups] = React.useState<GroupInfo[]>([]);
  const [invites, setInvites] = React.useState<GroupInviteInfo[]>([]);
  const [selected, setSelected] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    setGroupChatOpen(selected !== null);
    return () => setGroupChatOpen(false);
  }, [selected, setGroupChatOpen]);

  const refresh = React.useCallback(async () => {
    await Promise.all([
      listGroups().then(setGroups).catch(logFailure("listGroups")),
      listGroupInvites().then(setInvites).catch(logFailure("listGroupInvites")),
    ]);
  }, []);

  const answerInvite = async (hex: string, accept: boolean) => {
    setBusy(true);
    try {
      if (accept) {
        const outcome = await acceptGroupInvite(hex);
        showToast(
          outcome === "joined"
            ? "グループに参加しました"
            : outcome === "removed"
              ? "このグループには参加できませんでした(作成者によって外されています)"
              : "参加を承認しました。招待した相手の本人確認が完了すると参加できます",
        );
      } else {
        await declineGroupInvite(hex);
        showToast("招待を断りました");
      }
      await refresh();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  React.useEffect(() => {
    if (selected !== null) return;
    void refresh();
    const t = setInterval(() => void refresh(), 10000);
    return () => clearInterval(t);
  }, [refresh, selected, dmVersion]);

  const create = async () => {
    setBusy(true);
    try {
      const id = await createGroup();
      await refresh();
      setSelected(id);
      showToast("グループを作成しました。連絡先を招待してください");
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  if (selected) {
    const g = groups.find((x) => x.id === selected);
    return (
      <GroupConversation
        groupId={selected}
        title={groupTitle(g, selected)}
        isCreator={g?.is_creator ?? false}
        memberCount={g?.members ?? 1}
        onBack={() => setSelected(null)}
      />
    );
  }

  return (
    <div>
      <ScreenHeader title="グループ">
        <Button variant="secondary" style={{ height: 32, fontSize: 14 }} disabled={busy} onClick={create}>
          新しいグループ
        </Button>
      </ScreenHeader>
      <div style={{ display: "flex", alignItems: "center", gap: 6, padding: "8px 16px", color: "var(--text-secondary)", fontSize: 13, borderBottom: "1px solid var(--border)", lineHeight: 1.5 }}>
        <Icon name="shield" size={13} />
        グループのメッセージはエンドツーエンドで暗号化され、ノードからはグループの存在も見えません
      </div>
      {invites.map((inv) => {
        const waitingVerification = !inv.verified && inv.accepted;
        return (
          <div
            key={inv.group_hex}
            style={{
              margin: "12px 16px 0",
              padding: "12px",
              backgroundColor: "var(--surface)",
              borderRadius: "var(--radius-card)",
              border: `1px solid ${inv.verified ? "var(--blue)" : "var(--red)"}`,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
              <Avatar
                name={inv.verified ? inv.inviter_name : "?"}
                seed={inv.inviter}
                avatarRef={inv.verified ? inv.inviter_avatar : undefined}
                size={40}
              />
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span style={{ fontWeight: 700, fontSize: 15 }}>グループの招待</span>
                  {waitingVerification && (
                    <span
                      style={{
                        fontSize: 11,
                        fontWeight: 700,
                        color: "var(--yellow)",
                        border: "1px solid var(--yellow)",
                        borderRadius: "var(--radius-pill)",
                        padding: "1px 6px",
                        whiteSpace: "nowrap",
                      }}
                    >
                      確認待ち
                    </span>
                  )}
                </div>
                <div style={{ color: "var(--text-secondary)", fontSize: 13 }}>
                  {waitingVerification
                    ? `${inv.inviter_name} を名乗る相手の招待を承認しました。本人確認が完了するまで、グループにはまだ参加していません。`
                    : inv.verified
                      ? `${inv.inviter_name} さんからの招待です。参加すると以降のメッセージを送受信できます。`
                      : `${inv.inviter_name} を名乗る未確認の相手からの招待です。参加すると以降のメッセージを送受信できます。`}
                </div>
                {!inv.verified && (
                  <div role="alert" style={{ color: "var(--red)", fontSize: 12, marginTop: 4, lineHeight: 1.5, fontWeight: 600 }}>
                    なりすましの可能性があります（送信者の本人確認が完了していません）。心当たりがない場合は必ず断ってください。
                  </div>
                )}
              </div>
            </div>
            <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
              <Button
                variant={inv.verified ? "primary" : "secondary"}
                style={{ height: 34, fontSize: 14 }}
                disabled={busy || waitingVerification}
                onClick={() => void answerInvite(inv.group_hex, true)}
              >
                {waitingVerification ? "確認待ち" : "参加する"}
              </Button>
              <Button variant="secondary" style={{ height: 34, fontSize: 14 }} disabled={busy} onClick={() => void answerInvite(inv.group_hex, false)}>
                断る
              </Button>
            </div>
          </div>
        );
      })}
      {groups.length === 0 && invites.length === 0 && (
        <div className="empty-state">
          <strong>参加中のグループはありません</strong>
          「新しいグループ」で作るか、招待を待ってください（最大 32 人）。
        </div>
      )}
      {groups.map((g) => (
        <button
          key={g.id}
          onClick={() => setSelected(g.id)}
          className="row-hover"
          style={{ display: "flex", gap: 12, padding: "12px 16px", width: "100%", background: "none", border: "none", borderBottom: "1px solid var(--border)", cursor: "pointer", alignItems: "center", textAlign: "left", color: "var(--text-primary)" }}
        >
          <Avatar name={groupTitle(g, g.id)} seed={g.id} size={48} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
              <span className="truncate" style={{ fontWeight: 700, fontSize: 15 }}>
                {groupTitle(g, g.id)}
              </span>
              {g.last_at > 0 && (
                <span style={{ color: "var(--text-secondary)", fontSize: 13, flexShrink: 0 }} title={fullDateTime(g.last_at)}>
                  {messageTime(g.last_at)}
                </span>
              )}
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span className="truncate" style={{ flex: 1, color: "var(--text-secondary)", fontSize: 14 }}>
                {g.members} 人{g.is_creator ? " · あなたが作成" : ""}
                {g.last_body ? ` · ${g.last_body}` : ""}
              </span>
              {g.unread && (
                <span aria-label="未読" title="未読" style={{ width: 9, height: 9, borderRadius: "50%", backgroundColor: "var(--blue)", flexShrink: 0 }} />
              )}
            </div>
          </div>
        </button>
      ))}
    </div>
  );
}

function GroupConversation({
  groupId,
  title,
  isCreator,
  memberCount,
  onBack,
}: {
  groupId: string;
  title: string;
  isCreator: boolean;
  memberCount: number;
  onBack: () => void;
}) {
  const showToast = useUiStore((s) => s.showToast);
  const dmVersion = useUiStore((s) => s.dmVersion);
  const refreshBadges = useUiStore((s) => s.refreshBadges);
  const meAccount = useUiStore((s) => s.me?.account ?? "");
  const [messages, setMessages] = React.useState<GroupMessageInfo[]>([]);
  const [contacts, setContacts] = React.useState<ContactInfo[]>([]);
  const [members, setMembers] = React.useState<MemberInfo[]>([]);
  const [ownHex, setOwnHex] = React.useState(meAccount);
  const [draft, setDraft] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [inviteTarget, setInviteTarget] = React.useState("");
  const [showMembers, setShowMembers] = React.useState(false);
  const [disappearSecs, setDisappearSecs] = React.useState(0);
  const [confirmLeave, setConfirmLeave] = React.useState(false);
  const [confirmRemove, setConfirmRemove] = React.useState<string | null>(null);
  const [replyTarget, setReplyTarget] = React.useState<GroupMessageInfo | null>(null);
  const [actionFor, setActionFor] = React.useState<string | null>(null);
  const bottomRef = React.useRef<HTMLDivElement>(null);

  const refresh = React.useCallback(() => {
    getGroupMessages(groupId).then(setMessages).catch(logFailure("getGroupMessages"));
    groupMembers(groupId).then(setMembers).catch(logFailure("groupMembers"));
  }, [groupId]);

  React.useEffect(() => {
    let alive = true;
    getGroupDisappear(groupId)
      .then((t) => alive && setDisappearSecs(t))
      .catch(logFailure("getGroupDisappear", "debug"));
    return () => {
      alive = false;
    };
  }, [groupId]);

  const changeDisappear = async (ttl: number) => {
    const prev = disappearSecs;
    setDisappearSecs(ttl);
    try {
      await setGroupDisappear(groupId, ttl);
      refresh();
      showToast(
        ttl === 0
          ? "消えるメッセージをオフにしました"
          : `消えるメッセージを${disappearLabel(ttl) || `${ttl}秒`}に設定しました（この端末のみ・設定した時点から数えます）`,
      );
    } catch (e) {
      setDisappearSecs(prev);
      showToast(friendlyError(e));
    }
  };
  const disappearLabel = (s: number) => (s === 86400 ? "24時間" : s === 604800 ? "7日" : s === 2592000 ? "30日" : "");

  React.useEffect(() => {
    if (ownHex) return;
    let alive = true;
    getAccountId()
      .then((id) => {
        if (alive && id) setOwnHex(id);
      })
      .catch(logFailure("getAccountId"));
    return () => {
      alive = false;
    };
  }, [ownHex]);

  React.useEffect(() => {
    let alive = true;
    getGroupMessages(groupId).then((xs) => alive && setMessages(xs)).catch(logFailure("getGroupMessages"));
    groupMembers(groupId).then((xs) => alive && setMembers(xs)).catch(logFailure("groupMembers"));
    listContacts().then((xs) => alive && setContacts(xs)).catch(logFailure("listContacts"));
    const t = setInterval(() => {
      getGroupMessages(groupId).then((xs) => alive && setMessages(xs)).catch(logFailure("getGroupMessages"));
      groupMembers(groupId).then((xs) => alive && setMembers(xs)).catch(logFailure("groupMembers"));
    }, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [groupId, dmVersion]);

  React.useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length]);

  // 開いた時・開いている間に新着があった時に既読水位を送る。
  // 送信間隔と設定の可否はエンジン側で制限する。
  const incomingReadMarker = React.useMemo(
    () => messages.reduce((max, m) => (m.sender === ownHex ? max : Math.max(max, m.at)), 0),
    [messages, ownHex],
  );
  React.useEffect(() => {
    if (incomingReadMarker === 0) return;
    markGroupRead(groupId)
      .then(() => refreshBadges())
      .catch(logFailure("markGroupRead"));
  }, [groupId, incomingReadMarker, refreshBadges]);

  const draftLen = React.useMemo(() => countGraphemes(draft.trim()), [draft]);
  const remaining = MESSAGE_MAX_GRAPHEMES - draftLen;
  const canSend = draft.trim().length > 0 && !busy && remaining >= 0;
  const send = async () => {
    const text = draft.trim();
    // 送信中の Enter の連打で同じ発言を二重に送らない。
    if (!canSend) return;
    setBusy(true);
    try {
      await sendGroupMessage(groupId, text, replyTarget?.id ?? null);
      // 送信中に書き足した分は消さない。
      setDraft((d) => (d.trim() === text ? "" : d));
      setReplyTarget(null);
      setActionFor(null);
      refresh();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const invite = async () => {
    if (!inviteTarget) return;
    setBusy(true);
    try {
      await inviteToGroup(groupId, inviteTarget);
      showToast("招待を送りました");
      setInviteTarget("");
      refresh();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const remove = async (account: string) => {
    setBusy(true);
    try {
      await removeGroupMember(groupId, account);
      showToast("メンバーを外しました");
      setConfirmRemove(null);
      refresh();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const leave = async () => {
    setBusy(true);
    try {
      await leaveGroup(groupId);
      showToast(isCreator ? "グループを解散しました" : "グループから退出しました");
      onBack();
    } catch (e) {
      showToast(friendlyError(e));
      setBusy(false);
    }
  };

  const senderLabel = (hex: string) => {
    if (hex === ownHex) return "あなた";
    const m = members.find((x) => x.account === hex);
    if (m) return m.name;
    const c = contacts.find((x) => x.account === hex);
    return c ? c.name : hex.slice(0, 8);
  };

  const invitable = contacts.filter((c) => !members.some((m) => m.account === c.account));

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: "100dvh", paddingBottom: "env(safe-area-inset-bottom, 0px)", boxSizing: "border-box" }}>
      <ScreenHeader
        title={title}
        subtitle={`${members.length || memberCount} 人のメンバー`}
        leading={
          <button
            type="button"
            className="nav-item"
            aria-label="グループ一覧に戻る"
            onClick={onBack}
            style={{
              background: "none",
              border: "none",
              color: "var(--text-primary)",
              cursor: "pointer",
              padding: 8,
              marginLeft: -8,
              borderRadius: "var(--radius-pill)",
              display: "flex",
              flexShrink: 0,
            }}
          >
            <Icon name="back" size={20} />
          </button>
        }
      >
        <Button variant="secondary" style={{ height: 32, fontSize: 13, flexShrink: 0 }} onClick={() => setShowMembers((v) => !v)}>
          メンバー・設定
        </Button>
      </ScreenHeader>
      {disappearSecs > 0 && (
        <div style={{ padding: "6px 16px", borderBottom: "1px solid var(--border)", backgroundColor: "var(--surface)", color: "var(--text-secondary)", fontSize: 12, lineHeight: 1.6 }}>
          消えるメッセージ: {disappearLabel(disappearSecs)}（この端末のみ）。設定時点より前のメッセージは設定から {disappearLabel(disappearSecs)} 後、設定後のメッセージは送信から {disappearLabel(disappearSecs)} 後にこの端末から自動消去されます。
        </div>
      )}

      {showMembers && (
        <section style={{ borderBottom: "1px solid var(--border)", padding: "10px 16px" }}>
          <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 8, paddingBottom: 10, marginBottom: 8, borderBottom: "1px solid var(--border)" }}>
            <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>消えるメッセージ（この端末のみ）</span>
            <select
              aria-label="消えるメッセージのタイマー"
              value={disappearSecs}
              onChange={(e) => void changeDisappear(Number(e.target.value))}
              style={{
                background: "var(--elevated)",
                color: disappearSecs > 0 ? "var(--blue)" : "var(--text-primary)",
                border: "1px solid var(--border)",
                borderRadius: "var(--radius-pill)",
                padding: "4px 10px",
                fontSize: 12,
                cursor: "pointer",
              }}
            >
              <option value={0}>オフ</option>
              <option value={86400}>24 時間</option>
              <option value={604800}>7 日</option>
              <option value={2592000}>30 日</option>
            </select>
          </div>
          <div style={{ color: "var(--text-secondary)", fontSize: 12, lineHeight: 1.6, marginBottom: 10 }}>
            <div>
              消えるメッセージをオンにすると、このグループのメッセージが指定時間の経過後にこの端末から自動で消去されます。この設定はこの端末だけに保存され、他のメンバーの端末には同期されません（他の人の画面では消えません）。
            </div>
            <ul style={{ margin: "4px 0 0", paddingLeft: 18 }}>
              <li>設定・変更した時点より前のメッセージは、設定・変更した時点から指定時間後に消去されます（設定直後に消えることはありません）。</li>
              <li>設定・変更した後に送受信したメッセージは、送信から指定時間後にこの端末で消去されます。</li>
              <li>対象はこの端末の履歴と通知の抜粋です。グループから退出するか解散すると、この端末の履歴も消えます。</li>
            </ul>
          </div>
          {members.map((m) => (
            <div key={m.account} style={{ display: "flex", alignItems: "center", gap: 12, padding: "6px 0" }}>
              <Avatar name={m.name} seed={m.account} avatarRef={m.avatar} size={32} />
              <div style={{ flex: 1, minWidth: 0 }}>
                <div className="truncate" style={{ fontWeight: 700, fontSize: 14 }}>
                  {m.is_self ? "あなた" : m.name}
                </div>
                <div style={{ color: "var(--text-secondary)", fontSize: 12 }}>端末 {m.devices} 台</div>
              </div>
              {isCreator && !m.is_self && (
                confirmRemove === m.account ? (
                  <span style={{ display: "flex", gap: 8, fontSize: 13 }}>
                    <button type="button" onClick={() => setConfirmRemove(null)} style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer" }}>
                      キャンセル
                    </button>
                    <button type="button" disabled={busy} onClick={() => void remove(m.account)} style={{ background: "none", border: "none", color: "var(--red)", fontWeight: 700, cursor: "pointer" }}>
                      外す
                    </button>
                  </span>
                ) : (
                  <button type="button" onClick={() => setConfirmRemove(m.account)} style={{ background: "none", border: "none", color: "var(--red)", fontSize: 13, cursor: "pointer" }}>
                    外す
                  </button>
                )
              )}
            </div>
          ))}
          <div style={{ marginTop: 8, display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            {confirmLeave ? (
              <>
                <span style={{ fontSize: 13 }}>
                  {isCreator
                    ? "解散すると全員がグループから外れ、履歴も消えます。よろしいですか？"
                    : "退出すると、このグループの履歴はこの端末から消えます。よろしいですか？"}
                </span>
                <Button variant="secondary" style={{ height: 32, fontSize: 13 }} onClick={() => setConfirmLeave(false)}>
                  キャンセル
                </Button>
                <Button variant="danger" style={{ height: 32, fontSize: 13 }} disabled={busy} onClick={() => void leave()}>
                  {isCreator ? "解散する" : "退出する"}
                </Button>
              </>
            ) : (
              <Button variant="secondary" style={{ height: 32, fontSize: 13, color: "var(--red)" }} onClick={() => setConfirmLeave(true)}>
                {isCreator ? "グループを解散" : "グループから退出"}
              </Button>
            )}
          </div>
          <p style={{ color: "var(--text-secondary)", fontSize: 12, margin: "8px 0 0", lineHeight: 1.5 }}>
            メンバーの追加・削除ができるのは作成者だけです。作成者が外したメンバーは、以降のメッセージを読めなくなります。
          </p>
        </section>
      )}

      {isCreator && invitable.length > 0 && (
        <div style={{ display: "flex", gap: 8, padding: "8px 16px", borderBottom: "1px solid var(--border)", alignItems: "center" }}>
          <select aria-label="招待する連絡先" value={inviteTarget} onChange={(e) => setInviteTarget(e.target.value)} className="text-input" style={{ flex: 1, minWidth: 0, fontSize: 15, padding: 8 }}>
            <option value="">連絡先を招待…</option>
            {invitable.map((c) => (
              <option key={c.account} value={c.account}>
                {c.name}
              </option>
            ))}
          </select>
          <Button variant="secondary" disabled={busy || !inviteTarget} onClick={invite}>
            招待
          </Button>
        </div>
      )}

      <div style={{ flex: 1, overflowY: "auto", padding: "12px 16px" }}>
        {messages.length === 0 && (
          <div className="empty-state">
            <strong>メッセージはまだありません</strong>
            {(members.length || memberCount) <= 1 ? "連絡先を招待すると会話できます。" : "最初のメッセージを送ってみましょう。"}
          </div>
        )}
        {messages.map((m) => {
          const mine = m.sender === ownHex;
          const member = members.find((x) => x.account === m.sender);
          const bubble = (
            <div
              style={{
                maxWidth: "100%",
                backgroundColor: mine ? "var(--blue)" : "var(--surface)",
                color: mine ? "#fff" : "var(--text-primary)",
                borderRadius: "var(--radius-card)",
                padding: "8px 12px",
                fontSize: 15,
                lineHeight: 1.55,
                overflowWrap: "anywhere",
                whiteSpace: "pre-wrap",
              }}
            >
              {m.reply && (
                <div
                  style={{
                    borderLeft: `3px solid ${mine ? "rgba(255,255,255,0.75)" : "var(--blue)"}`,
                    paddingLeft: 8,
                    marginBottom: 6,
                    opacity: 0.88,
                    fontSize: 13,
                    lineHeight: 1.5,
                  }}
                >
                  <div style={{ fontWeight: 700 }}>{senderLabel(m.reply.sender)}</div>
                  <div className="truncate">{m.reply.excerpt}</div>
                </div>
              )}
              <LinkifiedText text={m.body} linkColor={mine ? "#e8f4ff" : undefined} />
            </div>
          );
          const replyAction = m.mid && actionFor === m.id && (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                setReplyTarget(m);
                setActionFor(null);
              }}
              style={{
                alignSelf: mine ? "flex-end" : "flex-start",
                background: "none",
                border: "none",
                color: mine ? "rgba(255,255,255,0.9)" : "var(--blue)",
                cursor: "pointer",
                fontSize: 12,
                fontWeight: 700,
                padding: "3px 4px",
              }}
            >
              返信
            </button>
          );
          const bubbleBox = (
            <div
              onClick={() => {
                if (m.mid) setActionFor((cur) => (cur === m.id ? null : m.id));
              }}
              style={{ display: "flex", flexDirection: "column", cursor: m.mid ? "pointer" : "default" }}
            >
              {bubble}
              {replyAction}
            </div>
          );
          if (mine) {
            return (
              <div key={m.id} style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", marginBottom: 10 }}>
                <div style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 2 }} title={fullDateTime(m.at)}>
                  {senderLabel(m.sender)} · {messageTime(m.at)}
                  {m.read_count > 0 ? ` · 既読 ${m.read_count}` : ""}
                </div>
                <div style={{ maxWidth: "80%" }}>{bubbleBox}</div>
              </div>
            );
          }
          // 他人の発言はアイコンつき(グループでは誰の発言か一目で分かるように)。
          const contact = contacts.find((c) => c.account === m.sender);
          return (
            <div key={m.id} style={{ display: "flex", gap: 8, alignItems: "flex-start", marginBottom: 10 }}>
              <div style={{ flexShrink: 0, marginTop: 2 }}>
                <Avatar
                  name={member?.name || contact?.name || m.sender.slice(0, 8)}
                  seed={m.sender}
                  avatarRef={member?.avatar || contact?.avatar}
                  size={32}
                />
              </div>
              <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-start", maxWidth: "80%", minWidth: 0 }}>
                <div style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 2 }} title={fullDateTime(m.at)}>
                  {senderLabel(m.sender)} · {messageTime(m.at)}
                </div>
                {bubbleBox}
              </div>
            </div>
          );
        })}
        <div ref={bottomRef} />
      </div>

      {replyTarget && (
        <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "8px 16px", fontSize: 13, borderTop: "1px solid var(--border)" }}>
          <div style={{ flex: 1, minWidth: 0, borderLeft: "3px solid var(--blue)", paddingLeft: 8, color: "var(--text-secondary)" }}>
            <div style={{ fontWeight: 700, color: "var(--text-primary)" }}>{senderLabel(replyTarget.sender)} への返信</div>
            <div className="truncate">{replyTarget.body}</div>
          </div>
          <button
            type="button"
            aria-label="返信をやめる"
            onClick={() => setReplyTarget(null)}
            style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer", display: "flex", padding: 4 }}
          >
            <Icon name="close" size={16} />
          </button>
        </div>
      )}
      <div style={{ display: "flex", gap: 8, padding: "8px 16px", borderTop: replyTarget ? "none" : "1px solid var(--border)" }}>
        <div style={{ flex: 1, minWidth: 0 }}>
          <input
            className="text-input"
            aria-label="グループメッセージ"
            placeholder="メッセージを入力"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) void send();
            }}
            style={{ width: "100%", boxSizing: "border-box", fontSize: 15, padding: 10 }}
          />
          {remaining <= 20 && (
            <div aria-live="polite" style={{ color: remaining < 0 ? "var(--red)" : "var(--yellow)", fontSize: 13, marginTop: 4, textAlign: "right" }}>
              {remaining < 0 ? `${-remaining} 文字オーバー` : `残り ${remaining} 文字`}
            </div>
          )}
        </div>
        <Button variant="primary" disabled={!canSend} onClick={send}>
          送信
        </Button>
      </div>
    </div>
  );
}
