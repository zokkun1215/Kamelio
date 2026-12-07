import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { Button } from "../components/Button";
import { useUiStore } from "../store";
import {
  createGroup,
  getAccountId,
  getGroupMessages,
  groupMembers,
  inviteToGroup,
  leaveGroup,
  listContacts,
  listGroups,
  removeGroupMember,
  sendGroupMessage,
  type ContactInfo,
  type GroupInfo,
  type GroupMessageInfo,
  type MemberInfo,
} from "../backend";
import { friendlyError, fullDateTime, logFailure, messageTime } from "../format";

function groupTitle(g: GroupInfo | undefined, id: string): string {
  if (g && g.names.length > 0) {
    const rest = g.members - 1 - g.names.length;
    return g.names.join("、") + (rest > 0 ? ` ほか ${rest} 人` : "");
  }
  return `グループ ${id.slice(0, 8)}`;
}

export function GroupsScreen() {
  const showToast = useUiStore((s) => s.showToast);
  const [groups, setGroups] = React.useState<GroupInfo[]>([]);
  const [selected, setSelected] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);

  const refresh = React.useCallback(() => {
    listGroups().then(setGroups).catch(logFailure("listGroups"));
  }, []);

  React.useEffect(() => {
    refresh();
    const t = setInterval(refresh, 10000);
    return () => clearInterval(t);
  }, [refresh]);

  const create = async () => {
    setBusy(true);
    try {
      const id = await createGroup();
      refresh();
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
        onBack={() => {
          setSelected(null);
          refresh();
        }}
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
      <div style={{ display: "flex", alignItems: "center", gap: 6, padding: "8px 16px", color: "var(--text-secondary)", fontSize: 13, borderBottom: "1px solid var(--border)", lineHeight: "18px" }}>
        <Icon name="shield" size={13} />
        グループのメッセージはエンドツーエンドで暗号化され、ノードからはグループの存在も見えません
      </div>
      {groups.length === 0 && (
        <div className="empty-state">
          <strong>参加中のグループはありません</strong>
          「新しいグループ」で作るか、招待を待ってください(最大 32 人)。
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
            <div className="truncate" style={{ color: "var(--text-secondary)", fontSize: 14 }}>
              {g.members}人{g.is_creator ? " · あなたが作成" : ""}
              {g.last_body ? ` · ${g.last_body}` : ""}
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
  const [messages, setMessages] = React.useState<GroupMessageInfo[]>([]);
  const [contacts, setContacts] = React.useState<ContactInfo[]>([]);
  const [members, setMembers] = React.useState<MemberInfo[]>([]);
  const [ownHex, setOwnHex] = React.useState("");
  const [draft, setDraft] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [inviteTarget, setInviteTarget] = React.useState("");
  const [showMembers, setShowMembers] = React.useState(false);
  const [confirmLeave, setConfirmLeave] = React.useState(false);
  const [confirmRemove, setConfirmRemove] = React.useState<string | null>(null);
  const bottomRef = React.useRef<HTMLDivElement>(null);

  const refresh = React.useCallback(() => {
    getGroupMessages(groupId).then(setMessages).catch(logFailure("getGroupMessages"));
    groupMembers(groupId).then(setMembers).catch(logFailure("groupMembers"));
  }, [groupId]);

  React.useEffect(() => {
    refresh();
    listContacts().then(setContacts).catch(logFailure("listContacts"));
    getAccountId().then((id) => setOwnHex(id ?? "")).catch(logFailure("getAccountId"));
    const t = setInterval(refresh, 5000);
    return () => clearInterval(t);
  }, [refresh]);

  React.useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length]);

  const send = async () => {
    const text = draft.trim();
    // 送信中の Enter の連打で同じ発言を二重に送らない。
    if (!text || busy) return;
    setBusy(true);
    try {
      await sendGroupMessage(groupId, text);
      // 送信中に書き足した分は消さない。
      setDraft((d) => (d.trim() === text ? "" : d));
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
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: "100vh" }}>
      <ScreenHeader title={title} subtitle={`${members.length || memberCount}人のメンバー`}>
        <Button variant="secondary" style={{ height: 32, fontSize: 14 }} onClick={() => setShowMembers((v) => !v)}>
          メンバー
        </Button>
        <Button variant="secondary" style={{ height: 32, fontSize: 14 }} onClick={onBack}>
          戻る
        </Button>
      </ScreenHeader>

      {showMembers && (
        <section style={{ borderBottom: "1px solid var(--border)", padding: "8px 16px" }}>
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
                      やめる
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
                    ? "解散すると全員がグループから外れ、履歴も消えます。よろしいですか?"
                    : "退出すると、このグループの履歴はこの端末から消えます。よろしいですか?"}
                </span>
                <Button variant="secondary" style={{ height: 32, fontSize: 13 }} onClick={() => setConfirmLeave(false)}>
                  やめる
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
          <p style={{ color: "var(--text-secondary)", fontSize: 12, margin: "8px 0 0", lineHeight: "16px" }}>
            メンバーの追加・削除ができるのは作成者だけです。作成者が外したメンバーは、以後のメッセージを読めません。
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
          return (
            <div key={m.id} style={{ display: "flex", flexDirection: "column", alignItems: mine ? "flex-end" : "flex-start", marginBottom: 10 }}>
              <div style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 2 }} title={fullDateTime(m.at)}>
                {senderLabel(m.sender)} · {messageTime(m.at)}
              </div>
              <div
                style={{
                  maxWidth: "80%",
                  backgroundColor: mine ? "var(--blue)" : "var(--surface)",
                  color: mine ? "#fff" : "var(--text-primary)",
                  borderRadius: 14,
                  padding: "8px 12px",
                  fontSize: 15,
                  lineHeight: "20px",
                  overflowWrap: "anywhere",
                  whiteSpace: "pre-wrap",
                }}
              >
                {m.body}
              </div>
            </div>
          );
        })}
        <div ref={bottomRef} />
      </div>

      <div style={{ display: "flex", gap: 8, padding: "8px 16px", borderTop: "1px solid var(--border)" }}>
        <input
          className="text-input"
          aria-label="グループメッセージ"
          placeholder="メッセージを入力"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) void send();
          }}
          style={{ flex: 1, minWidth: 0, fontSize: 15, padding: 10 }}
        />
        <Button variant="primary" disabled={busy || !draft.trim()} onClick={send}>
          送信
        </Button>
      </div>
    </div>
  );
}
