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
  inviteToGroup,
  listContacts,
  listGroups,
  sendGroupMessage,
  type ContactInfo,
  type GroupInfo,
  type GroupMessageInfo,
} from "../backend";
import { friendlyError, messageTime } from "../format";

export function GroupsScreen() {
  const showToast = useUiStore((s) => s.showToast);
  const [groups, setGroups] = React.useState<GroupInfo[]>([]);
  const [selected, setSelected] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);

  const refresh = React.useCallback(() => {
    listGroups().then(setGroups).catch(() => {});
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
        isCreator={g?.is_creator ?? false}
        memberCount={g?.members ?? 0}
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
        <Button
          variant="secondary"
          style={{ height: 32, fontSize: 14 }}
          disabled={busy}
          onClick={create}
        >
          新しいグループ
        </Button>
      </ScreenHeader>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 6,
          padding: "8px 16px",
          color: "var(--text-secondary)",
          fontSize: 13,
          borderBottom: "1px solid var(--border)",
          lineHeight: "18px",
        }}
      >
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
          style={{
            display: "flex",
            gap: 12,
            padding: "12px 16px",
            width: "100%",
            background: "none",
            border: "none",
            borderBottom: "1px solid var(--border)",
            cursor: "pointer",
            alignItems: "center",
            textAlign: "left",
            color: "var(--text-primary)",
          }}
        >
          <Avatar name={g.id.slice(0, 8)} seed={g.id} size={48} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <span className="truncate" style={{ fontWeight: 700, fontSize: 15 }}>
              グループ {g.id.slice(0, 8)}
              <span style={{ color: "var(--text-secondary)", fontWeight: 400 }}>
                {" "}
                · {g.members}人{g.is_creator ? " · あなたが作成" : ""}
              </span>
            </span>
          </div>
        </button>
      ))}
    </div>
  );
}

function GroupConversation({
  groupId,
  isCreator,
  memberCount,
  onBack,
}: {
  groupId: string;
  isCreator: boolean;
  memberCount: number;
  onBack: () => void;
}) {
  const showToast = useUiStore((s) => s.showToast);
  const [messages, setMessages] = React.useState<GroupMessageInfo[]>([]);
  const [contacts, setContacts] = React.useState<ContactInfo[]>([]);
  const [ownHex, setOwnHex] = React.useState("");
  const [draft, setDraft] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [inviteTarget, setInviteTarget] = React.useState("");
  const bottomRef = React.useRef<HTMLDivElement>(null);

  const refresh = React.useCallback(() => {
    getGroupMessages(groupId).then(setMessages).catch(() => {});
  }, [groupId]);

  React.useEffect(() => {
    refresh();
    listContacts().then(setContacts).catch(() => {});
    getAccountId("").then((id) => setOwnHex(id ?? "")).catch(() => {});
    const t = setInterval(refresh, 5000);
    return () => clearInterval(t);
  }, [refresh]);

  React.useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length]);

  const send = async () => {
    const text = draft.trim();
    if (!text) return;
    setBusy(true);
    try {
      await sendGroupMessage(groupId, text);
      setDraft("");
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
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const senderLabel = (hex: string) => {
    if (hex === ownHex) return "あなた";
    const c = contacts.find((x) => x.account === hex);
    return c ? c.name : hex.slice(0, 8);
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%" }}>
      <ScreenHeader
        title={`グループ ${groupId.slice(0, 8)}`}
        subtitle={`${memberCount}人のメンバー`}
      >
        <Button variant="secondary" style={{ height: 32, fontSize: 14 }} onClick={onBack}>
          戻る
        </Button>
      </ScreenHeader>

      {isCreator && contacts.length > 0 && (
        <div
          style={{
            display: "flex",
            gap: 8,
            padding: "8px 16px",
            borderBottom: "1px solid var(--border)",
            alignItems: "center",
          }}
        >
          <select
            aria-label="招待する連絡先"
            value={inviteTarget}
            onChange={(e) => setInviteTarget(e.target.value)}
            className="text-input"
            style={{ flex: 1, minWidth: 0 }}
          >
            <option value="">連絡先を招待…</option>
            {contacts.map((c) => (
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
            {memberCount <= 1
              ? "連絡先を招待すると会話できます。"
              : "最初のメッセージを送ってみましょう。"}
          </div>
        )}
        {messages.map((m) => {
          const mine = m.sender === ownHex;
          return (
            <div
              key={m.id}
              style={{
                display: "flex",
                flexDirection: "column",
                alignItems: mine ? "flex-end" : "flex-start",
                marginBottom: 10,
              }}
            >
              <div style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 2 }}>
                {senderLabel(m.sender)} · {messageTime(m.at)}
              </div>
              <div
                style={{
                  maxWidth: "80%",
                  backgroundColor: mine ? "var(--accent)" : "var(--surface)",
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

      <div
        style={{
          display: "flex",
          gap: 8,
          padding: "8px 16px",
          borderTop: "1px solid var(--border)",
        }}
      >
        <input
          className="text-input"
          aria-label="グループメッセージ"
          placeholder="メッセージを入力"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && send()}
          style={{ flex: 1, minWidth: 0 }}
        />
        <Button variant="primary" disabled={busy || !draft.trim()} onClick={send}>
          送信
        </Button>
      </div>
    </div>
  );
}
