import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { Button } from "../components/Button";
import { groups } from "../mock/data";
import { useUiStore } from "../store";
import { inTauri } from "../backend";
import { messageTime } from "../format";

export function GroupsScreen() {
  const showToast = useUiStore((s) => s.showToast);
  // 実機ではモックを表示しない(実在しないグループ/通知を本物に見せない)。
  const shownGroups = inTauri() ? [] : groups;
  return (
    <div>
      <ScreenHeader title="グループ">
        <Button
          variant="secondary"
          style={{ height: 32, fontSize: 14 }}
          onClick={() => showToast("グループの作成はまだ準備中です")}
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
      {shownGroups.length === 0 && (
        <div className="empty-state">
          <strong>参加中のグループはありません</strong>
          招待されたグループはここに表示されます(最大 32 人)。
        </div>
      )}
      {shownGroups.map((g) => (
        <button
          key={g.id}
          onClick={() => showToast("グループの会話画面はまだ準備中です")}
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
          <Avatar name={g.name} seed={g.id} size={48} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
              <span className="truncate" style={{ fontWeight: 700, fontSize: 15 }}>
                {g.name}
                <span style={{ color: "var(--text-secondary)", fontWeight: 400 }}> · {g.memberCount}人</span>
              </span>
              <time style={{ color: "var(--text-secondary)", fontSize: 13, flexShrink: 0 }}>
                {messageTime(g.lastMessageAt)}
              </time>
            </div>
            <div className="truncate" style={{ color: "var(--text-secondary)", fontSize: 15, marginTop: 2 }}>
              {g.lastMessage}
            </div>
          </div>
        </button>
      ))}
    </div>
  );
}
