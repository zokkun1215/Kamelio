import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { Avatar } from "../components/Avatar";
import { Icon } from "../components/Icon";
import { Button } from "../components/Button";
import { groups } from "../mock/data";

export function GroupsScreen() {
  return (
    <div>
      <ScreenHeader title="グループ">
        <Button variant="secondary" style={{ height: 32, fontSize: 14 }}>
          作成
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
        }}
      >
        <Icon name="shield" size={13} />
        グループは Sender Keys で暗号化され、ノードは存在自体を知りえません
      </div>
      {groups.map((g) => (
        <div
          key={g.id}
          style={{
            display: "flex",
            gap: 12,
            padding: "12px 16px",
            borderBottom: "1px solid var(--border)",
            cursor: "pointer",
            alignItems: "center",
          }}
        >
          <Avatar name={g.name} seed={g.id} size={48} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ fontWeight: 700, fontSize: 15 }}>{g.name}</div>
            <div style={{ color: "var(--text-secondary)", fontSize: 13 }}>
              {g.memberCount} 人のメンバー
            </div>
            <div
              style={{
                color: "var(--text-secondary)",
                fontSize: 15,
                whiteSpace: "nowrap",
                overflow: "hidden",
                textOverflow: "ellipsis",
                marginTop: 2,
              }}
            >
              {g.lastMessage}
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}
