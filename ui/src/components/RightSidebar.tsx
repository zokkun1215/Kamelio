import React from "react";
import { Icon } from "./Icon";
import { Avatar } from "./Avatar";
import { Button } from "./Button";
import { users } from "../mock/data";

// DESIGN.md §5 Right Sidebar: 検索・トレンド・おすすめユーザー
export function RightSidebar() {
  return (
    <div
      style={{
        width: "var(--rightbar-width)",
        padding: "12px 24px",
        flexShrink: 0,
      }}
    >
      <div
        style={{
          backgroundColor: "var(--search-bg)",
          borderRadius: "var(--radius-pill)",
          padding: "12px 16px",
          display: "flex",
          alignItems: "center",
          gap: 12,
          color: "var(--text-secondary)",
        }}
      >
        <Icon name="search" size={18} />
        <input
          placeholder="検索"
          style={{
            background: "none",
            border: "none",
            outline: "none",
            color: "var(--text-primary)",
            fontSize: 15,
            width: "100%",
          }}
        />
      </div>

      <div
        style={{
          backgroundColor: "var(--surface)",
          borderRadius: "var(--radius-card)",
          marginTop: 16,
          padding: "12px 16px",
        }}
      >
        <h2 style={{ fontSize: 20, fontWeight: 800, margin: "4px 0 12px" }}>
          おすすめユーザー
        </h2>
        {users.map((u) => (
          <div
            key={u.accountId}
            style={{
              display: "flex",
              alignItems: "center",
              gap: 12,
              padding: "8px 0",
            }}
          >
            <Avatar name={u.displayName} seed={u.accountId} size={40} />
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ fontWeight: 700, fontSize: 15, display: "flex", alignItems: "center", gap: 2 }}>
                {u.displayName}
                {u.verified && (
                  <span style={{ color: "var(--blue)", display: "inline-flex" }}>
                    <Icon name="verified" size={16} />
                  </span>
                )}
              </div>
              <div style={{ color: "var(--text-secondary)", fontSize: 15 }}>@{u.handle}</div>
            </div>
            <Button variant="secondary" style={{ height: 32, fontSize: 14 }}>
              フォロー
            </Button>
          </div>
        ))}
      </div>

      <div
        style={{
          color: "var(--text-secondary)",
          fontSize: 13,
          marginTop: 16,
          padding: "0 16px",
          lineHeight: "16px",
        }}
      >
        kamelio — 分散型 E2EE SNS · 利用規約 · プライバシー
      </div>
    </div>
  );
}
