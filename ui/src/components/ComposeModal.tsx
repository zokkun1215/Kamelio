import React from "react";
import { Avatar } from "./Avatar";
import { Button } from "./Button";
import { Icon } from "./Icon";
import { me } from "../mock/data";
import { useUiStore } from "../store";

// DESIGN.md §4 Modal: overlay rgba(91,112,131,0.4) + 16px 角丸コンテンツ
export function ComposeModal() {
  const setComposeOpen = useUiStore((s) => s.setComposeOpen);
  const [text, setText] = React.useState("");
  const remaining = 280 - text.length;

  return (
    <div
      onClick={() => setComposeOpen(false)}
      style={{
        position: "fixed",
        inset: 0,
        backgroundColor: "rgba(91,112,131,0.4)",
        display: "flex",
        alignItems: "flex-start",
        justifyContent: "center",
        paddingTop: "5vh",
        zIndex: 500,
      }}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        style={{
          backgroundColor: "var(--black)",
          borderRadius: "var(--radius-card)",
          width: "100%",
          maxWidth: 600,
          padding: 16,
          boxShadow: "0 0 0 1px rgba(255,255,255,0.15)",
          animation: "modal-enter 0.15s ease-out",
        }}
      >
        <button
          aria-label="閉じる"
          onClick={() => setComposeOpen(false)}
          style={{
            background: "none",
            border: "none",
            color: "var(--text-primary)",
            cursor: "pointer",
            padding: 4,
          }}
        >
          <Icon name="close" size={20} />
        </button>
        <div style={{ display: "flex", gap: 12, marginTop: 8 }}>
          <Avatar name={me.displayName} seed={me.accountId} size={40} />
          <textarea
            autoFocus
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="いまどうしてる?"
            rows={4}
            style={{
              flex: 1,
              background: "none",
              border: "none",
              outline: "none",
              resize: "none",
              color: "var(--text-primary)",
              fontSize: 20,
              lineHeight: "24px",
              fontFamily: "inherit",
              paddingTop: 8,
            }}
          />
        </div>
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            borderTop: "1px solid var(--border)",
            paddingTop: 12,
            marginTop: 8,
          }}
        >
          <span
            style={{
              color: remaining < 0 ? "var(--red)" : "var(--text-secondary)",
              fontSize: 13,
            }}
          >
            {remaining}
          </span>
          <Button disabled={text.trim().length === 0 || remaining < 0}>
            投稿する
          </Button>
        </div>
      </div>
    </div>
  );
}
