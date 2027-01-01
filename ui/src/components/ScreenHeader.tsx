import React from "react";
import { useNavigate } from "react-router-dom";
import { Icon } from "./Icon";

// DESIGN.md: 画面上端に固定する見出し。背景は不透明に近いテーマ色にして本文に集中させる。
export function ScreenHeader({
  title,
  subtitle,
  showBack,
  leading,
  children,
}: {
  title: string;
  subtitle?: string;
  showBack?: boolean;
  leading?: React.ReactNode;
  children?: React.ReactNode;
}) {
  const navigate = useNavigate();
  return (
    <div
      style={{
        position: "sticky",
        top: 0,
        zIndex: 200,
        backgroundColor: "var(--header-bg)",
        borderBottom: "1px solid var(--border)",
        padding: "calc(4px + env(safe-area-inset-top, 0px)) 16px 4px",
        minHeight: "calc(53px + env(safe-area-inset-top, 0px))",
        display: "flex",
        alignItems: "center",
        gap: 16,
      }}
    >
      {showBack && (
        <button
          type="button"
          className="nav-item"
          aria-label="戻る"
          onClick={() => {
            const idx = (window.history.state as { idx?: number } | null)?.idx ?? 0;
            if (idx > 0) navigate(-1);
            else navigate("/");
          }}
          style={{
            background: "none",
            border: "none",
            color: "var(--text-primary)",
            cursor: "pointer",
            padding: 8,
            marginLeft: -8,
            borderRadius: "var(--radius-pill)",
            display: "flex",
          }}
        >
          <Icon name="back" size={20} />
        </button>
      )}
      {leading}
      <div style={{ flex: 1, minWidth: 0 }}>
        <h1 className="truncate" style={{ fontSize: 20, fontWeight: 700, lineHeight: 1.3, margin: 0 }}>
          {title}
        </h1>
        {subtitle && (
          <div className="truncate" style={{ fontSize: 13, color: "var(--text-secondary)" }}>
            {subtitle}
          </div>
        )}
      </div>
      {children}
    </div>
  );
}
