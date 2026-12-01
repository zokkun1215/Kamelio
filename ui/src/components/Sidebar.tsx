import React from "react";
import { NavLink, useNavigate } from "react-router-dom";
import { Icon, type IconName } from "./Icon";
import { Avatar } from "./Avatar";
import { Button } from "./Button";
import { me } from "../mock/data";

// DESIGN.md §5 Navigation Sidebar 準拠
const NAV_ITEMS: { to: string; icon: IconName; label: string }[] = [
  { to: "/", icon: "home", label: "ホーム" },
  { to: "/explore", icon: "explore", label: "検索" },
  { to: "/notifications", icon: "notifications", label: "通知" },
  { to: "/messages", icon: "messages", label: "メッセージ" },
  { to: "/groups", icon: "groups", label: "グループ" },
  { to: "/profile", icon: "profile", label: "プロフィール" },
  { to: "/settings", icon: "settings", label: "設定" },
];

export function Sidebar({ collapsed }: { collapsed: boolean }) {
  const navigate = useNavigate();
  return (
    <div
      style={{
        width: collapsed ? "var(--sidebar-collapsed)" : "var(--sidebar-width)",
        padding: "0 8px",
        height: "100vh",
        position: "sticky",
        top: 0,
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        flexShrink: 0,
      }}
    >
      <div>
        <div
          style={{
            padding: 12,
            display: "inline-flex",
            color: "var(--text-primary)",
          }}
        >
          <Icon name="logo" size={30} />
        </div>
        <nav>
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === "/"}
              style={{ textDecoration: "none" }}
            >
              {({ isActive }) => (
                <NavItem
                  icon={item.icon}
                  label={item.label}
                  active={isActive}
                  collapsed={collapsed}
                />
              )}
            </NavLink>
          ))}
        </nav>
        <div style={{ padding: "12px 8px" }}>
          <Button variant="large" onClick={() => navigate("/compose")}>
            {collapsed ? <Icon name="compose" size={22} /> : "投稿する"}
          </Button>
        </div>
      </div>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 12,
          padding: 12,
          borderRadius: "var(--radius-pill)",
          cursor: "pointer",
          marginBottom: 12,
        }}
      >
        <Avatar name={me.displayName} seed={me.accountId} size={40} />
        {!collapsed && (
          <div style={{ minWidth: 0 }}>
            <div style={{ fontWeight: 700, fontSize: 15, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
              {me.displayName}
            </div>
            <div style={{ color: "var(--text-secondary)", fontSize: 15 }}>@{me.handle}</div>
          </div>
        )}
      </div>
    </div>
  );
}

function NavItem({
  icon,
  label,
  active,
  collapsed,
}: {
  icon: IconName;
  label: string;
  active: boolean;
  collapsed: boolean;
}) {
  const [hover, setHover] = React.useState(false);
  return (
    <div
      onMouseEnter={() => setHover(true)}
      onMouseLeave={() => setHover(false)}
      style={{
        display: "flex",
        alignItems: "center",
        gap: 20,
        padding: 12,
        borderRadius: "var(--radius-pill)",
        fontSize: 20,
        fontWeight: active ? 700 : 400,
        color: "var(--text-primary)",
        backgroundColor: hover ? "rgba(231,233,234,0.1)" : "transparent",
        transition: "background-color 0.2s",
        width: collapsed ? "fit-content" : undefined,
      }}
    >
      <Icon name={icon} size={26} />
      {!collapsed && <span>{label}</span>}
    </div>
  );
}
