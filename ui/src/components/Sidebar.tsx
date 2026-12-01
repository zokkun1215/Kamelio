import React from "react";
import { NavLink, useNavigate } from "react-router-dom";
import { Icon, type IconName } from "./Icon";
import { Avatar } from "./Avatar";
import { Button } from "./Button";
import { me } from "../mock/data";
import { useUiStore } from "../store";

// DESIGN.md §5 Navigation Sidebar 準拠
export const NAV_ITEMS: { to: string; icon: IconName; label: string }[] = [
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
  const setComposeOpen = useUiStore((s) => s.setComposeOpen);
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
        alignItems: collapsed ? "center" : "stretch",
        flexShrink: 0,
      }}
    >
      <div style={{ display: "flex", flexDirection: "column", alignItems: collapsed ? "center" : "stretch" }}>
        <div
          aria-label="kamelio"
          style={{ padding: 12, display: "inline-flex", color: "var(--text-primary)" }}
        >
          <Icon name="logo" size={30} />
        </div>
        <nav aria-label="メインメニュー">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === "/"}
              aria-label={item.label}
              title={collapsed ? item.label : undefined}
              style={{ textDecoration: "none", display: "block" }}
            >
              {({ isActive }) => (
                <NavItem icon={item.icon} label={item.label} active={isActive} collapsed={collapsed} />
              )}
            </NavLink>
          ))}
        </nav>
        <div style={{ padding: collapsed ? "12px 0" : "12px 8px" }}>
          {collapsed ? (
            <button
              aria-label="投稿する"
              title="投稿する"
              onClick={() => setComposeOpen(true)}
              className="fab"
              style={{ width: 52, height: 52 }}
            >
              <Icon name="compose" size={22} />
            </button>
          ) : (
            <Button variant="large" onClick={() => setComposeOpen(true)}>
              投稿する
            </Button>
          )}
        </div>
      </div>
      <button
        onClick={() => navigate("/profile")}
        aria-label={`${me.displayName} のプロフィール`}
        title={collapsed ? me.displayName : undefined}
        className="account-chip"
        style={{ justifyContent: collapsed ? "center" : "flex-start" }}
      >
        <Avatar name={me.displayName} seed={me.accountId} size={40} />
        {!collapsed && (
          <div style={{ minWidth: 0, textAlign: "left" }}>
            <div className="truncate" style={{ fontWeight: 700, fontSize: 15 }}>
              {me.displayName}
            </div>
            <div className="truncate" style={{ color: "var(--text-secondary)", fontSize: 15 }}>
              @{me.handle}
            </div>
          </div>
        )}
      </button>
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
  return (
    <div
      className="nav-item"
      style={{
        display: "flex",
        alignItems: "center",
        gap: 20,
        padding: 12,
        borderRadius: "var(--radius-pill)",
        fontSize: 20,
        fontWeight: active ? 700 : 400,
        color: "var(--text-primary)",
        width: collapsed ? "fit-content" : undefined,
      }}
    >
      <Icon name={icon} size={26} strokeWidth={active ? 2.4 : 1.8} />
      {!collapsed && <span>{label}</span>}
    </div>
  );
}
