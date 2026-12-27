import { NavLink, useNavigate } from "react-router-dom";
import { Icon, type IconName } from "./Icon";
import { Logo } from "./Logo";
import { Avatar } from "./Avatar";
import { Button } from "./Button";
import { shortId, useUiStore } from "../store";
import { isSpaceRuntime } from "../spaces";

// DESIGN.md §5 Navigation Sidebar 準拠
export const NAV_ITEMS: { to: string; icon: IconName; label: string; spaceOnly?: boolean }[] = [
  { to: "/", icon: "home", label: "ホーム" },
  { to: "/explore", icon: "explore", label: "検索" },
  { to: "/notifications", icon: "notifications", label: "通知" },
  { to: "/messages", icon: "messages", label: "メッセージ" },
  { to: "/groups", icon: "groups", label: "グループ" },
  { to: "/spaces", icon: "space", label: "スペース", spaceOnly: true },
  { to: "/lists", icon: "list", label: "リスト" },
  { to: "/profile", icon: "profile", label: "プロフィール" },
  { to: "/settings", icon: "settings", label: "設定" },
];

/** 実行環境で表示するナビゲーション(音声スペースは Web 版・Android アプリ版)。 */
export function navItems(): typeof NAV_ITEMS {
  const space = isSpaceRuntime();
  return NAV_ITEMS.filter((item) => !item.spaceOnly || space);
}

export function Sidebar({ collapsed }: { collapsed: boolean }) {
  const navigate = useNavigate();
  const setComposeOpen = useUiStore((s) => s.setComposeOpen);
  const me = useUiStore((s) => s.me);
  const unread = useUiStore((s) => s.unreadNotifications);
  const unreadDm = useUiStore((s) => s.unreadDm);
  const unreadGroups = useUiStore((s) => s.unreadGroups);
  const name = me?.name || "プロフィール未設定";
  const handle = me ? shortId(me.account) : "";
  return (
    <div
      style={{
        width: collapsed ? "var(--sidebar-collapsed)" : "var(--sidebar-width)",
        padding: "env(safe-area-inset-top, 0px) 8px 0",
        height: "100dvh",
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
          <Logo size={30} />
        </div>
        <nav aria-label="メインメニュー">
          {navItems().map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === "/"}
              aria-label={item.label}
              title={collapsed ? item.label : undefined}
              style={{ textDecoration: "none", display: "block" }}
            >
              {({ isActive }) => (
                <NavItem
                  icon={item.icon}
                  label={item.label}
                  active={isActive}
                  collapsed={collapsed}
                  badge={item.to === "/notifications" ? unread : item.to === "/messages" ? unreadDm : item.to === "/groups" ? unreadGroups : 0}
                />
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
        aria-label={`${name} のプロフィール`}
        title={collapsed ? name : undefined}
        className="account-chip"
        style={{ justifyContent: collapsed ? "center" : "flex-start" }}
      >
        <Avatar name={name} seed={me?.account} avatarRef={me?.avatar} size={40} />
        {!collapsed && (
          <div style={{ minWidth: 0, textAlign: "left" }}>
            <div className="truncate" style={{ fontWeight: 700, fontSize: 15 }}>
              {name}
            </div>
            <div className="truncate" style={{ color: "var(--text-secondary)", fontSize: 15 }}>
              @{handle}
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
  badge,
}: {
  icon: IconName;
  label: string;
  active: boolean;
  collapsed: boolean;
  badge: number;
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
      <span style={{ position: "relative", display: "flex" }}>
        <Icon name={icon} size={26} strokeWidth={active ? 2.4 : 1.8} />
        {badge > 0 && <Badge count={badge} />}
      </span>
      {!collapsed && <span>{label}</span>}
    </div>
  );
}

/** 未読数のバッジ(アイコンの右上)。 */
export function Badge({ count }: { count: number }) {
  return (
    <span
      aria-label={`未読 ${count} 件`}
      style={{
        position: "absolute",
        top: -6,
        right: -8,
        minWidth: 18,
        height: 18,
        padding: "0 5px",
        borderRadius: "var(--radius-pill)",
        backgroundColor: "var(--blue)",
        color: "#fff",
        fontSize: 11,
        fontWeight: 700,
        lineHeight: "18px",
        textAlign: "center",
        border: "2px solid var(--black)",
        boxSizing: "content-box",
      }}
    >
      {count > 99 ? "99+" : count}
    </span>
  );
}
