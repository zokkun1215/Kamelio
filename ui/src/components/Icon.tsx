// ラインスタイル統一アイコン(DESIGN.md §4: 18-24px, line icons)
import React from "react";

export type IconName =
  | "home"
  | "explore"
  | "notifications"
  | "messages"
  | "groups"
  | "space"
  | "profile"
  | "settings"
  | "reply"
  | "repost"
  | "like"
  | "like-filled"
  | "bookmark"
  | "share"
  | "search"
  | "compose"
  | "lock"
  | "verified"
  | "back"
  | "more"
  | "shield"
  | "key"
  | "devices"
  | "close"
  | "send"
  | "image"
  | "trash"
  | "pin"
  | "list"
  | "mute"
  | "at"
  | "plus"
  | "quote"
  | "refresh"
  | "check";

const paths: Record<IconName, React.ReactNode> = {
  home: (
    <>
      <path d="M3 10.5 12 3l9 7.5" />
      <path d="M5 9.5V21h14V9.5" />
      <path d="M9 21v-6h6v6" />
    </>
  ),
  explore: (
    <>
      <circle cx="11" cy="11" r="7" />
      <path d="m20 20-3.8-3.8" />
    </>
  ),
  notifications: (
    <>
      <path d="M18 9a6 6 0 1 0-12 0c0 6-2 7-2 7h16s-2-1-2-7" />
      <path d="M10 20a2.2 2.2 0 0 0 4 0" />
    </>
  ),
  messages: (
    <>
      <path d="M21 11.5a8.5 8.5 0 0 1-8.5 8.5c-1.5 0-3-.4-4.2-1L3 20l1.1-5.2A8.5 8.5 0 1 1 21 11.5Z" />
    </>
  ),
  groups: (
    <>
      <circle cx="9" cy="8" r="3.5" />
      <path d="M2.5 20c.8-3.4 3.4-5 6.5-5s5.7 1.6 6.5 5" />
      <circle cx="17" cy="9" r="2.8" />
      <path d="M15.5 14.6c2.9.2 5.2 1.7 6 5.4" />
    </>
  ),
  space: (
    <>
      <rect x="9" y="3" width="6" height="11" rx="3" />
      <path d="M5.5 11a6.5 6.5 0 0 0 13 0" />
      <path d="M12 17.5V21" />
      <path d="M8.5 21h7" />
    </>
  ),
  profile: (
    <>
      <circle cx="12" cy="8" r="4" />
      <path d="M4.5 21c1-4 4-6 7.5-6s6.5 2 7.5 6" />
    </>
  ),
  settings: (
    <>
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.9 2.9l-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1-1.6 1.7 1.7 0 0 0-1.9.3l-.1.1a2 2 0 1 1-2.9-2.9l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.6-1 1.7 1.7 0 0 0-.3-1.9l-.1-.1a2 2 0 1 1 2.9-2.9l.1.1a1.7 1.7 0 0 0 1.9.3h0a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1a2 2 0 1 1 2.9 2.9l-.1.1a1.7 1.7 0 0 0-.3 1.9v0a1.7 1.7 0 0 0 1.5 1h.1a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z" />
    </>
  ),
  reply: <path d="M21 11.5a8.5 8.5 0 0 1-8.5 8.5c-1.5 0-3-.4-4.2-1L3 20l1.1-5.2A8.5 8.5 0 1 1 21 11.5Z" />,
  repost: (
    <>
      <path d="m17 2 4 4-4 4" />
      <path d="M3 11v-1a4 4 0 0 1 4-4h14" />
      <path d="m7 22-4-4 4-4" />
      <path d="M21 13v1a4 4 0 0 1-4 4H3" />
    </>
  ),
  like: (
    <path d="M12 20.5c-5.5-3.5-9-6.9-9-10.8C3 6.6 5.2 4.5 7.7 4.5c1.7 0 3.3 1 4.3 2.6 1-1.6 2.6-2.6 4.3-2.6 2.5 0 4.7 2.1 4.7 5.2 0 3.9-3.5 7.3-9 10.8Z" />
  ),
  "like-filled": (
    <path
      fill="currentColor"
      stroke="none"
      d="M12 20.5c-5.5-3.5-9-6.9-9-10.8C3 6.6 5.2 4.5 7.7 4.5c1.7 0 3.3 1 4.3 2.6 1-1.6 2.6-2.6 4.3-2.6 2.5 0 4.7 2.1 4.7 5.2 0 3.9-3.5 7.3-9 10.8Z"
    />
  ),
  bookmark: <path d="M6 3h12v18l-6-4-6 4V3Z" />,
  share: (
    <>
      <path d="M12 3v12" />
      <path d="m7 8 5-5 5 5" />
      <path d="M5 13v8h14v-8" />
    </>
  ),
  search: (
    <>
      <circle cx="11" cy="11" r="7" />
      <path d="m20 20-3.8-3.8" />
    </>
  ),
  compose: (
    <>
      <path d="M12 20h9" />
      <path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5Z" />
    </>
  ),
  lock: (
    <>
      <rect x="4" y="11" width="16" height="10" rx="2" />
      <path d="M8 11V7a4 4 0 1 1 8 0v4" />
    </>
  ),
  verified: (
    <>
      <path d="m12 2 2.4 2.1 3.1-.4 1 3 2.8 1.4-1.3 2.9 1.3 2.9-2.8 1.4-1 3-3.1-.4L12 22l-2.4-2.1-3.1.4-1-3-2.8-1.4L4 13l-1.3-2.9L5.5 7.7l1-3 3.1.4L12 2Z" />
      <path d="m8.5 12 2.5 2.5 4.5-4.5" />
    </>
  ),
  back: <path d="M19 12H5m6-7-7 7 7 7" />,
  more: (
    <>
      <circle cx="5" cy="12" r="1.5" fill="currentColor" />
      <circle cx="12" cy="12" r="1.5" fill="currentColor" />
      <circle cx="19" cy="12" r="1.5" fill="currentColor" />
    </>
  ),
  shield: (
    <>
      <path d="M12 2 4 6v6c0 5 3.4 8.4 8 10 4.6-1.6 8-5 8-10V6l-8-4Z" />
      <path d="m9 12 2 2 4-4" />
    </>
  ),
  key: (
    <>
      <circle cx="8" cy="14" r="4" />
      <path d="m11 11 9-9" />
      <path d="m15 7 3 3" />
    </>
  ),
  devices: (
    <>
      <rect x="2" y="4" width="14" height="10" rx="1.5" />
      <path d="M6 18h6" />
      <rect x="16" y="9" width="6" height="11" rx="1.5" />
    </>
  ),
  close: <path d="M18 6 6 18M6 6l12 12" />,
  trash: (
    <>
      <path d="M4 7h16M10 11v6M14 11v6" />
      <path d="M6 7l1 13h10l1-13M9 7V4h6v3" />
    </>
  ),
  pin: (
    <>
      <path d="M9 3h6l-1 6 4 4H6l4-4-1-6Z" />
      <path d="M12 13v8" />
    </>
  ),
  list: (
    <>
      <rect x="4" y="3" width="16" height="18" rx="2" />
      <path d="M8 8h8M8 12h8M8 16h5" />
    </>
  ),
  mute: (
    <>
      <path d="M4 9h4l5-4v14l-5-4H4V9Z" />
      <path d="m17 9 4 6m0-6-4 6" />
    </>
  ),
  at: (
    <>
      <circle cx="12" cy="12" r="4" />
      <path d="M16 12v1.5a2.5 2.5 0 0 0 5 0V12a9 9 0 1 0-3.5 7.1" />
    </>
  ),
  plus: <path d="M12 5v14M5 12h14" />,
  quote: (
    <>
      <path d="M4 5h16v11H9l-5 4V5Z" />
      <path d="M9 9h6M9 12h4" />
    </>
  ),
  send: <path d="M22 2 11 13M22 2l-7 20-4-9-9-4 20-7Z" />,
  refresh: (
    <>
      <path d="M21 12a9 9 0 1 1-2.64-6.36" />
      <path d="M21 3v6h-6" />
    </>
  ),
  image: (
    <>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <circle cx="9" cy="10" r="1.6" />
      <path d="m21 16-5-5-9 9" />
    </>
  ),
  check: <path d="m5 12.5 4.5 4.5L19 7" />,
};

export function Icon({
  name,
  size = 24,
  color,
  strokeWidth = 1.8,
}: {
  name: IconName;
  size?: number;
  color?: string;
  strokeWidth?: number;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke={color ?? "currentColor"}
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {paths[name]}
    </svg>
  );
}
