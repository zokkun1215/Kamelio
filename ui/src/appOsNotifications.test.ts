import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({
  runtime: "desktop" as "desktop" | "web",
  isPermissionGranted: vi.fn<() => Promise<boolean>>(),
  requestPermission: vi.fn<() => Promise<string>>(),
  sendNotification: vi.fn(),
}));

vi.mock("@tauri-apps/plugin-notification", () => ({
  isPermissionGranted: state.isPermissionGranted,
  requestPermission: state.requestPermission,
  sendNotification: state.sendNotification,
}));

vi.mock("./backend", () => ({
  runtime: () => state.runtime,
  getStatus: vi.fn(async () => ({ onboarded: true, unlocked: true })),
  getAutoUnlockStatus: vi.fn(async () => ({ enabled: false, vaultFile: "" })),
  getLockMins: vi.fn(async () => 0),
  getNotifyOs: vi.fn(async () => true),
  initAutoUnlockLifecycle: vi.fn(),
  isInviteLink: vi.fn(() => false),
  lockApp: vi.fn(async () => {}),
  supportsAutoUnlock: vi.fn(() => false),
  takePendingDeepLink: vi.fn(async () => null),
  unlockWithSavedAutoUnlock: vi.fn(async () => ({ ok: false, reason: "" })),
  clearMediaNodesCache: vi.fn(),
  clearNodeCountsCache: vi.fn(),
  clearOwnToggles: vi.fn(),
  getBadges: vi.fn(async () => ({ notifications: 0, dm: 0, groups: 0, total: 0 })),
  getMyProfile: vi.fn(async () => null),
}));

vi.mock("./transport", () => ({
  listenEngineEvent: vi.fn(async () => () => {}),
  resetWebAppStorage: vi.fn(async () => {}),
}));

vi.mock("./spaceAndroidBridge", () => ({ stopAndroidSpaceService: vi.fn() }));
vi.mock("./components/Media", () => ({ clearMediaCache: vi.fn() }));
vi.mock("./components/PostCard", () => ({ clearPostCache: vi.fn() }));
vi.mock("./components/AppLayout", () => ({ AppLayout: () => null }));
vi.mock("./components/Button", () => ({ Button: () => null }));
vi.mock("./updates", () => ({
  checkForUpdates: vi.fn(),
  UPDATE_CHECK_INTERVAL_MS: 3_600_000,
  useUpdateStore: { getState: () => ({ lastCheckedAt: 0 }) },
}));
vi.mock("./screens/Onboarding", () => ({ OnboardingScreen: () => null }));
vi.mock("./screens/Unlock", () => ({ UnlockScreen: () => null }));
vi.mock("./screens/Home", () => ({ HomeScreen: () => null }));
vi.mock("./screens/Explore", () => ({ ExploreScreen: () => null }));
vi.mock("./screens/Notifications", () => ({ NotificationsScreen: () => null }));
vi.mock("./screens/Messages", () => ({ MessagesScreen: () => null }));
vi.mock("./screens/Conversation", () => ({ ConversationScreen: () => null }));
vi.mock("./screens/Groups", () => ({ GroupsScreen: () => null }));
vi.mock("./screens/Spaces", () => ({ SpacesScreen: () => null }));
vi.mock("./screens/SpaceRoom", () => ({ SpaceRoomScreen: () => null }));
vi.mock("./screens/Profile", () => ({ ProfileScreen: () => null }));
vi.mock("./screens/Settings", () => ({ SettingsScreen: () => null }));
vi.mock("./screens/PostDetail", () => ({ PostDetailScreen: () => null }));
vi.mock("./screens/User", () => ({ UserScreen: () => null }));
vi.mock("./screens/Lists", () => ({ ListScreen: () => null, ListsScreen: () => null }));
vi.mock("./screens/Follows", () => ({ FollowsScreen: () => null }));
vi.mock("./screens/Add", () => ({ AddScreen: () => null }));
vi.mock("./screens/ComposeEntry", () => ({ ComposeEntry: () => null }));

import { osNotificationQueueForTest } from "./App";
import { useUiStore } from "./store";

async function waitFor(predicate: () => boolean, timeoutMs = 2000): Promise<void> {
  const start = Date.now();
  while (!predicate()) {
    if (Date.now() - start > timeoutMs) throw new Error("waitFor timeout");
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

const ACCOUNT_A = "aa".repeat(32);
const ACCOUNT_B = "bb".repeat(32);

function profileFor(account: string) {
  return {
    account,
    name: "Me",
    bio: "",
    avatar: "",
    following: 0,
    followers: 0,
    header: "",
    pinned: "",
    published: true,
    device_revoked: false,
  };
}

const validItem = { id: "n1", kind: "dm", title: "Title", body: "Body", at: 1 };

beforeEach(() => {
  useUiStore.getState().resetSession();
  state.runtime = "desktop";
  state.isPermissionGranted.mockReset();
  state.requestPermission.mockReset();
  state.sendNotification.mockReset();
  vi.stubGlobal("document", {
    visibilityState: "hidden",
    hasFocus: () => false,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    title: "",
  });
  vi.stubGlobal("window", {
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    focus: vi.fn(),
    location: { hash: "" },
  });
  vi.stubGlobal("navigator", {});
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("OS 通知キューのセッション境界", () => {
  it("リセット前の通知は権限確認の途中でも出さず、新しいセッションの通知は通常どおり出す", async () => {
    let resolvePermission: ((value: string) => void) | null = null;
    state.isPermissionGranted.mockResolvedValue(false);
    state.requestPermission.mockImplementation(
      () =>
        new Promise<string>((resolve) => {
          resolvePermission = resolve;
        }),
    );

    osNotificationQueueForTest.enqueue([
      { id: "old", kind: "dm", title: "Old Account", body: "old body", at: 1 },
    ]);
    await waitFor(() => resolvePermission !== null);

    // ロック・アカウント切り替え相当。権限確認の待機中にセッションが変わる。
    useUiStore.getState().resetSession();
    resolvePermission!("granted");
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(state.sendNotification).not.toHaveBeenCalled();

    // 新しいセッションの通知はそのまま出る。
    state.isPermissionGranted.mockResolvedValue(true);
    osNotificationQueueForTest.enqueue([
      { id: "new", kind: "dm", title: "New Account", body: "new body", at: 2 },
    ]);
    await waitFor(() => state.sendNotification.mock.calls.length > 0);
    expect(state.sendNotification).toHaveBeenCalledTimes(1);
    expect(state.sendNotification).toHaveBeenCalledWith({
      title: "New Account",
      body: "new body",
    });
  });

  it("別アカウントの payload・不正な形・キャンセル済みリスナーは通知を積まない", async () => {
    state.isPermissionGranted.mockResolvedValue(true);
    useUiStore.setState({ me: profileFor(ACCOUNT_A) });

    // 別アカウント向けのイベントは無視する。
    osNotificationQueueForTest.receive({ account: ACCOUNT_B, items: [validItem] });
    // 形が不正な payload は無視する。
    osNotificationQueueForTest.receive({ account: ACCOUNT_A, items: "bad" });
    osNotificationQueueForTest.receive({ account: ACCOUNT_A, items: [{ id: 1 }] });
    osNotificationQueueForTest.receive({ items: [validItem] });
    // リスナーの後片付け後(cancelled)は積まない。
    osNotificationQueueForTest.receive({ account: ACCOUNT_A, items: [validItem] }, () => true);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(state.sendNotification).not.toHaveBeenCalled();

    // 現行アカウントの正しい payload は通常どおり出す。
    osNotificationQueueForTest.receive({
      account: ACCOUNT_A,
      items: [{ ...validItem, id: "current", title: "Current", body: "current body" }],
    });
    await waitFor(() => state.sendNotification.mock.calls.length > 0);
    expect(state.sendNotification).toHaveBeenCalledTimes(1);
    expect(state.sendNotification).toHaveBeenCalledWith({
      title: "Current",
      body: "current body",
    });
  });

  it("me が null の間に届いた通知はアカウント確定後に 1 回だけ出し、別アカウントの保留は捨てる", async () => {
    state.isPermissionGranted.mockResolvedValue(true);
    useUiStore.setState({ me: null });

    // プロフィール読み込み前に起動直後の poll イベントが 1 回だけ届く。
    osNotificationQueueForTest.receive({
      account: ACCOUNT_A,
      items: [{ ...validItem, id: "queued-a", title: "Queued", body: "queued body" }],
    });
    // 別アカウント向けの保留も一緒に混ざる。
    osNotificationQueueForTest.receive({
      account: ACCOUNT_B,
      items: [{ ...validItem, id: "stale-b", title: "Stale", body: "stale body" }],
    });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(state.sendNotification).not.toHaveBeenCalled();

    // アカウントが確定したら、そのアカウント向けだけが 1 回出る。
    useUiStore.setState({ me: profileFor(ACCOUNT_A) });
    await waitFor(() => state.sendNotification.mock.calls.length > 0);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(state.sendNotification).toHaveBeenCalledTimes(1);
    expect(state.sendNotification).toHaveBeenCalledWith({
      title: "Queued",
      body: "queued body",
    });

    // 同じアカウントの再取得や再通知で二重に出ない(保留は消費済み)。
    useUiStore.setState({ me: profileFor(ACCOUNT_A) });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(state.sendNotification).toHaveBeenCalledTimes(1);
  });

  it("アカウント確定前に届いた別アカウントの保留分は捨てる", async () => {
    state.isPermissionGranted.mockResolvedValue(true);
    useUiStore.setState({ me: null });
    osNotificationQueueForTest.receive({
      account: ACCOUNT_B,
      items: [{ ...validItem, id: "stale-only", title: "Stale", body: "stale body" }],
    });
    useUiStore.setState({ me: profileFor(ACCOUNT_A) });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(state.sendNotification).not.toHaveBeenCalled();
  });
});
