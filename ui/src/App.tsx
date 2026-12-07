import React from "react";
import { Routes, Route, Navigate } from "react-router-dom";
import { AppLayout } from "./components/AppLayout";
import { useUiStore } from "./store";
import { getStatus, runtime } from "./backend";
import { friendlyError } from "./format";
import { Button } from "./components/Button";
import { OnboardingScreen } from "./screens/Onboarding";
import { UnlockScreen } from "./screens/Unlock";
import { HomeScreen } from "./screens/Home";
import { ExploreScreen } from "./screens/Explore";
import { NotificationsScreen } from "./screens/Notifications";
import { MessagesScreen } from "./screens/Messages";
import { ConversationScreen } from "./screens/Conversation";
import { GroupsScreen } from "./screens/Groups";
import { ProfileScreen } from "./screens/Profile";
import { SettingsScreen } from "./screens/Settings";
import { PostDetailScreen } from "./screens/PostDetail";
import { UserScreen } from "./screens/User";
import { ListScreen, ListsScreen } from "./screens/Lists";
import { FollowsScreen } from "./screens/Follows";

export default function App() {
  const onboarded = useUiStore((s) => s.onboarded);
  const unlocked = useUiStore((s) => s.unlocked);
  const setOnboarded = useUiStore((s) => s.setOnboarded);
  const setUnlocked = useUiStore((s) => s.setUnlocked);
  const addingAccount = useUiStore((s) => s.addingAccount);
  const [phase, setPhase] = React.useState<"loading" | "ready" | "error">("loading");
  const [loadError, setLoadError] = React.useState("");

  // 起動時に Tauri 側の実状態(Vault の存在・ロック状態)と同期する。
  // 取得できなかったときは状態を推測せず、再試行の画面を出す。
  const load = React.useCallback(() => {
    setPhase("loading");
    getStatus()
      .then((st) => {
        setOnboarded(st.onboarded);
        setUnlocked(st.unlocked);
        setPhase("ready");
      })
      .catch((e) => {
        const msg = String(e);
        // ブラウザ版の起動失敗(別タブで使用中・保存領域に非対応など)は理由をそのまま出す。
        setLoadError(
          runtime() === "web"
            ? msg
            : msg.includes("already running") || msg.includes("lock unavailable")
              ? friendlyError(e)
              : "",
        );
        setPhase("error");
      });
  }, [setOnboarded, setUnlocked]);
  React.useEffect(load, [load]);

  if (phase === "loading") {
    return <div style={{ minHeight: "100vh", background: "var(--black)" }} />;
  }
  if (phase === "error") {
    return (
      <div
        role="alert"
        style={{
          minHeight: "100vh",
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          gap: 16,
          padding: 24,
          textAlign: "center",
          background: "var(--black)",
        }}
      >
        <strong style={{ fontSize: 20 }}>アプリの状態を読み込めませんでした</strong>
        <span style={{ color: "var(--text-secondary)", fontSize: 15 }}>
          {loadError || "もう一度試しても直らない場合は、アプリを再起動してください。"}
        </span>
        <Button
          variant="primary"
          onClick={() => (runtime() === "web" ? window.location.reload() : load())}
        >
          再試行
        </Button>
      </div>
    );
  }

  if (addingAccount) {
    return <OnboardingScreen />;
  }

  if (!onboarded) {
    return (
      <Routes>
        <Route path="*" element={<OnboardingScreen />} />
      </Routes>
    );
  }
  if (!unlocked) {
    return (
      <Routes>
        <Route path="*" element={<UnlockScreen />} />
      </Routes>
    );
  }

  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route path="/" element={<HomeScreen />} />
        <Route path="/explore" element={<ExploreScreen />} />
        <Route path="/notifications" element={<NotificationsScreen />} />
        <Route path="/messages" element={<MessagesScreen />} />
        <Route path="/messages/:id" element={<ConversationScreen />} />
        <Route path="/groups" element={<GroupsScreen />} />
        <Route path="/profile" element={<ProfileScreen />} />
        <Route path="/settings" element={<SettingsScreen />} />
        <Route path="/post/:key" element={<PostDetailScreen />} />
        <Route path="/u/:id" element={<UserScreen />} />
        <Route path="/lists" element={<ListsScreen />} />
        <Route path="/lists/:id" element={<ListScreen />} />
        <Route path="/follows" element={<FollowsScreen />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
