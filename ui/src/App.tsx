import React from "react";
import { Routes, Route, Navigate } from "react-router-dom";
import { AppLayout } from "./components/AppLayout";
import { useUiStore } from "./store";
import { getStatus } from "./backend";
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

export default function App() {
  const onboarded = useUiStore((s) => s.onboarded);
  const unlocked = useUiStore((s) => s.unlocked);
  const setOnboarded = useUiStore((s) => s.setOnboarded);
  const setUnlocked = useUiStore((s) => s.setUnlocked);
  const [ready, setReady] = React.useState(false);

  // 起動時に Tauri 側の実状態(Vault の存在・ロック状態)と同期する。
  React.useEffect(() => {
    getStatus()
      .then((st) => {
        setOnboarded(st.onboarded);
        setUnlocked(st.unlocked);
      })
      .catch(() => {})
      .finally(() => setReady(true));
  }, [setOnboarded, setUnlocked]);

  if (!ready) {
    return <div style={{ minHeight: "100vh", background: "var(--black)" }} />;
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
        <Route path="/compose" element={<HomeScreen />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
