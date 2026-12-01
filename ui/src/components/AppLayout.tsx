import React from "react";
import { Outlet } from "react-router-dom";
import { Sidebar } from "./Sidebar";
import { RightSidebar } from "./RightSidebar";
import { ComposeModal } from "./ComposeModal";
import { useUiStore } from "../store";

// DESIGN.md §5/§8: 3カラムレイアウトとレスポンシブ分岐
// Desktop XL(>=1400): 全表示 / Desktop(1100-1399): 3カラム
// Tablet(1005-1099): 縮小ナビ / MobileL(688-1004): 右カラムなし
// Mobile(<688): ボトムナビ(スキャフォールドでは縮小ナビで近似)
function useViewportWidth() {
  const [w, setW] = React.useState(window.innerWidth);
  React.useEffect(() => {
    const onResize = () => setW(window.innerWidth);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);
  return w;
}

export function AppLayout() {
  const width = useViewportWidth();
  const collapsed = width < 1400;
  const showRight = width >= 1005;
  const composeOpen = useUiStore((s) => s.composeOpen);

  return (
    <div style={{ display: "flex", justifyContent: "center", minHeight: "100vh" }}>
      <Sidebar collapsed={collapsed} />
      <main
        style={{
          width: "100%",
          maxWidth: "var(--content-width)",
          borderLeft: "1px solid var(--border)",
          borderRight: "1px solid var(--border)",
          minHeight: "100vh",
        }}
      >
        <Outlet />
      </main>
      {showRight && <RightSidebar />}
      {composeOpen && <ComposeModal />}
    </div>
  );
}
