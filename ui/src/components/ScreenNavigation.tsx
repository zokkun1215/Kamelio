import React from "react";
import { useNavigate, type NavigateOptions, type To } from "react-router-dom";

export type ScreenNavigate = (to: To, options?: NavigateOptions) => void;

// 画面内リンクの遷移先を差し替えるためのコンテキスト。
// スペース内タイムラインのように、遷移が起きると画面ごとアンマウントされる
// (= スペースから退出してしまう)画面で、確認ダイアログを挟むために使う。
const ScreenNavigationContext = React.createContext<ScreenNavigate | null>(null);

export function ScreenNavigationProvider({
  onNavigate,
  children,
}: {
  onNavigate: ScreenNavigate;
  children: React.ReactNode;
}) {
  return (
    <ScreenNavigationContext.Provider value={onNavigate}>
      {children}
    </ScreenNavigationContext.Provider>
  );
}

/** 通常は React Router の navigate と同じ。Provider 配下では onNavigate に差し替わる。 */
export function useScreenNavigate(): ScreenNavigate {
  const navigate = useNavigate();
  const override = React.useContext(ScreenNavigationContext);
  return override ?? navigate;
}
