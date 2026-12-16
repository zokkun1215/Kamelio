import React from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { useUiStore } from "../store";
import { consumeShareTarget } from "../web/shareTarget";

// Web Share Target の着地点。SW が Cache Storage に置いた共有内容を取り出して
// 投稿画面へ渡し、ホームへ戻す。共有がない直接アクセスでも投稿画面を開く。
export function ComposeEntry() {
  const location = useLocation();
  const navigate = useNavigate();
  const openComposeWithDraft = useUiStore((s) => s.openComposeWithDraft);
  React.useEffect(() => {
    let alive = true;
    const params = new URLSearchParams(location.search);
    const token = params.get("share");
    const open = (text: string, files: File[]) => {
      if (!alive) return;
      openComposeWithDraft(text, files);
      navigate("/", { replace: true });
    };
    if (!token) {
      // Share Target がキャッシュを使えなかった場合の簡易フォールバック。
      const rawText = (params.get("text") ?? "").slice(0, 2000).trim();
      const rawUrl = (params.get("url") ?? "").slice(0, 2000).trim();
      const parts: string[] = [];
      if (rawText) parts.push(rawText);
      if (rawUrl && !rawText.includes(rawUrl)) parts.push(rawUrl);
      open(parts.join(" ").trim(), []);
      return () => {
        alive = false;
      };
    }
    void consumeShareTarget(token).then((payload) => {
      open(payload?.text ?? "", payload?.files ?? []);
    });
    return () => {
      alive = false;
    };
  }, [location.search, navigate, openComposeWithDraft]);
  return null;
}
