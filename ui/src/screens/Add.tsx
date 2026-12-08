import React from "react";
import { Navigate, useSearchParams } from "react-router-dom";

// https URL で届いた招待(/add?a=<アカウント>&n=<ノード>)を正規の kamelio:// 形式に
// 組み直し、ユーザーページに渡す。ユーザーページがリンクの解釈(ノードの指定を使った
// 探索)とフォローの導線を持っている。アカウントをまだ持っていない・ロック中の場合は
// App 側でオンボーディング/ロック画面が先に出るが、URL は変わらないので、終わると
// そのままこの画面に戻ってくる。
export function AddScreen() {
  const [params] = useSearchParams();
  const account = (params.get("a") ?? "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(account)) {
    return <Navigate to="/" replace />;
  }
  let link = `kamelio://add?a=${account}`;
  // ノードの指定は 2 件まで(kamelio:// 形式と同じ上限)。パラメータ注入を防ぐためアドレス文字のみ許可。
  const SAFE_NODE = /^[0-9a-zA-Z.:\[\]-]+$/;
  for (const n of params.getAll("n")) {
    const trimmed = n.trim();
    if (!SAFE_NODE.test(trimmed)) continue;
    link += `&n=${trimmed}`;
    if (link.split("&n=").length - 1 >= 2) break;
  }
  return <Navigate to={`/u/${encodeURIComponent(link)}`} replace />;
}
