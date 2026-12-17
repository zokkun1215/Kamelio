// デスクトップ版の更新確認・更新ダウンロードが Tor 接続中に直接通信しないための判定。
//
// Tor の有効状態を読み取れなかったとき(IPC 失敗など)は、Tor が有効かもしれない
// 前提で安全側に倒し、直接通信を試みない(フェイルクローズ)。
export async function torBlocksUpdate(
  rt: "desktop" | "android" | "web" | "mock",
  readTorEnabled: () => Promise<boolean>,
): Promise<boolean> {
  if (rt !== "desktop") return false;
  try {
    return await readTorEnabled();
  } catch {
    return true;
  }
}
