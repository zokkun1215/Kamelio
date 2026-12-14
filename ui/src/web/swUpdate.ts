// Web 版の更新検知。
//
// ブラウザのタブは開いたままだと実行中の JS がいつまでも旧版のままで、
// モバイルではタブや PWA が数日生きる。Service Worker はデプロイを検出して
// 更新されるが、それだけでは実行中の JS は差し替わらない。そこで SW の更新を
// 定期的に確かめ、新版が来ていたらリロードを促すバナーを出す(2026-12-14、
// 開きっぱなしのタブが修正済みビルドを拾えず「みんなが見れない」となった事案)。
//
// 検知は SW のバイト差で起きるので、配信のたびに変わるようビルド時に
// dist-web/sw.js へ刻印を入れる(ui/scripts/stamp-sw.mjs)。

type Listener = () => void;
const listeners = new Set<Listener>();
let updateAvailable = false;

// 「更新」と「初回インストール」の区別: updatefound が起きた時点で
// reg.active(現役のワーカ)があれば更新、無ければ初回インストール。
// 初回訪問では install 直後に clients.claim() で controller が立つため、
// その時点の controller を見ると初回インストールを更新と誤認する
// (2026-12-14 の E2E 検証で発見)。

export function subscribeSwUpdate(fn: Listener): () => void {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

export function swUpdateAvailable(): boolean {
  return updateAvailable;
}

function markAvailable() {
  if (updateAvailable) return;
  updateAvailable = true;
  for (const fn of listeners) {
    try {
      fn();
    } catch {
      // リスナーの失敗で検知自体を止めない
    }
  }
}

function watchWorker(w: ServiceWorker, isUpdate: boolean) {
  if (!isUpdate) return;
  w.addEventListener("statechange", () => {
    if (w.state === "installed" || w.state === "activated") {
      markAvailable();
    }
  });
}

/** Service Worker を登録し、更新の定期確認を始める(Web 版で一度だけ呼ぶ)。 */
export function startSwUpdateWatch(): void {
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) return;
  navigator.serviceWorker
    .register("./sw.js")
    .then((reg) => {
      if (reg.waiting && reg.active) {
        // 読み込み時点で既に待機中の SW がある(前回の表示以降に配信された)
        markAvailable();
      }
      reg.addEventListener("updatefound", () => {
        // reg.active が既にある = 現役を置き換える更新。無い = 初回インストール。
        if (reg.installing) watchWorker(reg.installing, !!reg.active);
      });
      const check = () => {
        reg.update().catch(() => {});
      };
      // 起動直後・タブに戻ってきたとき・30 分ごとに確かめる。
      // モバイルではタブを閉じずに行き来する使い方が多いので、
      // 戻りのタイミングが主な検出契機になる。
      setTimeout(check, 10_000);
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible") check();
      });
      setInterval(check, 30 * 60 * 1000);
    })
    .catch(() => {});
}
