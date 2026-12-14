// dist-web/sw.js にビルドの刻印を入れる。
//
// Service Worker の更新検知はスクリプトのバイト差で起きる。sw.js 自体のコードが
// 変わらない配信(アプリ本体だけの更新)では検知が起きず、開いたままのタブに
// 新版の存在を伝えられない。配信のたびに内容が変わるよう、ビルド時刻を末尾に
// 書き足す(vite は outDir を空にしてから public を複写するので追記は 1 行)。
// ui/src/web/swUpdate.ts と対。
import { appendFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ui = join(dirname(fileURLToPath(import.meta.url)), "..");
const sw = join(ui, "dist-web", "sw.js");

if (!existsSync(sw)) {
  console.error("dist-web/sw.js がありません。vite build --mode web の後に実行してください");
  process.exit(1);
}
appendFileSync(sw, `\n// build ${new Date().toISOString()}\n`);
console.log("sw.js にビルド刻印を書きました");
