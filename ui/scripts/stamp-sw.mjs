// dist-web/sw.js にビルドの刻印を入れる。
//
// Service Worker の更新検知はスクリプトのバイト差で起きる。sw.js 自体のコードが
// 変わらない配信(アプリ本体だけの更新)では検知が起きず、開いたままのタブに
// 新版の存在を伝えられない。配信のたびに内容が変わるよう、ビルド時刻を
// キャッシュ名の BUILD_ID と末尾コメントに埋め込む(ui/src/web/swUpdate.ts と対)。
import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ui = join(dirname(fileURLToPath(import.meta.url)), "..");
const sw = join(ui, "dist-web", "sw.js");

if (!existsSync(sw)) {
  console.error("dist-web/sw.js がありません。vite build --mode web の後に実行してください");
  process.exit(1);
}
const now = new Date();
const stamp = now.toISOString().replace(/[^0-9a-zA-Z]/g, "");
let body = readFileSync(sw, "utf8");
if (!body.includes("__KAMELIO_BUILD_ID__")) {
  console.error("dist-web/sw.js に __KAMELIO_BUILD_ID__ プレースホルダがありません");
  process.exit(1);
}
body = body.replaceAll("__KAMELIO_BUILD_ID__", stamp);
writeFileSync(sw, body);
appendFileSync(sw, `\n// build ${now.toISOString()} (${stamp})\n`);
console.log("sw.js にビルド刻印を書きました");
