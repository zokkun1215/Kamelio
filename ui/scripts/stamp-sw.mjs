// dist-web/sw.js にビルドの刻印と現行アセット一覧を入れる。
//
// Service Worker の更新検知はスクリプトのバイト差で起きる。sw.js 自体のコードが
// 変わらない配信(アプリ本体だけの更新)では検知が起きず、開いたままのタブに
// 新版の存在を伝えられない。配信のたびに内容が変わるよう、ビルド時刻を
// キャッシュ名の BUILD_ID と末尾コメントに埋め込む(ui/src/web/swUpdate.ts と対)。
// あわせて、ビルドをまたいで使い回す content-hash 付き assets/ の一覧を埋め込み、
// activate で現行ビルドに無い古いアセットだけを消せるようにする。
import {
  appendFileSync,
  existsSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ui = join(dirname(fileURLToPath(import.meta.url)), "..");
const dist = join(ui, "dist-web");
const sw = join(dist, "sw.js");

if (!existsSync(sw)) {
  console.error("dist-web/sw.js がありません。vite build --mode web の後に実行してください");
  process.exit(1);
}

function listAssets(dir, prefix) {
  if (!existsSync(dir)) return [];
  const out = [];
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const rel = `${prefix}/${ent.name}`;
    if (ent.isDirectory()) out.push(...listAssets(join(dir, ent.name), rel));
    else out.push(rel);
  }
  return out;
}

const assets = listAssets(join(dist, "assets"), "assets").sort();

const now = new Date();
const stamp = now.toISOString().replace(/[^0-9a-zA-Z]/g, "");
let body = readFileSync(sw, "utf8");
if (!body.includes("__KAMELIO_BUILD_ID__")) {
  console.error("dist-web/sw.js に __KAMELIO_BUILD_ID__ プレースホルダがありません");
  process.exit(1);
}
const filesMarker = "/*__KAMELIO_ASSET_FILES__*/[]";
if (!body.includes(filesMarker)) {
  console.error("dist-web/sw.js に __KAMELIO_ASSET_FILES__ プレースホルダがありません");
  process.exit(1);
}
body = body.replaceAll("__KAMELIO_BUILD_ID__", stamp);
body = body.replace(filesMarker, JSON.stringify(assets));
writeFileSync(sw, body);
appendFileSync(sw, `\n// build ${now.toISOString()} (${stamp})\n`);
console.log(`sw.js にビルド刻印とアセット一覧(${assets.length} 件)を書きました`);
