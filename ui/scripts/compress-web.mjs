// dist-web の静的アセットを事前に gzip 圧縮して `.gz` サイドカーを作る。
// ノードの HTTP 配信は Accept-Encoding: gzip のときにこのサイドカーを返す
// (crates/kamelio-net/src/http.rs の static_file)。起動時の読み込みを軽くするため、
// JS/CSS/HTML/JSON と大きな wasm を対象にする。画像など圧縮しても小さくならない
// ものは対象外。既存の `.gz` は毎回作り直す。
import { existsSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const ui = join(dirname(fileURLToPath(import.meta.url)), "..");
const dist = join(ui, "dist-web");
if (!existsSync(dist)) {
  console.error("dist-web がありません。vite build --mode web の後に実行してください");
  process.exit(1);
}

const TARGETS = new Set([
  ".html",
  ".js",
  ".mjs",
  ".css",
  ".json",
  ".webmanifest",
  ".svg",
  ".txt",
  ".wasm",
  ".onnx",
]);

function walk(dir, out = []) {
  for (const name of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, name.name);
    if (name.isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

let count = 0;
let before = 0;
let after = 0;
for (const file of walk(dist)) {
  const ext = extname(file).toLowerCase();
  if (file.endsWith(".gz") || !TARGETS.has(ext)) continue;
  const data = readFileSync(file);
  if (data.length < 256) {
    try {
      unlinkSync(`${file}.gz`);
    } catch {
      // 無ければそのまま
    }
    continue;
  }
  const level = ext === ".wasm" || ext === ".onnx" ? 6 : 9;
  const gz = gzipSync(data, { level });
  if (gz.length >= data.length) {
    try {
      unlinkSync(`${file}.gz`);
    } catch {
      // 無ければそのまま
    }
    continue;
  }
  before += data.length;
  writeFileSync(`${file}.gz`, gz);
  after += gz.length;
  count += 1;
}

const mb = (n) => (n / (1024 * 1024)).toFixed(2);
console.log(
  `gzip サイドカー: ${count} ファイル (${mb(before)} MiB → ${mb(after)} MiB)`,
);
