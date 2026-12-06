// ブラウザ版のエンジン(ui/src-web)を WebAssembly にビルドし、wasm-bindgen で
// src/web/pkg に JS の糊を生成する。必要なもの: rustup の wasm32-unknown-unknown
// ターゲットと wasm-bindgen-cli(Cargo.toml の wasm-bindgen と同じ版、0.2.130)。
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ui = join(dirname(fileURLToPath(import.meta.url)), "..");
const manifest = join(ui, "src-web", "Cargo.toml");
const outDir = join(ui, "src", "web", "pkg");
const release = !process.argv.includes("--dev");

/** 実行して終了コード 0 なら true。コマンド自体が無ければ null。 */
function run(cmd, args, env = process.env) {
  const r = spawnSync(cmd, args, { stdio: "inherit", cwd: ui, shell: false, env });
  if (r.error) return null;
  return r.status === 0;
}

/** rustup の stable ツールチェーンにある実行ファイルのパス(rustup が無ければ null)。 */
function rustupWhich(tool) {
  const r = spawnSync("rustup", ["which", tool, "--toolchain", "stable"], { cwd: ui, encoding: "utf8" });
  if (r.error || r.status !== 0) return null;
  const path = r.stdout.trim();
  return path && existsSync(path) ? path : null;
}

// rustup の stable を使う。PATH の先頭に wasm32 ターゲットの無い別の Rust があると、
// `rustup run stable cargo` でも cargo は PATH の rustc を呼んでしまうので、cargo と
// rustc の両方をパスで指定する(RUSTC)。rustup が無いときだけ PATH の cargo を使う。
const cargoArgs = ["build", "--manifest-path", manifest, "--target", "wasm32-unknown-unknown"];
if (release) cargoArgs.push("--release");
const stableCargo = rustupWhich("cargo");
const stableRustc = rustupWhich("rustc");
const ok =
  stableCargo && stableRustc
    ? run(stableCargo, cargoArgs, { ...process.env, RUSTC: stableRustc })
    : run("cargo", cargoArgs);
if (!ok) {
  console.error(
    "build-wasm: cargo build に失敗しました(rustup toolchain install stable と " +
      "rustup target add wasm32-unknown-unknown が済んでいるか確かめてください)",
  );
  process.exit(1);
}
const wasm = join(
  ui,
  "src-web",
  "target",
  "wasm32-unknown-unknown",
  release ? "release" : "debug",
  "kamelio_web.wasm",
);
if (!existsSync(wasm)) {
  console.error(`build-wasm: ${wasm} が見つかりません`);
  process.exit(1);
}
mkdirSync(outDir, { recursive: true });
if (run("wasm-bindgen", ["--target", "web", "--out-dir", outDir, "--no-typescript", wasm]) !== true) {
  console.error("build-wasm: wasm-bindgen に失敗しました(cargo install wasm-bindgen-cli --version 0.2.130)");
  process.exit(1);
}
console.log(`build-wasm: ${outDir} に出力しました`);
