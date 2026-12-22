// 公式ノードへの反映を手元(Windows/macOS/Linux)から 1 コマンドで行う。
//
//   npm run deploy:web    ブラウザ版をビルドしてサーバーに配置する(ノードの再起動なし)
//   npm run deploy:node   サーバーで git pull → ビルド → 入れ替え → 再起動(deploy/update-node.sh)
//   npm run deploy        両方(ノード → ブラウザ版の順)
//   npm run deploy:check  反映されているかを確かめるだけ(読み取りのみ。SSH は使わない)
//
// 接続先の設定(優先順: 環境変数 → scripts/deploy.local.json → 既定):
//   KAMELIO_SSH       / "ssh"   SSH の接続先(既定 ubuntu@168.138.222.165。~/.ssh/config の別名でもよい)
//   KAMELIO_SSH_KEY   / "key"   秘密鍵のパス(既定 ~/.ssh/kamelio.key があればそれを使う)
//   KAMELIO_NODE      / "node"  確認に使うノードのアドレス(既定 168.138.222.165:9393)
// deploy.local.json は手元専用(git には入れない)。例: {"key": "G:\keys\server.key"}
// 手順の詳細と失敗時の対処は docs/update-node.md。
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { createConnection } from "node:net";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ui = join(dirname(fileURLToPath(import.meta.url)), "..");
const repo = join(ui, "..");
const localPath = join(ui, "scripts", "deploy.local.json");
let local = {};
if (existsSync(localPath)) {
  try {
    local = JSON.parse(readFileSync(localPath, "utf8"));
  } catch (e) {
    console.error(`deploy: ${localPath} を読めません(${e.message})`);
    process.exit(1);
  }
}
const target = process.env.KAMELIO_SSH || local.ssh || "ubuntu@168.138.222.165";
const nodeAddr = process.env.KAMELIO_NODE || local.node || "168.138.222.165:9393";
const defaultKey = join(homedir(), ".ssh", "kamelio.key");
const key = process.env.KAMELIO_SSH_KEY || local.key || (existsSync(defaultKey) ? defaultKey : null);
const keyArgs = key ? ["-i", key] : [];
// 鍵の指定ミスでパスワードを聞かれて止まらないようにする。
const sshOpts = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15"];

const mode = process.argv[2];
if (!["web", "node", "all", "check"].includes(mode)) {
  console.error("使い方: node scripts/deploy.mjs <web|node|all|check>");
  process.exit(2);
}

function fail(msg) {
  console.error(`\ndeploy: ${msg}`);
  process.exit(1);
}

/** 実行して終了コードを返す(コマンドが無ければ null)。 */
function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { stdio: "inherit", shell: false, ...opts });
  if (r.error) return null;
  return r.status;
}

function capture(cmd, args, cwd = repo) {
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8", shell: false });
  return r.error || r.status !== 0 ? null : r.stdout.trim();
}

function ssh(command, { tty = false } = {}) {
  const args = [...keyArgs, ...sshOpts, ...(tty ? ["-t"] : []), target, command];
  return run("ssh", args);
}

function sshCapture(command) {
  const r = spawnSync("ssh", [...keyArgs, ...sshOpts, target, command], {
    encoding: "utf8",
    shell: false,
  });
  return r.error || r.status !== 0 ? null : r.stdout.trim();
}

function step(title) {
  console.log(`\n== ${title}`);
}

// --- 確認: ノードに読み取りだけの要求を送る(checknode と同じ。書き込みはしない) ---

function cborText(s) {
  const b = Buffer.from(s, "utf8");
  if (b.length >= 24) throw new Error("text too long");
  return Buffer.concat([Buffer.from([0x60 + b.length]), b]);
}

/** {"op": op} を送り、応答の CBOR 本体を返す。 */
function probe(addr, op) {
  const payload = Buffer.concat([Buffer.from([0xa1]), cborText("op"), cborText(op)]);
  const frame = Buffer.alloc(4);
  frame.writeUInt32BE(payload.length);
  const [host, port] = [addr.slice(0, addr.lastIndexOf(":")), Number(addr.slice(addr.lastIndexOf(":") + 1))];
  return new Promise((resolve, reject) => {
    const sock = createConnection({ host, port, timeout: 15000 });
    let buf = Buffer.alloc(0);
    sock.on("connect", () => sock.write(Buffer.concat([frame, payload])));
    sock.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length >= 4 && buf.length >= 4 + buf.readUInt32BE(0)) {
        sock.end();
        resolve(buf.subarray(4, 4 + buf.readUInt32BE(0)));
      }
    });
    sock.on("timeout", () => {
      sock.destroy();
      reject(new Error("timeout"));
    });
    sock.on("error", reject);
  });
}

async function checkNode() {
  step(`確認: ${nodeAddr}`);
  let ok = true;
  try {
    const r = await probe(nodeAddr, "list_nodes");
    // 成功応答は {"ok": 1, ...}。CBOR では "bok" の直後が 0x01。
    const good = r.includes(Buffer.from([0x62, 0x6f, 0x6b, 0x01]));
    console.log(`応答: ${good ? "OK" : "エラー"}`);
    ok &&= good;
  } catch (e) {
    console.log(`応答: 接続できません(${e.message})`);
    return false;
  }
  try {
    const r = await probe(nodeAddr, "list_recent");
    const unsupported = r.includes(Buffer.from("malformed-request"));
    console.log(`みんなの投稿: ${unsupported ? "未対応(古い版のままです)" : "対応"}`);
    ok &&= !unsupported;
  } catch (e) {
    console.log(`みんなの投稿: 確認できません(${e.message})`);
    ok = false;
  }
  try {
    const res = await fetch(`http://${nodeAddr}/kamelio-node.json`, { signal: AbortSignal.timeout(15000) });
    console.log(`ブラウザ版の配信: ${res.ok ? await res.text() : `HTTP ${res.status}`}`);
  } catch (e) {
    console.log(`ブラウザ版の配信: 確認できません(${e.message})`);
  }
  return ok;
}

// --- 事前確認 ---

function preflight() {
  step("事前確認");
  if (run("ssh", ["-V"], { stdio: "ignore" }) === null) {
    fail("ssh コマンドが見つかりません(Windows の「オプション機能」で OpenSSH クライアントを入れてください)");
  }
  console.log(`接続先: ${target}${key ? `(鍵: ${key})` : "(鍵の指定なし)"}`);
  if (key && !existsSync(key)) {
    fail(`鍵ファイルが見つかりません: ${key}(ドライブが接続されているか確かめてください)`);
  }
  if (ssh("true") !== 0) {
    fail(
      "サーバーに SSH で入れません。鍵を KAMELIO_SSH_KEY で指定するか、docs/update-node.md の" +
        "「手元のスクリプトで更新する」を見てください",
    );
  }
}

/** サーバーは GitHub から取り込むので、手元の変更が push 済みか確かめる。 */
function ensurePushed() {
  step("手元のコミットの確認");
  const dirty = capture("git", ["status", "--porcelain", "--untracked-files=no"]);
  if (dirty === null) fail("git の状態を読めません");
  if (dirty) {
    console.log(dirty);
    fail("コミットしていない変更があります。サーバーには反映されないので、コミットして push してから実行してください");
  }
  if (run("git", ["fetch", "--quiet"], { cwd: repo }) !== 0) fail("git fetch に失敗しました");
  const head = capture("git", ["rev-parse", "HEAD"]);
  const upstream = capture("git", ["rev-parse", "@{u}"]);
  if (!upstream) fail("上流ブランチがありません(git push -u origin main)");
  if (head !== upstream) {
    const ahead = capture("git", ["rev-list", "--count", "@{u}..HEAD"]);
    fail(`push していないコミットが ${ahead} 件あります。git push してから実行してください`);
  }
  console.log(`反映するコミット: ${capture("git", ["log", "--oneline", "-1"])}`);
}

// --- ノード ---

function deployNode() {
  ensurePushed();
  step("サーバーで更新(git pull → ビルド → 入れ替え → 再起動。十数分かかることがあります)");
  // update-node.sh 自体も最新にするため、先に pull してから実行する。
  const code = ssh("cd ~/kamelio && git pull --ff-only && bash deploy/update-node.sh", { tty: true });
  if (code !== 0) fail("サーバーでの更新に失敗しました(上のログと docs/update-node.md を見てください)");
}

// --- ブラウザ版 ---

function deployWeb() {
  step("ブラウザ版のビルド");
  const npm = process.platform === "win32" ? "npm.cmd" : "npm";
  if (run(npm, ["run", "build:web"], { cwd: ui, shell: process.platform === "win32" }) !== 0) {
    fail("ビルドに失敗しました");
  }
  const dist = join(ui, "dist-web");
  if (!existsSync(join(dist, "index.html"))) fail(`${dist} に index.html がありません`);

  step("サーバーに送る");
  // 予測可能な固定パスを共有 /tmp に置かない(シンボリックリンク等の攻撃を避ける)。
  const tmp = sshCapture("mktemp -d /tmp/kamelio-web-new.XXXXXX");
  if (!tmp || !/^\/tmp\/kamelio-web-new\.[A-Za-z0-9]+$/.test(tmp)) {
    fail("サーバーの一時フォルダーを作れませんでした");
  }
  if (run("scp", [...keyArgs, ...sshOpts, "-r", "-q", dist, `${target}:${tmp}/`]) !== 0) {
    ssh(`rm -rf -- '${tmp}'`);
    fail("送れませんでした");
  }

  step("配置(前の版は /opt/kamelio/web.prev に残します)");
  const swap = [
    "set -e",
    "sudo mkdir -p /opt/kamelio",
    "sudo rm -rf /opt/kamelio/web.prev",
    "if [ -d /opt/kamelio/web ]; then sudo mv /opt/kamelio/web /opt/kamelio/web.prev; fi",
    `sudo mv '${tmp}/dist-web' /opt/kamelio/web`,
    `rm -rf -- '${tmp}'`,
    "sudo chown -R root:root /opt/kamelio/web",
    "sudo chmod -R a+rX /opt/kamelio/web",
  ].join(" && ");
  if (ssh(swap, { tty: true }) !== 0) fail("配置に失敗しました");
  console.log("配置しました(ノードの再起動は不要です)");
}

// --- 実行 ---

if (mode !== "check") preflight();
if (mode === "node" || mode === "all") deployNode();
if (mode === "web" || mode === "all") deployWeb();
const ok = await checkNode();
console.log(ok ? "\n完了しました" : "\n反映を確認できませんでした(docs/update-node.md の「うまくいかないとき」)");
process.exit(ok ? 0 : 1);
