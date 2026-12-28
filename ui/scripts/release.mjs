// kamelio のデスクトップ向けリリースを 1 コマンドで作る。
//
//   npm run release -- --notes-file release-notes.md
//   npm run release -- --skip-upload          インストーラと latest.json だけを ui/release-dist に作る
//
// 初回は Tauri updater 用の署名鍵を対話的に作る。秘密鍵は既定で ~/.kamelio/kamelio.updater.key に置き、
// リポジトリには入れない。署名鍵のパスワードは TAURI_SIGNING_PRIVATE_KEY_PASSWORD に入れるか、
// 実行時に入力する。公開鍵は tauri.conf.json に埋め込む必要があるので、このスクリプトが書き換える
// (初回実行後にコミットすること)。
import { spawnSync } from "node:child_process";
import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createInterface } from "node:readline";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ui = join(dirname(fileURLToPath(import.meta.url)), "..");
const repo = join(ui, "..");
const confPath = join(ui, "src-tauri", "tauri.conf.json");
const releaseRoot = join(ui, "release-dist");
const updateBaseUrl = "https://kamelio.top/updates/";
const serverUpdates = "/opt/kamelio/updates";
const tauriCli = join(ui, "node_modules", "@tauri-apps", "cli", "tauri.js");

const args = process.argv.slice(2);
function argValue(name) {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : null;
}
const opts = {
  notesFile: argValue("--notes-file"),
  skipUpload: args.includes("--skip-upload"),
  allowDirty: args.includes("--allow-dirty") || process.env.KAMELIO_RELEASE_ALLOW_DIRTY === "1",
  help: args.includes("--help") || args.includes("-h"),
};
if (opts.help) {
  console.log("使い方: npm run release -- [--notes-file <path>] [--skip-upload] [--allow-dirty]");
  process.exit(0);
}

function fail(msg) {
  console.error(`\nrelease: ${msg}`);
  process.exit(1);
}

function run(cmd, args, opts2 = {}) {
  const r = spawnSync(cmd, args, { stdio: "inherit", shell: false, ...opts2 });
  if (r.error) fail(`${cmd} を起動できません(${r.error.message})`);
  return r.status;
}

function capture(cmd, args, cwd = repo) {
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8", shell: false });
  return r.error || r.status !== 0 ? null : r.stdout.trim();
}

function tauri(args, env = process.env) {
  return run(process.execPath, [tauriCli, ...args], { cwd: ui, env });
}

function question(query, hidden = false) {
  return new Promise((resolve) => {
    if (!hidden) {
      const rl = createInterface({ input: process.stdin, output: process.stdout });
      rl.question(query, (answer) => {
        rl.close();
        resolve(answer);
      });
      return;
    }
    process.stdout.write(query);
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    rl._writeToOutput = function write(s2) {
      const newline = s2 === String.fromCharCode(10) || s2 === String.fromCharCode(13, 10);
      rl.output.write(newline ? s2 : "*");
    };
    rl.question("", (answer) => {
      rl.output.write(String.fromCharCode(10));
      rl.close();
      resolve(answer);
    });
  });
}

function compareSemver(a, b) {
  const parse = (v) => {
    const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(v.trim());
    if (!m) throw new Error(`invalid semver: ${v}`);
    return { core: m.slice(1, 4).map(Number), pre: m[4] ? m[4].split(".") : null };
  };
  const x = parse(a);
  const y = parse(b);
  for (let i = 0; i < 3; i += 1) if (x.core[i] !== y.core[i]) return x.core[i] < y.core[i] ? -1 : 1;
  if (!x.pre && !y.pre) return 0;
  if (!x.pre) return 1;
  if (!y.pre) return -1;
  for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i += 1) {
    const xp = x.pre[i];
    const yp = y.pre[i];
    if (xp === undefined) return -1;
    if (yp === undefined) return 1;
    if (xp === yp) continue;
    const xn = /^\d+$/.test(xp) ? Number(xp) : null;
    const yn = /^\d+$/.test(yp) ? Number(yp) : null;
    if (xn !== null && yn !== null) return xn < yn ? -1 : 1;
    if (xn !== null) return -1;
    if (yn !== null) return 1;
    return xp < yp ? -1 : 1;
  }
  return 0;
}

function readVersions() {
  const pkg = JSON.parse(readFileSync(join(ui, "package.json"), "utf8"));
  const lock = JSON.parse(readFileSync(join(ui, "package-lock.json"), "utf8"));
  const tauri = JSON.parse(readFileSync(confPath, "utf8"));
  const cargo = readFileSync(join(ui, "src-tauri", "Cargo.toml"), "utf8");
  const cargoVersion = /^version\s*=\s*"([^"]+)"/m.exec(cargo)?.[1];
  const nodeCargo = readFileSync(join(repo, "crates", "kamelio-node", "Cargo.toml"), "utf8");
  const nodeCargoVersion = /^version\s*=\s*"([^"]+)"/m.exec(nodeCargo)?.[1];
  return {
    packageJson: pkg.version,
    packageLock: lock.packages?.[""]?.version || lock.version,
    tauriConf: tauri.version,
    cargoToml: cargoVersion,
    nodeCargoToml: nodeCargoVersion,
    productName: tauri.productName,
    tauri,
  };
}

function step(title) {
  console.log(`\n== ${title}`);
}

const localPath = join(ui, "scripts", "deploy.local.json");
let local = {};
if (existsSync(localPath)) {
  try {
    local = JSON.parse(readFileSync(localPath, "utf8"));
  } catch (e) {
    fail(`${localPath} を読めません(${e.message})`);
  }
}
const target = process.env.KAMELIO_SSH || local.ssh || "ubuntu@168.138.222.165";
const defaultKey = join(homedir(), ".ssh", "kamelio.key");
const sshKey = process.env.KAMELIO_SSH_KEY || local.key || (existsSync(defaultKey) ? defaultKey : null);
const keyArgs = sshKey ? ["-i", sshKey] : [];
const sshOpts = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15"];

function ssh(command, { tty = false } = {}) {
  return run("ssh", [...keyArgs, ...sshOpts, ...(tty ? ["-t"] : []), target, command]);
}

function sshCapture(command) {
  const r = spawnSync("ssh", [...keyArgs, ...sshOpts, target, command], {
    encoding: "utf8",
    shell: false,
  });
  return r.error || r.status !== 0 ? null : r.stdout.trim();
}

function preflightSsh() {
  if (run("ssh", ["-V"], { stdio: "ignore" }) === null) {
    fail("ssh コマンドが見つかりません");
  }
  if (sshKey && !existsSync(sshKey)) fail(`SSH 鍵が見つかりません: ${sshKey}`);
  console.log(`SSH: ${target}${sshKey ? `(鍵: ${sshKey})` : ""}`);
  if (ssh("true") !== 0) fail("サーバーに SSH で入れません。deploy.local.json / KAMELIO_SSH_KEY を確認してください");
}

async function ensureSigningKey() {
  step("署名鍵");
  const keyDir = process.env.KAMELIO_UPDATER_KEY_DIR || join(homedir(), ".kamelio");
  const keyPath = process.env.TAURI_SIGNING_PRIVATE_KEY_PATH || join(keyDir, "kamelio.updater.key");
  const pubPath = `${keyPath}.pub`;
  if (!existsSync(keyPath)) {
    if (!process.stdin.isTTY) {
      fail(`署名鍵がありません。先に対話端末で実行してください: ${keyPath}`);
    }
    mkdirSync(keyDir, { recursive: true, mode: 0o700 });
    console.log(`初回実行なので updater 署名鍵を作ります: ${keyPath}`);
    console.log("パスワードを付けてください。この鍵とパスワードはリリースごとに必要です。");
    if (tauri(["signer", "generate", "-w", keyPath]) !== 0 || !existsSync(keyPath)) {
      fail("署名鍵を生成できませんでした");
    }
  }
  if (!existsSync(pubPath)) fail(`公開鍵が見つかりません: ${pubPath}(秘密鍵だけをコピーした場合は .pub も必要です)`);
  try {
    chmodSync(keyPath, 0o600);
  } catch {}
  const publicKeyText = readFileSync(pubPath, "utf8").trim();
  const encodedPublicKey = encodeMinisignBox(publicKeyText, "公開鍵");
  const confText = readFileSync(confPath, "utf8");
  const current = /"pubkey"\s*:\s*"([^"]*)"/.exec(confText)?.[1];
  if (!current) fail("tauri.conf.json に plugins.updater.pubkey がありません");
  if (current !== encodedPublicKey) {
    writeFileSync(confPath, confText.replace(/"pubkey"\s*:\s*"[^"]*"/, `"pubkey": "${encodedPublicKey}"`));
    console.log("tauri.conf.json の plugins.updater.pubkey をこの鍵に合わせました。リリース後にコミットしてください。");
  } else {
    console.log("公開鍵: tauri.conf.json と一致しています");
  }
  let password = process.env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD;
  if (password === undefined && process.stdin.isTTY) {
    password = await question("署名鍵のパスワード(無ければ空 Enter): ", true);
  }
  return { keyPath, password: password ?? "", pubkey: encodedPublicKey };
}

function validateVersions() {
  step("バージョン");
  const v = readVersions();
  const all = [v.packageJson, v.packageLock, v.tauriConf, v.cargoToml, v.nodeCargoToml];
  console.log(`package.json=${v.packageJson} package-lock=${v.packageLock} tauri.conf=${v.tauriConf} src-tauri/Cargo.toml=${v.cargoToml} kamelio-node/Cargo.toml=${v.nodeCargoToml}`);
  if (!all.every((x) => x === v.tauriConf)) {
    fail("バージョンが揃っていません。ui/package.json・package-lock.json・src-tauri/tauri.conf.json・src-tauri/Cargo.toml・crates/kamelio-node/Cargo.toml を同じ semver にしてください");
  }
  try {
    compareSemver(v.tauriConf, v.tauriConf);
  } catch (e) {
    fail(e.message);
  }
  return v;
}

async function checkRemoteVersion(version) {
  // 公開中の latest.json を取得・解析できないまま公開すると、ダウングレードや
  // 更新情報の上書きを起こし得る。HTTP 404(初回公開)だけを「まだない」と扱う。
  try {
    const res = await fetch(`${updateBaseUrl}latest.json`, { signal: AbortSignal.timeout(15000), cache: "no-store" });
    if (res.status === 404) {
      console.log(`公開中の latest.json: まだありません(HTTP ${res.status})`);
      return;
    }
    if (!res.ok) {
      fail(`公開中の latest.json を取得できません(HTTP ${res.status})`);
    }
    const remote = await res.json();
    if (typeof remote.version !== "string") {
      fail("公開中の latest.json の version を読めませんでした");
    }
    console.log(`公開中: ${remote.version} → 今回: ${version}`);
    if (compareSemver(version, remote.version) <= 0) {
      fail("今回のバージョンは公開中以下です。先に semver を上げてください");
    }
  } catch (e) {
    if (e.message?.startsWith("今回の")) throw e;
    fail(`公開中の latest.json を確認できません(${e.message})。初回公開でファイルが無い(404)場合以外は中止します`);
  }
}

async function confirmDirty() {
  const dirty = capture("git", ["status", "--porcelain", "--untracked-files=no"]);
  if (!dirty || opts.allowDirty) return;
  console.log("\nコミットしていない変更があります。この作業ツリーの内容でインストーラが作られます:");
  console.log(dirty.split("\n").slice(0, 20).join("\n"));
  if (!process.stdin.isTTY) fail("未コミットの変更があります。コミットするか --allow-dirty を付けてください");
  const answer = await question("このままリリースビルドを続けますか? [y/N] ");
  if (!/^y(es)?$/i.test(answer.trim())) fail("中止しました");
}

function findWindowsArtifact(version) {
  const root = join(ui, "src-tauri", "target", "release", "bundle");
  const dirs = ["nsis", "", "nsis-updater"].map((d) => join(root, d)).filter((d) => existsSync(d));
  if (!dirs.length) fail(`NSIS の出力がありません: ${root}`);
  const matches = (suffix) => dirs.flatMap((dir) =>
    readdirSync(dir)
      .filter((f) => f.includes(`_${version}_`) && f.endsWith(suffix))
      .map((f) => join(dir, f)),
  );
  const pick = matches("-setup.exe")[0];
  if (!pick) {
    fail(`バージョン ${version} の updater 用インストーラが見つかりません(${root})。createUpdaterArtifacts は true(v1Compatible ではない)にしてください`);
  }
  return pick;
}

function windowsTarget(file) {
  return /arm64|aarch64/i.test(file) ? "windows-aarch64" : "windows-x86_64";
}

// 最近の tauri signer は .sig/.pub に minisign 本文を base64 化して書くが、
// 古い形式や手作業で作ったファイルでは平文のことがある。どちらでも minisign 本文へ正規化する。
function decodeMinisignBox(raw) {
  const text = raw.trim();
  if (text.includes("untrusted comment:")) return text;
  try {
    const compact = text.replace(/\s+/g, "");
    const decoded = Buffer.from(compact, "base64").toString("utf8");
    if (decoded.includes("untrusted comment:")) return decoded;
  } catch {}
  return null;
}

function encodeMinisignBox(raw, label) {
  const decoded = decodeMinisignBox(raw);
  if (!decoded) fail(`${label} を minisign 形式として読めません`);
  return Buffer.from(decoded, "utf8").toString("base64");
}

// minisign の trusted comment はタブ区切りのフィールド。`version:` は前方一致でなく
// フィールド値の完全一致で確かめる(1.2.3 と 1.2.30 を取り違えない)。
function decodeBase64Strict(text) {
  const clean = text.replace(/\s+/g, "");
  if (!clean || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean) || clean.length % 4 === 1) return null;
  const bytes = Buffer.from(clean, "base64");
  // Buffer.from は不正なパディングを黙って読むことがあるため、再エンコードで確かめる。
  if (bytes.toString("base64").replace(/=+$/, "") !== clean.replace(/=+$/, "")) return null;
  return bytes;
}

function parseMinisignPubkey(raw) {
  const text = decodeMinisignBox(raw);
  if (!text) return null;
  const line = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => l && !l.startsWith("untrusted comment:"));
  if (!line) return null;
  const bytes = decodeBase64Strict(line);
  if (!bytes || bytes.length !== 42 || bytes.subarray(0, 2).toString("latin1") !== "Ed") {
    return null;
  }
  const keyId = bytes.subarray(2, 10);
  const rawPk = bytes.subarray(10, 42);
  // Ed25519 SubjectPublicKeyInfo の DER 接頭辞 + 32 バイトの公開鍵。
  const der = Buffer.concat([
    Buffer.from("302a300506032b6570032100", "hex"),
    rawPk,
  ]);
  try {
    return { keyId, publicKey: createPublicKey({ key: der, format: "der", type: "spki" }) };
  } catch {
    return null;
  }
}

/** minisign 署名を暗号学的に検証し、trusted comment を返す。 */
function verifyMinisignSignature(filePath, sigPath, pubkeyRaw) {
  const pub = parseMinisignPubkey(pubkeyRaw);
  if (!pub) throw new Error("minisign 公開鍵を解釈できません");
  const text = decodeMinisignBox(readFileSync(sigPath, "utf8"));
  if (!text) throw new Error("署名ファイルを minisign 形式として読めません");
  const lines = text.split(/\r?\n/).map((l) => l.replace(/\r$/, ""));
  if (lines.length < 4 || !lines[0].startsWith("untrusted comment:")) {
    throw new Error("minisign 署名のヘッダーが不正です");
  }
  const sigBox = decodeBase64Strict(lines[1]);
  if (!sigBox || sigBox.length !== 74) throw new Error("minisign 署名の長さが不正です");
  if (!sigBox.subarray(2, 10).equals(pub.keyId)) throw new Error("minisign の鍵 ID が一致しません");
  const alg = sigBox.subarray(0, 2).toString("latin1");
  const sigBytes = sigBox.subarray(10, 74);
  const message = readFileSync(filePath);
  let signedData;
  if (alg === "Ed") {
    signedData = message;
  } else if (alg === "ED") {
    signedData = createHash("blake2b512").update(message).digest();
  } else {
    throw new Error("未対応の minisign 署名アルゴリズムです");
  }
  if (!verifySignature(null, signedData, pub.publicKey, sigBytes)) {
    throw new Error(`ファイルの署名が一致しません: ${basename(filePath)}`);
  }
  if (!lines[2].startsWith("trusted comment: ")) {
    throw new Error("trusted comment がありません");
  }
  const trusted = lines[2].slice("trusted comment: ".length);
  const globalSig = decodeBase64Strict(lines[3]);
  if (!globalSig || globalSig.length !== 64) {
    throw new Error("global signature の長さが不正です");
  }
  if (
    !verifySignature(
      null,
      Buffer.concat([sigBytes, Buffer.from(trusted, "utf8")]),
      pub.publicKey,
      globalSig,
    )
  ) {
    throw new Error("global signature が一致しません");
  }
  return trusted;
}

function signatureBindsVersion(filePath, sigPath, version, pubkeyRaw) {
  if (!existsSync(sigPath)) return false;
  try {
    const trusted = verifyMinisignSignature(filePath, sigPath, pubkeyRaw);
    return trusted
      .split("\t")
      .map((field) => field.trim())
      .some((field) => field === `version:${version}`);
  } catch {
    return false;
  }
}

function assertSignedArtifact(filePath, sigPath, version, pubkeyRaw) {
  try {
    const trusted = verifyMinisignSignature(filePath, sigPath, pubkeyRaw);
    const bound = trusted
      .split("\t")
      .map((field) => field.trim())
      .some((field) => field === `version:${version}`);
    if (!bound) throw new Error(`trusted comment が版 ${version} に束縛されていません`);
  } catch (e) {
    fail(`署名を検証できません (${basename(filePath)}): ${e.message}`);
  }
}

// APK が zip として読め、AndroidManifest.xml を中央ディレクトリに持つことだけ確かめる
// 軽量チェック。package/versionCode/署名証明書の確認には aapt/apksigner が要る。
function apkHasManifest(path) {
  const buf = readFileSync(path);
  if (buf.length < 22 || buf.readUInt32LE(0) !== 0x04034b50) return false;
  const scanStart = Math.max(0, buf.length - (22 + 65535));
  let eocd = -1;
  for (let i = buf.length - 22; i >= scanStart; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) return false;
  if (buf.readUInt16LE(eocd + 4) !== 0 || buf.readUInt16LE(eocd + 6) !== 0) return false;
  const entriesHere = buf.readUInt16LE(eocd + 8);
  const entries = buf.readUInt16LE(eocd + 10);
  const centralSize = buf.readUInt32LE(eocd + 12);
  const centralOffset = buf.readUInt32LE(eocd + 16);
  if (entries === 0 || entries !== entriesHere) return false;
  if (centralOffset + centralSize > buf.length) return false;
  let p = centralOffset;
  for (let i = 0; i < entries; i += 1) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) return false;
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const nameStart = p + 46;
    const nameEnd = nameStart + nameLen;
    const next = nameEnd + extraLen + commentLen;
    if (next > buf.length) return false;
    if (buf.toString("utf8", nameStart, nameEnd) === "AndroidManifest.xml") return true;
    p = next;
  }
  return false;
}

function htmlEscape(s) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

function writeDownloadPage(dir, version, notes, files) {
  // 利用者が選ぶのはインストーラだけ。latest.json(自動更新が読むマニフェスト)や
  // index.html 自身・署名ファイルを一覧に出すと紛らわしいので対象を拡張子で決める。
  const kinds = [
    [/-setup\.exe$/, "Windows インストーラ"],
    [/\.apk$/, "Android(APK)"],
    [/\.AppImage$/, "Linux (AppImage・自動更新対応)"],
    [/\.flatpak$/, "Linux (Flatpak・Debian 11 以前 / NVIDIA 環境推奨)"],
    [/\.deb$/, "Linux (Ubuntu / Debian .deb・自動更新対応)"],
    [/\.rpm$/, "Linux (Fedora / RHEL .rpm・自動更新対応)"],
  ];
  const links = files
    .map((f) => {
      const idx = kinds.findIndex(([re]) => re.test(f));
      if (idx < 0) return null;
      return { idx, html: `<li><a href="./${encodeURIComponent(f)}">${htmlEscape(kinds[idx][1])}: ${htmlEscape(f)}</a></li>` };
    })
    .filter((x) => x !== null)
    .sort((a, b) => a.idx - b.idx)
    .map((x) => x.html)
    .join("\n");
  const body = `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>kamelio ${htmlEscape(version)} のダウンロード</title>
<style>
body{margin:0;background:#000;color:#e7e9ea;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;display:flex;justify-content:center;padding:48px 16px}
main{max-width:680px;width:100%}a{color:#1d9bf0}.card{border:1px solid #2f3336;border-radius:16px;padding:24px}li{margin:12px 0}pre{white-space:pre-wrap;color:#71767b}
</style>
</head>
<body><main class="card">
<h1>kamelio ${htmlEscape(version)}</h1>
<p>デスクトップ版（Windows / Linux / macOS）のダウンロードページです。<a href="/">ブラウザ版</a>と同じアカウント・機能で使えます。</p>
<ul>
<li>データがブラウザの掃除で消えることがありません</li>
<li>配信サーバーに頼らず各ノードへ直接つながり、応答も速くなります</li>
<li>ウィンドウを閉じて常駐している間もメッセージの受信やデスクトップ通知ができます</li>
</ul>
<p>利用する端末に合うファイルを選んでください。<br>
初めてインストールするときは Windows の警告が出ることがありますが、「詳細情報」を押すと「実行」を選べます。<br>
※ macOS 版は実機での十分なテストが行えていないためプレビュー版（未署名）となります。</p>
<ul>
${links}
<li><a href="https://github.com/zokkun1215/Kamelio/releases/tag/v${encodeURIComponent(version)}" target="_blank" rel="noopener noreferrer">macOS (Universal .dmg・GitHub Releases / プレビュー版・実機未検証・未署名)</a></li>
</ul>
<h2>リリースノート</h2>
<pre>${htmlEscape(notes)}</pre>
</main></body></html>
`;
  writeFileSync(join(dir, "index.html"), body);
}

async function buildAndPackage(version, key, notes) {
  step(`インストーラのビルドと署名(${version})`);
  const env = {
    ...process.env,
    // TAURI_SIGNING_PRIVATE_KEY は秘密鍵ファイルのパスではなく中身(base64)を期待する。
    // パスを渡すと base64 デコードに失敗して tauri build がバンドル後の署名で失敗する。
    TAURI_SIGNING_PRIVATE_KEY: readFileSync(key.keyPath, "utf8").trim(),
    TAURI_SIGNING_PRIVATE_KEY_PASSWORD: key.password,
  };
  delete env.TAURI_SIGNING_PRIVATE_KEY_PATH;
  if (tauri(["build", "--bundles", "nsis"], env) !== 0) fail("tauri build に失敗しました");

  const artifact = findWindowsArtifact(version);
  const sig = `${artifact}.sig`;
  const signedVersionBound = signatureBindsVersion(artifact, sig, version, key.pubkey);
  if (!signedVersionBound) {
    console.log("署名をこのバージョンに束縛して作ります");
    rmSync(sig, { force: true });
    const signEnv = { ...env };
    delete signEnv.TAURI_SIGNING_PRIVATE_KEY;
    if (tauri(["signer", "sign", "-f", key.keyPath, "--app-version", version, artifact], signEnv) !== 0 || !existsSync(sig)) {
      fail(`署名ファイルを作れません: ${sig}`);
    }
  }
  assertSignedArtifact(artifact, sig, version, key.pubkey);

  const staging = join(releaseRoot, `kamelio-${version}`);
  rmSync(staging, { recursive: true, force: true });
  mkdirSync(staging, { recursive: true });
  const artifactName = basename(artifact);
  copyFileSync(artifact, join(staging, artifactName));
  copyFileSync(sig, join(staging, basename(sig)));

  const androidInput = join(ui, "release-input", "android");
  let androidUrl = null;
  if (existsSync(androidInput)) {
    const apk = readdirSync(androidInput).find((f) => f.endsWith(".apk"));
    if (apk) {
      const apkPath = join(androidInput, apk);
      if (!apkHasManifest(apkPath)) {
        fail(`Android APK が zip として読めないか AndroidManifest.xml がありません: ${apkPath}`);
      }
      const name = `kamelio_${version}_android.apk`;
      copyFileSync(apkPath, join(staging, name));
      androidUrl = `${updateBaseUrl}${encodeURIComponent(name)}`;
      console.log(`Android APK を同梱します: ${apk}`);
      console.log("APK sanity: zip と AndroidManifest.xml は確認しました。package/versionCode/署名証明書の一致は aapt/apksigner などで人手確認してください");
    }
  }

  // Linux 成果物(docker の kamelio-linux-build / kamelio-flatpak-build で作ったもの)を
  // release-input/linux/ から同梱する。AppImage(+署名)は必須。.deb / .rpm は署名付きで
  // 置かれていればそれぞれ専用の updater ターゲット(linux-x86_64-deb / -rpm)も作る。
  // Tauri updater は `{os}-{arch}-{installer}` を探して見つからなければ `{os}-{arch}` に
  // フォールバックするため、専用エントリが無い .deb が AppImage を拾って失敗していた。
  const linuxInput = join(ui, "release-input", "linux");
  let linuxAppImage = null;
  let linuxDeb = null;
  let linuxRpm = null;
  if (existsSync(linuxInput)) {
    const files = readdirSync(linuxInput);
    const pick = (re) => files.find((f) => re.test(f));
    const appImage = pick(/^kamelio_.+_amd64\.AppImage$/);
    const deb = pick(/\.deb$/);
    const rpm = pick(/\.rpm$/);
    const flatpak = pick(/\.flatpak$/);
    const signedLinuxArtifact = (file, label) => {
      if (!file) return null;
      if (!file.includes(version)) fail(`${label} のファイル名に版 ${version} が含まれていません: ${file}`);
      const sigName = `${file}.sig`;
      if (!files.includes(sigName)) {
        fail(`release-input/linux に ${sigName} がありません(docker ビルドで署名が付いているか確認してください)`);
      }
      const artifactPath = join(linuxInput, file);
      const sigPath = join(linuxInput, sigName);
      if (!signatureBindsVersion(artifactPath, sigPath, version, key.pubkey)) {
        fail(`${sigName} の署名が版 ${version} に束縛されていないか、暗号学的検証に失敗しました`);
      }
      return { name: file, sigName };
    };
    if (appImage || deb || rpm || flatpak) {
      if (!appImage) fail("release-input/linux に AppImage がありません(Linux を同梱するなら自動更新用に必須です)");
      if (flatpak && !flatpak.includes(version)) {
        fail(`Flatpak のファイル名に版 ${version} が含まれていません: ${flatpak}`);
      }
      const appInfo = signedLinuxArtifact(appImage, "AppImage");
      const debInfo = signedLinuxArtifact(deb, ".deb");
      const rpmInfo = signedLinuxArtifact(rpm, ".rpm");
      copyFileSync(join(linuxInput, appInfo.name), join(staging, appInfo.name));
      copyFileSync(join(linuxInput, appInfo.sigName), join(staging, appInfo.sigName));
      for (const info of [debInfo, rpmInfo].filter(Boolean)) {
        copyFileSync(join(linuxInput, info.name), join(staging, info.name));
        copyFileSync(join(linuxInput, info.sigName), join(staging, info.sigName));
      }
      if (flatpak) copyFileSync(join(linuxInput, flatpak), join(staging, flatpak));
      linuxAppImage = appInfo;
      linuxDeb = debInfo;
      linuxRpm = rpmInfo;
      const names = [appInfo.name, debInfo?.name, rpmInfo?.name, flatpak].filter(Boolean);
      console.log(`Linux 成果物を同梱します: ${names.join(", ")}`);
    }
  }

  const manifest = {
    version,
    notes,
    pub_date: new Date().toISOString(),
    platforms: {
      [windowsTarget(artifactName)]: {
        signature: encodeMinisignBox(readFileSync(sig, "utf8"), "署名"),
        url: `${updateBaseUrl}${encodeURIComponent(artifactName)}`,
      },
    },
  };
  if (linuxAppImage) {
    manifest.platforms["linux-x86_64"] = {
      signature: encodeMinisignBox(readFileSync(join(staging, linuxAppImage.sigName), "utf8"), "署名"),
      url: `${updateBaseUrl}${encodeURIComponent(linuxAppImage.name)}`,
    };
  }
  if (linuxDeb) {
    manifest.platforms["linux-x86_64-deb"] = {
      signature: encodeMinisignBox(readFileSync(join(staging, linuxDeb.sigName), "utf8"), "署名"),
      url: `${updateBaseUrl}${encodeURIComponent(linuxDeb.name)}`,
    };
  }
  if (linuxRpm) {
    manifest.platforms["linux-x86_64-rpm"] = {
      signature: encodeMinisignBox(readFileSync(join(staging, linuxRpm.sigName), "utf8"), "署名"),
      url: `${updateBaseUrl}${encodeURIComponent(linuxRpm.name)}`,
    };
  }
  if (androidUrl) manifest.android_url = androidUrl;
  writeFileSync(join(staging, "latest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  writeDownloadPage(staging, version, notes, readdirSync(staging));
  console.log(`リリースファイル: ${staging}`);
  return { staging, manifest };
}

function upload(staging, version) {
  step("サーバーへのアップロード");
  preflightSsh();
  const tmp = sshCapture("mktemp -d /tmp/kamelio-updates.XXXXXX");
  if (!tmp || !/^\/tmp\/kamelio-updates\.[A-Za-z0-9]+$/.test(tmp)) {
    fail("サーバーの一時フォルダーを作れません");
  }
  if (run("scp", [...keyArgs, ...sshOpts, "-r", "-q", staging, `${target}:${tmp}/`]) !== 0) {
    ssh(`rm -rf -- '${tmp}'`);
    fail("アップロードに失敗しました");
  }
  const staged = `${tmp}/${basename(staging)}`;
  const swap = [
    "set -e",
    "sudo mkdir -p /opt/kamelio",
    `sudo rm -rf ${serverUpdates}.prev`,
    `if [ -d ${serverUpdates} ]; then sudo mv ${serverUpdates} ${serverUpdates}.prev; fi`,
    `sudo mv '${staged}' ${serverUpdates}`,
    `rm -rf -- '${tmp}'`,
    `sudo chown -R root:root ${serverUpdates}`,
    `sudo chmod -R a+rX ${serverUpdates}`,
  ].join(" && ");
  if (ssh(swap, { tty: true }) !== 0) fail(`${serverUpdates} への配置に失敗しました`);
  console.log(`配置しました: ${serverUpdates}(前の版は ${serverUpdates}.prev)`);
}

async function verifyPublished(version, expected) {
  step("公開確認");
  try {
    const res = await fetch(`${updateBaseUrl}latest.json`, { signal: AbortSignal.timeout(15000), cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = await res.json();
    if (json.version !== version) {
      throw new Error(`version が一致しません(公開: ${json.version}, 今回: ${version})`);
    }
    for (const [platform, want] of Object.entries(expected.platforms)) {
      const got = json.platforms?.[platform];
      if (!got || typeof got.url !== "string" || typeof got.signature !== "string" || !got.signature) {
        throw new Error(`${platform} の url/signature がありません`);
      }
      if (got.url !== want.url || got.signature !== want.signature) {
        throw new Error(`${platform} の url/signature が今回作ったものと一致しません`);
      }
    }
    const gotAndroid = typeof json.android_url === "string" ? json.android_url : null;
    const wantAndroid = typeof expected.android_url === "string" ? expected.android_url : null;
    if (gotAndroid !== wantAndroid) {
      throw new Error(`android_url が一致しません(公開: ${gotAndroid}, 今回: ${wantAndroid})`);
    }
    console.log(`${updateBaseUrl}latest.json: version ${json.version}、platform/android_url は今回の内容と一致しています`);
  } catch (e) {
    fail(`公開確認に失敗しました: ${e.message}。サーバー側で /updates/ を静的配信する設定(Caddy/nginx。AGENTS.md の手順)と配置内容を確認してください`);
  }
}

const versions = validateVersions();
const version = versions.tauriConf;
const notes = opts.notesFile && existsSync(opts.notesFile)
  ? readFileSync(opts.notesFile, "utf8").trim()
  : process.env.KAMELIO_RELEASE_NOTES || `kamelio ${version} を公開しました。`;
if (opts.notesFile && !existsSync(opts.notesFile)) fail(`リリースノートが見つかりません: ${opts.notesFile}`);
if (!opts.skipUpload) await checkRemoteVersion(version);
await confirmDirty();
const key = await ensureSigningKey();
const packaged = await buildAndPackage(version, key, notes);
if (!opts.skipUpload) {
  upload(packaged.staging, version);
  await verifyPublished(version, packaged.manifest);
} else {
  console.log("--skip-upload なのでアップロードしません");
}
console.log("\n完了しました。tauri.conf.json の公開鍵を初回に更新した場合は、その変更をコミットしてください。");
