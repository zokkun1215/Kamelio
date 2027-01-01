// 表示用の整形ユーティリティ(日本語 UI)。

/** 経過時間の短い表記(X と同じく「2時間」「3日」。1 週間以上は日付)。 */
export function reltime(epochSecs: number): string {
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - epochSecs);
  if (diff < 60) return "たった今";
  if (diff < 3600) return `${Math.floor(diff / 60)}分`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}時間`;
  if (diff < 7 * 86400) return `${Math.floor(diff / 86400)}日`;
  return shortDate(epochSecs);
}

/** 文中で使う経過時間(「2時間前」「3日前」。1 週間以上は日付)。 */
export function ago(epochSecs: number): string {
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - epochSecs);
  // 1 分未満(「たった今」)と 1 週間以上(日付表記)には「前」を付けない。
  return diff >= 60 && diff < 7 * 86400 ? `${reltime(epochSecs)}前` : reltime(epochSecs);
}

/** 今日なら「14:05」、今年なら「11月30日」、それ以前は「2025年11月30日」。 */
export function messageTime(epochSecs: number): string {
  const d = new Date(epochSecs * 1000);
  const now = new Date();
  if (d.toDateString() === now.toDateString()) {
    return d.toLocaleTimeString("ja-JP", { hour: "2-digit", minute: "2-digit" });
  }
  return shortDate(epochSecs);
}

export function shortDate(epochSecs: number): string {
  const d = new Date(epochSecs * 1000);
  const now = new Date();
  if (d.getFullYear() === now.getFullYear()) {
    return `${d.getMonth() + 1}月${d.getDate()}日`;
  }
  return `${d.getFullYear()}年${d.getMonth() + 1}月${d.getDate()}日`;
}

export function fullDateTime(epochSecs: number): string {
  return new Date(epochSecs * 1000).toLocaleString("ja-JP", {
    year: "numeric",
    month: "long",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/**
 * 画面に出すほどではない失敗(裏での読み込み・後片付け)を開発者ツールに残す。catch で黙って
 * 捨てない(AGENTS.md「フロントで catch を丸めない」— 原因が見えなくなる)。定期的に繰り返す
 * 処理(受信のポーリングなど)は level = "debug" にする(オフラインの間に警告で埋めない)。
 */
export function reportQuiet(context: string, e: unknown, level: "warn" | "debug" = "warn"): void {
  const log = level === "debug" ? console.debug : console.warn;
  log(`[kamelio] ${context}: ${friendlyError(e)}`, e);
}

/** `.catch(logFailure("…"))` 用。 */
export function logFailure(context: string, level: "warn" | "debug" = "warn"): (e: unknown) => void {
  return (e) => reportQuiet(context, e, level);
}

/** 失敗を記録して代わりの値を返す(`.catch(fallbackOnError("…", []))`)。 */
export function fallbackOnError<T>(context: string, value: T): (e: unknown) => T {
  return (e) => {
    reportQuiet(context, e);
    return value;
  };
}

/**
 * Tauri ホストのエラー文字列(英語の内部コード)を利用者向けの日本語にする。
 * 未知のものは汎用文言にし、内部の詳細はそのまま見せない。
 * `fallback` は対応表にも日本語の理由にも当たらないときの文(既定は汎用の文)。
 */
export function friendlyError(e: unknown, fallback = "問題が発生しました。もう一度お試しください"): string {
  const raw = String(e ?? "").replace(/^(?:[A-Za-z_$][\w$]*)?Error:\s*/, "");
  const map: Record<string, string> = {
    "wrong password": "パスワードが違います",
    "vault not found": "この端末にアカウントのデータが見つかりません",
    "bad snapshot": "保存データを読み込めませんでした。データが破損している可能性があります",
    "invalid recovery phrase":
      "リカバリーフレーズが正しくありません。単語のつづりと順番を確認してください",
    "bad phrase": "リカバリーフレーズが正しくありません",
    "password too short": "パスワードは 8 文字以上にしてください",
    "account creation failed": "アカウントを作成できませんでした。もう一度お試しください",
    "restore failed": "アカウントを復元できませんでした",
    "no pending account": "作成中のアカウントが見つかりません。最初からやり直してください",
    "write failed": "データを保存できませんでした。空き容量を確認してください",
    "rename failed": "データを保存できませんでした",
    "seal failed": "データを暗号化して保存できませんでした",
    locked: "ロック中です。パスワードを入力してロックを解除してください",
    "account exists": "この端末にはすでにアカウントがあります。ロックを解除して使ってください",
    "reset failed": "データを消去できませんでした。アプリを再起動してもう一度お試しください",
    "already running": "kamelio はすでに別のウィンドウで起動しています。そちらを使ってください",
    "lock unavailable": "データの保存場所を使用できません。アプリを再起動してください",
    unlocked: "ロックを解除している間は消去できません。いったんロックしてからやり直してください",
    "bad snapshot cbor": "保存データを読み込めませんでした。データが破損している可能性があります",
    "no entropy": "保存データを読み込めませんでした。データが破損している可能性があります",
    "bad entropy len": "保存データを読み込めませんでした。データが破損している可能性があります",
    "export failed": "データを保存できませんでした。もう一度お試しください",
    "dir sync failed": "データを保存できませんでした。空き容量とディスクの状態を確認してください",
    "lock poisoned": "内部エラーが発生しました。アプリを再起動してください",
    "account switched": "アカウントが切り替わったため中断しました",
    "device revoked": "この端末はアカウントから外されています。公開や送信はできません",
    "bad link code": "リンクコードの形式が正しくありません。先頭の kamelio://link? からすべてコピーしたか確認してください",
    "no link in progress": "リンクの手続きが見つかりません。最初からやり直してください",
    "link not ready": "相手端末の確認がまだ完了していません。しばらく待ってからもう一度お試しください",
    "bad link": "リンクデータの検証に失敗しました。安全のため最初からやり直してください",
    "link failed": "リンクの暗号化手続きに失敗しました。最初からやり直してください",
    "link expired": "リンクの有効期限が切れました。最初からやり直してください",
    "link transfer deposit failed":
      "新しい端末の登録は保存しましたが、転送データを送信できませんでした。自動で再送します",
    "register failed": "ノードへの一時登録に失敗しました。通信状況を確認してもう一度お試しください",
    "deposit failed": "ノードへの送信に失敗しました。通信状況を確認してもう一度お試しください",
    "challenge failed": "ノードへの接続確認に失敗しました。しばらく待ってからもう一度お試しください",
    "fetch failed": "ノードからの受信に失敗しました。しばらく待ってからもう一度お試しください",
    "tor not ready": "Tor に接続中です。接続が完了してからもう一度お試しください",
    "tor unavailable":
      "Tor ネットワークに接続できませんでした。通信状況を確認するか、設定の「Tor 経由で接続」をオフにして直接接続に切り替えてください",
    "tor unsupported": "Tor 接続はデスクトップ版でのみ利用できます",
    "node unreachable": "ノードに接続できませんでした。通信状況を確認してもう一度お試しください",
    "no node reachable": "ノードに接続できませんでした。通信状況を確認してもう一度お試しください",
    "mod list subscription capacity": "購読できる共有ブロックリストの上限に達しました",
    "mod list publish failed": "共有ブロックリストの公開に失敗しました。通信状況を確認してもう一度お試しください",
    "mod flag publish failed": "報告の公開に失敗しました。通信状況を確認してもう一度お試しください",
    "mod flag comment capacity": "コメントが長すぎます",
    "bad target kind": "対象の種類が正しくありません",
    "bad target id": "対象の ID が正しくありません",
    "bad account": "アカウント ID が正しくありません",
    "invalid account id": "アカウント ID の形式が正しくありません",
    "invalid group id": "グループ ID の形式が正しくありません",
    "invalid ttl": "自動消去の期間設定が正しくありません",
    "bad post key": "指定された投稿の形式が正しくありません",
    "post not found": "投稿が見つかりませんでした",
    "poll not found": "この投稿に投票はありません",
    "empty post": "本文を入力するか、画像を添付してください",
    "post too long": "投稿が長すぎます",
    "post suppressed": "この投稿は非表示のため操作できません",
    "list not found": "リストが見つかりませんでした",
    "bad action": "操作の種類が正しくありません",
    "bad mention": "メンション先のアカウント ID が正しくありません",
    "bad cursor": "読み込み位置が正しくありません。画面を更新してください",
    "media too large": "ファイルサイズが大きすぎます",
    "file too large": "ファイルサイズが大きすぎます",
    "unsupported media": "対応していないファイル形式です",
    "bad media type": "対応していないファイル形式です",
    "bad media": "添付ファイルを読み込めませんでした",
    "bad media data": "添付ファイルを読み込めませんでした",
    "bad media ref": "添付ファイルの情報が正しくありません",
    "bad media index": "添付ファイルの読み込みに失敗しました",
    "bad attachment": "添付ファイルを読み込めませんでした",
    "media not found": "画像が見つかりませんでした",
    "peer profile not found": "相手のプロフィールが見つかりませんでした",
    "empty message": "メッセージを入力してください",
    "password required": "パスワードを入力してください",
    "unknown account": "アカウントが見つかりません",
    "unlock failed": "保存された鍵ではロックを解除できませんでした。パスワードを入力してください",
    "auto unlock expired": "自動ロックの時間を過ぎたため、パスワードの入力が必要です",
    "storage write failed": "データの保存に失敗しました。空き容量を確認してください",
    "storage truncate failed": "データの保存に失敗しました。空き容量を確認してください",
    "storage init failed": "保存領域の初期化に失敗しました。ブラウザの設定を確認してください",
    "storage not open": "保存領域を開けませんでした。画面を再読み込みしてください",
  };
  if (Object.prototype.hasOwnProperty.call(map, raw)) return map[raw];
  // ネットワーク系のエラーはノードのアドレスなどが前に付くことがあるので、部分一致で探す。
  const partial: [string, string][] = [
    [
      "tor not ready",
      "Tor に接続中です。接続が完了してからもう一度お試しください",
    ],
    [
      "tor unavailable",
      "Tor ネットワークに接続できませんでした。通信状況を確認するか、設定の「Tor 経由で接続」をオフにして直接接続に切り替えてください",
    ],
    ["tor unsupported", "Tor 接続はデスクトップ版でのみ利用できます"],
    [
      "peer device list expired",
      "相手の端末情報の有効期限が切れています。相手がアプリを開いて情報が更新されるまで、送信・追加できません",
    ],
    ["peer not found", "相手が見つかりません。アカウント ID を確認してください"],
    ["no nodes configured", "接続先のノードがありません。設定でノードを追加してください"],
    ["display name required", "表示名を入力してください"],
    ["profile too long", "表示名または自己紹介が長すぎます"],
    ["block list full", "ブロックできる数の上限に達しました。不要なブロックを解除してください"],
  ];
  for (const [key, text] of partial) {
    if (raw.includes(key)) return text;
  }
  // エンジンが日本語で返す理由(「語句は 100 文字までです」など)は利用者向けの文なのでそのまま出す。
  if (/[\u3040-\u30ff\u4e00-\u9fff]/.test(raw) && raw.length <= 300) return raw;
  return fallback;
}

/** テキスト・URL から共有ブロックリストのアカウント ID(64 hex)を取り出す。 */
export function extractModListAccount(text: string): string | null {
  const m = text.match(/kamelio:\/\/modlist\/?\?(?:[^\s#]*&)?a=([0-9a-f]{64})(?![0-9a-f])/i);
  return m ? m[1].toLowerCase() : null;
}
