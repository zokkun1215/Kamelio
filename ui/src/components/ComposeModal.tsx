import React from "react";
import { Avatar } from "./Avatar";
import { Button } from "./Button";
import { Icon } from "./Icon";
import { MediaPreview, prepareMedia } from "./Media";
import { useUiStore } from "../store";
import { fallbackOnError, friendlyError, reltime } from "../format";
import { countGraphemes } from "../graphemes";
import { pastedImageFiles } from "../clipboardPaste";
import { useDialogFocus } from "../dialogFocus";
import {
  listContacts,
  listFollowers,
  publishPost,
  uploadMedia,
  type PostInfo,
  type UserHit,
} from "../backend";

const MAX_CHARS = 280;
const MAX_MEDIA = 4;
/** メンションできる相手の数(エンジンの上限と同じ)。 */
const MAX_MENTIONS = 5;
/** 1 回で投稿できるスレッドの数。 */
const MAX_THREAD = 10;

/** 返信先・引用元を小さく出す。 */
function QuotedPost({ post }: { post: PostInfo }) {
  return (
    <div style={{ marginTop: 8, padding: 12, border: "1px solid var(--border)", borderRadius: "var(--radius-card)" }}>
      <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, fontSize: 14 }}>
        <Avatar name={post.author_name} seed={post.author} avatarRef={post.author_avatar} size={20} />
        <strong className="truncate">{post.author_name}</strong>
        <span style={{ color: "var(--text-secondary)", flexShrink: 0 }}>· {reltime(post.at)}</span>
      </div>
      <div style={{ fontSize: 15, lineHeight: 1.55, whiteSpace: "pre-wrap", overflowWrap: "anywhere", marginTop: 4, maxHeight: 120, overflow: "hidden" }}>
        {post.body || (post.atts.length > 0 ? "（添付）" : "")}
      </div>
    </div>
  );
}

/** メンションする相手を選ぶ(連絡先とフォロワーから)。 */
function MentionPicker({ onPick, onClose, exclude }: { onPick: (u: UserHit) => void; onClose: () => void; exclude: string[] }) {
  const [people, setPeople] = React.useState<UserHit[]>([]);
  const [q, setQ] = React.useState("");
  React.useEffect(() => {
    let alive = true;
    Promise.all([listContacts().catch(fallbackOnError("listContacts", [])), listFollowers().catch(fallbackOnError("listFollowers", []))]).then(([cs, fs]) => {
      if (!alive) return;
      const out: UserHit[] = cs.map((c) => ({ account: c.account, name: c.name, avatar: c.avatar, following: c.following }));
      for (const f of fs) if (!out.some((x) => x.account === f.account)) out.push(f);
      setPeople(out);
    });
    return () => {
      alive = false;
    };
  }, []);
  const ql = q.trim().toLowerCase();
  const shown = people
    .filter((p) => !exclude.includes(p.account))
    .filter((p) => !ql || p.name.toLowerCase().includes(ql) || p.account.startsWith(ql))
    .slice(0, 20);
  return (
    <div style={{ marginTop: 8, border: "1px solid var(--border)", borderRadius: "var(--radius-card)", overflow: "hidden" }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "8px 12px", borderBottom: "1px solid var(--border)" }}>
        <Icon name="at" size={16} />
        <input
          autoFocus
          aria-label="メンションする相手を探す"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="名前で探す（連絡先・フォロワー）"
          style={{ flex: 1, background: "none", border: "none", outline: "none", color: "var(--text-primary)", fontSize: 15, minWidth: 0 }}
        />
        <button type="button" aria-label="閉じる" onClick={onClose} style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer", display: "flex" }}>
          <Icon name="close" size={16} />
        </button>
      </div>
      <div style={{ maxHeight: 200, overflowY: "auto" }}>
        {shown.length === 0 ? (
          <div style={{ padding: 12, color: "var(--text-secondary)", fontSize: 14 }}>該当する相手がいません</div>
        ) : (
          shown.map((p) => (
            <button
              key={p.account}
              type="button"
              className="row-hover"
              onClick={() => onPick(p)}
              style={{ display: "flex", alignItems: "center", gap: 10, width: "100%", padding: "8px 12px", background: "none", border: "none", color: "inherit", cursor: "pointer", textAlign: "left" }}
            >
              <Avatar name={p.name} seed={p.account} avatarRef={p.avatar} size={28} />
              <span className="truncate" style={{ fontWeight: 700 }}>{p.name}</span>
              <span style={{ color: "var(--text-secondary)", fontSize: 13 }}>@{p.account.slice(0, 8)}</span>
            </button>
          ))
        )}
      </div>
    </div>
  );
}

// DESIGN.md §4 Modal: overlay rgba(91,112,131,0.4) + 16px 角丸コンテンツ
export function ComposeModal() {
  const setComposeOpen = useUiStore((s) => s.setComposeOpen);
  const replyTo = useUiStore((s) => s.composeReplyTo);
  const quote = useUiStore((s) => s.composeQuote);
  const draft = useUiStore((s) => s.composeDraft);
  const draftFiles = useUiStore((s) => s.composeDraftFiles);
  const clearComposeDraftFiles = useUiStore((s) => s.clearComposeDraftFiles);
  const me = useUiStore((s) => s.me);
  const showToast = useUiStore((s) => s.showToast);
  const bumpFeed = useUiStore((s) => s.bumpFeed);
  // スレッド(連投)の本文。先頭が最初の投稿で、以降はそれぞれ直前への返信になる。
  const [parts, setParts] = React.useState<string[]>(() => [draft ?? ""]);
  const [focus, setFocus] = React.useState(0);
  // 添付(送れる大きさに整えたデータ URL)。最初の投稿に付ける。投稿時にアップロードする。
  const [media, setMedia] = React.useState<string[]>([]);
  const [mediaAlts, setMediaAlts] = React.useState<string[]>([]);
  const [editingAlt, setEditingAlt] = React.useState<number | null>(null);
  const [mentions, setMentions] = React.useState<UserHit[]>([]);
  const [picking, setPicking] = React.useState(false);
  // スレッドの途中で失敗したとき、投稿できた最後の投稿のキー(やり直しはその続きから。
  // 引用は最初の投稿に付け済みなので、やり直しでは付けない)。
  const [continueFrom, setContinueFrom] = React.useState<string | null>(null);
  const [confirmDiscard, setConfirmDiscard] = React.useState(false);
  const dialogRef = React.useRef<HTMLDivElement>(null);
  useDialogFocus(true, dialogRef);
  const fileRef = React.useRef<HTMLInputElement>(null);
  // Web Share Target 等の下書き: マウント後の再レンダーや StrictMode の二重実行で二重に付けない。
  const mountedRef = React.useRef(true);
  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);
  const draftAppliedRef = React.useRef<string | null>(draft);
  const draftFilesAppliedRef = React.useRef<File[] | null>(null);
  React.useEffect(() => {
    if (draft === null || draft === draftAppliedRef.current) return;
    draftAppliedRef.current = draft;
    setParts((prev) => (prev.length === 1 && !prev[0].trim() ? [draft] : prev));
  }, [draft]);
  React.useEffect(() => {
    if (draftFiles.length === 0 || draftFiles === draftFilesAppliedRef.current) return;
    draftFilesAppliedRef.current = draftFiles;
    const files = draftFiles;
    clearComposeDraftFiles();
    void (async () => {
      for (const f of files.slice(0, MAX_MEDIA)) {
        try {
          const url = await prepareMedia(f);
          if (!mountedRef.current) return;
          setMedia((xs) => (xs.length < MAX_MEDIA ? [...xs, url] : xs));
          setMediaAlts((xs) => (xs.length < MAX_MEDIA ? [...xs, ""] : xs));
        } catch (e) {
          if (!mountedRef.current) return;
          showToast(friendlyError(e, "この画像は添付できません"));
        }
      }
    })();
  }, [draftFiles, clearComposeDraftFiles, showToast]);
  // 文字数は書記素(見た目の 1 文字)単位で数える。家族の絵文字や国旗も 1 文字。
  // 投稿されるのは前後の空白を除いた本文なので、文字数もそれで数える。
  const lengths = React.useMemo(() => parts.map((t) => countGraphemes(t.trim())), [parts]);
  const [posting, setPosting] = React.useState<false | "upload" | "post">(false);
  const [cwEnabled, setCwEnabled] = React.useState(false);
  const [cwText, setCwText] = React.useState("");
  const [pollEnabled, setPollEnabled] = React.useState(false);
  const [pollOptions, setPollOptions] = React.useState<string[]>(["", ""]);
  const [pollDays, setPollDays] = React.useState(1);
  const [pollMulti, setPollMulti] = React.useState(false);
  const pollValid =
    !pollEnabled ||
    (pollOptions.length >= 2 &&
      pollOptions.length <= 4 &&
      pollOptions.every((o) => o.trim().length > 0 && [...o.trim()].length <= 50) &&
      new Set(pollOptions.map((o) => o.trim())).size === pollOptions.length);
  const hasDraft = parts.some((t) => t.trim().length > 0) || media.length > 0 || (pollEnabled && pollOptions.some((o) => o.trim().length > 0));
  const canPost =
    !posting &&
    !confirmDiscard &&
    lengths.every((n) => n <= MAX_CHARS) &&
    (parts[0].trim().length > 0 || media.length > 0) &&
    parts.slice(1).every((t) => t.trim().length > 0) &&
    pollValid;

  // 下書きがあるときは、アプリ内の確認を挟む(WebView によっては window.confirm が使えない)。
  // Esc・背景クリックは「一段戻る」操作: 確認表示中なら確認を閉じて編集に戻る。
  // 下書きを捨てるのは「破棄」ボタンを押したときだけ。
  const close = React.useCallback(() => {
    if (posting) return;
    if (confirmDiscard) {
      setConfirmDiscard(false);
      return;
    }
    if (hasDraft) {
      setConfirmDiscard(true);
      return;
    }
    setComposeOpen(false);
  }, [hasDraft, confirmDiscard, posting, setComposeOpen]);

  const addFiles = async (files: FileList | File[] | null) => {
    if (!files) return;
    const room = MAX_MEDIA - media.length;
    const picked = Array.from(files).slice(0, room);
    if (files.length > room) {
      showToast(
        room > 0
          ? `添付は ${MAX_MEDIA} 件までです。${files.length - room} 件は追加されませんでした`
          : `添付は ${MAX_MEDIA} 件までです`,
      );
    }
    for (const f of picked) {
      try {
        const url = await prepareMedia(f);
        setMedia((xs) => (xs.length < MAX_MEDIA ? [...xs, url] : xs));
        setMediaAlts((xs) => (xs.length < MAX_MEDIA ? [...xs, ""] : xs));
      } catch (e) {
        showToast(friendlyError(e, "このファイルは添付できません"));
      }
    }
  };

  // コピーした画像(スクリーンショット等)や、このアプリの「本文をコピー」で
  // 置かれた画像を貼り付けて添付できるようにする。画像を含む貼り付けだけを
  // 横取りし、通常のテキスト貼り付けはそのまま textarea に任せる。
  const handlePaste = (e: React.ClipboardEvent<HTMLDivElement>) => {
    if (posting) return;
    // 本文欄だけを対象にする(ALT・投票・CW 等の入力欄の通常貼り付けを奪わない)。
    const target = e.target;
    if (!(target instanceof HTMLTextAreaElement)) return;
    const label = target.getAttribute("aria-label") ?? "";
    const isBody =
      label === "投稿の本文" || label === "返信の本文" || /^スレッドの \d+ 件目$/.test(label);
    if (!isBody) return;
    const data = e.clipboardData;
    const files = pastedImageFiles(data, MAX_MEDIA);
    if (files.length === 0) return;
    const plain = (() => {
      try {
        return data.getData("text/plain") ?? "";
      } catch {
        return "";
      }
    })();
    // 本文テキストが同時に入っているクリップボード(このアプリの「本文をコピー」等)は
    // 通常の文字列貼り付けも通し、画像だけ添付する。画像だけのクリップボードでは
    // 既定の貼り付けを止め、URL 等の余計な文字列が本文へ混ざらないようにする。
    if (plain.trim().length === 0) e.preventDefault();
    void addFiles(files);
  };

  const pickMention = (u: UserHit) => {
    setPicking(false);
    if (mentions.length >= MAX_MENTIONS) {
      showToast(`メンションは ${MAX_MENTIONS} 人までです`);
      return;
    }
    setMentions((ms) => (ms.some((m) => m.account === u.account) ? ms : [...ms, u]));
    setParts((ps) => {
      const next = [...ps];
      const cur = next[0];
      next[0] = `${cur}${cur && !/\s$/.test(cur) ? " " : ""}@${u.name} `;
      return next;
    });
    setFocus(0);
  };

  const submit = async () => {
    if (!canPost) return;
    // 失敗時は下書きを残したままエラーを伝える。
    let done = 0;
    let prev: string | undefined = continueFrom ?? replyTo?.key;
    // 引用は最初の投稿にだけ付ける(やり直しで続きに付け直さない)。添付・メンションは
    // 途中で失敗したときに下書きから外しているので、残っていれば次に出す投稿に付ける。
    const fresh = continueFrom === null;
    let undelivered = false;
    try {
      setPosting("upload");
      const refs: string[] = [];
      for (const m of media) {
        refs.push(await uploadMedia(m));
      }
      setPosting("post");
      for (let i = 0; i < parts.length; i++) {
        const p = await publishPost(parts[i].trim(), i === 0 ? refs : [], {
          altTexts: i === 0 ? mediaAlts.slice(0, refs.length) : undefined,
          replyTo: prev,
          quoteOf: fresh && i === 0 ? quote?.key : undefined,
          // 本文から「@名前」を消した相手はメンションから外す(本文に無い相手に通知しない)。
          mentions: i === 0 ? mentions.filter((m) => parts[0].includes(`@${m.name}`)).map((m) => m.account) : [],
          cw: cwEnabled ? cwText.trim() || "閲覧注意" : undefined,
          poll:
            i === 0 && pollEnabled && !replyTo && !quote && continueFrom === null
              ? { options: pollOptions.map((o) => o.trim()), days: pollDays, multi: pollMulti }
              : undefined,
        });
        prev = p.key;
        undelivered ||= !!p.undelivered;
        done += 1;
      }
      setComposeOpen(false);
      bumpFeed();
      showToast(
        undelivered
          ? "保存しました。接続でき次第、自動で投稿します"
          : replyTo
            ? "返信しました"
            : parts.length > 1
              ? "スレッドを投稿しました"
              : "投稿しました",
      );
    } catch (e) {
      if (done > 0) {
        // 途中まで投稿できた分は下書きから外し、続きは最後に投稿できたものへの返信にする。
        setParts((ps) => ps.slice(done));
        setContinueFrom(prev ?? null);
        setMedia([]);
        setMediaAlts([]);
        setEditingAlt(null);
        setMentions([]);
        setPollEnabled(false);
        setPollOptions(["", ""]);
        bumpFeed();
      }
      showToast(friendlyError(e));
    } finally {
      setPosting(false);
    }
  };

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // IME の変換取り消しの Esc は、下書きの破棄確認として扱わない。
      if (e.key === "Escape" && !e.isComposing && e.keyCode !== 229) {
        if (editingAlt !== null) {
          setEditingAlt(null);
        } else if (picking) {
          setPicking(false);
        } else {
          close();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [close, editingAlt, picking]);

  const myName = me?.name || "あなた";
  const title = replyTo ? "返信を作成" : quote ? "引用を作成" : "投稿を作成";

  return (
    <div
      onClick={close}
      style={{
        position: "fixed",
        inset: 0,
        backgroundColor: "rgba(91,112,131,0.4)",
        display: "flex",
        alignItems: "flex-start",
        justifyContent: "center",
        padding: "5vh 16px 0",
        zIndex: 500,
      }}
    >
      <div
        ref={dialogRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onClick={(e) => e.stopPropagation()}
        onPaste={handlePaste}
        style={{
          backgroundColor: "var(--black)",
          borderRadius: "var(--radius-card)",
          width: "100%",
          maxWidth: 600,
          maxHeight: "90vh",
          overflowY: "auto",
          padding: 16,
          boxShadow: "var(--shadow-overlay)",
          animation: "modal-enter 0.15s ease-out",
        }}
      >
        <button
          aria-label="閉じる"
          onClick={close}
          className="nav-item"
          style={{ background: "none", border: "none", color: "var(--text-primary)", cursor: "pointer", padding: 8, display: "flex" }}
        >
          <Icon name="close" size={20} />
        </button>
        {replyTo && (
          <div style={{ display: "flex", gap: 12, marginTop: 8 }}>
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center" }}>
              <Avatar name={replyTo.author_name} seed={replyTo.author} avatarRef={replyTo.author_avatar} size={40} />
              <div style={{ width: 2, flex: 1, backgroundColor: "var(--border)", marginTop: 4 }} />
            </div>
            <div style={{ flex: 1, minWidth: 0, paddingBottom: 12 }}>
              <div style={{ fontSize: 15 }}>
                <strong>{replyTo.author_name}</strong>
                <span style={{ color: "var(--text-secondary)" }}> · {reltime(replyTo.at)}</span>
              </div>
              <div style={{ fontSize: 15, lineHeight: 1.55, whiteSpace: "pre-wrap", overflowWrap: "anywhere", color: "var(--text-primary)" }}>
                {replyTo.body || (replyTo.atts.length > 0 ? "（添付）" : "")}
              </div>
              <div style={{ color: "var(--text-secondary)", fontSize: 14, marginTop: 8 }}>
                返信先: <span style={{ color: "var(--blue)" }}>{replyTo.author_name} さん</span>
              </div>
            </div>
          </div>
        )}
        {parts.map((text, i) => {
          const remaining = MAX_CHARS - lengths[i];
          const last = i === parts.length - 1;
          return (
            <div key={i} style={{ display: "flex", gap: 12, marginTop: 8 }}>
              <div style={{ display: "flex", flexDirection: "column", alignItems: "center" }}>
                <Avatar name={myName} seed={me?.account} avatarRef={me?.avatar} size={40} />
                {!last && <div style={{ width: 2, flex: 1, backgroundColor: "var(--border)", marginTop: 4 }} />}
              </div>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ display: "flex", alignItems: "flex-start", gap: 4 }}>
                  <textarea
                    autoFocus={i === focus}
                    aria-label={i === 0 ? (replyTo ? "返信の本文" : "投稿の本文") : `スレッドの ${i + 1} 件目`}
                    value={text}
                    onFocus={() => setFocus(i)}
                    onChange={(e) => {
                      const v = e.target.value;
                      setParts((ps) => ps.map((p, j) => (j === i ? v : p)));
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && !e.nativeEvent.isComposing && e.keyCode !== 229) {
                        e.preventDefault();
                        void submit();
                      }
                    }}
                    placeholder={i > 0 ? "続きを書く" : replyTo ? "返信を書く" : quote ? "コメントを付ける" : "何を書きましょうか"}
                    rows={i === 0 ? 4 : 2}
                    style={{
                      flex: 1,
                      width: "100%",
                      background: "none",
                      border: "none",
                      outline: "none",
                      resize: "none",
                      color: "var(--text-primary)",
                      fontSize: i === 0 ? 20 : 17,
                      lineHeight: 1.5,
                      fontFamily: "inherit",
                      paddingTop: 8,
                    }}
                  />
                  {i > 0 && (
                    <button
                      type="button"
                      aria-label="この投稿を外す"
                      disabled={!!posting}
                      onClick={() => setParts((ps) => ps.filter((_, j) => j !== i))}
                      style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer", padding: 8, display: "flex" }}
                    >
                      <Icon name="close" size={16} />
                    </button>
                  )}
                </div>
                {remaining <= 20 && (
                  <div aria-live="polite" style={{ color: remaining < 0 ? "var(--red)" : "var(--yellow)", fontSize: 13 }}>
                    {remaining < 0 ? `${-remaining} 文字オーバー` : `残り ${remaining} 文字`}
                  </div>
                )}
                {i === 0 && mentions.length > 0 && (
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 6 }}>
                    {mentions.map((m) => (
                      <span
                        key={m.account}
                        style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "2px 4px 2px 10px", borderRadius: "var(--radius-pill)", backgroundColor: "var(--surface)", fontSize: 13, color: "var(--blue)" }}
                      >
                        @{m.name}
                        <button
                          type="button"
                          aria-label={`${m.name} へのメンションを外す`}
                          onClick={() => setMentions((ms) => ms.filter((x) => x.account !== m.account))}
                          style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer", display: "flex", padding: 2 }}
                        >
                          <Icon name="close" size={12} />
                        </button>
                      </span>
                    ))}
                  </div>
                )}
                {i === 0 && picking && (
                  <MentionPicker onPick={pickMention} onClose={() => setPicking(false)} exclude={mentions.map((m) => m.account)} />
                )}
                {i === 0 && media.length > 0 && (
                  <div style={{ display: "grid", gap: 8, marginTop: 8 }}>
                    <div style={{ display: "grid", gridTemplateColumns: `repeat(${Math.min(media.length, 2)}, minmax(0, 1fr))`, gap: 8 }}>
                      {media.map((src, j) => (
                        <div key={j} style={{ position: "relative", borderRadius: "var(--radius-card)", overflow: "hidden", height: media.length === 1 ? 280 : 140 }}>
                          <MediaPreview src={src} />
                          <button
                            type="button"
                            aria-label="添付を外す"
                            disabled={!!posting}
                            onClick={() => {
                              setMedia((xs) => xs.filter((_, k) => k !== j));
                              setMediaAlts((xs) => xs.filter((_, k) => k !== j));
                              setEditingAlt((cur) => (cur === j ? null : cur !== null && cur > j ? cur - 1 : cur));
                            }}
                            style={{ position: "absolute", top: 6, left: 6, background: "rgba(15,20,25,0.75)", border: "none", borderRadius: "var(--radius-pill)", padding: 6, color: "#fff", cursor: "pointer", display: "flex" }}
                          >
                            <Icon name="close" size={16} />
                          </button>
                          {!src.startsWith("data:video/") && (
                            <button
                              type="button"
                              aria-label={`画像 ${j + 1} の説明（ALT）を編集`}
                              disabled={!!posting}
                              onClick={() => setEditingAlt((cur) => (cur === j ? null : j))}
                              style={{
                                position: "absolute",
                                bottom: 6,
                                left: 6,
                                background: mediaAlts[j]?.trim() ? "var(--blue)" : "rgba(15,20,25,0.78)",
                                border: editingAlt === j ? "2px solid #fff" : "none",
                                borderRadius: "var(--radius-control)",
                                padding: "3px 8px",
                                color: "#fff",
                                fontSize: 11,
                                fontWeight: 700,
                                cursor: "pointer",
                              }}
                            >
                              {mediaAlts[j]?.trim() ? "ALT ✓" : "+ ALT"}
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                    {editingAlt !== null && editingAlt < media.length && (
                      <div style={{ display: "grid", gap: 4 }}>
                        <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, color: "var(--text-secondary)" }}>
                          <span>画像 {editingAlt + 1} の説明 (ALT)</span>
                          <span>{[...(mediaAlts[editingAlt] ?? "")].length} / 200</span>
                        </div>
                        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                          <input
                            autoFocus
                            aria-label={`画像 ${editingAlt + 1} の説明（ALT）`}
                            value={mediaAlts[editingAlt] ?? ""}
                            disabled={!!posting}
                            onChange={(e) => {
                              const val = Array.from(e.target.value).slice(0, 200).join("");
                              setMediaAlts((xs) => xs.map((v, k) => (k === editingAlt ? val : v)));
                            }}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) {
                                e.preventDefault();
                                setEditingAlt(null);
                              }
                            }}
                            placeholder="画像の内容を簡潔に説明（最大 200 文字）"
                            style={{
                              flex: 1,
                              padding: "8px 10px",
                              borderRadius: "var(--radius-control)",
                              border: "1px solid var(--border)",
                              background: "none",
                              color: "var(--text-primary)",
                              fontSize: 13,
                              outline: "none",
                            }}
                          />
                          <Button variant="secondary" style={{ height: 32, fontSize: 12 }} onClick={() => setEditingAlt(null)}>
                            完了
                          </Button>
                        </div>
                      </div>
                    )}
                  </div>
                )}
                {i === 0 && quote && continueFrom === null && <QuotedPost post={quote} />}
              </div>
            </div>
          );
        })}
        <div style={{ margin: "10px 0 0 52px", padding: 10, border: "1px solid var(--border)", borderRadius: "var(--radius-card)" }}>
          <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 14, fontWeight: 700, cursor: "pointer" }}>
            <input type="checkbox" checked={cwEnabled} disabled={!!posting} onChange={(e) => setCwEnabled(e.target.checked)} />
            閲覧注意を付ける
          </label>
          {cwEnabled && (
            <input
              aria-label="閲覧注意の文面"
              value={cwText}
              disabled={!!posting}
              onChange={(e) => setCwText(e.target.value.slice(0, 280))}
              placeholder="理由や内容のヒント（例: ネタバレなど）"
              style={{ width: "100%", boxSizing: "border-box", marginTop: 8, padding: "8px 10px", borderRadius: "var(--radius-control)", border: "1px solid var(--border)", background: "none", color: "var(--text-primary)", outline: "none", fontSize: 14 }}
            />
          )}
        </div>
        {!replyTo && !quote && pollEnabled && (
          <div style={{ margin: "10px 0 0 52px", padding: 10, border: "1px solid var(--border)", borderRadius: "var(--radius-card)" }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <strong style={{ fontSize: 14 }}>投票</strong>
              <button type="button" aria-label="投票を外す" onClick={() => setPollEnabled(false)} style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer", display: "flex" }}>
                <Icon name="close" size={16} />
              </button>
            </div>
            {pollOptions.map((opt, i) => (
              <div key={i} style={{ display: "flex", gap: 6, marginTop: 8 }}>
                <input
                  aria-label={`選択肢 ${i + 1}`}
                  value={opt}
                  disabled={!!posting}
                  onChange={(e) => setPollOptions((os) => os.map((o, j) => (j === i ? e.target.value : o)))}
                  placeholder={`選択肢 ${i + 1}`}
                  style={{ flex: 1, minWidth: 0, padding: "8px 10px", borderRadius: "var(--radius-control)", border: "1px solid var(--border)", background: "none", color: "var(--text-primary)", outline: "none", fontSize: 14 }}
                />
                {pollOptions.length > 2 && (
                  <button type="button" aria-label={`選択肢 ${i + 1} を外す`} onClick={() => setPollOptions((os) => os.filter((_, j) => j !== i))} style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer", display: "flex" }}>
                    <Icon name="close" size={16} />
                  </button>
                )}
              </div>
            ))}
            <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center", marginTop: 8, fontSize: 14 }}>
              {pollOptions.length < 4 && (
                <button type="button" onClick={() => setPollOptions((os) => [...os, ""])} style={{ background: "none", border: "none", color: "var(--blue)", cursor: "pointer", fontWeight: 700, padding: 4 }}>選択肢を追加</button>
              )}
              <label style={{ display: "flex", alignItems: "center", gap: 5 }}>
                期限
                <select aria-label="投票の期限" value={pollDays} onChange={(e) => setPollDays(Number(e.target.value))} style={{ background: "var(--black)", color: "var(--text-primary)", border: "1px solid var(--border)", borderRadius: "var(--radius-control)", padding: "4px 6px" }}>
                  <option value={1}>1 日</option><option value={3}>3 日</option><option value={7}>7 日</option>
                </select>
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: 5 }}>
                <input type="checkbox" checked={pollMulti} onChange={(e) => setPollMulti(e.target.checked)} />
                複数選択可
              </label>
            </div>
            {!pollValid && <div role="alert" style={{ color: "var(--yellow)", fontSize: 13, marginTop: 6 }}>選択肢は重複のない 2〜4 件を入力してください（各 50 文字まで）</div>}
          </div>
        )}
        <div style={{ display: "flex", alignItems: "center", gap: 6, color: "var(--blue)", fontSize: 13, fontWeight: 700, padding: "8px 0 0 52px" }}>
          <Icon name="shield" size={14} />
          この投稿と添付ファイルは公開されます（署名付きで配信）
        </div>
        {confirmDiscard && (
          <div
            role="alertdialog"
            aria-label="下書きの破棄"
            style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, marginTop: 12, padding: 12, borderRadius: "var(--radius-card)", backgroundColor: "var(--surface)", fontSize: 15 }}
          >
            <span>下書きを破棄しますか？</span>
            <span style={{ display: "flex", gap: 8 }}>
              <Button variant="secondary" style={{ height: 32 }} disabled={!!posting} onClick={() => setConfirmDiscard(false)}>
                編集を続ける
              </Button>
              <Button variant="danger" style={{ height: 32 }} disabled={!!posting} onClick={() => setComposeOpen(false)}>
                破棄
              </Button>
            </span>
          </div>
        )}
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, borderTop: "1px solid var(--border)", paddingTop: 12, marginTop: 12 }}>
          <div style={{ display: "flex", gap: 2 }}>
            <input
              ref={fileRef}
              type="file"
              accept="image/png,image/jpeg,image/gif,image/webp"
              multiple
              hidden
              onChange={(e) => {
                void addFiles(e.target.files);
                e.target.value = "";
              }}
            />
            <button
              type="button"
              aria-label="画像を添付"
              title="画像を添付（貼り付け可）"
              disabled={media.length >= MAX_MEDIA || !!posting}
              onClick={() => fileRef.current?.click()}
              className="nav-item"
              style={{ background: "none", border: "none", color: "var(--blue)", cursor: "pointer", padding: 8, borderRadius: "var(--radius-pill)", display: "flex", opacity: media.length >= MAX_MEDIA ? 0.4 : 1 }}
            >
              <Icon name="image" size={20} />
            </button>
            <button
              type="button"
              aria-label="メンション"
              title="メンション"
              disabled={!!posting || mentions.length >= MAX_MENTIONS}
              onClick={() => setPicking((v) => !v)}
              className="nav-item"
              style={{ background: "none", border: "none", color: "var(--blue)", cursor: "pointer", padding: 8, borderRadius: "var(--radius-pill)", display: "flex", opacity: mentions.length >= MAX_MENTIONS ? 0.4 : 1 }}
            >
              <Icon name="at" size={20} />
            </button>
            {!replyTo && !quote && (
              <button
                type="button"
                aria-label="投票を作成"
                title="投票を作成"
                disabled={!!posting}
                onClick={() => setPollEnabled((v) => !v)}
                className="nav-item"
                style={{ background: "none", border: "none", color: "var(--blue)", cursor: "pointer", padding: "8px 6px", borderRadius: "var(--radius-pill)", fontWeight: 700, opacity: pollEnabled ? 1 : 0.75 }}
              >
                投票
              </button>
            )}
            <button
              type="button"
              aria-label="スレッドに追加"
              title="スレッドに追加"
              disabled={!!posting || parts.length >= MAX_THREAD}
              onClick={() => {
                setParts((ps) => [...ps, ""]);
                setFocus(parts.length);
              }}
              className="nav-item"
              style={{ background: "none", border: "none", color: "var(--blue)", cursor: "pointer", padding: 8, borderRadius: "var(--radius-pill)", display: "flex", opacity: parts.length >= MAX_THREAD ? 0.4 : 1 }}
            >
              <Icon name="plus" size={20} />
            </button>
          </div>
          <Button disabled={!canPost} onClick={() => void submit()}>
            {posting === "upload"
              ? "添付を送信中…"
              : posting === "post"
                ? "投稿中…"
                : replyTo
                  ? "返信する"
                  : parts.length > 1
                    ? "すべて投稿する"
                    : "投稿する"}
          </Button>
        </div>
      </div>
    </div>
  );
}
