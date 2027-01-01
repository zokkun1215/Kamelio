import React from "react";
import { useScreenNavigate } from "./ScreenNavigation";
import { LinkifiedText, matchUrlAt } from "../external-link";

// 投稿の本文: #ハッシュタグは検索へ、@メンションはユーザーページへのリンクにする。
// メンションは投稿の参照(署名の内側)に載った相手だけをリンクにする(本文の「@名前」を
// 誰でも書けるので、参照に無い名前はただの文字として出す)。本文の「@名前」は投稿者の手元の
// 名前なので、読む側の名前と一致しないことがある。名前で当たらなかった相手は本文の文字に
// 結びつけず(投稿者が書いた別の名前を別のアカウントへのリンクにしない)、本文の後ろに読む側の
// 名前で並べる。

/** ハッシュタグ(# の後に文字・数字・_ が続くもの。数字だけの「#1」などは除く)。
 *  sticky(y)なので exec は lastIndex の位置だけを見る(先へ探しに行かない)。 */
const HASHTAG = /#[\p{L}\p{N}_]+/uy;
const DIGITS_ONLY = /^#\p{N}+$/u;
/** 英数字の語の文字。名前がこれで終わり、本文の次の文字もこれなら、より長い語の途中
 *  (「@Bob」と「@Bobby」)なので当てない。日本語は語の区切りが無いので見ない(「@佐藤さん」)。 */
const ASCII_WORD = /[A-Za-z0-9_]/;

function endsAtBoundary(needle: string, next: string | undefined): boolean {
  return next === undefined || !(ASCII_WORD.test(needle[needle.length - 1] ?? "") && ASCII_WORD.test(next));
}

function mentionAt(text: string, index: number, needle: string): boolean {
  // メールアドレスや識別子の一部(email@Bob など)をメンションとして拾わない。
  if (index > 0 && ASCII_WORD.test(text[index - 1] ?? "")) return false;
  return endsAtBoundary(needle, text[index + needle.length]);
}

interface Token {
  text: string;
  kind: "text" | "tag" | "mention";
  account?: string;
}

function tokenize(text: string, mentions: { account: string; name: string }[]): Token[] {
  // 長い名前から先に当てる(「佐藤」と「佐藤 葵」の両方がいるとき)。
  const names = mentions
    .filter((m) => m.name && !m.name.endsWith("…"))
    .map((m) => ({ ...m, needle: `@${m.name}` }))
    .sort((a, b) => b.needle.length - a.needle.length);
  const out: Token[] = [];
  let buf = "";
  let i = 0;
  const flush = () => {
    if (buf) out.push({ text: buf, kind: "text" });
    buf = "";
  };
  while (i < text.length) {
    // URL は先にまとめて消費する(中の # フラグメントや @ をタグ・メンションと誤認しない)。
    const urlLen = matchUrlAt(text, i);
    if (urlLen > 0) {
      buf += text.slice(i, i + urlLen);
      i += urlLen;
      continue;
    }
    if (text[i] === "@") {
      const m = names.find((n) => text.startsWith(n.needle, i) && mentionAt(text, i, n.needle));
      if (m) {
        flush();
        out.push({ text: m.needle, kind: "mention", account: m.account });
        i += m.needle.length;
        continue;
      }
    }
    if (text[i] === "#") {
      HASHTAG.lastIndex = i;
      const m = HASHTAG.exec(text);
      if (m && !DIGITS_ONLY.test(m[0])) {
        flush();
        out.push({ text: m[0], kind: "tag" });
        i += m[0].length;
        continue;
      }
    }
    buf += text[i];
    i += 1;
  }
  flush();
  return out;
}

export function RichText({ text, mentions = [] }: { text: string; mentions?: { account: string; name: string }[] }) {
  const navigate = useScreenNavigate();
  const tokens = React.useMemo(() => tokenize(text, mentions), [text, mentions]);
  // 本文の名前で当たらなかったメンション(読む側の名前で本文の後ろに出す)。
  const unmatched = React.useMemo(
    () => mentions.filter((m, i) => mentions.findIndex((x) => x.account === m.account) === i && !tokens.some((t) => t.account === m.account)),
    [mentions, tokens],
  );
  const link: React.CSSProperties = {
    background: "none",
    border: "none",
    padding: 0,
    color: "var(--blue)",
    font: "inherit",
    cursor: "pointer",
  };
  return (
    <>
      {tokens.map((t, i) =>
        t.kind === "text" ? (
          <LinkifiedText key={i} text={t.text} />
        ) : (
          <button
            key={i}
            type="button"
            style={link}
            onClick={(e) => {
              e.stopPropagation();
              if (t.kind === "tag") navigate(`/explore?q=${encodeURIComponent(t.text)}`);
              else navigate(`/u/${t.account}`);
            }}
          >
            {t.text}
          </button>
        ),
      )}
      {unmatched.length > 0 && (
        <span style={{ color: "var(--text-secondary)" }}>
          {" — "}
          {unmatched.map((m, i) => (
            <React.Fragment key={m.account}>
              {i > 0 && " "}
              <button
                type="button"
                style={link}
                aria-label={`メンション: ${m.name}`}
                onClick={(e) => {
                  e.stopPropagation();
                  navigate(`/u/${m.account}`);
                }}
              >
                @{m.name}
              </button>
            </React.Fragment>
          ))}
        </span>
      )}
    </>
  );
}
