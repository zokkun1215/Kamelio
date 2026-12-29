import React from "react";
import {
  MOD_REPORT_CATEGORIES,
  isUrgentModCategory,
  modCategoryDescription,
} from "../moderation/categories";

const selectStyle: React.CSSProperties = {
  width: "100%",
  marginTop: 8,
  padding: 8,
  background: "var(--black)",
  color: "var(--text-primary)",
  border: "1px solid var(--border)",
  borderRadius: "var(--radius-control)",
};

const textareaStyle: React.CSSProperties = {
  width: "100%",
  boxSizing: "border-box",
  marginTop: 8,
  padding: 8,
  background: "none",
  color: "var(--text-primary)",
  border: "1px solid var(--border)",
  borderRadius: "var(--radius-control)",
  resize: "none",
  fontFamily: "inherit",
};

/** 投稿・アカウント共通の通報カテゴリ選択と説明。 */
export function ModerationReportFields(props: {
  category: number;
  onCategoryChange: (category: number) => void;
  comment: string;
  onCommentChange: (comment: string) => void;
  disabled?: boolean;
}) {
  const urgent = isUrgentModCategory(props.category);
  return (
    <>
      <select
        aria-label="報告の種類"
        value={props.category}
        disabled={props.disabled}
        onChange={(e) => props.onCategoryChange(Number(e.target.value))}
        style={selectStyle}
      >
        {MOD_REPORT_CATEGORIES.map((c) => (
          <option key={c.value} value={c.value}>
            {c.label}
          </option>
        ))}
      </select>
      <div style={{ color: "var(--text-secondary)", fontSize: 12, marginTop: 4, lineHeight: 1.5 }}>
        {modCategoryDescription(props.category)}
      </div>
      {urgent && (
        <div
          role="alert"
          style={{
            marginTop: 8,
            padding: "8px 10px",
            border: "1px solid rgba(244,33,46,0.55)",
            borderRadius: "var(--radius-control)",
            color: "var(--red)",
            fontSize: 12,
            lineHeight: 1.6,
          }}
        >
          緊急性の高い違法コンテンツです。この報告は公開情報として配布されるため、
          必要に応じて警察などの公的機関や、接続先ノードの運営者にも連絡してください。
        </div>
      )}
      <textarea
        aria-label="報告のコメント（任意）"
        value={props.comment}
        disabled={props.disabled}
        onChange={(e) => props.onCommentChange(e.target.value.slice(0, 140))}
        placeholder="コメント（任意・140 文字まで）"
        rows={2}
        style={textareaStyle}
      />
    </>
  );
}
