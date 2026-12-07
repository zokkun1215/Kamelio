// フロントの Linter。React のフックの順序(早期 return の後ろにフックを置かない)を機械検査する
// — 2026-12-06 に違反で画面が真っ黒になった(AGENTS.md「フックの順序」)。
import tseslint from "typescript-eslint";
import reactHooks from "eslint-plugin-react-hooks";

export default tseslint.config(
  // 生成物(wasm-bindgen の出力・ビルド結果)は対象外。
  { ignores: ["dist/**", "dist-web/**", "src/web/pkg/**", "src-tauri/**", "src-web/**"] },
  ...tseslint.configs.recommended,
  {
    files: ["src/**/*.{ts,tsx}"],
    plugins: { "react-hooks": reactHooks },
    rules: {
      "react-hooks/rules-of-hooks": "error",
      "react-hooks/exhaustive-deps": "warn",
    },
  },
);
