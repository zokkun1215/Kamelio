import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));

// mode "web" はブラウザ版(エンジンを WebAssembly で同梱)。それ以外はデスクトップ・
// Android(Tauri)と、モックで動くブラウザ開発(`npm run dev`)。
export default defineConfig(({ mode }) => {
  const web = mode === "web";
  return {
    plugins: [react()],
    clearScreen: false,
    // ブラウザ版はどのパスに置いても動くよう相対パスにする(ノードの --web-root など)。
    base: web ? "./" : "/",
    server: {
      port: 1420,
      strictPort: true,
      // ビルド成果物の巨大なディレクトリを開発サーバー・テスト探索の対象にしない。
      watch: {
        ignored: [
          "**/node_modules/**",
          "**/src-tauri/target/**",
          "**/src-tauri/gen/**",
          "**/src-web/target/**",
          "**/dist/**",
          "**/dist-web/**",
        ],
      },
    },
    // TAURI_ 全般(TAURI_SIGNING_PRIVATE_KEY 等の署名秘密鍵を含む)を
    // クライアントへ露出させないよう、Tauri が用意する公開用の TAURI_ENV_ 接頭辞だけにする。
    envPrefix: ["VITE_", "TAURI_ENV_"],
    resolve: {
      alias: {
        "kamelio:web-engine": web ? here("./src/web/client.ts") : here("./src/web/stub.ts"),
        "kamelio:wasm": here("./src/web/pkg/kamelio_web.js"),
      },
    },
    worker: {
      format: "es" as const,
    },
    build: {
      target: "es2021",
      minify: "esbuild",
      sourcemap: false,
      outDir: web ? "dist-web" : "dist",
      // PWA のオフライン起動を単純にするためアプリ本体は 1 チャンクにまとめている
      // (gzip で約 160 KiB)。Rollup の既定 500 KiB 通知は実態と合わないので上げる。
      chunkSizeWarningLimit: 750,
    },
    test: {
      include: ["src/**/*.test.ts"],
      exclude: [
        "**/node_modules/**",
        "**/dist/**",
        "**/dist-web/**",
        "**/src-tauri/**",
        "**/src-web/**",
        "**/target/**",
      ],
    },
  };
});
