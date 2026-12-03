import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import process from "node:process";

const host = process.env.TAURI_DEV_HOST;

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), tailwindcss()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    host: host || false,
    hmr: host
      ? {
          protocol: "ws",
          host,
          port: 1421,
        }
      : undefined,
    watch: {
      ignored: ["**/src-tauri/**", "**/crates/**"],
    },
  },
  build: {
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: "react-vendor",
              test: /node_modules[/\\](?:\.pnpm[/\\])?(?:react|react-dom|scheduler)[@/\\]/,
              priority: 30,
            },
            {
              name: "i18n-vendor",
              test: /node_modules[/\\](?:\.pnpm[/\\])?(?:i18next|react-i18next)[@/\\]/,
              priority: 25,
            },
            {
              name: "icons-vendor",
              test: /node_modules[/\\](?:\.pnpm[/\\])?lucide-react[@/\\]/,
              priority: 20,
            },
            {
              name: "tauri-vendor",
              test: /node_modules[/\\](?:\.pnpm[/\\])?@tauri-apps/,
              priority: 15,
            },
            {
              name: "locales",
              test: /src[/\\]i18n[/\\]locales[/\\]/,
              priority: 10,
            },
          ],
        },
      },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    include: ["src/**/*.{test,spec}.{ts,tsx}"],
    setupFiles: "./src/test/setup.ts",
    css: true,
  },
});
