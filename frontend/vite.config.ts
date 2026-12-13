import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// Where the dev server sends API calls. In production nginx does this (see nginx.conf).
const api = process.env.API_URL ?? "http://localhost:8000";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: true,
    proxy: {
      "/api": { target: api, changeOrigin: true, rewrite: (path) => path.replace(/^\/api/, "") },
      "/ws": { target: api, changeOrigin: true, ws: true },
    },
    // File events don't cross from a Windows folder into a Linux container.
    watch: process.env.VITE_POLL ? { usePolling: true, interval: 500 } : {},
  },
  test: { environment: "jsdom" },
});
