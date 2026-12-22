import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

// Normal build: output goes straight into the Python package, so
// `python -m secbox.web` serves the UI without Node.js at runtime.
// Demo build (`--mode demo`): a server-free copy with pre-generated reports,
// written into the website's static files.
export default defineConfig(({ mode }) => {
  const demo = mode === "demo";
  const env = loadEnv(mode, ".", "SECBOX_");
  return {
    plugins: [react()],
    // The demo lives at <site base>/demo-app/ (GitHub Pages: /SecBox/demo-app/)
    base: demo ? env.SECBOX_DEMO_BASE || "/SecBox/demo-app/" : "/",
    build: {
      outDir: demo ? "../site/static/demo-app" : "../secbox/web/static",
      emptyOutDir: true,
      assetsInlineLimit: 0, // no inline data: assets; keeps the CSP strict
    },
    server: {
      host: "127.0.0.1",
      port: 5173,
      strictPort: true,
      proxy: { "/api": "http://127.0.0.1:8765" },
    },
  };
});
