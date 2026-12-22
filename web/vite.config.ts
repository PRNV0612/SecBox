import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Build output goes straight into the Python package, so `python -m secbox.web`
// serves the UI without Node.js at runtime.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "../secbox/web/static",
    emptyOutDir: true,
    assetsInlineLimit: 0, // no inline data: assets; keeps the CSP strict
  },
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: { "/api": "http://127.0.0.1:8765" },
  },
});
