import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Stage 1: plain local dev config. Proxy is not needed - the backend
// exposes CORS for http://localhost:5173 directly (see backend/app/config.py).
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
  },
});
