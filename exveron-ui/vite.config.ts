import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Build the SPA to ../webapp so FastAPI (StaticFiles(directory="webapp")) serves it.
// base: "./" keeps asset URLs relative, so it works under the server mount and offline.
export default defineConfig({
  plugins: [react()],
  base: "./",
  server: {
    proxy: {
      // `npm run dev` proxies the API to the Python server so you can hot-reload the UI
      "/api": "http://localhost:8000",
    },
  },
  build: {
    outDir: "../webapp",
    emptyOutDir: true,
    chunkSizeWarningLimit: 1500,
  },
});
