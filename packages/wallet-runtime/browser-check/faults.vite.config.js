import { defineConfig } from "vite";
import { howl } from "./vite.config.js";

export default defineConfig({
  ...howl,
  build: {
    target: "esnext",
    outDir: "dist/faults",
    emptyOutDir: true,
    rollupOptions: { input: "faults.html" },
  },
});
