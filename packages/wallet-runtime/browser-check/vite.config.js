import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import { howl } from "./howl.vite.js";

const HERE = dirname(fileURLToPath(import.meta.url));

const headers = {
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Embedder-Policy": "require-corp",
};

export default defineConfig({
  ...howl,
  server: { headers },
  preview: { headers },
  build: {
    target: "esnext",
    outDir: "dist",
    emptyOutDir: true,
    rollupOptions: {
      input: [join(HERE, "index.html"), join(HERE, "plain.html")],
    },
  },
});
