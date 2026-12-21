import { defineConfig, type Plugin } from "vite";

/** The prover library names two setup-point hosts in its code; the page serves the pinned points itself. */
const localSetupPoints = (): Plugin => ({
  name: "local-setup-points",
  transform(code, id) {
    if (!id.includes("@aztec/bb.js") || !code.includes("https://crs.aztec-"))
      return null;
    return code.replace(
      /(['"])https:\/\/crs\.aztec-[a-z.]+\1/g,
      "(self.location.origin + '/crs')",
    );
  },
});

export default defineConfig({
  root: import.meta.dirname,
  plugins: [localSetupPoints()],
  build: { target: "esnext", outDir: "dist", emptyOutDir: true },
  worker: { format: "es", plugins: () => [localSetupPoints()] },
});
