import { defineConfig } from "vite";
import { howl } from "../browser-check/vite.config.js";
export default defineConfig({ ...howl, build: { target: "esnext" } });
