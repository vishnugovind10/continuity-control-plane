import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import { validatePublicConnectionSettings } from "./src/publicConfig.ts";

export default defineConfig(({ mode }) => {
  validatePublicConnectionSettings(loadEnv(mode, process.cwd(), "VITE_"));
  return { plugins: [react()] };
});
