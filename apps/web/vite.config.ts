import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwind from "@tailwindcss/vite";

const origin = process.env.API_ORIGIN ?? "http://127.0.0.1:3088";
export default defineConfig({
  plugins: [react(), tailwind()],
  server: { proxy: { "/api": origin, "/docs": origin } },
});
