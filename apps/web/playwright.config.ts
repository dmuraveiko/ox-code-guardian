import { defineConfig } from "@playwright/test";
const live = process.env.E2E_URL;
const baseURL = live ?? "http://127.0.0.1:5184";
export default defineConfig({
  testDir: "./tests",
  use: { baseURL },
  webServer: live
    ? undefined
    : {
        command:
          "npm run build && npx vite preview --port 5184 --host 127.0.0.1 --strictPort",
        url: baseURL,
      },
});
