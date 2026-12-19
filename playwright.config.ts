import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"], ["allure-playwright", { resultsDir: "reports/allure-results" }]],
  use: {
    baseURL: process.env.SUT_BASE_URL ?? "http://127.0.0.1:4100",
    extraHTTPHeaders: {
      "Content-Type": "application/json",
    },
  },
  webServer: {
    command: "npx tsx sut/server.ts",
    url: "http://127.0.0.1:4100/health",
    reuseExistingServer: false,
    timeout: 30_000,
    env: {
      ALLOW_VULN_SIMULATION: "true",
      ENABLE_TEST_ENDPOINTS: "true",
    },
  },
});
