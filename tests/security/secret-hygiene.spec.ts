import path from "node:path";
import { expect, test } from "@playwright/test";
import { scanDirectoryForSecrets } from "../../mcp-governance/secret-scanner.js";

test("Static Secret Hygiene: zero hardcoded JWTs or API keys in test suites", async () => {
  const dirsToScan = ["tests", "fixtures", "contracts", "mcp-governance", "scripts"].map((d) =>
    path.resolve(process.cwd(), d)
  );
  const result = scanDirectoryForSecrets(dirsToScan, [".ts", ".json", ".yaml", ".yml"]);
  expect(result.scannedFiles.length).toBeGreaterThan(0);

  const violations = result.violations.map(
    (v) => `${v.file}:${v.line} matched ${v.pattern}`
  );
  expect(violations).toEqual([]);
});
