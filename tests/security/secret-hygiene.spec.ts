import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";

const SECRET_REGEXES: RegExp[] = [
  /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
  /Bearer\s+[A-Za-z0-9._-]{16,}/,
  /(api_key|secret_key)\s*[:=]\s*["'][^"']{8,}["']/i,
];

function collectTsFiles(dir: string): string[] {
  const results: string[] = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectTsFiles(full));
    } else if (entry.isFile() && entry.name.endsWith(".ts")) {
      results.push(full);
    }
  }
  return results;
}

test("Static Secret Hygiene: zero hardcoded JWTs or API keys in test suites", async () => {
  const dirsToScan = ["tests", "fixtures", "contracts"].map((d) =>
    path.resolve(process.cwd(), d)
  );
  const files = dirsToScan.flatMap((d) => collectTsFiles(d));
  expect(files.length).toBeGreaterThan(0);

  const violations: string[] = [];
  for (const file of files) {
    const content = fs.readFileSync(file, "utf-8");
    for (const pat of SECRET_REGEXES) {
      if (pat.test(content)) {
        violations.push(`${path.relative(process.cwd(), file)} matched ${pat}`);
      }
    }
  }
  expect(violations).toEqual([]);
});
