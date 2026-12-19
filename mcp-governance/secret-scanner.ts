import fs from "node:fs";
import path from "node:path";

export const SECRET_REGEXES: RegExp[] = [
  /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
  /Bearer\s+[A-Za-z0-9._-]{16,}/,
  /(api_key|secret_key)\s*[:=]\s*["'][^"']{8,}["']/i,
];

export interface SecretViolation {
  file: string;
  pattern: string;
}

export interface SecretScanResult {
  scannedFiles: string[];
  violations: SecretViolation[];
}

const DEFAULT_SKIP_DIRS = new Set([
  "node_modules",
  "dist",
  "build",
  ".git",
  "reports",
  "playwright-report",
  "test-results",
]);

function collectFiles(
  target: string,
  extensions: Set<string>,
  results: string[]
): void {
  if (!fs.existsSync(target)) return;
  const stat = fs.statSync(target);
  if (stat.isFile()) {
    if (extensions.has(path.extname(target))) {
      results.push(target);
    }
    return;
  }
  if (!stat.isDirectory()) return;

  for (const entry of fs.readdirSync(target, { withFileTypes: true })) {
    if (entry.isDirectory() && DEFAULT_SKIP_DIRS.has(entry.name)) {
      continue;
    }
    const full = path.join(target, entry.name);
    if (entry.isDirectory()) {
      collectFiles(full, extensions, results);
    } else if (entry.isFile() && extensions.has(path.extname(entry.name))) {
      results.push(full);
    }
  }
}

export function scanDirectoryForSecrets(
  dirsOrFiles: string[],
  extensions: string[] = [".ts", ".tsx", ".js", ".mjs", ".cjs"]
): SecretScanResult {
  const extSet = new Set(extensions);
  const scannedFiles: string[] = [];
  for (const target of dirsOrFiles) {
    collectFiles(path.resolve(target), extSet, scannedFiles);
  }

  const violations: SecretViolation[] = [];
  for (const file of scannedFiles) {
    const content = fs.readFileSync(file, "utf-8");
    for (const pat of SECRET_REGEXES) {
      if (pat.test(content)) {
        violations.push({
          file: path.relative(process.cwd(), file),
          pattern: pat.toString(),
        });
      }
    }
  }
  return { scannedFiles, violations };
}
