import fs from "node:fs";
import path from "node:path";

export interface SecretPatternRule {
  ruleId: string;
  regex: RegExp;
  description: string;
}

export const SECRET_RULES: SecretPatternRule[] = [
  {
    ruleId: "AG-SEC-001",
    regex: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
    description: "Hardcoded JWT token literal",
  },
  {
    ruleId: "AG-SEC-002",
    regex: /Bearer\s+[A-Za-z0-9._-]{16,}/,
    description: "Hardcoded Bearer token literal",
  },
  {
    ruleId: "AG-SEC-003",
    regex: /(api_key|secret_key)\s*[:=]\s*["'][^"']{8,}["']/i,
    description: "Hardcoded api_key or secret_key literal",
  },
  {
    ruleId: "AG-SEC-004",
    regex: /AKIA[0-9A-Z]{16}/,
    description: "AWS Access Key ID",
  },
  {
    ruleId: "AG-SEC-005",
    regex: /(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}/,
    description: "GitHub personal access token",
  },
  {
    ruleId: "AG-SEC-006",
    regex: /sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}/,
    description: "API provider secret key (OpenAI/Anthropic/Google)",
  },
  {
    ruleId: "AG-SEC-007",
    regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
    description: "PEM private key block",
  },
];

export const SECRET_REGEXES: RegExp[] = SECRET_RULES.map((r) => r.regex);

export interface SecretViolation {
  file: string;
  pattern: string;
  ruleId: string;
  line: number;
  column: number;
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
  extensions: string[] = [".ts", ".tsx", ".js", ".mjs", ".cjs", ".json", ".yaml", ".yml"]
): SecretScanResult {
  const extSet = new Set(extensions);
  const scannedFiles: string[] = [];
  for (const target of dirsOrFiles) {
    collectFiles(path.resolve(target), extSet, scannedFiles);
  }

  const violations: SecretViolation[] = [];
  for (const file of scannedFiles) {
    const content = fs.readFileSync(file, "utf-8");
    const lines = content.split(/\r?\n/);
    const relFile = path.relative(process.cwd(), file);
    for (let idx = 0; idx < lines.length; idx++) {
      const lineText = lines[idx];
      for (const rule of SECRET_RULES) {
        const match = rule.regex.exec(lineText);
        if (match) {
          violations.push({
            file: relFile,
            pattern: rule.regex.toString(),
            ruleId: rule.ruleId,
            line: idx + 1,
            column: (match.index ?? 0) + 1,
          });
        }
      }
    }
  }
  return { scannedFiles, violations };
}

export function buildSecretSarif(result: SecretScanResult): Record<string, unknown> {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "api-guard-secret-scanner",
            version: "1.0.0",
            rules: SECRET_RULES.map((r) => ({
              id: r.ruleId,
              shortDescription: { text: r.description },
            })),
          },
        },
        results: result.violations.map((v) => ({
          ruleId: v.ruleId,
          level: "error",
          message: { text: `Hardcoded secret pattern matched (${v.ruleId})` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: v.file.replace(/\\/g, "/") },
                region: { startLine: v.line, startColumn: v.column },
              },
            },
          ],
        })),
      },
    ],
  };
}
