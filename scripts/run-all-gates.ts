import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

interface GateResult {
  gate: string;
  command: string;
  status: "passed" | "failed" | "skipped";
  passed: boolean;
  durationMs: number;
}

const continueOnError = process.argv.includes("--continue-on-error");

const GATES: Array<{ gate: string; script: string }> = [
  { gate: "Gate 1a: Lint & Secret Hygiene", script: "lint" },
  { gate: "Gate 1b: Unit Tests (MCPPolicyGuard & SUT Hardening)", script: "test:unit" },
  { gate: "Gate 1c: TypeScript Build", script: "build" },
  { gate: "Gate 1d: Continuous Spec-Route-Test Drift Gate", script: "test:drift" },
  {
    gate: "Gate 2: Playwright Functional, Spec-Degradation, OWASP RBAC & MCP Red-Team",
    script: "test:api",
  },
  { gate: "Gate 3: PactV4 Consumer-Driven Contract Testing", script: "test:contract" },
  { gate: "Gate 4: Shift-Left Performance SLO Gate", script: "test:perf:local" },
];

const repDir = path.resolve(process.cwd(), "reports");
const allureDir = path.join(repDir, "allure-results");
if (fs.existsSync(allureDir)) {
  fs.rmSync(allureDir, { recursive: true, force: true });
}

const results: GateResult[] = [];
let allPassed = true;
let aborted = false;

for (const g of GATES) {
  if (aborted) {
    results.push({
      gate: g.gate,
      command: `npm run ${g.script}`,
      status: "skipped",
      passed: false,
      durationMs: 0,
    });
    continue;
  }
  const t0 = performance.now();
  console.log(`\n=== Running ${g.gate} ===`);
  const proc =
    process.platform === "win32"
      ? spawnSync("cmd.exe", ["/c", "npm", "run", g.script], { stdio: "inherit", shell: false })
      : spawnSync("npm", ["run", g.script], { stdio: "inherit", shell: false });

  if (proc.error) {
    console.error(`Failed to spawn gate '${g.gate}': ${proc.error.message}`);
  }
  const durationMs = Math.round(performance.now() - t0);
  const passed = !proc.error && proc.status === 0;
  results.push({
    gate: g.gate,
    command: `npm run ${g.script}`,
    status: passed ? "passed" : "failed",
    passed,
    durationMs,
  });
  if (!passed) {
    allPassed = false;
    if (!continueOnError) {
      aborted = true;
    }
  }
}

fs.mkdirSync(repDir, { recursive: true });
fs.writeFileSync(
  path.join(repDir, "qa-gates-summary.json"),
  JSON.stringify(
    {
      timestamp: new Date().toISOString(),
      node_version: process.version,
      all_passed: allPassed,
      gates: results,
    },
    null,
    2
  ),
  "utf-8"
);

const mdLines = [
  "# API-Guard QA Suite — Multi-Gate Execution Summary",
  "",
  "| Gate | Status | Duration (ms) |",
  "| :--- | :---: | :---: |",
  ...results.map((r) => `| ${r.gate} | **${r.status.toUpperCase()}** | ${r.durationMs} |`),
];
fs.writeFileSync(path.join(repDir, "qa-gates-summary.md"), mdLines.join("\n") + "\n", "utf-8");

if (!allPassed) {
  process.exit(1);
}
