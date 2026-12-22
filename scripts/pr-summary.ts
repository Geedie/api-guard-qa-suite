import fs from "node:fs";
import path from "node:path";

export const STICKY_PR_MARKER = "<!-- api-guard-quality-gate -->";

export interface PrSummaryOptions {
  gatesPath?: string;
  driftPath?: string;
  unifiedPath?: string;
  baselinePath?: string;
}

interface GateSummaryJson {
  all_passed?: boolean;
  gates?: Array<{
    gate: string;
    status?: string;
    passed: boolean;
    durationMs?: number;
  }>;
}

interface DriftReportJson {
  passed?: boolean;
  expressRoutes?: unknown[];
  undocumentedRoutes?: string[];
  staleSpecRoutes?: string[];
  untestedRoutes?: string[];
}

interface UnifiedReportJson {
  t_apit_abs?: number;
  spec_files_count?: number;
  quality_gate?: { passed?: boolean; violations?: string[] };
}

interface BaselineReportJson {
  passed?: boolean;
  t_apit_baseline?: number;
  t_apit_current?: number;
  t_apit_delta?: number;
  violations?: string[];
  metrics_table?: Array<{
    metric: string;
    baseline: number;
    current: number;
    delta: number;
    status: string;
  }>;
}

function readJsonIfExists<T>(filePath?: string): T | undefined {
  if (!filePath || !fs.existsSync(filePath)) return undefined;
  return JSON.parse(fs.readFileSync(filePath, "utf-8")) as T;
}

export function buildPrSummaryMarkdown(options: PrSummaryOptions): string {
  const gates = readJsonIfExists<GateSummaryJson>(options.gatesPath);
  const drift = readJsonIfExists<DriftReportJson>(options.driftPath);
  const unified = readJsonIfExists<UnifiedReportJson>(options.unifiedPath);
  const baseline = readJsonIfExists<BaselineReportJson>(options.baselinePath);

  const checks: boolean[] = [];
  if (gates && typeof gates.all_passed === "boolean") checks.push(gates.all_passed);
  if (drift && typeof drift.passed === "boolean") checks.push(drift.passed);
  if (unified?.quality_gate && typeof unified.quality_gate.passed === "boolean") {
    checks.push(unified.quality_gate.passed);
  }
  if (baseline && typeof baseline.passed === "boolean") checks.push(baseline.passed);

  const overallPassed = checks.length > 0 ? checks.every(Boolean) : true;
  const badge = overallPassed ? "PASS" : "FAIL";

  const lines: string[] = [
    STICKY_PR_MARKER,
    `## API-Guard & T-APIT Quality Gate: **${badge}**`,
    "",
  ];

  if (gates?.gates && gates.gates.length > 0) {
    lines.push("### Multi-Gate Execution");
    lines.push("| Gate | Status | Duration |");
    lines.push("| :--- | :---: | :---: |");
    for (const g of gates.gates) {
      const st = (g.status ?? (g.passed ? "passed" : "failed")).toUpperCase();
      lines.push(`| ${g.gate} | **${st}** | ${g.durationMs ?? 0} ms |`);
    }
    lines.push("");
  }

  if (drift) {
    lines.push("### OpenAPI Spec-Route-Test Drift");
    lines.push(
      `- Status: **${drift.passed ? "PASS" : "FAIL"}** | Routes: \`${drift.expressRoutes?.length ?? 0}\` | ` +
        `Undocumented: \`${drift.undocumentedRoutes?.length ?? 0}\` | ` +
        `Stale: \`${drift.staleSpecRoutes?.length ?? 0}\` | ` +
        `Untested: \`${drift.untestedRoutes?.length ?? 0}\``
    );
    lines.push("");
  }

  if (unified) {
    const score = typeof unified.t_apit_abs === "number" ? unified.t_apit_abs.toFixed(4) : "n/a";
    const qg = unified.quality_gate?.passed ? "PASS" : "FAIL";
    lines.push("### Unified T-APIT Governance");
    lines.push(
      `- \`T-APIT_abs\`: **${score}** | Quality Gate: **${qg}** | Audited Specs: \`${unified.spec_files_count ?? 0}\``
    );
    if (unified.quality_gate?.violations && unified.quality_gate.violations.length > 0) {
      for (const v of unified.quality_gate.violations) {
        lines.push(`  - Violation: ${v}`);
      }
    }
    lines.push("");
  }

  if (baseline) {
    lines.push("### Zero-Regression Baseline Delta");
    lines.push(`- Regression Gate: **${baseline.passed ? "PASS" : "FAIL"}**`);
    if (baseline.metrics_table && baseline.metrics_table.length > 0) {
      lines.push("| Metric | Baseline | Current | Delta | Status |");
      lines.push("| :--- | :---: | :---: | :---: | :---: |");
      for (const row of baseline.metrics_table) {
        const deltaStr =
          Number.isInteger(row.delta) && Number.isInteger(row.baseline)
            ? (row.delta >= 0 ? `+${row.delta}` : `${row.delta}`)
            : (row.delta >= 0 ? `+${row.delta.toFixed(4)}` : row.delta.toFixed(4));
        lines.push(
          `| \`${row.metric}\` | ${row.baseline} | ${row.current} | ${deltaStr} | **${row.status}** |`
        );
      }
    }
    lines.push("");
  }

  return lines.join("\n").trimEnd() + "\n";
}

export function writePrSummaryMarkdown(
  options: PrSummaryOptions & { outputPath?: string }
): string {
  const md = buildPrSummaryMarkdown(options);
  if (options.outputPath) {
    fs.mkdirSync(path.dirname(path.resolve(options.outputPath)), { recursive: true });
    fs.writeFileSync(options.outputPath, md, "utf-8");
  }
  return md;
}
