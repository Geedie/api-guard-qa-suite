#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { startMcpHttpProxy } from "../mcp-governance/mcp-http-proxy.js";
import { startMcpStdioProxy } from "../mcp-governance/mcp-stdio-proxy.js";
import { MCPPolicyGuard, signHitlApproval } from "../mcp-governance/proxy-guard.js";
import { buildSecretSarif, scanDirectoryForSecrets } from "../mcp-governance/secret-scanner.js";
import {
  createToolLockFile,
  loadToolLockFile,
  verifyToolsAgainstLock,
  type McpToolDefinition,
} from "../mcp-governance/tool-lock.js";
import { createSutApp } from "../sut/server.js";
import { writePrSummaryMarkdown } from "./pr-summary.js";
import { checkSpecDrift } from "./spec-drift-checker.js";

function readFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  const val = args[idx + 1];
  if (val.startsWith("--")) return undefined;
  return val;
}

function printUsage(): void {
  console.log(
    [
      "api-guard CLI",
      "",
      "Commands:",
      "  scan-secrets <dir...> [--json] [--sarif [path]] [--ext .ts,.json]",
      "                                                 Scan source/config files for hardcoded secrets",
      "  sign-hitl --tool <t> --method <m> --path <p> [--ttl <s>] [--caller <id>] [--payload <json>]",
      "                                                 Generate an expiring single-use HITL approval token",
      "  mcp-check --tool <t> --method <m> --path <p> [--policy <yaml>] [--payload <json>] [--oas-description <txt>] [--egress-json <json>] [--hitl-token <tok>] [--caller <id>] [--strict-hitl]",
      "                                                 Evaluate a tool call against MCPPolicyGuard",
      "  proxy-stdio [--policy <yaml>] [--caller <id>] [--strict-hitl] [--lock <json>] [--redact-pii] -- <cmd> [args...]",
      "                                                 Wrap a stdio MCP JSON-RPC 2.0 server with MCPPolicyGuard",
      "  proxy-http --upstream <url> [--port <n>] [--host <h>] [--policy <yaml>] [--lock <json>] [--redact-pii] [--caller <id>] [--strict-hitl]",
      "                                                 Start a Streamable HTTP / SSE MCP reverse proxy with MCPPolicyGuard",
      "  mcp-lock --input <tools.json> [--output <lock.json>] [--verify <lock.json>] [--allow-new]",
      "                                                 Pin or verify MCP tools/list SHA-256 definitions against rug-pull tampering",
      "  pr-summary [--gates <json>] [--drift <json>] [--unified <json>] [--baseline <json>] [--output <md>]",
      "                                                 Build a sticky PR summary Markdown report from gate artifacts",
      "  check-drift [--openapi <path>] [--tests <dir>] [--output <jsonPath>] [--json]",
      "                                                 Verify Express routes, OpenAPI spec, and tests have zero drift",
      "  serve                                          Start the reference Multi-Tenant SUT + MCP Guard server",
    ].join("\n")
  );
}

const [, , cmd, ...rest] = process.argv;

if (!cmd || cmd === "--help" || cmd === "-h") {
  printUsage();
  process.exit(0);
}

if (cmd === "scan-secrets") {
  const asJson = rest.includes("--json");
  const sarifIdx = rest.indexOf("--sarif");
  const sarifOut = readFlag(rest, "--sarif");
  const extRaw = readFlag(rest, "--ext");
  const extensions = extRaw
    ? extRaw.split(",").map((e) => (e.startsWith(".") ? e.trim() : `.${e.trim()}`))
    : undefined;
  const skipSet = new Set<string>();
  if (sarifOut) skipSet.add(sarifOut);
  if (extRaw) skipSet.add(extRaw);
  const targets = rest.filter((arg) => !arg.startsWith("--") && !skipSet.has(arg));
  const scanTargets = targets.length > 0 ? targets : ["."];
  const result = scanDirectoryForSecrets(scanTargets, extensions);

  if (sarifIdx !== -1) {
    const sarif = buildSecretSarif(result);
    if (sarifOut) {
      fs.mkdirSync(path.dirname(path.resolve(sarifOut)), { recursive: true });
      fs.writeFileSync(sarifOut, JSON.stringify(sarif, null, 2), "utf-8");
    } else if (!asJson) {
      console.log(JSON.stringify(sarif, null, 2));
    }
  }

  if (asJson) {
    console.log(JSON.stringify(result, null, 2));
  } else if (sarifIdx === -1 || sarifOut) {
    console.log(
      `Scanned ${result.scannedFiles.length} file(s); violations: ${result.violations.length}`
    );
    for (const v of result.violations) {
      console.error(`  - ${v.file}:${v.line} [${v.ruleId}] matched ${v.pattern}`);
    }
  }
  process.exit(result.violations.length === 0 ? 0 : 1);
}

if (cmd === "sign-hitl") {
  const tool = readFlag(rest, "--tool");
  const method = readFlag(rest, "--method");
  const targetPath = readFlag(rest, "--path");
  const ttlRaw = readFlag(rest, "--ttl");
  const callerId = readFlag(rest, "--caller");
  const payloadRaw = readFlag(rest, "--payload");
  if (!tool || !method || !targetPath) {
    console.error("Missing required flags: --tool, --method, --path");
    process.exit(1);
  }
  let ttlSeconds: number | undefined;
  if (ttlRaw !== undefined) {
    ttlSeconds = Number(ttlRaw);
    if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
      console.error("Invalid --ttl value: must be a positive finite number");
      process.exit(1);
    }
  }
  let payload: unknown;
  if (payloadRaw !== undefined) {
    try {
      payload = JSON.parse(payloadRaw);
    } catch {
      payload = payloadRaw;
    }
  }
  console.log(signHitlApproval(tool, targetPath, method, { ttlSeconds, callerId, payload }));
  process.exit(0);
}

if (cmd === "mcp-check") {
  const toolName = readFlag(rest, "--tool");
  const httpMethod = readFlag(rest, "--method");
  const targetPath = readFlag(rest, "--path");
  if (!toolName || !httpMethod || !targetPath) {
    console.error("Missing required flags: --tool, --method, --path");
    process.exit(1);
  }
  const policyPath = readFlag(rest, "--policy");
  const payloadRaw = readFlag(rest, "--payload");
  const oasDescription = readFlag(rest, "--oas-description");
  const egressRaw = readFlag(rest, "--egress-json");
  const hitlApprovalToken = readFlag(rest, "--hitl-token");
  const callerId = readFlag(rest, "--caller");
  const strictHitlBinding = rest.includes("--strict-hitl");

  let payload: unknown;
  if (payloadRaw !== undefined) {
    try {
      payload = JSON.parse(payloadRaw);
    } catch {
      payload = payloadRaw;
    }
  }

  const guard = new MCPPolicyGuard({ policyPath, strictHitlBinding });
  const decision = guard.evaluate({
    toolName,
    httpMethod,
    targetPath,
    payload,
    oasDescription,
    hitlApprovalToken,
    callerId,
  });
  if (decision.allowed && egressRaw !== undefined) {
    let egressBody: unknown;
    try {
      egressBody = JSON.parse(egressRaw);
    } catch {
      egressBody = egressRaw;
    }
    const egressDecision = guard.evaluateEgressResponse(toolName, egressBody);
    console.log(JSON.stringify(egressDecision, null, 2));
    process.exit(egressDecision.allowed ? 0 : 1);
  }
  console.log(JSON.stringify(decision, null, 2));
  process.exit(decision.allowed ? 0 : 1);
}

if (cmd === "proxy-stdio") {
  const sepIdx = rest.indexOf("--");
  const flagArgs = sepIdx === -1 ? rest : rest.slice(0, sepIdx);
  const childCmdArgs = sepIdx === -1 ? [] : rest.slice(sepIdx + 1);
  if (childCmdArgs.length === 0) {
    console.error(
      "Usage: api-guard proxy-stdio [--policy <yaml>] [--caller <id>] [--strict-hitl] -- <cmd> [args...]"
    );
    process.exit(1);
  }
  const policyPath = readFlag(flagArgs, "--policy");
  const callerId = readFlag(flagArgs, "--caller");
  const strictHitlBinding = flagArgs.includes("--strict-hitl");
  const toolLockPath = readFlag(flagArgs, "--lock");
  const redactEgressPii = flagArgs.includes("--redact-pii");
  startMcpStdioProxy(childCmdArgs[0], childCmdArgs.slice(1), {
    policyPath,
    callerId,
    strictHitlBinding,
    toolLockPath,
    redactEgressPii,
  });
} else if (cmd === "proxy-http") {
  const upstreamUrl = readFlag(rest, "--upstream");
  if (!upstreamUrl) {
    console.error("Missing required flag: --upstream <url>");
    process.exit(1);
  }
  const portRaw = readFlag(rest, "--port");
  const port = portRaw ? Number(portRaw) : 4200;
  if (!Number.isInteger(port) || port <= 0) {
    console.error("Invalid --port value");
    process.exit(1);
  }
  const host = readFlag(rest, "--host") ?? "127.0.0.1";
  const policyPath = readFlag(rest, "--policy");
  const callerId = readFlag(rest, "--caller");
  const strictHitlBinding = rest.includes("--strict-hitl");
  const toolLockPath = readFlag(rest, "--lock");
  const redactEgressPii = rest.includes("--redact-pii");
  startMcpHttpProxy({
    upstreamUrl,
    port,
    host,
    policyPath,
    callerId,
    strictHitlBinding,
    toolLockPath,
    redactEgressPii,
  });
} else if (cmd === "mcp-lock") {
  const inputPath = readFlag(rest, "--input");
  if (!inputPath) {
    console.error("Missing required flag: --input <tools.json>");
    process.exit(1);
  }
  const parsed = JSON.parse(fs.readFileSync(inputPath, "utf-8")) as
    | McpToolDefinition[]
    | { tools?: McpToolDefinition[]; result?: { tools?: McpToolDefinition[] } };
  const tools = Array.isArray(parsed)
    ? parsed
    : Array.isArray(parsed.tools)
      ? parsed.tools
      : parsed.result?.tools ?? [];
  const verifyPath = readFlag(rest, "--verify");
  if (verifyPath) {
    const lock = loadToolLockFile(verifyPath);
    const res = verifyToolsAgainstLock(tools, lock, {
      allowNewTools: rest.includes("--allow-new"),
    });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.valid ? 0 : 1);
  }
  const lock = createToolLockFile(tools);
  const outputPath = readFlag(rest, "--output");
  if (outputPath) {
    fs.mkdirSync(path.dirname(path.resolve(outputPath)), { recursive: true });
    fs.writeFileSync(outputPath, JSON.stringify(lock, null, 2) + "\n", "utf-8");
    console.log(`Wrote MCP tool lock (${Object.keys(lock.tools).length} tools) to ${outputPath}`);
  } else {
    console.log(JSON.stringify(lock, null, 2));
  }
  process.exit(0);
} else if (cmd === "pr-summary") {
  const md = writePrSummaryMarkdown({
    gatesPath: readFlag(rest, "--gates"),
    driftPath: readFlag(rest, "--drift"),
    unifiedPath: readFlag(rest, "--unified"),
    baselinePath: readFlag(rest, "--baseline"),
    outputPath: readFlag(rest, "--output"),
  });
  if (!readFlag(rest, "--output")) {
    console.log(md);
  }
  process.exit(0);
} else if (cmd === "check-drift") {
  const openapiPath = readFlag(rest, "--openapi");
  const testsDir = readFlag(rest, "--tests");
  const outputPath = readFlag(rest, "--output");
  const asJson = rest.includes("--json");
  const report = checkSpecDrift({
    openapiPath,
    searchDirs: testsDir ? [testsDir] : undefined,
    outputPath,
  });
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(
      `Spec Drift Check: ${report.passed ? "PASSED" : "FAILED"} ` +
        `(routes=${report.expressRoutes.length}, undocumented=${report.undocumentedRoutes.length}, ` +
        `stale=${report.staleSpecRoutes.length}, untested=${report.untestedRoutes.length})`
    );
    if (!report.passed) {
      if (report.undocumentedRoutes.length) {
        console.error("  Undocumented routes:", report.undocumentedRoutes.join(", "));
      }
      if (report.staleSpecRoutes.length) {
        console.error("  Stale OpenAPI routes:", report.staleSpecRoutes.join(", "));
      }
      if (report.untestedRoutes.length) {
        console.error("  Untested routes:", report.untestedRoutes.join(", "));
      }
    }
  }
  process.exit(report.passed ? 0 : 1);
} else if (cmd === "serve") {
  const port = Number(process.env.PORT ?? 4100);
  const host = process.env.HOST ?? "127.0.0.1";
  const app = createSutApp();
  const server = app.listen(port, host, () => {
    console.log(`API-Guard SUT & MCP Proxy listening at http://${host}:${port}`);
  });
  const shutdown = (signal: string) => {
    console.log(`Received ${signal}; shutting down API-Guard SUT...`);
    server.close(() => process.exit(0));
  };
  process.once("SIGTERM", () => shutdown("SIGTERM"));
  process.once("SIGINT", () => shutdown("SIGINT"));
} else {
  console.error(`Unknown command: ${cmd}`);
  printUsage();
  process.exit(1);
}
