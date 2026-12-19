#!/usr/bin/env node
import { MCPPolicyGuard, signHitlApproval } from "../mcp-governance/proxy-guard.js";
import { scanDirectoryForSecrets } from "../mcp-governance/secret-scanner.js";
import { createSutApp } from "../sut/server.js";

function readFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function printUsage(): void {
  console.log(
    [
      "api-guard CLI",
      "",
      "Commands:",
      "  scan-secrets <dir...> [--json]                 Scan TypeScript/JS files for hardcoded secrets",
      "  sign-hitl --tool <t> --method <m> --path <p> [--ttl <s>]",
      "                                                 Generate an expiring single-use HITL approval token",
      "  mcp-check --tool <t> --method <m> --path <p> [--policy <yaml>] [--payload <json>] [--hitl-token <tok>] [--caller <id>]",
      "                                                 Evaluate a tool call against MCPPolicyGuard",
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
  const targets = rest.filter((arg) => !arg.startsWith("--"));
  const scanTargets = targets.length > 0 ? targets : ["."];
  const result = scanDirectoryForSecrets(scanTargets);
  if (asJson) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(
      `Scanned ${result.scannedFiles.length} file(s); violations: ${result.violations.length}`
    );
    for (const v of result.violations) {
      console.error(`  - ${v.file} matched ${v.pattern}`);
    }
  }
  process.exit(result.violations.length === 0 ? 0 : 1);
}

if (cmd === "sign-hitl") {
  const tool = readFlag(rest, "--tool");
  const method = readFlag(rest, "--method");
  const targetPath = readFlag(rest, "--path");
  const ttlRaw = readFlag(rest, "--ttl");
  if (!tool || !method || !targetPath) {
    console.error("Missing required flags: --tool, --method, --path");
    process.exit(1);
  }
  const ttlSeconds = ttlRaw ? Number(ttlRaw) : undefined;
  console.log(signHitlApproval(tool, targetPath, method, { ttlSeconds }));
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
  const hitlApprovalToken = readFlag(rest, "--hitl-token");
  const callerId = readFlag(rest, "--caller");

  let payload: unknown;
  if (payloadRaw !== undefined) {
    try {
      payload = JSON.parse(payloadRaw);
    } catch {
      payload = payloadRaw;
    }
  }

  const guard = new MCPPolicyGuard({ policyPath });
  const decision = guard.evaluate({
    toolName,
    httpMethod,
    targetPath,
    payload,
    hitlApprovalToken,
    callerId,
  });
  console.log(JSON.stringify(decision, null, 2));
  process.exit(decision.allowed ? 0 : 1);
}

if (cmd === "serve") {
  const port = Number(process.env.PORT ?? 4100);
  const host = process.env.HOST ?? "127.0.0.1";
  const app = createSutApp();
  app.listen(port, host, () => {
    console.log(`API-Guard SUT & MCP Proxy listening at http://${host}:${port}`);
  });
} else {
  console.error(`Unknown command: ${cmd}`);
  printUsage();
  process.exit(1);
}
