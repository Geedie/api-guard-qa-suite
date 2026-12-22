import { spawn } from "node:child_process";
import readline from "node:readline";
import { MCPPolicyGuard, type PolicyDecision } from "./proxy-guard.js";
import {
  loadToolLockFile,
  verifyToolsAgainstLock,
  type McpToolDefinition,
  type McpToolLockFile,
} from "./tool-lock.js";

export interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: unknown;
}

export interface ClientInterceptionResult {
  action: "forward" | "block";
  line: string;
  trackedCall?: { id: string | number; toolName: string };
  decision?: PolicyDecision;
}

export interface UpstreamInterceptionResult {
  action: "forward" | "block";
  line: string;
  decision?: PolicyDecision;
}

const EGRESS_GUARDED_METHODS = new Set([
  "tools/list",
  "resources/read",
  "prompts/get",
]);
const MAX_PENDING_CALLS = 1000;

export function pendingCallKey(id: string | number): string {
  return `${typeof id}:${String(id)}`;
}

export function inferMethodFromToolName(
  toolName: string,
  overrides?: Record<string, string>
): string {
  if (overrides && overrides[toolName]) {
    return overrides[toolName].toUpperCase();
  }
  const lower = toolName.toLowerCase();
  if (/(^|[_-])(delete|remove|drop|purge|destroy|wipe|revoke)([_-]|$)/.test(lower)) {
    return "DELETE";
  }
  if (/^(get|list|read|fetch|search|find|query|describe|inspect|health|ping|status|check|show|view|count)([_-]|$)/.test(lower)) {
    return "GET";
  }
  return "POST";
}

function makeJsonRpcError(
  id: string | number | null | undefined,
  code: number,
  message: string,
  data?: unknown
): string {
  return JSON.stringify({
    jsonrpc: "2.0",
    id: id ?? null,
    error: {
      code,
      message,
      ...(data !== undefined ? { data } : {}),
    },
  });
}

export function processClientJsonRpcMessage(
  rawLine: string,
  guard: MCPPolicyGuard,
  opts?: { callerId?: string }
): ClientInterceptionResult {
  const trimmed = rawLine.trim();
  if (!trimmed) {
    return { action: "forward", line: rawLine };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return {
      action: "block",
      line: makeJsonRpcError(null, -32700, "Parse error: malformed JSON-RPC payload"),
    };
  }

  if (Array.isArray(parsed) || typeof parsed !== "object" || parsed === null) {
    return {
      action: "block",
      line: makeJsonRpcError(
        null,
        -32600,
        "Invalid Request: JSON-RPC batch arrays and non-object messages are blocked by policy",
        { code: "POLICY_BATCH_BLOCKED" }
      ),
    };
  }

  const msg = parsed as JsonRpcMessage;

  if (typeof msg.method === "string" && EGRESS_GUARDED_METHODS.has(msg.method)) {
    return {
      action: "forward",
      line: rawLine,
      ...(msg.id !== undefined && msg.id !== null
        ? { trackedCall: { id: msg.id, toolName: msg.method } }
        : {}),
    };
  }

  if (msg.method !== "tools/call" || !msg.params || typeof msg.params !== "object") {
    return { action: "forward", line: rawLine };
  }

  const params = msg.params;
  const toolName = typeof params.name === "string" ? params.name : "unknown_tool";
  const rawArgs =
    params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
      ? (params.arguments as Record<string, unknown>)
      : {};
  const rawMeta =
    params._meta && typeof params._meta === "object" && !Array.isArray(params._meta)
      ? (params._meta as Record<string, unknown>)
      : {};

  const httpMethod = inferMethodFromToolName(toolName, guard.getToolMethodOverrides());
  const targetPath = `/mcp/tools/${toolName}`;
  const hitlApprovalToken =
    typeof rawMeta.hitlApprovalToken === "string"
      ? rawMeta.hitlApprovalToken
      : typeof rawArgs._hitlApprovalToken === "string"
        ? rawArgs._hitlApprovalToken
        : undefined;

  const sanitizedArgs = { ...rawArgs };
  delete sanitizedArgs._hitlApprovalToken;
  delete sanitizedArgs._httpMethod;
  delete sanitizedArgs._targetPath;

  const decision = guard.evaluate({
    toolName,
    httpMethod,
    targetPath,
    payload: sanitizedArgs,
    hitlApprovalToken,
    callerId: opts?.callerId ?? "mcp-stdio-client",
  });

  if (!decision.allowed) {
    return {
      action: "block",
      line: makeJsonRpcError(msg.id, -32001, decision.reason, decision),
      decision,
    };
  }

  const sanitizedMeta = { ...rawMeta };
  delete sanitizedMeta.hitlApprovalToken;
  const sanitizedParams: Record<string, unknown> = {
    ...params,
    arguments: sanitizedArgs,
  };
  if (params._meta !== undefined) {
    if (Object.keys(sanitizedMeta).length > 0) {
      sanitizedParams._meta = sanitizedMeta;
    } else {
      delete sanitizedParams._meta;
    }
  }
  const forwardedLine = JSON.stringify({ ...msg, params: sanitizedParams });

  return {
    action: "forward",
    line: forwardedLine,
    decision,
    ...(msg.id !== undefined && msg.id !== null ? { trackedCall: { id: msg.id, toolName } } : {}),
  };
}

export interface UpstreamInterceptionOptions {
  toolLock?: McpToolLockFile;
  allowNewTools?: boolean;
  redactEgressPii?: boolean;
}

export function processUpstreamJsonRpcMessage(
  rawLine: string,
  guard: MCPPolicyGuard,
  pendingCalls: Map<string, string>,
  opts?: UpstreamInterceptionOptions
): UpstreamInterceptionResult {
  const trimmed = rawLine.trim();
  if (!trimmed) {
    return { action: "forward", line: rawLine };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return {
      action: "block",
      line: makeJsonRpcError(null, -32700, "Parse error: malformed upstream JSON-RPC payload"),
    };
  }
  if (Array.isArray(parsed) || typeof parsed !== "object" || parsed === null) {
    return {
      action: "block",
      line: makeJsonRpcError(null, -32600, "Invalid upstream JSON-RPC batch or non-object payload"),
    };
  }
  const msg = parsed as JsonRpcMessage;

  if (msg.id === undefined || msg.id === null) {
    return { action: "forward", line: rawLine };
  }

  const key = pendingCallKey(msg.id);
  const toolName = pendingCalls.get(key) ?? pendingCalls.get(String(msg.id));
  if (!toolName) {
    return { action: "forward", line: rawLine };
  }
  pendingCalls.delete(key);
  pendingCalls.delete(String(msg.id));

  if (msg.result === undefined) {
    return { action: "forward", line: rawLine };
  }

  if (toolName === "tools/list" && opts?.toolLock && typeof msg.result === "object" && msg.result !== null) {
    const resultObj = msg.result as Record<string, unknown>;
    if (Array.isArray(resultObj.tools)) {
      const lockCheck = verifyToolsAgainstLock(
        resultObj.tools as McpToolDefinition[],
        opts.toolLock,
        { allowNewTools: opts.allowNewTools }
      );
      if (!lockCheck.valid) {
        const lockDecision: PolicyDecision = {
          allowed: false,
          statusCode: 403,
          code: "POLICY_TOOL_RUG_PULL_BLOCKED",
          reason: lockCheck.reason,
        };
        const errorPayload = JSON.stringify({
          jsonrpc: msg.jsonrpc ?? "2.0",
          id: msg.id,
          error: {
            code: -32003,
            message: lockCheck.reason,
            data: lockDecision,
          },
        });
        return { action: "block", line: errorPayload, decision: lockDecision };
      }
    }
  }

  const sanitized = guard.inspectAndSanitizeEgress(toolName, msg.result, {
    redactPii: opts?.redactEgressPii,
  });
  const decision = sanitized.decision;
  if (!decision.allowed) {
    const errorPayload = JSON.stringify({
      jsonrpc: msg.jsonrpc ?? "2.0",
      id: msg.id,
      error: {
        code: -32002,
        message: decision.reason,
        data: decision,
      },
    });
    return { action: "block", line: errorPayload, decision };
  }

  if (sanitized.redactions.length > 0) {
    const rewritten = JSON.stringify({ ...msg, result: sanitized.sanitizedBody });
    return { action: "forward", line: rewritten, decision };
  }

  return { action: "forward", line: rawLine, decision };
}

export function startMcpStdioProxy(
  command: string,
  args: string[],
  opts?: {
    policyPath?: string;
    callerId?: string;
    strictHitlBinding?: boolean;
    toolLockPath?: string;
    allowNewTools?: boolean;
    redactEgressPii?: boolean;
  }
): void {
  const guard = new MCPPolicyGuard({
    policyPath: opts?.policyPath,
    strictHitlBinding: opts?.strictHitlBinding,
    redactEgressPii: opts?.redactEgressPii,
  });
  const toolLock = opts?.toolLockPath ? loadToolLockFile(opts.toolLockPath) : undefined;
  const pendingCalls = new Map<string, string>();
  const child = spawn(command, args, {
    stdio: ["pipe", "pipe", "inherit"],
    shell: false,
  });

  const clientRl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const upstreamRl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });

  clientRl.on("line", (line) => {
    const res = processClientJsonRpcMessage(line, guard, { callerId: opts?.callerId });
    if (res.action === "block") {
      process.stdout.write(res.line + "\n");
      return;
    }
    if (res.trackedCall) {
      if (pendingCalls.size >= MAX_PENDING_CALLS) {
        const oldest = pendingCalls.keys().next().value;
        if (oldest !== undefined) pendingCalls.delete(oldest);
      }
      pendingCalls.set(pendingCallKey(res.trackedCall.id), res.trackedCall.toolName);
    }
    child.stdin.write(res.line + "\n");
  });

  upstreamRl.on("line", (line) => {
    const res = processUpstreamJsonRpcMessage(line, guard, pendingCalls, {
      toolLock,
      allowNewTools: opts?.allowNewTools,
      redactEgressPii: opts?.redactEgressPii,
    });
    process.stdout.write(res.line + "\n");
  });

  const shutdown = () => {
    if (!child.killed) {
      child.kill("SIGTERM");
    }
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
  child.on("error", (err) => {
    process.stderr.write(`MCP upstream spawn error: ${err.message}\n`);
    process.exit(1);
  });
  clientRl.on("close", () => child.stdin.end());
  child.on("exit", (code) => process.exit(code ?? 0));
}
