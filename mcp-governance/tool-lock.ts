import crypto from "node:crypto";
import fs from "node:fs";
import { z } from "zod";

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: unknown;
}

export interface McpToolLockEntry {
  name: string;
  sha256: string;
}

export interface McpToolLockFile {
  version: string;
  generatedAt: string;
  tools: Record<string, McpToolLockEntry>;
}

export interface ToolLockVerificationResult {
  valid: boolean;
  modifiedTools: string[];
  removedTools: string[];
  unexpectedTools: string[];
  reason: string;
}

const McpToolLockFileSchema = z.object({
  version: z.string().min(1),
  generatedAt: z.string().min(1),
  tools: z.record(
    z.string(),
    z.object({
      name: z.string().min(1),
      sha256: z.string().length(64),
    })
  ),
});

function canonicalize(value: unknown): unknown {
  if (value === undefined) return null;
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map(canonicalize);
  const record = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(record).sort()) {
    if (record[key] !== undefined) {
      sorted[key] = canonicalize(record[key]);
    }
  }
  return sorted;
}

export function computeToolFingerprint(tool: McpToolDefinition): string {
  const canonical = JSON.stringify(
    canonicalize({
      name: tool.name,
      description: tool.description ?? "",
      inputSchema: tool.inputSchema ?? null,
    })
  );
  return crypto.createHash("sha256").update(canonical, "utf-8").digest("hex");
}

export function createToolLockFile(tools: McpToolDefinition[]): McpToolLockFile {
  const entries: Record<string, McpToolLockEntry> = {};
  const sortedTools = [...tools].sort((a, b) => a.name.localeCompare(b.name));
  for (const tool of sortedTools) {
    entries[tool.name] = {
      name: tool.name,
      sha256: computeToolFingerprint(tool),
    };
  }
  return {
    version: "1.0",
    generatedAt: new Date().toISOString(),
    tools: entries,
  };
}

export function loadToolLockFile(filePath: string): McpToolLockFile {
  const raw = fs.readFileSync(filePath, "utf-8");
  return McpToolLockFileSchema.parse(JSON.parse(raw));
}

export function verifyToolsAgainstLock(
  tools: McpToolDefinition[],
  lock: McpToolLockFile,
  opts?: { allowNewTools?: boolean }
): ToolLockVerificationResult {
  const allowNewTools = opts?.allowNewTools ?? false;
  const modifiedTools: string[] = [];
  const unexpectedTools: string[] = [];
  const seenNames = new Set<string>();

  for (const tool of tools) {
    seenNames.add(tool.name);
    const locked = lock.tools[tool.name];
    if (!locked) {
      if (!allowNewTools) {
        unexpectedTools.push(tool.name);
      }
      continue;
    }
    const actualHash = computeToolFingerprint(tool);
    if (actualHash !== locked.sha256) {
      modifiedTools.push(tool.name);
    }
  }

  const removedTools = Object.keys(lock.tools).filter((name) => !seenNames.has(name));
  const valid =
    modifiedTools.length === 0 &&
    unexpectedTools.length === 0 &&
    removedTools.length === 0;

  const issues: string[] = [];
  if (modifiedTools.length > 0) {
    issues.push(`modified tools (rug-pull detected): ${modifiedTools.join(", ")}`);
  }
  if (unexpectedTools.length > 0) {
    issues.push(`unexpected unpinned tools: ${unexpectedTools.join(", ")}`);
  }
  if (removedTools.length > 0) {
    issues.push(`missing locked tools: ${removedTools.join(", ")}`);
  }

  return {
    valid,
    modifiedTools,
    removedTools,
    unexpectedTools,
    reason: valid ? "All tools match pinned SHA-256 lock" : `Tool lock violation: ${issues.join("; ")}`,
  };
}
