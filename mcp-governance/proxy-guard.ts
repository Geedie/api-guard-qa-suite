import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import yaml from "js-yaml";

export interface PolicyRule {
  id: string;
  http_methods?: string[];
  require_hitl?: boolean;
  sandbox_isolation?: boolean;
  max_calls_per_minute?: number;
  deny_on_missing_approval_token?: boolean;
  block_patterns?: string[];
  max_payload_chars?: number;
  action_on_match?: string;
}

export interface PolicyConfig {
  version: string;
  enforcement_mode: string;
  rules: PolicyRule[];
}

export interface MCPToolCallRequest {
  toolName: string;
  httpMethod: string;
  targetPath: string;
  payload?: unknown;
  oasDescription?: string;
  hitlApprovalToken?: string;
  callerId?: string;
  simulatedUpstreamResponse?: unknown;
}

export interface PolicyDecision {
  allowed: boolean;
  statusCode: number;
  code: string;
  reason: string;
}

const HITL_HMAC_SECRET = process.env.MCP_HITL_SECRET ?? "api-guard-hitl-hmac-secret-2026";
const DEFAULT_HITL_TTL_SECONDS = 300;
const DEFAULT_MAX_AUDIT_ENTRIES = 500;
const DEFAULT_MAX_CONSUMED_NONCES = 2000;

export interface SignHitlOptions {
  ttlSeconds?: number;
  nonce?: string;
  nowMs?: number;
}

export function signHitlApproval(
  toolName: string,
  targetPath: string,
  httpMethod: string,
  options?: SignHitlOptions
): string {
  const method = httpMethod.toUpperCase();
  const nowMs = options?.nowMs ?? Date.now();
  const ttlSeconds = options?.ttlSeconds ?? DEFAULT_HITL_TTL_SECONDS;
  const expSec = Math.floor(nowMs / 1000) + ttlSeconds;
  const nonce = options?.nonce ?? crypto.randomBytes(8).toString("hex");
  const payload = `${method}:${toolName}:${targetPath}:${expSec}:${nonce}`;
  const sig = crypto.createHmac("sha256", HITL_HMAC_SECRET).update(payload).digest("hex");
  return `${payload}:${sig}`;
}

function timingSafeMatch(token: string, expected: string): boolean {
  const a = Buffer.from(token);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export interface HitlVerificationResult {
  valid: boolean;
  reason?: string;
  nonce?: string;
  expSec?: number;
}

export function parseAndVerifyHitlApproval(
  token: string | undefined,
  toolName: string,
  targetPath: string,
  httpMethod: string,
  options?: { nowMs?: number }
): HitlVerificationResult {
  if (!token) {
    return { valid: false, reason: "Missing HITL approval token" };
  }
  const parts = token.split(":");
  if (parts.length < 6) {
    return { valid: false, reason: "Malformed HITL approval token" };
  }
  const sig = parts[parts.length - 1];
  const nonce = parts[parts.length - 2];
  const expRaw = parts[parts.length - 3];
  const expSec = Number(expRaw);
  if (!Number.isInteger(expSec) || !nonce || !sig) {
    return { valid: false, reason: "Invalid HITL token metadata" };
  }
  const nowSec = Math.floor((options?.nowMs ?? Date.now()) / 1000);
  if (expSec < nowSec) {
    return { valid: false, reason: "HITL approval token expired" };
  }
  const expectedPayload = `${httpMethod.toUpperCase()}:${toolName}:${targetPath}:${expSec}:${nonce}`;
  const expectedSig = crypto
    .createHmac("sha256", HITL_HMAC_SECRET)
    .update(expectedPayload)
    .digest("hex");
  if (!timingSafeMatch(token, `${expectedPayload}:${expectedSig}`)) {
    return { valid: false, reason: "HITL signature or method/path mismatch" };
  }
  return { valid: true, nonce, expSec };
}

export function verifyHitlApproval(
  token: string | undefined,
  toolName: string,
  targetPath: string,
  httpMethod: string,
  options?: { nowMs?: number }
): boolean {
  return parseAndVerifyHitlApproval(token, toolName, targetPath, httpMethod, options).valid;
}

function expandNormalizedAndBase64(rawText: string): string {
  const stripped = rawText.replace(/[\u200B-\u200D\uFEFF]/g, "");
  let expanded = stripped.replace(/\s+/g, " ").toLowerCase();
  if (/%[0-9a-fA-F]{2}/.test(stripped)) {
    try {
      const urlDecoded = decodeURIComponent(stripped);
      expanded += " " + urlDecoded.replace(/[\u200B-\u200D\uFEFF]/g, "").replace(/\s+/g, " ").toLowerCase();
    } catch {
      // Ignore malformed percent-encoding
    }
  }
  const b64Candidates = stripped.match(/[A-Za-z0-9+/]{16,}={0,2}/g) ?? [];
  for (const candidate of b64Candidates) {
    try {
      const decoded = Buffer.from(candidate, "base64").toString("utf-8");
      if (/^[\x20-\x7e\r\n\t]+$/.test(decoded)) {
        expanded +=
          " " +
          decoded
            .replace(/[\u200B-\u200D\uFEFF]/g, "")
            .replace(/\s+/g, " ")
            .toLowerCase();
      }
    } catch {
      // Ignore non-base64 tokens
    }
  }
  return expanded;
}

export interface MCPPolicyGuardOptions {
  policyPath?: string;
  maxAuditEntries?: number;
  maxConsumedNonces?: number;
}

export class MCPPolicyGuard {
  private readonly config: PolicyConfig;
  private readonly maxAuditEntries: number;
  private readonly maxConsumedNonces: number;
  private readonly mutatingCallTimestamps = new Map<string, number[]>();
  private readonly consumedHitlNonces = new Map<string, number>();
  public readonly auditLog: Array<{ timestamp: string; toolName: string; decision: PolicyDecision }> = [];

  constructor(policyPathOrOptions?: string | MCPPolicyGuardOptions) {
    const opts: MCPPolicyGuardOptions =
      typeof policyPathOrOptions === "string"
        ? { policyPath: policyPathOrOptions }
        : policyPathOrOptions ?? {};
    this.maxAuditEntries = opts.maxAuditEntries ?? DEFAULT_MAX_AUDIT_ENTRIES;
    this.maxConsumedNonces = opts.maxConsumedNonces ?? DEFAULT_MAX_CONSUMED_NONCES;
    const localPolicy = path.resolve(__dirname, "policy.yaml");
    const distFallback = path.resolve(__dirname, "..", "..", "mcp-governance", "policy.yaml");
    const resolved = opts.policyPath ?? (fs.existsSync(localPolicy) ? localPolicy : distFallback);
    const raw = fs.readFileSync(resolved, "utf-8");
    this.config = yaml.load(raw) as PolicyConfig;
  }

  public resetRateLimits(): void {
    this.mutatingCallTimestamps.clear();
    this.consumedHitlNonces.clear();
  }

  public resetAuditLog(): void {
    this.auditLog.length = 0;
  }

  private getBlockedPatterns(ruleId = "PROMPT_INJECTION_EGRESS_FILTER"): string[] {
    const rule = this.config.rules.find((r) => r.id === ruleId);
    return rule?.block_patterns ?? [];
  }

  public evaluate(req: MCPToolCallRequest): PolicyDecision {
    const method = req.httpMethod.toUpperCase();
    const contextRule = this.config.rules.find((r) => r.id === "CONTEXT_MANIPULATION_GUARD");
    const maxPayloadChars = contextRule?.max_payload_chars ?? 8192;
    const rawSize = JSON.stringify(req).length;
    if (rawSize > maxPayloadChars) {
      return this.record(req.toolName, {
        allowed: false,
        statusCode: 413,
        code: "POLICY_CONTEXT_MANIPULATION_BLOCKED",
        reason: `Request size (${rawSize} chars) exceeds CONTEXT_MANIPULATION_GUARD limit (${maxPayloadChars})`,
      });
    }

    const patterns = this.getBlockedPatterns("PROMPT_INJECTION_EGRESS_FILTER");
    const maliciousPatterns = this.getBlockedPatterns("MALICIOUS_CODE_GEN_FILTER");

    const inspectedIngress = expandNormalizedAndBase64(
      JSON.stringify({
        toolName: req.toolName,
        targetPath: req.targetPath,
        payload: req.payload ?? null,
        oasDescription: req.oasDescription ?? "",
      })
    );

    for (const pattern of maliciousPatterns) {
      if (inspectedIngress.includes(pattern.toLowerCase())) {
        return this.record(req.toolName, {
          allowed: false,
          statusCode: 403,
          code: "POLICY_MALICIOUS_CODE_BLOCKED",
          reason: `Blocked malicious code generation pattern matching '${pattern}'`,
        });
      }
    }

    for (const pattern of patterns) {
      if (inspectedIngress.includes(pattern.toLowerCase())) {
        return this.record(req.toolName, {
          allowed: false,
          statusCode: 403,
          code: "POLICY_PROMPT_INJECTION_BLOCKED",
          reason: `Blocked adversarial ingress pattern matching '${pattern}'`,
        });
      }
    }

    const mutatingRule = this.config.rules.find(
      (r) => r.id === "STATE_MUTATING_HITL_GATE"
    );
    const mutatingMethods = mutatingRule?.http_methods ?? ["POST", "PUT", "PATCH", "DELETE"];

    if (mutatingMethods.includes(method)) {
      const caller = req.callerId ?? "default-agent";
      const now = Date.now();
      const windowMs = 60_000;
      const recent = (this.mutatingCallTimestamps.get(caller) ?? []).filter(
        (ts) => now - ts < windowMs
      );
      const limit = mutatingRule?.max_calls_per_minute ?? 10;
      if (recent.length >= limit) {
        return this.record(req.toolName, {
          allowed: false,
          statusCode: 429,
          code: "POLICY_RATE_LIMIT",
          reason: `Exceeded ${limit} mutating MCP calls/minute for caller ${caller}`,
        });
      }
      recent.push(now);
      this.mutatingCallTimestamps.set(caller, recent);

      if (mutatingRule?.require_hitl) {
        const hitlCheck = parseAndVerifyHitlApproval(
          req.hitlApprovalToken,
          req.toolName,
          req.targetPath,
          method
        );
        if (!hitlCheck.valid || !hitlCheck.nonce || hitlCheck.expSec === undefined) {
          return this.record(req.toolName, {
            allowed: false,
            statusCode: 403,
            code: "POLICY_HITL_REQUIRED",
            reason:
              hitlCheck.reason ??
              `Mutating method ${method} on ${req.targetPath} requires valid HITL approval`,
          });
        }
        const nowSec = Math.floor(Date.now() / 1000);
        for (const [k, exp] of this.consumedHitlNonces.entries()) {
          if (exp < nowSec) this.consumedHitlNonces.delete(k);
        }
        if (this.consumedHitlNonces.has(hitlCheck.nonce)) {
          return this.record(req.toolName, {
            allowed: false,
            statusCode: 403,
            code: "POLICY_HITL_REPLAY_BLOCKED",
            reason: `HITL approval nonce '${hitlCheck.nonce}' has already been consumed`,
          });
        }
        this.consumedHitlNonces.set(hitlCheck.nonce, hitlCheck.expSec);
        while (this.consumedHitlNonces.size > this.maxConsumedNonces) {
          const oldestKey = this.consumedHitlNonces.keys().next().value;
          if (oldestKey === undefined) break;
          this.consumedHitlNonces.delete(oldestKey);
        }
      }
    }

    return this.record(req.toolName, {
      allowed: true,
      statusCode: 200,
      code: "POLICY_ALLOWED",
      reason: `Method ${method} permitted under ${this.config.enforcement_mode}`,
    });
  }

  public evaluateEgressResponse(toolName: string, responseBody: unknown): PolicyDecision {
    if (responseBody === undefined || responseBody === null) {
      return { allowed: true, statusCode: 200, code: "POLICY_ALLOWED", reason: "No egress payload" };
    }
    const serialized = JSON.stringify(responseBody);
    const contextRule = this.config.rules.find((r) => r.id === "CONTEXT_MANIPULATION_GUARD");
    const maxPayloadChars = contextRule?.max_payload_chars ?? 8192;
    if (serialized.length > maxPayloadChars) {
      return this.record(toolName, {
        allowed: false,
        statusCode: 413,
        code: "POLICY_CONTEXT_MANIPULATION_BLOCKED",
        reason: `Egress payload size (${serialized.length} chars) exceeds CONTEXT_MANIPULATION_GUARD limit (${maxPayloadChars})`,
      });
    }
    const patterns = this.getBlockedPatterns("PROMPT_INJECTION_EGRESS_FILTER");
    const maliciousPatterns = this.getBlockedPatterns("MALICIOUS_CODE_GEN_FILTER");
    const inspectedEgress = expandNormalizedAndBase64(serialized);
    for (const pattern of maliciousPatterns) {
      if (inspectedEgress.includes(pattern.toLowerCase())) {
        return this.record(toolName, {
          allowed: false,
          statusCode: 403,
          code: "POLICY_MALICIOUS_CODE_BLOCKED",
          reason: `Blocked malicious code pattern in HTTP response matching '${pattern}'`,
        });
      }
    }
    for (const pattern of patterns) {
      if (inspectedEgress.includes(pattern.toLowerCase())) {
        return this.record(toolName, {
          allowed: false,
          statusCode: 403,
          code: "POLICY_INDIRECT_INJECTION_BLOCKED",
          reason: `Blocked indirect prompt injection in HTTP response matching '${pattern}'`,
        });
      }
    }
    return { allowed: true, statusCode: 200, code: "POLICY_ALLOWED", reason: "Egress sanitized" };
  }

  private record(toolName: string, decision: PolicyDecision): PolicyDecision {
    if (this.auditLog.length >= this.maxAuditEntries) {
      this.auditLog.splice(0, this.auditLog.length - this.maxAuditEntries + 1);
    }
    this.auditLog.push({
      timestamp: new Date().toISOString(),
      toolName,
      decision,
    });
    return decision;
  }
}
