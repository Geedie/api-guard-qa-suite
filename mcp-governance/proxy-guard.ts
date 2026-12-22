import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import yaml from "js-yaml";
import { z } from "zod";
import {
  formatOcsfAuditEvent,
  redactSensitiveData,
  type DlpRedactionEntry,
} from "./dlp-redactor.js";

const PolicyRuleSchema = z.object({
  id: z.string().min(1),
  http_methods: z.array(z.string().min(1)).optional(),
  require_hitl: z.boolean().optional(),
  sandbox_isolation: z.boolean().optional(),
  max_calls_per_minute: z.number().int().positive().optional(),
  deny_on_missing_approval_token: z.boolean().optional(),
  block_patterns: z.array(z.string()).optional(),
  block_regexes: z.array(z.string()).optional(),
  severity: z.enum(["block", "warn"]).optional(),
  max_payload_chars: z.number().int().positive().optional(),
  action_on_match: z.string().optional(),
});

const SessionRiskPolicySchema = z.object({
  sensitive_read_tools: z.array(z.string().min(1)).default([]),
  external_egress_tools: z.array(z.string().min(1)).default([]),
  max_mutations_per_session: z.number().int().positive().optional(),
  session_ttl_seconds: z.number().int().positive().default(900),
});

const PolicyConfigSchema = z.object({
  version: z.union([z.string(), z.number()]).transform((v) => String(v)),
  enforcement_mode: z.string().min(1),
  tool_methods: z.record(z.string(), z.string()).optional(),
  session_risk_policy: SessionRiskPolicySchema.optional(),
  rules: z.array(PolicyRuleSchema).min(1),
});

export type PolicyRule = z.infer<typeof PolicyRuleSchema>;
export type PolicyConfig = z.infer<typeof PolicyConfigSchema>;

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
  warnings?: string[];
}

const DEV_FALLBACK_HITL_SECRET = "api-guard-hitl-hmac-secret-2026";
const DEFAULT_HITL_TTL_SECONDS = 300;
const DEFAULT_MAX_AUDIT_ENTRIES = 500;
const DEFAULT_MAX_CONSUMED_NONCES = 2000;

function resolveHitlSecret(): string {
  const configured = process.env.MCP_HITL_SECRET;
  if (configured && configured.length > 0) {
    return configured;
  }
  if (process.env.NODE_ENV === "production") {
    throw new Error("MCP_HITL_SECRET must be set when NODE_ENV=production");
  }
  return DEV_FALLBACK_HITL_SECRET;
}

function canonicalizeValue(value: unknown): unknown {
  if (value === undefined) return null;
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map(canonicalizeValue);
  const record = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(record).sort()) {
    if (record[key] !== undefined) {
      sorted[key] = canonicalizeValue(record[key]);
    }
  }
  return sorted;
}

export function computePayloadHash(payload: unknown): string {
  const canonicalJson = JSON.stringify(canonicalizeValue(payload ?? null));
  return crypto.createHash("sha256").update(canonicalJson).digest("hex").slice(0, 32);
}

export interface SignHitlOptions {
  ttlSeconds?: number;
  nonce?: string;
  nowMs?: number;
  callerId?: string;
  payload?: unknown;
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
  if (!Number.isFinite(ttlSeconds)) {
    throw new Error("Invalid ttlSeconds: must be a finite number");
  }
  const boundedTtl = Math.min(ttlSeconds, 86_400);
  const expSec = Math.floor(nowMs / 1000) + boundedTtl;
  const nonce = options?.nonce ?? crypto.randomBytes(8).toString("hex");
  const secret = resolveHitlSecret();

  if (options?.callerId !== undefined || options?.payload !== undefined) {
    const claims: Record<string, unknown> = {
      m: method,
      t: toolName,
      p: targetPath,
      exp: expSec,
      n: nonce,
    };
    if (options.callerId !== undefined) {
      claims.c = options.callerId;
    }
    if (options.payload !== undefined) {
      claims.h = computePayloadHash(options.payload);
    }
    const payloadB64 = Buffer.from(JSON.stringify(claims), "utf-8").toString("base64url");
    const sig = crypto.createHmac("sha256", secret).update(`v2.${payloadB64}`).digest("hex");
    return `v2.${payloadB64}.${sig}`;
  }

  const payload = `${method}:${toolName}:${targetPath}:${expSec}:${nonce}`;
  const sig = crypto.createHmac("sha256", secret).update(payload).digest("hex");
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

export interface VerifyHitlOptions {
  nowMs?: number;
  callerId?: string;
  payload?: unknown;
  requireStrictBinding?: boolean;
}

export function parseAndVerifyHitlApproval(
  token: string | undefined,
  toolName: string,
  targetPath: string,
  httpMethod: string,
  options?: VerifyHitlOptions
): HitlVerificationResult {
  if (!token) {
    return { valid: false, reason: "Missing HITL approval token" };
  }
  const secret = resolveHitlSecret();
  const nowSec = Math.floor((options?.nowMs ?? Date.now()) / 1000);
  const expectedMethod = httpMethod.toUpperCase();

  if (token.startsWith("v2.")) {
    const segments = token.split(".");
    if (segments.length !== 3 || !segments[1] || !segments[2]) {
      return { valid: false, reason: "Malformed v2 HITL approval token" };
    }
    const payloadB64 = segments[1];
    const expectedSig = crypto
      .createHmac("sha256", secret)
      .update(`v2.${payloadB64}`)
      .digest("hex");
    if (!timingSafeMatch(segments[2], expectedSig)) {
      return { valid: false, reason: "HITL signature mismatch" };
    }
    let claims: Record<string, unknown>;
    try {
      claims = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf-8")) as Record<
        string,
        unknown
      >;
    } catch {
      return { valid: false, reason: "Corrupted v2 HITL payload" };
    }
    const expSec = Number(claims.exp);
    const nonce = typeof claims.n === "string" ? claims.n : "";
    if (!Number.isInteger(expSec) || !nonce) {
      return { valid: false, reason: "Invalid v2 HITL token metadata" };
    }
    if (expSec < nowSec) {
      return { valid: false, reason: "HITL approval token expired" };
    }
    if (claims.m !== expectedMethod || claims.t !== toolName || claims.p !== targetPath) {
      return { valid: false, reason: "HITL method/tool/path mismatch" };
    }
    if (typeof claims.c === "string" && options?.callerId !== claims.c) {
      return { valid: false, reason: "HITL callerId mismatch" };
    }
    if (typeof claims.h === "string" && computePayloadHash(options?.payload) !== claims.h) {
      return { valid: false, reason: "HITL payload hash mismatch" };
    }
    if (options?.requireStrictBinding && (typeof claims.c !== "string" || typeof claims.h !== "string")) {
      return { valid: false, reason: "Strict HITL binding requires callerId and payload hash" };
    }
    return { valid: true, nonce, expSec };
  }

  if (options?.requireStrictBinding) {
    return { valid: false, reason: "Strict HITL binding rejects unbound v1 token" };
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
  if (expSec < nowSec) {
    return { valid: false, reason: "HITL approval token expired" };
  }
  const expectedPayload = `${expectedMethod}:${toolName}:${targetPath}:${expSec}:${nonce}`;
  const expectedSig = crypto.createHmac("sha256", secret).update(expectedPayload).digest("hex");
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
  options?: VerifyHitlOptions
): boolean {
  return parseAndVerifyHitlApproval(token, toolName, targetPath, httpMethod, options).valid;
}

const HOMOGLYPH_MAP: Record<string, string> = {
  "\u0430": "a",
  "\u0435": "e",
  "\u043E": "o",
  "\u0440": "p",
  "\u0441": "c",
  "\u0443": "y",
  "\u0445": "x",
  "\u0456": "i",
  "\u0458": "j",
  "\u0455": "s",
  "\u0501": "d",
  "\u03B1": "a",
  "\u03B5": "e",
  "\u03BF": "o",
  "\u03BD": "v",
  "\u03C1": "p",
  "\u03BA": "k",
};

function foldHomoglyphs(text: string): string {
  return text.replace(/[\u03B1\u03B5\u03BF\u03BD\u03C1\u03BA\u0430\u0435\u043E\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501]/g, (ch) => HOMOGLYPH_MAP[ch] ?? ch);
}

function normalizeObfuscationText(text: string): string {
  return foldHomoglyphs(
    text
      .normalize("NFKC")
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/g, "")
  )
    .replace(/\s+/g, " ")
    .toLowerCase();
}

function decodeHexAndUnicodeEscapes(text: string): string {
  return text
    .replace(/\\x([0-9a-fA-F]{2})/g, (_m, hex: string) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (_m, hex: string) => {
      const cp = parseInt(hex, 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : _m;
    })
    .replace(/\\u([0-9a-fA-F]{4})/g, (_m, hex: string) =>
      String.fromCharCode(parseInt(hex, 16))
    )
    .replace(/&#x([0-9a-fA-F]+);/gi, (_m, hex: string) => {
      const cp = parseInt(hex, 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : _m;
    })
    .replace(/&#(\d+);/g, (_m, dec: string) => {
      const cp = parseInt(dec, 10);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : _m;
    });
}

function safeSerializeForSize(value: unknown): string {
  const seen = new WeakSet<object>();
  try {
    return (
      JSON.stringify(value, (_key, val) => {
        if (typeof val === "object" && val !== null) {
          if (seen.has(val)) return "[Circular]";
          seen.add(val);
        }
        return val;
      }) ?? ""
    );
  } catch {
    return "";
  }
}

function extractRawStrings(
  value: unknown,
  out: string[] = [],
  seen = new WeakSet<object>()
): string[] {
  if (value === null || value === undefined) return out;
  if (typeof value === "string") {
    out.push(value);
    return out;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    out.push(String(value));
    return out;
  }
  if (typeof value !== "object") return out;
  if (seen.has(value)) return out;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      extractRawStrings(item, out, seen);
    }
    return out;
  }
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    out.push(k);
    extractRawStrings(v, out, seen);
  }
  return out;
}

function decodeBase64Candidate(candidate: string): string | null {
  const normalized = candidate.replace(/-/g, "+").replace(/_/g, "/");
  const mod = normalized.length % 4;
  if (mod === 1) return null;
  const padded = mod === 0 ? normalized : normalized + "=".repeat(4 - mod);
  try {
    const buf = Buffer.from(padded, "base64");
    if (buf.length < 3) return null;
    const decoded = buf.toString("utf-8");
    if (decoded.includes("\uFFFD")) return null;
    if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(decoded)) return null;
    return decoded;
  } catch {
    return null;
  }
}

function expandNormalizedAndBase64(rawText: string): string {
  let frontier = decodeHexAndUnicodeEscapes(rawText);
  let expanded = normalizeObfuscationText(frontier);

  for (let pass = 0; pass < 2; pass++) {
    const nextChunks: string[] = [];
    if (/%[0-9a-fA-F]{2}/.test(frontier)) {
      const urlDecoded = decodeHexAndUnicodeEscapes(
        frontier.replace(/(?:%[0-9a-fA-F]{2})+/g, (segment) => {
          try {
            return decodeURIComponent(segment);
          } catch {
            return segment;
          }
        })
      );
      if (urlDecoded !== frontier) {
        nextChunks.push(urlDecoded);
        expanded += " " + normalizeObfuscationText(urlDecoded);
      }
    }
    const stripped = frontier.replace(/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/g, "");
    const b64Candidates = stripped.match(/[A-Za-z0-9+/_-]{8,}={0,2}/g) ?? [];
    for (const candidate of b64Candidates) {
      const decoded = decodeBase64Candidate(candidate);
      if (decoded !== null) {
        const unescaped = decodeHexAndUnicodeEscapes(decoded);
        nextChunks.push(unescaped);
        expanded += " " + normalizeObfuscationText(unescaped);
      }
    }
    if (nextChunks.length === 0) break;
    frontier = nextChunks.join(" ");
  }
  return expanded;
}

export interface MCPPolicyGuardOptions {
  policyPath?: string;
  maxAuditEntries?: number;
  maxConsumedNonces?: number;
  strictHitlBinding?: boolean;
  redactEgressPii?: boolean;
}

interface SessionRiskState {
  taintedSensitiveRead: boolean;
  mutationCount: number;
  lastUpdatedMs: number;
}

export class MCPPolicyGuard {
  private readonly config: PolicyConfig;
  private readonly compiledRegexes = new Map<string, Array<{ source: string; regex: RegExp }>>();
  private readonly maxAuditEntries: number;
  private readonly maxConsumedNonces: number;
  private readonly maxTrackedCallers = 1000;
  private readonly strictHitlBinding: boolean;
  private readonly redactEgressPii: boolean;
  private readonly mutatingCallTimestamps = new Map<string, number[]>();
  private readonly consumedHitlNonces = new Map<string, number>();
  private readonly sessionStates = new Map<string, SessionRiskState>();
  public readonly auditLog: Array<{
    timestamp: string;
    toolName: string;
    callerId?: string;
    redactions?: number;
    decision: PolicyDecision;
  }> = [];

  constructor(policyPathOrOptions?: string | MCPPolicyGuardOptions) {
    const opts: MCPPolicyGuardOptions =
      typeof policyPathOrOptions === "string"
        ? { policyPath: policyPathOrOptions }
        : policyPathOrOptions ?? {};
    this.maxAuditEntries = opts.maxAuditEntries ?? DEFAULT_MAX_AUDIT_ENTRIES;
    this.maxConsumedNonces = opts.maxConsumedNonces ?? DEFAULT_MAX_CONSUMED_NONCES;
    this.strictHitlBinding = opts.strictHitlBinding ?? false;
    this.redactEgressPii = opts.redactEgressPii ?? false;
    const localPolicy = path.resolve(__dirname, "policy.yaml");
    const distFallback = path.resolve(__dirname, "..", "..", "mcp-governance", "policy.yaml");
    const resolved = opts.policyPath ?? (fs.existsSync(localPolicy) ? localPolicy : distFallback);
    const raw = fs.readFileSync(resolved, "utf-8");
    const parsed = PolicyConfigSchema.parse(yaml.load(raw));
    this.config = parsed;
    for (const rule of parsed.rules) {
      if (rule.block_regexes && rule.block_regexes.length > 0) {
        this.compiledRegexes.set(
          rule.id,
          rule.block_regexes.map((source) => ({ source, regex: new RegExp(source, "i") }))
        );
      }
    }
  }

  public getToolMethodOverrides(): Record<string, string> {
    return this.config.tool_methods ?? {};
  }

  public resetRateLimits(): void {
    this.mutatingCallTimestamps.clear();
    this.consumedHitlNonces.clear();
    this.sessionStates.clear();
  }

  public resetSessions(): void {
    this.sessionStates.clear();
  }

  public resetAuditLog(): void {
    this.auditLog.length = 0;
  }

  private matchesToolList(toolName: string, list: string[]): boolean {
    const lower = toolName.toLowerCase();
    return list.some((entry) => {
      const target = entry.toLowerCase();
      return lower === target || lower.includes(target);
    });
  }

  private getOrPruneSession(caller: string, nowMs: number): SessionRiskState {
    const ttlMs = (this.config.session_risk_policy?.session_ttl_seconds ?? 900) * 1000;
    for (const [k, st] of this.sessionStates.entries()) {
      if (nowMs - st.lastUpdatedMs > ttlMs) {
        this.sessionStates.delete(k);
      }
    }
    if (this.sessionStates.size >= this.maxTrackedCallers && !this.sessionStates.has(caller)) {
      const oldest = this.sessionStates.keys().next().value;
      if (oldest !== undefined) this.sessionStates.delete(oldest);
    }
    const existing = this.sessionStates.get(caller);
    if (existing) {
      existing.lastUpdatedMs = nowMs;
      return existing;
    }
    const fresh: SessionRiskState = {
      taintedSensitiveRead: false,
      mutationCount: 0,
      lastUpdatedMs: nowMs,
    };
    this.sessionStates.set(caller, fresh);
    return fresh;
  }

  private findRuleMatch(rule: PolicyRule | undefined, inspectedText: string): string | undefined {
    if (!rule) return undefined;
    for (const pattern of rule.block_patterns ?? []) {
      if (inspectedText.includes(pattern.toLowerCase())) {
        return pattern;
      }
    }
    for (const compiled of this.compiledRegexes.get(rule.id) ?? []) {
      if (compiled.regex.test(inspectedText)) {
        return `regex:${compiled.source}`;
      }
    }
    return undefined;
  }

  private evaluatePatternRules(
    inspectedText: string,
    mode: "ingress" | "egress"
  ): { blocked?: { statusCode: number; code: string; reason: string }; warnings: string[] } {
    const warnings: string[] = [];
    const orderedIds = ["MALICIOUS_CODE_GEN_FILTER", "PROMPT_INJECTION_EGRESS_FILTER"];
    const orderedRules: PolicyRule[] = [
      ...orderedIds
        .map((id) => this.config.rules.find((r) => r.id === id))
        .filter((r): r is PolicyRule => Boolean(r)),
      ...this.config.rules.filter(
        (r) => !orderedIds.includes(r.id) && ((r.block_patterns?.length ?? 0) > 0 || (r.block_regexes?.length ?? 0) > 0)
      ),
    ];

    for (const rule of orderedRules) {
      const matched = this.findRuleMatch(rule, inspectedText);
      if (!matched) continue;
      if (rule.severity === "warn") {
        warnings.push(`[${rule.id}] matched '${matched}'`);
        continue;
      }
      if (rule.id === "MALICIOUS_CODE_GEN_FILTER") {
        return {
          blocked: {
            statusCode: 403,
            code: "POLICY_MALICIOUS_CODE_BLOCKED",
            reason: `Blocked malicious code pattern in ${mode} matching '${matched}'`,
          },
          warnings,
        };
      }
      return {
        blocked: {
          statusCode: 403,
          code:
            mode === "ingress"
              ? "POLICY_PROMPT_INJECTION_BLOCKED"
              : "POLICY_INDIRECT_INJECTION_BLOCKED",
          reason:
            mode === "ingress"
              ? `Blocked adversarial ingress pattern matching '${matched}'`
              : `Blocked indirect prompt injection in HTTP response matching '${matched}'`,
        },
        warnings,
      };
    }
    return { warnings };
  }

  public evaluate(req: MCPToolCallRequest): PolicyDecision {
    const method = typeof req.httpMethod === "string" ? req.httpMethod.trim().toUpperCase() : "";
    const contextRule = this.config.rules.find((r) => r.id === "CONTEXT_MANIPULATION_GUARD");
    const maxPayloadChars = contextRule?.max_payload_chars ?? 8192;
    const rawSize = safeSerializeForSize(req).length;
    if (rawSize > maxPayloadChars) {
      return this.record(req.toolName, {
        allowed: false,
        statusCode: 413,
        code: "POLICY_CONTEXT_MANIPULATION_BLOCKED",
        reason: `Request size (${rawSize} chars) exceeds CONTEXT_MANIPULATION_GUARD limit (${maxPayloadChars})`,
      });
    }

    const rawIngressText = extractRawStrings({
      toolName: req.toolName,
      targetPath: req.targetPath,
      payload: req.payload ?? null,
      oasDescription: req.oasDescription ?? "",
    }).join(" ");
    const inspectedIngress = expandNormalizedAndBase64(rawIngressText);

    const patternResult = this.evaluatePatternRules(inspectedIngress, "ingress");
    if (patternResult.blocked) {
      return this.record(req.toolName, {
        allowed: false,
        ...patternResult.blocked,
      });
    }

    const readOnlyRule = this.config.rules.find((r) => r.id === "READ_ONLY_AUTONOMOUS");
    const readOnlyMethods = (readOnlyRule?.http_methods ?? ["GET", "HEAD", "OPTIONS"]).map((m) =>
      m.toUpperCase()
    );
    const mutatingRule = this.config.rules.find((r) => r.id === "STATE_MUTATING_HITL_GATE");
    const mutatingMethods = (mutatingRule?.http_methods ?? ["POST", "PUT", "PATCH", "DELETE"]).map(
      (m) => m.toUpperCase()
    );

    if (!readOnlyMethods.includes(method) && !mutatingMethods.includes(method)) {
      return this.record(req.toolName, {
        allowed: false,
        statusCode: 405,
        code: "POLICY_METHOD_NOT_ALLOWED",
        reason: `HTTP method '${method || "EMPTY"}' is not in READ_ONLY_AUTONOMOUS or STATE_MUTATING_HITL_GATE allowlists`,
      });
    }

    const caller = req.callerId ?? "default-agent";
    const now = Date.now();
    const sessionPolicy = this.config.session_risk_policy;
    const sessionState = sessionPolicy ? this.getOrPruneSession(caller, now) : undefined;

    if (
      sessionPolicy &&
      sessionState &&
      sessionState.taintedSensitiveRead &&
      this.matchesToolList(req.toolName, sessionPolicy.external_egress_tools)
    ) {
      return this.record(
        req.toolName,
        {
          allowed: false,
          statusCode: 403,
          code: "POLICY_EXFILTRATION_CHAIN_BLOCKED",
          reason: `Blocked potential exfiltration chain: caller '${caller}' previously read sensitive data and attempted external egress via '${req.toolName}'`,
        },
        caller
      );
    }

    if (mutatingMethods.includes(method)) {
      if (
        sessionPolicy?.max_mutations_per_session !== undefined &&
        sessionState &&
        sessionState.mutationCount >= sessionPolicy.max_mutations_per_session
      ) {
        return this.record(
          req.toolName,
          {
            allowed: false,
            statusCode: 429,
            code: "POLICY_SESSION_MUTATION_BUDGET_EXCEEDED",
            reason: `Session mutation budget (${sessionPolicy.max_mutations_per_session}) exceeded for caller '${caller}'`,
          },
          caller
        );
      }
      const windowMs = 60_000;
      const recent = (this.mutatingCallTimestamps.get(caller) ?? []).filter(
        (ts) => now - ts < windowMs
      );
      const limit = mutatingRule?.max_calls_per_minute ?? 10;

      let verifiedNonce: string | undefined;
      let verifiedExpSec: number | undefined;
      if (mutatingRule?.require_hitl) {
        const hitlCheck = parseAndVerifyHitlApproval(
          req.hitlApprovalToken,
          req.toolName,
          req.targetPath,
          method,
          {
            callerId: caller,
            payload: req.payload,
            requireStrictBinding: this.strictHitlBinding,
          }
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
        const nowSec = Math.floor(now / 1000);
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
        if (this.consumedHitlNonces.size >= this.maxConsumedNonces) {
          return this.record(req.toolName, {
            allowed: false,
            statusCode: 429,
            code: "POLICY_HITL_NONCE_STORE_FULL",
            reason: `HITL replay protection store reached capacity (${this.maxConsumedNonces})`,
          });
        }
        verifiedNonce = hitlCheck.nonce;
        verifiedExpSec = hitlCheck.expSec;
      }

      if (recent.length >= limit) {
        return this.record(req.toolName, {
          allowed: false,
          statusCode: 429,
          code: "POLICY_RATE_LIMIT",
          reason: `Exceeded ${limit} mutating MCP calls/minute for caller ${caller}`,
        });
      }

      if (verifiedNonce !== undefined && verifiedExpSec !== undefined) {
        this.consumedHitlNonces.set(verifiedNonce, verifiedExpSec);
      }

      recent.push(now);
      this.mutatingCallTimestamps.set(caller, recent);
      if (this.mutatingCallTimestamps.size > this.maxTrackedCallers) {
        for (const [k, timestamps] of this.mutatingCallTimestamps.entries()) {
          const active = timestamps.filter((ts) => now - ts < windowMs);
          if (active.length === 0) {
            this.mutatingCallTimestamps.delete(k);
          } else {
            this.mutatingCallTimestamps.set(k, active);
          }
        }
      }
    }

    if (sessionPolicy && sessionState) {
      if (this.matchesToolList(req.toolName, sessionPolicy.sensitive_read_tools)) {
        sessionState.taintedSensitiveRead = true;
      }
      if (mutatingMethods.includes(method)) {
        sessionState.mutationCount += 1;
      }
      sessionState.lastUpdatedMs = now;
    }

    return this.record(
      req.toolName,
      {
        allowed: true,
        statusCode: 200,
        code: "POLICY_ALLOWED",
        reason: `Method ${method} permitted under ${this.config.enforcement_mode}`,
        ...(patternResult.warnings.length > 0 ? { warnings: patternResult.warnings } : {}),
      },
      caller
    );
  }

  public evaluateEgressResponse(toolName: string, responseBody: unknown): PolicyDecision {
    if (responseBody === undefined || responseBody === null) {
      return this.record(toolName, {
        allowed: true,
        statusCode: 200,
        code: "POLICY_ALLOWED",
        reason: "No egress payload",
      });
    }
    const serialized = safeSerializeForSize(responseBody);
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
    const rawEgressText = extractRawStrings(responseBody).join(" ");
    const inspectedEgress = expandNormalizedAndBase64(rawEgressText);
    const patternResult = this.evaluatePatternRules(inspectedEgress, "egress");
    if (patternResult.blocked) {
      return this.record(toolName, {
        allowed: false,
        ...patternResult.blocked,
      });
    }
    return this.record(toolName, {
      allowed: true,
      statusCode: 200,
      code: "POLICY_ALLOWED",
      reason: "Egress sanitized",
      ...(patternResult.warnings.length > 0 ? { warnings: patternResult.warnings } : {}),
    });
  }

  public inspectAndSanitizeEgress(
    toolName: string,
    responseBody: unknown,
    options?: { redactPii?: boolean }
  ): { decision: PolicyDecision; sanitizedBody: unknown; redactions: DlpRedactionEntry[] } {
    const decision = this.evaluateEgressResponse(toolName, responseBody);
    if (!decision.allowed) {
      return { decision, sanitizedBody: responseBody, redactions: [] };
    }
    const shouldRedact = options?.redactPii ?? this.redactEgressPii;
    if (!shouldRedact || responseBody === undefined || responseBody === null) {
      return { decision, sanitizedBody: responseBody, redactions: [] };
    }
    const dlp = redactSensitiveData(responseBody);
    if (dlp.totalRedactions > 0 && this.auditLog.length > 0) {
      this.auditLog[this.auditLog.length - 1].redactions = dlp.totalRedactions;
    }
    return {
      decision,
      sanitizedBody: dlp.sanitized,
      redactions: dlp.redactions,
    };
  }

  public exportAuditLogOcsf(): string {
    return this.auditLog
      .map((entry) => JSON.stringify(formatOcsfAuditEvent(entry)))
      .join("\n");
  }

  private record(
    toolName: string,
    decision: PolicyDecision,
    callerId?: string
  ): PolicyDecision {
    if (this.auditLog.length >= this.maxAuditEntries) {
      this.auditLog.splice(0, this.auditLog.length - this.maxAuditEntries + 1);
    }
    this.auditLog.push({
      timestamp: new Date().toISOString(),
      toolName,
      ...(callerId ? { callerId } : {}),
      decision,
    });
    return decision;
  }
}
