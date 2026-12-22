import type { PolicyDecision } from "./proxy-guard.js";

export interface DlpRedactionEntry {
  type: string;
  count: number;
  path: string;
}

export interface DlpRedactionResult {
  sanitized: unknown;
  redactions: DlpRedactionEntry[];
  totalRedactions: number;
}

export interface RedactSensitiveDataOptions {
  extraPatterns?: Array<{ type: string; regex: RegExp }>;
}

const JWT_RE = /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+)?/g;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._-]{16,}/gi;
const AWS_KEY_RE = /\bAKIA[0-9A-Z]{16}\b/g;
const GITHUB_TOKEN_RE = /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g;
const API_KEY_TOKEN_RE = /\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35})\b/g;
const PEM_KEY_RE = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const US_SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;
const CREDIT_CARD_RE = /\b(?:\d[ -]*?){13,19}\b/g;
const CONTEXTUAL_GOV_ID_KEY_RE = /cccd|cmnd|national.?id|citizen.?id|id.?number/i;
const INLINE_GOV_ID_RE = /\b(?:cccd|cmnd|national[_\s-]?id|citizen[_\s-]?id|id[_\s-]?number)\s*[:=]\s*(\d{12})\b/gi;
const TWELVE_DIGITS_RE = /\b\d{12}\b/g;

export function isValidLuhn(digits: string): boolean {
  const clean = digits.replace(/[^0-9]/g, "");
  if (clean.length < 13 || clean.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = clean.length - 1; i >= 0; i--) {
    let d = clean.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function redactStringValue(
  input: string,
  fieldPath: string,
  keyName: string,
  extraPatterns: Array<{ type: string; regex: RegExp }>,
  counts: Map<string, number>
): string {
  let out = input;

  const applyPattern = (regex: RegExp, type: string, replacement: string): void => {
    const flags = regex.flags.includes("g") ? regex.flags : `${regex.flags}g`;
    const re = new RegExp(regex.source, flags);
    out = out.replace(re, () => {
      counts.set(type, (counts.get(type) ?? 0) + 1);
      return replacement;
    });
  };

  applyPattern(PEM_KEY_RE, "SECRET", "[REDACTED:SECRET]");
  applyPattern(JWT_RE, "JWT", "[REDACTED:JWT]");
  applyPattern(BEARER_RE, "SECRET", "[REDACTED:SECRET]");
  applyPattern(AWS_KEY_RE, "SECRET", "[REDACTED:SECRET]");
  applyPattern(GITHUB_TOKEN_RE, "SECRET", "[REDACTED:SECRET]");
  applyPattern(API_KEY_TOKEN_RE, "SECRET", "[REDACTED:SECRET]");
  applyPattern(EMAIL_RE, "EMAIL", "[REDACTED:EMAIL]");

  out = out.replace(CREDIT_CARD_RE, (match) => {
    const digits = match.replace(/[^0-9]/g, "");
    if (isValidLuhn(digits)) {
      counts.set("CREDIT_CARD", (counts.get("CREDIT_CARD") ?? 0) + 1);
      return "[REDACTED:CREDIT_CARD]";
    }
    return match;
  });

  applyPattern(US_SSN_RE, "GOV_ID", "[REDACTED:GOV_ID]");

  if (CONTEXTUAL_GOV_ID_KEY_RE.test(keyName)) {
    applyPattern(TWELVE_DIGITS_RE, "GOV_ID", "[REDACTED:GOV_ID]");
  } else {
    out = out.replace(INLINE_GOV_ID_RE, (full, idDigits: string) => {
      counts.set("GOV_ID", (counts.get("GOV_ID") ?? 0) + 1);
      return full.replace(idDigits, "[REDACTED:GOV_ID]");
    });
  }

  for (const extra of extraPatterns) {
    applyPattern(extra.regex, extra.type, `[REDACTED:${extra.type}]`);
  }

  if (counts.size > 0 && fieldPath === "") {
    return out;
  }
  return out;
}

export function redactSensitiveData(
  value: unknown,
  options?: RedactSensitiveDataOptions
): DlpRedactionResult {
  const redactions: DlpRedactionEntry[] = [];
  const extraPatterns = options?.extraPatterns ?? [];
  const seen = new WeakMap<object, unknown>();

  const walk = (node: unknown, currentPath: string, keyName: string): unknown => {
    if (node === null || node === undefined) return node;
    if (typeof node === "string") {
      const counts = new Map<string, number>();
      const sanitizedStr = redactStringValue(node, currentPath, keyName, extraPatterns, counts);
      for (const [type, count] of counts.entries()) {
        redactions.push({ type, count, path: currentPath || "$" });
      }
      return sanitizedStr;
    }
    if (typeof node !== "object") return node;
    if (seen.has(node)) {
      return seen.get(node);
    }
    if (Array.isArray(node)) {
      const arr: unknown[] = [];
      seen.set(node, arr);
      for (let i = 0; i < node.length; i++) {
        arr.push(walk(node[i], `${currentPath}[${i}]`, keyName));
      }
      return arr;
    }
    const obj: Record<string, unknown> = {};
    seen.set(node, obj);
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      const childPath = currentPath ? `${currentPath}.${k}` : k;
      obj[k] = walk(v, childPath, k);
    }
    return obj;
  };

  const sanitized = walk(value, "$", "");
  const totalRedactions = redactions.reduce((acc, r) => acc + r.count, 0);
  return { sanitized, redactions, totalRedactions };
}

export function formatOcsfAuditEvent(entry: {
  timestamp: string;
  toolName: string;
  callerId?: string;
  decision: PolicyDecision;
  redactions?: number;
}): Record<string, unknown> {
  const blocked = !entry.decision.allowed;
  const severityId = blocked ? 4 : entry.redactions && entry.redactions > 0 ? 3 : 1;
  const severity = blocked ? "High" : entry.redactions && entry.redactions > 0 ? "Medium" : "Informational";

  return {
    class_uid: 2001,
    class_name: "Security Finding",
    category_uid: 2,
    category_name: "Findings",
    time: entry.timestamp,
    severity_id: severityId,
    severity,
    action: blocked ? "Denied" : "Allowed",
    status_code: entry.decision.statusCode,
    finding_info: {
      uid: `${entry.decision.code}:${entry.toolName}`,
      title: entry.decision.code,
      desc: entry.decision.reason,
    },
    actor: {
      user: {
        name: entry.callerId ?? "mcp-client",
      },
    },
    resources: [
      {
        type: "mcp_tool",
        name: entry.toolName,
      },
    ],
    metadata: {
      product: {
        name: "api-guard-mcp-proxy",
        vendor_name: "api-guard-qa-suite",
      },
      version: "1.1.0",
      redactions: entry.redactions ?? 0,
      ...(entry.decision.warnings ? { warnings: entry.decision.warnings } : {}),
    },
  };
}
