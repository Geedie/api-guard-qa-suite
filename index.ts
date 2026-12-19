export {
  MCPPolicyGuard,
  parseAndVerifyHitlApproval,
  signHitlApproval,
  verifyHitlApproval,
  type HitlVerificationResult,
  type MCPPolicyGuardOptions,
  type MCPToolCallRequest,
  type PolicyConfig,
  type PolicyDecision,
  type PolicyRule,
  type SignHitlOptions,
} from "./mcp-governance/proxy-guard.js";

export {
  createMcpGuardMiddleware,
  type McpGuardMiddlewareOptions,
} from "./mcp-governance/express-middleware.js";

export {
  SECRET_REGEXES,
  scanDirectoryForSecrets,
  type SecretScanResult,
  type SecretViolation,
} from "./mcp-governance/secret-scanner.js";

export { otelTraceMiddleware, spanExporter } from "./sut/otel-middleware.js";
export { createSutApp } from "./sut/server.js";
