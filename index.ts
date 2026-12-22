export {
  MCPPolicyGuard,
  computePayloadHash,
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
  type VerifyHitlOptions,
} from "./mcp-governance/proxy-guard.js";

export {
  inferMethodFromToolName,
  processClientJsonRpcMessage,
  processUpstreamJsonRpcMessage,
  startMcpStdioProxy,
  type ClientInterceptionResult,
  type JsonRpcMessage,
  type UpstreamInterceptionResult,
} from "./mcp-governance/mcp-stdio-proxy.js";

export {
  createMcpGuardMiddleware,
  type McpGuardMiddlewareOptions,
} from "./mcp-governance/express-middleware.js";

export {
  SECRET_REGEXES,
  SECRET_RULES,
  buildSecretSarif,
  scanDirectoryForSecrets,
  type SecretPatternRule,
  type SecretScanResult,
  type SecretViolation,
} from "./mcp-governance/secret-scanner.js";

export {
  BoundedInMemorySpanExporter,
  createOtelMiddleware,
  otelTraceMiddleware,
  spanExporter,
} from "./sut/otel-middleware.js";
export { createSutApp, type SutAppOptions } from "./sut/server.js";
export {
  createRateLimitMiddleware,
  createSecurityHeadersMiddleware,
  timingSafeStringEqual,
  type RateLimitMiddlewareOptions,
} from "./sut/security-middleware.js";
export {
  formatOcsfAuditEvent,
  isValidLuhn,
  redactSensitiveData,
  type DlpRedactionEntry,
  type DlpRedactionResult,
  type RedactSensitiveDataOptions,
} from "./mcp-governance/dlp-redactor.js";

export {
  computeToolFingerprint,
  createToolLockFile,
  loadToolLockFile,
  verifyToolsAgainstLock,
  type McpToolDefinition,
  type McpToolLockEntry,
  type McpToolLockFile,
  type ToolLockVerificationResult,
} from "./mcp-governance/tool-lock.js";

export {
  createMcpHttpProxyApp,
  startMcpHttpProxy,
  type McpHttpProxyOptions,
} from "./mcp-governance/mcp-http-proxy.js";

export {
  buildPrSummaryMarkdown,
  STICKY_PR_MARKER,
  writePrSummaryMarkdown,
  type PrSummaryOptions,
} from "./scripts/pr-summary.js";

export {
  checkSpecDrift,
  extractExpressRoutes,
  extractOpenApiRoutes,
  type SpecDriftOptions,
  type SpecDriftReport,
} from "./scripts/spec-drift-checker.js";
