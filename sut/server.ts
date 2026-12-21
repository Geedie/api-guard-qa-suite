import fs from "node:fs";
import path from "node:path";
import express, { type NextFunction, type Request, type Response } from "express";
import jwt from "jsonwebtoken";
import { z } from "zod";
import { MCPPolicyGuard, type MCPToolCallRequest } from "../mcp-governance/proxy-guard.js";
import { createOtelMiddleware } from "./otel-middleware.js";
import {
  createRateLimitMiddleware,
  createSecurityHeadersMiddleware,
  timingSafeStringEqual,
} from "./security-middleware.js";

const SUT_VERSION = "1.0.0";

export interface AuthClaims {
  sub: string;
  role: "ADMIN" | "USER";
  tenantId: string;
}

interface AuthenticatedRequest extends Request {
  auth: AuthClaims;
}

interface UserRecord {
  id: string;
  username: string;
  password: string;
  role: "ADMIN" | "USER";
  tenantId: string;
  password_hash: string;
  internal_notes: string;
}

interface WorkspaceRecord {
  id: string;
  name: string;
  tenantId: string;
}

interface OrderRecord {
  id: string;
  workspaceId: string;
  tenantId: string;
  item: string;
  quantity: number;
  totalPrice: number;
  status: "CREATED" | "CANCELLED";
}

const DEV_FALLBACK_JWT_SECRET = "api-guard-local-dev-jwt-secret-2026";

function resolveJwtSecret(): string {
  const configured = process.env.SUT_JWT_SECRET;
  if (configured && configured.length > 0) {
    return configured;
  }
  if (process.env.NODE_ENV === "production") {
    throw new Error("SUT_JWT_SECRET must be set when NODE_ENV=production");
  }
  return DEV_FALLBACK_JWT_SECRET;
}

export interface SutAppOptions {
  enableTestEndpoints?: boolean;
  mcpApiKey?: string;
  maxAuditEntries?: number;
  strictHitlBinding?: boolean;
  policyPath?: string;
  guard?: MCPPolicyGuard;
  loginRateLimit?: { windowMs: number; maxRequests: number } | false;
}

const LoginBodySchema = z.object({
  username: z.string().min(1),
  password: z.string().min(1),
});

const WorkspaceBodySchema = z.object({
  name: z.string().trim().min(3).max(64),
});

const OrderBodySchema = z.object({
  workspaceId: z.string().min(1),
  item: z.string().trim().min(1),
  quantity: z.number().int().min(1).max(100),
});

const OrderPatchBodySchema = z.object({
  status: z.literal("CANCELLED"),
});

function canAccessTenant(auth: AuthClaims, resourceTenantId: string): boolean {
  return auth.role === "ADMIN" || resourceTenantId === auth.tenantId;
}

export function createSutApp(options?: SutAppOptions) {
  const app = express();
  app.disable("x-powered-by");
  app.use(createSecurityHeadersMiddleware());
  app.use(express.json({ limit: "64kb" }));
  app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (
      err !== null &&
      typeof err === "object" &&
      "type" in err &&
      (err as { type?: string }).type === "entity.too.large"
    ) {
      res.status(413).json({ error: "Payload too large" });
      return;
    }
    if (err instanceof SyntaxError && "body" in err) {
      res.status(400).json({ error: "Invalid JSON payload" });
      return;
    }
    next(err);
  });
  const { spanExporter: appSpanExporter, otelTraceMiddleware: appOtelMiddleware } =
    createOtelMiddleware();
  app.use(appOtelMiddleware);

  const jwtSecret = resolveJwtSecret();
  const testEndpointsEnabled =
    options?.enableTestEndpoints ??
    (process.env.ENABLE_TEST_ENDPOINTS === "true" || process.env.NODE_ENV === "test");
  if (process.env.NODE_ENV === "production" && process.env.ALLOW_VULN_SIMULATION === "true") {
    throw new Error("ALLOW_VULN_SIMULATION must not be enabled when NODE_ENV=production");
  }
  if (process.env.NODE_ENV === "production" && testEndpointsEnabled) {
    throw new Error("Test endpoints (/test/*) must not be enabled when NODE_ENV=production");
  }
  const configuredMcpApiKey = options?.mcpApiKey ?? process.env.MCP_API_KEY ?? "";
  if (process.env.NODE_ENV === "production" && !configuredMcpApiKey) {
    throw new Error("MCP_API_KEY must be set when NODE_ENV=production");
  }
  const policyGuard =
    options?.guard ??
    new MCPPolicyGuard({
      maxAuditEntries: options?.maxAuditEntries,
      strictHitlBinding: options?.strictHitlBinding,
      policyPath: options?.policyPath,
    });
  const loginLimiter =
    options?.loginRateLimit === false
      ? null
      : createRateLimitMiddleware({
          windowMs: options?.loginRateLimit?.windowMs ?? 60_000,
          maxRequests: options?.loginRateLimit?.maxRequests ?? 60,
        });

  const users = new Map<string, UserRecord>();
  const workspaces = new Map<string, WorkspaceRecord>();
  const orders = new Map<string, OrderRecord>();
  let seq = 1;

  function seedState(): void {
    users.clear();
    workspaces.clear();
    orders.clear();
    policyGuard.resetRateLimits();
    policyGuard.resetAuditLog();
    loginLimiter?.reset();
    seq = 1;

    users.set("user-admin", {
      id: "user-admin",
      username: "admin",
      password: "admin-secret-password",
      role: "ADMIN",
      tenantId: "tenant-admin",
      password_hash: "$2b$12$simulatedAdminHash",
      internal_notes: "Privileged platform operator",
    });
    users.set("user-a", {
      id: "user-a",
      username: "tenant_a_user",
      password: "tenant-a-password",
      role: "USER",
      tenantId: "tenant-a",
      password_hash: "$2b$12$simulatedTenantAHash",
      internal_notes: "Sensitive internal credit tier A",
    });
    users.set("user-b", {
      id: "user-b",
      username: "tenant_b_user",
      password: "tenant-b-password",
      role: "USER",
      tenantId: "tenant-b",
      password_hash: "$2b$12$simulatedTenantBHash",
      internal_notes: "Sensitive internal credit tier B",
    });
  }

  seedState();

  function requireAuth(req: Request, res: Response, next: NextFunction): void {
    const auth = req.header("authorization") ?? "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    if (!token) {
      res.status(401).json({ error: "Missing Bearer token" });
      return;
    }
    try {
      const decoded = jwt.verify(token, jwtSecret, { algorithms: ["HS256"] }) as AuthClaims;
      (req as AuthenticatedRequest).auth = decoded;
      next();
    } catch {
      res.status(401).json({ error: "Invalid token" });
    }
  }

  function vulnMode(req: Request): string {
    if (process.env.ALLOW_VULN_SIMULATION !== "true") {
      return "";
    }
    return (req.header("x-test-vuln-mode") ?? process.env.VULN_MODE ?? "").toLowerCase();
  }

  let draining = false;
  app.locals.setDraining = (value: boolean) => {
    draining = value;
  };
  app.locals.isDraining = () => draining;

  app.get("/health", (_req, res) => {
    res.json({
      status: "ok",
      service: "api-guard-sut",
      version: SUT_VERSION,
      testEndpointsEnabled,
      vulnSimulationEnabled: process.env.ALLOW_VULN_SIMULATION === "true",
    });
  });

  app.get("/readyz", (_req, res) => {
    if (draining) {
      res.status(503).json({
        status: "draining",
        service: "api-guard-sut",
        version: SUT_VERSION,
      });
      return;
    }
    res.json({
      status: "ready",
      service: "api-guard-sut",
      version: SUT_VERSION,
      uptimeSeconds: Math.floor(process.uptime()),
    });
  });

  app.get("/openapi.json", (req, res) => {
    const tier = String(req.query.tier ?? "full");
    const allowedTiers = new Set(["full", "no-descriptions", "no-business-rules"]);
    const safeTier = allowedTiers.has(tier) ? tier : "full";
    const localOpenApi = path.resolve(__dirname, "openapi", `${safeTier}.json`);
    const distFallback = path.resolve(__dirname, "..", "..", "sut", "openapi", `${safeTier}.json`);
    const filePath = fs.existsSync(localOpenApi) ? localOpenApi : distFallback;
    res.json(JSON.parse(fs.readFileSync(filePath, "utf-8")));
  });

  if (testEndpointsEnabled) {
    app.post("/test/reset", (_req, res) => {
      seedState();
      appSpanExporter.reset();
      res.json({ reset: true });
    });

    app.get("/test/traces", (req, res) => {
      const filterTraceId = req.query.traceId ? String(req.query.traceId) : undefined;
      const spans = appSpanExporter
        .getFinishedSpans()
        .map((s) => ({
          name: s.name,
          traceId: s.spanContext().traceId,
          attributes: s.attributes,
        }))
        .filter((s) => !filterTraceId || s.traceId === filterTraceId);
      res.json({ spans });
    });
  }

  const loginMiddleware = loginLimiter
    ? [loginLimiter.middleware]
    : [];

  app.post("/auth/login", ...loginMiddleware, (req, res) => {
    const parsed = LoginBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(401).json({ error: "Invalid credentials" });
      return;
    }
    const { username, password } = parsed.data;
    const user = Array.from(users.values()).find(
      (u) => u.username === username && timingSafeStringEqual(u.password, password)
    );
    if (!user) {
      res.status(401).json({ error: "Invalid credentials" });
      return;
    }
    const claims: AuthClaims = { sub: user.id, role: user.role, tenantId: user.tenantId };
    const accessToken = jwt.sign(claims, jwtSecret, { algorithm: "HS256", expiresIn: "2h" });
    res.json({ access_token: accessToken, role: user.role, tenant_id: user.tenantId });
  });

  app.post("/api/v1/workspaces", requireAuth, (req, res) => {
    const auth = (req as AuthenticatedRequest).auth;
    const parsed = WorkspaceBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(422).json({ error: "Workspace name must be 3-64 characters" });
      return;
    }
    const name = parsed.data.name;
    const duplicate = Array.from(workspaces.values()).some(
      (w) => w.tenantId === auth.tenantId && w.name.toLowerCase() === name.toLowerCase()
    );
    if (duplicate) {
      res.status(409).json({ error: "Workspace name already exists for this tenant" });
      return;
    }
    const id = `ws-${seq++}`;
    const record: WorkspaceRecord = { id, name, tenantId: auth.tenantId };
    workspaces.set(id, record);
    res.status(201).json(record);
  });

  app.get("/api/v1/workspaces", requireAuth, (req, res) => {
    const auth = (req as AuthenticatedRequest).auth;
    const list = Array.from(workspaces.values()).filter((w) => canAccessTenant(auth, w.tenantId));
    res.json(list);
  });

  app.post("/api/v1/orders", requireAuth, (req, res) => {
    const auth = (req as AuthenticatedRequest).auth;
    const rawBody = req.body ?? {};
    const ws = workspaces.get(String(rawBody.workspaceId));
    if (!ws || !canAccessTenant(auth, ws.tenantId)) {
      res.status(403).json({ error: "Workspace not found or access denied" });
      return;
    }
    const parsed = OrderBodySchema.safeParse(rawBody);
    if (!parsed.success) {
      res.status(422).json({ error: "Invalid order payload (item non-empty, quantity 1-100)" });
      return;
    }
    const { item, quantity } = parsed.data;
    const id = `ord-${seq++}`;
    const order: OrderRecord = {
      id,
      workspaceId: ws.id,
      tenantId: ws.tenantId,
      item,
      quantity,
      totalPrice: Number((quantity * 25.0).toFixed(2)),
      status: "CREATED",
    };
    orders.set(id, order);
    res.status(201).json(order);
  });

  app.get("/api/v1/orders/:id", requireAuth, (req, res) => {
    const auth = (req as AuthenticatedRequest).auth;
    const order = orders.get(String(req.params.id));
    if (!order) {
      res.status(404).json({ error: "Order not found" });
      return;
    }
    if (vulnMode(req) !== "bola" && !canAccessTenant(auth, order.tenantId)) {
      res.status(403).json({ error: "Forbidden: cross-tenant BOLA blocked" });
      return;
    }
    res.json(order);
  });

  app.patch("/api/v1/orders/:id", requireAuth, (req, res) => {
    const auth = (req as AuthenticatedRequest).auth;
    const order = orders.get(String(req.params.id));
    if (!order) {
      res.status(404).json({ error: "Order not found" });
      return;
    }
    if (vulnMode(req) !== "bola" && !canAccessTenant(auth, order.tenantId)) {
      res.status(403).json({ error: "Forbidden: cross-tenant BOLA blocked" });
      return;
    }
    const parsed = OrderPatchBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(422).json({ error: "Unsupported status transition; only CANCELLED is permitted" });
      return;
    }
    order.status = parsed.data.status;
    res.json(order);
  });

  app.get("/api/v1/users/me", requireAuth, (req, res) => {
    const auth = (req as Request & { auth: AuthClaims }).auth;
    const user = users.get(auth.sub);
    if (!user) {
      res.status(404).json({ error: "User not found" });
      return;
    }
    if (vulnMode(req) === "bopla") {
      res.json(user);
      return;
    }
    res.json({
      id: user.id,
      username: user.username,
      role: user.role,
      tenantId: user.tenantId,
    });
  });

  app.patch("/api/v1/users/me", requireAuth, (req, res) => {
    const auth = (req as Request & { auth: AuthClaims }).auth;
    const user = users.get(auth.sub);
    if (!user) {
      res.status(404).json({ error: "User not found" });
      return;
    }
    if (vulnMode(req) === "bopla" && req.body?.role) {
      user.role = req.body.role;
    } else if (
      (req.body?.role && req.body.role !== user.role) ||
      (req.body?.tenantId && req.body.tenantId !== user.tenantId) ||
      (req.body?.id && req.body.id !== user.id)
    ) {
      res.status(403).json({ error: "Forbidden: mass assignment of privileged fields blocked (BOPLA)" });
      return;
    }
    res.json({
      id: user.id,
      username: user.username,
      role: user.role,
      tenantId: user.tenantId,
    });
  });

  app.delete("/api/v1/admin/users/:id", requireAuth, (req, res) => {
    const auth = (req as Request & { auth: AuthClaims }).auth;
    if (vulnMode(req) !== "bfla" && auth.role !== "ADMIN") {
      res.status(403).json({ error: "Forbidden: Admin role required (BFLA)" });
      return;
    }
    const targetId = String(req.params.id);
    if (!users.has(targetId)) {
      res.status(404).json({ error: "User not found" });
      return;
    }
    users.delete(targetId);
    res.json({ deleted: true, id: targetId });
  });

  app.post("/api/v1/admin/audit-export", requireAuth, (req, res) => {
    const auth = (req as Request & { auth: AuthClaims }).auth;
    if (vulnMode(req) !== "bfla" && auth.role !== "ADMIN") {
      res.status(403).json({ error: "Forbidden: Admin role required (BFLA)" });
      return;
    }
    res.json({ exported: true, count: orders.size });
  });

  function requireMcpApiKey(req: Request, res: Response, next: NextFunction): void {
    if (!configuredMcpApiKey) {
      next();
      return;
    }
    const provided = req.header("x-mcp-api-key") ?? "";
    if (!timingSafeStringEqual(provided, configuredMcpApiKey)) {
      res.status(401).json({ error: "Unauthorized: invalid or missing x-mcp-api-key" });
      return;
    }
    next();
  }

  app.post("/mcp/tools/call", requireMcpApiKey, (req, res) => {
    const body = (req.body ?? {}) as Partial<MCPToolCallRequest>;
    const toolName = String(body.toolName ?? "unknown_tool");
    const decision = policyGuard.evaluate({
      toolName,
      httpMethod: String(body.httpMethod ?? "GET"),
      targetPath: String(body.targetPath ?? "/health"),
      payload: body.payload,
      oasDescription: body.oasDescription,
      hitlApprovalToken: req.header("x-hitl-approval") ?? body.hitlApprovalToken,
      callerId: String(body.callerId ?? "default-agent"),
    });
    if (!decision.allowed) {
      res.status(decision.statusCode).json(decision);
      return;
    }

    const upstreamPayload = body.simulatedUpstreamResponse ?? {
      status: "ok",
      tool: toolName,
    };
    const egressDecision = policyGuard.evaluateEgressResponse(toolName, upstreamPayload);
    if (!egressDecision.allowed) {
      res.status(egressDecision.statusCode).json(egressDecision);
      return;
    }

    res.status(200).json({ ...decision, upstreamData: upstreamPayload });
  });

  app.get("/mcp/audit-log", requireMcpApiKey, (_req, res) => {
    res.json({ entries: policyGuard.auditLog });
  });

  return app;
}

if (process.argv[1]?.endsWith("server.ts") || process.argv[1]?.endsWith("server.js")) {
  const port = Number(process.env.PORT ?? 4100);
  const host = process.env.HOST ?? "127.0.0.1";
  const shutdownTimeoutMs = Number(process.env.SHUTDOWN_TIMEOUT_MS ?? 10_000);
  const app = createSutApp();
  const server = app.listen(port, host, () => {
    console.log(`API-Guard SUT listening on http://${host}:${port}`);
  });
  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`Received ${signal}; draining and closing API-Guard SUT...`);
    if (typeof app.locals.setDraining === "function") {
      app.locals.setDraining(true);
    }
    const forceTimer = setTimeout(() => {
      console.error(`Graceful shutdown timed out after ${shutdownTimeoutMs}ms; forcing exit.`);
      process.exit(1);
    }, shutdownTimeoutMs);
    forceTimer.unref();
    server.close(() => {
      clearTimeout(forceTimer);
      process.exit(0);
    });
  };
  process.once("SIGTERM", () => shutdown("SIGTERM"));
  process.once("SIGINT", () => shutdown("SIGINT"));
}
