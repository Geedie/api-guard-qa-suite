import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import express, { type NextFunction, type Request, type Response } from "express";
import jwt from "jsonwebtoken";
import { MCPPolicyGuard, type MCPToolCallRequest } from "../mcp-governance/proxy-guard.js";
import { createOtelMiddleware } from "./otel-middleware.js";

export interface AuthClaims {
  sub: string;
  role: "ADMIN" | "USER";
  tenantId: string;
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
}

export function createSutApp(options?: SutAppOptions) {
  const app = express();
  app.use(express.json());
  app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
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
      (req as Request & { auth: AuthClaims }).auth = decoded;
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

  app.get("/health", (_req, res) => {
    res.json({
      status: "ok",
      service: "api-guard-sut",
      testEndpointsEnabled,
      vulnSimulationEnabled: process.env.ALLOW_VULN_SIMULATION === "true",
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

  app.post("/auth/login", (req, res) => {
    const { username, password } = req.body ?? {};
    const user = Array.from(users.values()).find(
      (u) => u.username === username && u.password === password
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
    const auth = (req as Request & { auth: AuthClaims }).auth;
    if (typeof req.body?.name !== "string") {
      res.status(422).json({ error: "Workspace name must be a string" });
      return;
    }
    const name = req.body.name.trim();
    if (name.length < 3 || name.length > 64) {
      res.status(422).json({ error: "Workspace name must be 3-64 characters" });
      return;
    }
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
    const auth = (req as Request & { auth: AuthClaims }).auth;
    const list = Array.from(workspaces.values()).filter(
      (w) => auth.role === "ADMIN" || w.tenantId === auth.tenantId
    );
    res.json(list);
  });

  app.post("/api/v1/orders", requireAuth, (req, res) => {
    const auth = (req as Request & { auth: AuthClaims }).auth;
    const { workspaceId, item, quantity } = req.body ?? {};
    const ws = workspaces.get(String(workspaceId));
    if (!ws || (ws.tenantId !== auth.tenantId && auth.role !== "ADMIN")) {
      res.status(403).json({ error: "Workspace not found or access denied" });
      return;
    }
    if (typeof item !== "string" || item.trim().length === 0) {
      res.status(422).json({ error: "Item must be a non-empty string" });
      return;
    }
    if (typeof quantity !== "number" || !Number.isInteger(quantity) || quantity < 1 || quantity > 100) {
      res.status(422).json({ error: "Quantity must be an integer between 1 and 100" });
      return;
    }
    const id = `ord-${seq++}`;
    const order: OrderRecord = {
      id,
      workspaceId: ws.id,
      tenantId: ws.tenantId,
      item: item.trim(),
      quantity,
      totalPrice: Number((quantity * 25.0).toFixed(2)),
      status: "CREATED",
    };
    orders.set(id, order);
    res.status(201).json(order);
  });

  app.get("/api/v1/orders/:id", requireAuth, (req, res) => {
    const auth = (req as Request & { auth: AuthClaims }).auth;
    const order = orders.get(String(req.params.id));
    if (!order) {
      res.status(404).json({ error: "Order not found" });
      return;
    }
    if (vulnMode(req) !== "bola" && order.tenantId !== auth.tenantId && auth.role !== "ADMIN") {
      res.status(403).json({ error: "Forbidden: cross-tenant BOLA blocked" });
      return;
    }
    res.json(order);
  });

  app.patch("/api/v1/orders/:id", requireAuth, (req, res) => {
    const auth = (req as Request & { auth: AuthClaims }).auth;
    const order = orders.get(String(req.params.id));
    if (!order) {
      res.status(404).json({ error: "Order not found" });
      return;
    }
    if (vulnMode(req) !== "bola" && order.tenantId !== auth.tenantId && auth.role !== "ADMIN") {
      res.status(403).json({ error: "Forbidden: cross-tenant BOLA blocked" });
      return;
    }
    if (req.body?.status !== "CANCELLED") {
      res.status(422).json({ error: "Unsupported status transition; only CANCELLED is permitted" });
      return;
    }
    order.status = "CANCELLED";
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
    const a = Buffer.from(provided);
    const b = Buffer.from(configuredMcpApiKey);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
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
  const app = createSutApp();
  app.listen(port, host, () => {
    console.log(`API-Guard SUT listening on http://${host}:${port}`);
  });
}
