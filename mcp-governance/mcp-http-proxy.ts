import express from "express";
import {
  createSecurityHeadersMiddleware,
  timingSafeStringEqual,
} from "../sut/security-middleware.js";
import {
  pendingCallKey,
  processClientJsonRpcMessage,
  processUpstreamJsonRpcMessage,
} from "./mcp-stdio-proxy.js";
import { MCPPolicyGuard } from "./proxy-guard.js";
import { loadToolLockFile, type McpToolLockFile } from "./tool-lock.js";

export interface McpHttpProxyOptions {
  upstreamUrl: string;
  policyPath?: string;
  callerId?: string;
  strictHitlBinding?: boolean;
  toolLock?: McpToolLockFile;
  toolLockPath?: string;
  allowNewTools?: boolean;
  redactEgressPii?: boolean;
  timeoutMs?: number;
  guard?: MCPPolicyGuard;
}

function inspectSsePayload(
  rawSse: string,
  guard: MCPPolicyGuard,
  pendingCalls: Map<string, string>,
  opts: { toolLock?: McpToolLockFile; allowNewTools?: boolean; redactEgressPii?: boolean }
): string {
  const frames = rawSse.split(/\r?\n\r?\n/);
  const outputFrames: string[] = [];

  for (const frame of frames) {
    if (!frame.trim()) continue;
    const lines = frame.split(/\r?\n/);
    const metaLines: string[] = [];
    const dataLines: string[] = [];
    for (const line of lines) {
      if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trimStart());
      } else {
        metaLines.push(line);
      }
    }
    if (dataLines.length === 0) {
      outputFrames.push(frame);
      continue;
    }
    const joinedData = dataLines.join("\n");
    const res = processUpstreamJsonRpcMessage(joinedData, guard, pendingCalls, opts);
    const rebuilt = [...metaLines, `data: ${res.line}`].join("\n");
    outputFrames.push(rebuilt);
  }

  return outputFrames.join("\n\n") + "\n\n";
}

export function createMcpHttpProxyApp(options: McpHttpProxyOptions): express.Express {
  const app = express();
  const guard =
    options.guard ??
    new MCPPolicyGuard({
      policyPath: options.policyPath,
      strictHitlBinding: options.strictHitlBinding,
      redactEgressPii: options.redactEgressPii,
    });
  const toolLock =
    options.toolLock ??
    (options.toolLockPath ? loadToolLockFile(options.toolLockPath) : undefined);

  app.use(createSecurityHeadersMiddleware());
  app.use(express.text({ type: "*/*", limit: "256kb" }));

  app.get("/healthz", (_req, res) => {
    res.status(200).json({
      status: "ok",
      mode: "mcp-http-proxy",
      upstreamUrl: options.upstreamUrl,
      toolLockEnabled: Boolean(toolLock),
      redactEgressPii: Boolean(options.redactEgressPii),
    });
  });

  app.get("/mcp/audit-log", (req, res) => {
    const requiredKey = process.env.MCP_API_KEY;
    if (requiredKey && requiredKey.length > 0) {
      const provided = req.header("x-mcp-api-key") ?? "";
      if (!timingSafeStringEqual(provided, requiredKey)) {
        res.status(401).json({ error: "UNAUTHORIZED_MCP_AUDIT_ACCESS" });
        return;
      }
    }
    if (req.query.format === "ocsf") {
      res.setHeader("Content-Type", "application/x-ndjson; charset=utf-8");
      res.status(200).send(guard.exportAuditLogOcsf());
      return;
    }
    res.status(200).json({ count: guard.auditLog.length, entries: guard.auditLog });
  });

  const handleMcpPost = async (req: express.Request, res: express.Response): Promise<void> => {
    const rawBody = typeof req.body === "string" ? req.body : JSON.stringify(req.body ?? {});
    const callerHeader = req.header("x-mcp-caller-id");
    const callerId = callerHeader || options.callerId || "mcp-http-client";

    const ingress = processClientJsonRpcMessage(rawBody, guard, { callerId });
    if (ingress.action === "block") {
      const status = ingress.decision?.statusCode ?? 403;
      res.status(status).type("application/json").send(ingress.line);
      return;
    }

    const pendingCalls = new Map<string, string>();
    if (ingress.trackedCall) {
      pendingCalls.set(pendingCallKey(ingress.trackedCall.id), ingress.trackedCall.toolName);
    }

    let upstreamRes: Response;
    try {
      upstreamRes = await fetch(options.upstreamUrl, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        body: ingress.line,
        signal: AbortSignal.timeout(options.timeoutMs ?? 30_000),
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Upstream MCP request failed";
      res.status(502).json({
        jsonrpc: "2.0",
        id: ingress.trackedCall?.id ?? null,
        error: { code: -32004, message: `Upstream error: ${message}` },
      });
      return;
    }

    const contentType = upstreamRes.headers.get("content-type") ?? "application/json";
    const upstreamText = await upstreamRes.text();

    if (contentType.includes("text/event-stream")) {
      const inspectedSse = inspectSsePayload(upstreamText, guard, pendingCalls, {
        toolLock,
        allowNewTools: options.allowNewTools,
        redactEgressPii: options.redactEgressPii,
      });
      res.status(upstreamRes.status).type("text/event-stream").send(inspectedSse);
      return;
    }

    const egress = processUpstreamJsonRpcMessage(upstreamText, guard, pendingCalls, {
      toolLock,
      allowNewTools: options.allowNewTools,
      redactEgressPii: options.redactEgressPii,
    });
    if (egress.action === "block") {
      res
        .status(egress.decision?.statusCode ?? 403)
        .type("application/json")
        .send(egress.line);
      return;
    }
    res.status(upstreamRes.status).type("application/json").send(egress.line);
  };

  app.post("/mcp", (req, res) => {
    void handleMcpPost(req, res);
  });
  app.post("/", (req, res) => {
    void handleMcpPost(req, res);
  });

  return app;
}

export function startMcpHttpProxy(
  options: McpHttpProxyOptions & { port?: number; host?: string }
): void {
  const port = options.port ?? 4200;
  const host = options.host ?? "127.0.0.1";
  const app = createMcpHttpProxyApp(options);
  const server = app.listen(port, host, () => {
    console.log(
      `API-Guard MCP Streamable HTTP Proxy listening at http://${host}:${port} -> ${options.upstreamUrl}`
    );
  });
  const shutdown = (signal: string) => {
    console.log(`Received ${signal}; shutting down MCP HTTP proxy...`);
    server.close(() => process.exit(0));
  };
  process.once("SIGTERM", () => shutdown("SIGTERM"));
  process.once("SIGINT", () => shutdown("SIGINT"));
}
