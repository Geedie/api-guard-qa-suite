import crypto from "node:crypto";
import type { NextFunction, Request, Response } from "express";
import {
  MCPPolicyGuard,
  type MCPPolicyGuardOptions,
  type MCPToolCallRequest,
} from "./proxy-guard.js";

export interface McpGuardMiddlewareOptions {
  guard?: MCPPolicyGuard;
  guardOptions?: MCPPolicyGuardOptions;
  mcpApiKey?: string;
  headerName?: string;
  inspectEgress?: boolean;
  resolveCallerId?: (req: Request) => string;
}

export function createMcpGuardMiddleware(options: McpGuardMiddlewareOptions = {}) {
  const guard = options.guard ?? new MCPPolicyGuard(options.guardOptions);
  const configuredApiKey = options.mcpApiKey ?? process.env.MCP_API_KEY ?? "";
  if (process.env.NODE_ENV === "production" && !configuredApiKey) {
    throw new Error("MCP_API_KEY must be set when NODE_ENV=production");
  }
  const apiKeyHeader = options.headerName ?? "x-mcp-api-key";
  const inspectEgress = options.inspectEgress ?? true;

  return (req: Request, res: Response, next: NextFunction): void => {
    if (configuredApiKey) {
      const provided = req.header(apiKeyHeader) ?? "";
      const a = Buffer.from(provided);
      const b = Buffer.from(configuredApiKey);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        res.status(401).json({
          error: `Unauthorized: invalid or missing ${apiKeyHeader}`,
        });
        return;
      }
    }

    const body = (req.body ?? {}) as Partial<MCPToolCallRequest>;
    const toolName = typeof body.toolName === "string" ? body.toolName : "unknown_tool";
    const httpMethod =
      typeof body.httpMethod === "string"
        ? body.httpMethod
        : typeof body.httpMethod === "undefined"
          ? req.method ?? "GET"
          : "";
    const targetPath = typeof body.targetPath === "string" ? body.targetPath : req.path ?? "/";
    const callerId = options.resolveCallerId
      ? options.resolveCallerId(req)
      : req.header("x-mcp-caller-id") ??
        (typeof body.callerId === "string" ? body.callerId : req.ip || "default-agent");

    const decision = guard.evaluate({
      toolName,
      httpMethod,
      targetPath,
      payload: body.payload,
      oasDescription: typeof body.oasDescription === "string" ? body.oasDescription : undefined,
      hitlApprovalToken: req.header("x-hitl-approval") ?? body.hitlApprovalToken,
      callerId,
    });

    res.locals.mcpDecision = decision;
    if (!decision.allowed) {
      res.status(decision.statusCode).json(decision);
      return;
    }

    if (inspectEgress) {
      const origJson = res.json.bind(res);
      let egressChecked = false;
      res.json = ((respBody: unknown) => {
        if (!egressChecked) {
          egressChecked = true;
          const egressDecision = guard.evaluateEgressResponse(toolName, respBody);
          if (!egressDecision.allowed) {
            res.status(egressDecision.statusCode);
            return origJson(egressDecision);
          }
        }
        return origJson(respBody);
      }) as Response["json"];
    }
    next();
  };
}
