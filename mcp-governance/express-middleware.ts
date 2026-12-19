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
}

export function createMcpGuardMiddleware(options: McpGuardMiddlewareOptions = {}) {
  const guard = options.guard ?? new MCPPolicyGuard(options.guardOptions);
  const configuredApiKey = options.mcpApiKey ?? process.env.MCP_API_KEY ?? "";
  const apiKeyHeader = options.headerName ?? "x-mcp-api-key";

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
    const decision = guard.evaluate({
      toolName: String(body.toolName ?? "unknown_tool"),
      httpMethod: String(body.httpMethod ?? req.method ?? "GET"),
      targetPath: String(body.targetPath ?? req.path ?? "/"),
      payload: body.payload,
      oasDescription: body.oasDescription,
      hitlApprovalToken: req.header("x-hitl-approval") ?? body.hitlApprovalToken,
      callerId: String(body.callerId ?? "default-agent"),
    });

    res.locals.mcpDecision = decision;
    if (!decision.allowed) {
      res.status(decision.statusCode).json(decision);
      return;
    }
    next();
  };
}
