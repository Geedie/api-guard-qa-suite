import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import express from "express";
import { createMcpGuardMiddleware } from "../../mcp-governance/express-middleware.js";
import { MCPPolicyGuard, signHitlApproval } from "../../mcp-governance/proxy-guard.js";
import { scanDirectoryForSecrets } from "../../mcp-governance/secret-scanner.js";

async function run(): Promise<void> {
  // 1. Secret scanner finds dynamically constructed JWT, skips clean files
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "api-guard-sec-"));
  try {
    const cleanFile = path.join(tmpDir, "clean.ts");
    fs.writeFileSync(cleanFile, "export const ok = 42;\n", "utf-8");
    const cleanRes = scanDirectoryForSecrets([cleanFile]);
    assert.equal(cleanRes.scannedFiles.length, 1);
    assert.equal(cleanRes.violations.length, 0);

    const fakeJwt = "eyJhbGciOi" + "JIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0";
    const dirtyFile = path.join(tmpDir, "dirty.ts");
    fs.writeFileSync(dirtyFile, `export const tok = "${fakeJwt}";\n`, "utf-8");
    const dirtyRes = scanDirectoryForSecrets([dirtyFile]);
    assert.equal(dirtyRes.violations.length, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 2. Express middleware blocks unapproved DELETE, allows signed HITL, enforces x-mcp-api-key
  const guard = new MCPPolicyGuard();
  const app = express();
  app.use(express.json());
  app.post(
    "/mcp",
    createMcpGuardMiddleware({ guard, mcpApiKey: "unit-test-mcp-key" }),
    (_req, res) => {
      res.status(200).json({ allowed: true, code: res.locals.mcpDecision.code });
    }
  );

  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => server.once("listening", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const unauth = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ toolName: "read", httpMethod: "GET", targetPath: "/health" }),
    });
    assert.equal(unauth.status, 401);

    const blocked = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-mcp-api-key": "unit-test-mcp-key",
      },
      body: JSON.stringify({
        toolName: "delete_order",
        httpMethod: "DELETE",
        targetPath: "/api/v1/orders/ord-1",
      }),
    });
    assert.equal(blocked.status, 403);

    const token = signHitlApproval("delete_order", "/api/v1/orders/ord-1", "DELETE");
    const allowed = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-mcp-api-key": "unit-test-mcp-key",
        "x-hitl-approval": token,
      },
      body: JSON.stringify({
        toolName: "delete_order",
        httpMethod: "DELETE",
        targetPath: "/api/v1/orders/ord-1",
      }),
    });
    assert.equal(allowed.status, 200);
    const body = (await allowed.json()) as { allowed: boolean };
    assert.equal(body.allowed, true);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  console.log("CLI & Express middleware unit tests PASSED (2/2 groups).");
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
