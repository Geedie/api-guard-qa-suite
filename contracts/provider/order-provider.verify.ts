import assert from "node:assert/strict";
import fs from "node:fs";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { Verifier } from "@pact-foundation/pact";
import { createSutApp } from "../../sut/server.js";

async function verifyWithRealPactVerifier(): Promise<void> {
  const pactFile = path.resolve(
    process.cwd(),
    "contracts",
    "pacts",
    "Frontend-BFF-Order-API-Provider.json"
  );
  const app = createSutApp({ enableTestEndpoints: true });
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => server.once("listening", () => resolve()));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const loginRes = await fetch(`${baseUrl}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "tenant_a_user", password: "tenant-a-password" }),
    });
    const { access_token } = (await loginRes.json()) as { access_token: string };

    const verifier = new Verifier({
      provider: "Order-API-Provider",
      providerBaseUrl: baseUrl,
      pactUrls: [pactFile],
      requestFilter: (req, _res, next) => {
        req.headers["authorization"] = `Bearer ${access_token}`;
        next();
      },
      stateHandlers: {
        "tenant_a_user is authenticated": async () => {
          await fetch(`${baseUrl}/test/reset`, { method: "POST" });
        },
        "tenant_a_user has active workspace ws-1": async () => {
          await fetch(`${baseUrl}/test/reset`, { method: "POST" });
          await fetch(`${baseUrl}/api/v1/workspaces`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${access_token}`,
            },
            body: JSON.stringify({ name: "Seeded Workspace" }),
          });
        },
        "tenant_a_user has active order ord-2": async () => {
          await fetch(`${baseUrl}/test/reset`, { method: "POST" });
          const wsRes = await fetch(`${baseUrl}/api/v1/workspaces`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${access_token}`,
            },
            body: JSON.stringify({ name: "Seeded Workspace" }),
          });
          const ws = (await wsRes.json()) as { id: string };
          await fetch(`${baseUrl}/api/v1/orders`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${access_token}`,
            },
            body: JSON.stringify({ workspaceId: ws.id, item: "pact-sku", quantity: 2 }),
          });
        },
      },
    });

    await verifier.verifyProvider();

    // Negative live-provider verification: Pact Verifier must reject a breaking-change contract
    const rawContract = JSON.parse(fs.readFileSync(pactFile, "utf-8"));
    rawContract.interactions[0].response.body.content.legacy_removed_field = "required";
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "breaking-pact-"));
    const tmpBreakingPath = path.join(tmpDir, "breaking-pact-v4.json");
    fs.writeFileSync(tmpBreakingPath, JSON.stringify(rawContract), "utf-8");

    try {
      const brokenVerifier = new Verifier({
        provider: "Order-API-Provider",
        providerBaseUrl: baseUrl,
        pactUrls: [tmpBreakingPath],
        logLevel: "error",
        requestFilter: (req, _res, next) => {
          req.headers["authorization"] = `Bearer ${access_token}`;
          next();
        },
        stateHandlers: {
          "tenant_a_user is authenticated": async () => {
            await fetch(`${baseUrl}/test/reset`, { method: "POST" });
          },
          "tenant_a_user has active workspace ws-1": async () => {
            await fetch(`${baseUrl}/test/reset`, { method: "POST" });
            await fetch(`${baseUrl}/api/v1/workspaces`, {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${access_token}`,
              },
              body: JSON.stringify({ name: "Seeded Workspace" }),
            });
          },
          "tenant_a_user has active order ord-2": async () => {
            await fetch(`${baseUrl}/test/reset`, { method: "POST" });
            const wsRes = await fetch(`${baseUrl}/api/v1/workspaces`, {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${access_token}`,
              },
              body: JSON.stringify({ name: "Seeded Workspace" }),
            });
            const ws = (await wsRes.json()) as { id: string };
            await fetch(`${baseUrl}/api/v1/orders`, {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${access_token}`,
              },
              body: JSON.stringify({ workspaceId: ws.id, item: "pact-sku", quantity: 2 }),
            });
          },
        },
      });
      await assert.rejects(() => brokenVerifier.verifyProvider());
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    console.log(
      "Real @pact-foundation/pact Verifier PASSED (4/4 PactV4 interactions + live breaking-change rejection)."
    );
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

verifyWithRealPactVerifier().catch((err) => {
  console.error(err);
  process.exit(1);
});
