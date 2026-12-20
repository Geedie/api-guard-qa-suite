import assert from "node:assert/strict";
import fs from "node:fs";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { signHitlApproval } from "../mcp-governance/proxy-guard.js";
import { createSutApp } from "../sut/server.js";

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[idx];
}

async function runLocalSloGate(): Promise<void> {
  const app = createSutApp();
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => server.once("listening", () => resolve()));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  const totalRequests = 200;
  const concurrency = 20;
  const latenciesMs: number[] = [];
  let failures = 0;

  try {
    const loginRes = await fetch(`${baseUrl}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "tenant_a_user", password: "tenant-a-password" }),
    });
    const { access_token } = (await loginRes.json()) as { access_token: string };

    const wsRes = await fetch(`${baseUrl}/api/v1/workspaces`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${access_token}`,
      },
      body: JSON.stringify({ name: "SLO Benchmark Workspace" }),
    });
    const ws = (await wsRes.json()) as { id: string };

    const endpointLatencies: Record<string, number[]> = {
      "GET /api/v1/workspaces": [],
      "POST /api/v1/orders": [],
      "POST /mcp/tools/call (GET)": [],
      "POST /mcp/tools/call (HITL POST)": [],
    };

    const tStartAll = performance.now();
    let completed = 0;

    async function worker(): Promise<void> {
      while (completed < totalRequests) {
        const idx = completed++;
        if (idx >= totalRequests) break;
        const t0 = performance.now();
        let label: string;
        const bucket = idx % 4;
        if (bucket === 0) {
          label = "GET /api/v1/workspaces";
        } else if (bucket === 1) {
          label = "POST /api/v1/orders";
        } else if (bucket === 2) {
          label = "POST /mcp/tools/call (GET)";
        } else {
          label = "POST /mcp/tools/call (HITL POST)";
        }

        try {
          let res: globalThis.Response;
          if (bucket === 0) {
            res = await fetch(`${baseUrl}/api/v1/workspaces`, {
              headers: { Authorization: `Bearer ${access_token}` },
            });
            await res.text();
            if (res.status !== 200) failures += 1;
          } else if (bucket === 1) {
            res = await fetch(`${baseUrl}/api/v1/orders`, {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${access_token}`,
              },
              body: JSON.stringify({ workspaceId: ws.id, item: "slo-sku", quantity: 1 }),
            });
            await res.text();
            if (res.status !== 201) failures += 1;
          } else if (bucket === 2) {
            res = await fetch(`${baseUrl}/mcp/tools/call`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                toolName: "list_workspaces",
                httpMethod: "GET",
                targetPath: "/api/v1/workspaces",
                oasDescription: "Read tenant workspace metadata safely",
                callerId: `slo-agent-${idx % concurrency}`,
              }),
            });
            await res.text();
            if (res.status !== 200) failures += 1;
          } else {
            const callerId = `slo-hitl-agent-${idx}`;
            const payload = { workspaceId: ws.id, item: "slo-mcp-sku", quantity: 1 };
            const hitlToken = signHitlApproval("create_order", "/api/v1/orders", "POST", {
              callerId,
              payload,
            });
            res = await fetch(`${baseUrl}/mcp/tools/call`, {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                "x-hitl-approval": hitlToken,
              },
              body: JSON.stringify({
                toolName: "create_order",
                httpMethod: "POST",
                targetPath: "/api/v1/orders",
                payload,
                callerId,
              }),
            });
            await res.text();
            if (res.status !== 200) failures += 1;
          }
        } catch {
          failures += 1;
        }
        const elapsed = performance.now() - t0;
        latenciesMs.push(elapsed);
        endpointLatencies[label].push(elapsed);
      }
    }

    await Promise.all(Array.from({ length: concurrency }, () => worker()));
    const totalSec = (performance.now() - tStartAll) / 1000;

    latenciesMs.sort((a, b) => a - b);
    const p50 = Number(percentile(latenciesMs, 50).toFixed(2));
    const p95 = Number(percentile(latenciesMs, 95).toFixed(2));
    const p99 = Number(percentile(latenciesMs, 99).toFixed(2));
    const errorRate = failures / totalRequests;
    const rps = Number((totalRequests / totalSec).toFixed(2));

    const perEndpoint = Object.fromEntries(
      Object.entries(endpointLatencies).map(([k, arr]) => {
        arr.sort((a, b) => a - b);
        return [
          k,
          {
            count: arr.length,
            p95_ms: Number(percentile(arr, 95).toFixed(2)),
          },
        ];
      })
    );

    const perEndpointOk = Object.values(perEndpoint).every((ep) => ep.p95_ms < 250);
    const summary = {
      workload: "mixed_read_write_mcp_hitl",
      total_requests: totalRequests,
      concurrency,
      rps,
      p50_ms: p50,
      p95_ms: p95,
      p99_ms: p99,
      error_rate: errorRate,
      slo_passed: p95 < 250 && perEndpointOk && errorRate < 0.01,
      per_endpoint: perEndpoint,
    };

    const repDir = path.resolve(process.cwd(), "reports");
    fs.mkdirSync(repDir, { recursive: true });
    fs.writeFileSync(
      path.join(repDir, "perf-slo-summary.json"),
      JSON.stringify(summary, null, 2),
      "utf-8"
    );

    console.log("Shift-Left Performance SLO Summary:", summary);
    assert.ok(p95 < 250, `SLO failed: p95=${p95}ms >= 250ms`);
    assert.ok(perEndpointOk, "SLO failed: one or more endpoints exceeded p95 >= 250ms");
    assert.ok(errorRate < 0.01, `SLO failed: errorRate=${errorRate} >= 0.01`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

runLocalSloGate().catch((err) => {
  console.error(err);
  process.exit(1);
});
