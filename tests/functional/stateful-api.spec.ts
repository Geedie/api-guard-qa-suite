import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { loginAs } from "../../fixtures/auth-tokens.js";
import { attachTraceMetadata, createTraceparentHeader } from "../../fixtures/otel-helper.js";
import { OrderSchema, WorkspaceSchema } from "../../fixtures/schemas.js";

interface OrderDdtCase {
  caseId: string;
  item: string;
  quantity: number;
  expectedStatus: number;
  expectedTotalPrice: number | null;
}

const ddtCases: OrderDdtCase[] = JSON.parse(
  fs.readFileSync(path.resolve(process.cwd(), "fixtures", "order-ddt-matrix.json"), "utf-8")
);

test.describe("Stateful API Workflow & OpenTelemetry Correlation", () => {
  test.beforeEach(async ({ request }) => {
    const reset = await request.post("/test/reset");
    expect(reset.status()).toBe(200);
  });

  test("executes login -> workspace -> order -> get -> patch with Zod and OTel traceparent", async ({
    request,
  }, testInfo) => {
    const { token, tenantId } = await loginAs(request, "tenant_a_user");
    const { traceId, traceparent } = createTraceparentHeader();

    const wsRes = await request.post("/api/v1/workspaces", {
      headers: { Authorization: `Bearer ${token}`, traceparent },
      data: { name: "Tenant A Core Workspace" },
    });
    expect(wsRes.status()).toBe(201);
    expect(wsRes.headers()["x-trace-id"]).toBe(traceId);
    const ws = WorkspaceSchema.parse(await wsRes.json());
    expect(ws.tenantId).toBe(tenantId);

    const ordRes = await request.post("/api/v1/orders", {
      headers: { Authorization: `Bearer ${token}`, traceparent },
      data: { workspaceId: ws.id, item: "enterprise-seat", quantity: 4 },
    });
    expect(ordRes.status()).toBe(201);
    const order = OrderSchema.parse(await ordRes.json());
    expect(order.totalPrice).toBe(100.0);

    const getRes = await request.get(`/api/v1/orders/${order.id}`, {
      headers: { Authorization: `Bearer ${token}`, traceparent },
    });
    expect(getRes.status()).toBe(200);
    expect(OrderSchema.parse(await getRes.json()).id).toBe(order.id);

    const patchRes = await request.patch(`/api/v1/orders/${order.id}`, {
      headers: { Authorization: `Bearer ${token}`, traceparent },
      data: { status: "CANCELLED" },
    });
    expect(patchRes.status()).toBe(200);
    expect(OrderSchema.parse(await patchRes.json()).status).toBe("CANCELLED");

    const tracesRes = await request.get("/test/traces");
    expect(tracesRes.status()).toBe(200);
    const tracesBody = (await tracesRes.json()) as {
      spans: Array<{ name: string; traceId: string; attributes: Record<string, unknown> }>;
    };
    const routes = tracesBody.spans.map((s) => s.attributes["http.route"]);
    expect(routes).toContain("/api/v1/workspaces");
    expect(routes).toContain("/api/v1/orders");

    await attachTraceMetadata(testInfo, traceId, "/api/v1/orders");
  });

  test("enforces unique workspace name per tenant (409) and valid order status transitions (422)", async ({
    request,
  }) => {
    const { token } = await loginAs(request, "tenant_a_user");
    const ws1 = await request.post("/api/v1/workspaces", {
      headers: { Authorization: `Bearer ${token}` },
      data: { name: "Unique Workspace" },
    });
    expect(ws1.status()).toBe(201);
    const ws = WorkspaceSchema.parse(await ws1.json());

    const wsDup = await request.post("/api/v1/workspaces", {
      headers: { Authorization: `Bearer ${token}` },
      data: { name: "Unique Workspace" },
    });
    expect(wsDup.status()).toBe(409);

    const ordRes = await request.post("/api/v1/orders", {
      headers: { Authorization: `Bearer ${token}` },
      data: { workspaceId: ws.id, item: "seat-pro", quantity: 1 },
    });
    expect(ordRes.status()).toBe(201);
    const order = OrderSchema.parse(await ordRes.json());

    const badPatch = await request.patch(`/api/v1/orders/${order.id}`, {
      headers: { Authorization: `Bearer ${token}` },
      data: { status: "SHIPPED" },
    });
    expect(badPatch.status()).toBe(422);
  });

  for (const ddt of ddtCases) {
    test(`DDT matrix [${ddt.caseId}]: quantity=${ddt.quantity} -> HTTP ${ddt.expectedStatus}`, async ({
      request,
    }) => {
      const { token } = await loginAs(request, "tenant_a_user");
      const wsRes = await request.post("/api/v1/workspaces", {
        headers: { Authorization: `Bearer ${token}` },
        data: { name: `DDT Workspace ${ddt.caseId}` },
      });
      expect(wsRes.status()).toBe(201);
      const ws = WorkspaceSchema.parse(await wsRes.json());

      const ordRes = await request.post("/api/v1/orders", {
        headers: { Authorization: `Bearer ${token}` },
        data: { workspaceId: ws.id, item: ddt.item, quantity: ddt.quantity },
      });
      expect(ordRes.status()).toBe(ddt.expectedStatus);

      if (ddt.expectedStatus === 201 && ddt.expectedTotalPrice !== null) {
        const parsed = OrderSchema.parse(await ordRes.json());
        expect(parsed.totalPrice).toBe(ddt.expectedTotalPrice);
      }
    });
  }
});
