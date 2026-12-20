import fs from "node:fs";
import path from "node:path";
import { attachTraceMetadata, createTraceparentHeader } from "../../fixtures/otel-helper.js";
import { OrderSchema, WorkspaceSchema } from "../../fixtures/schemas.js";
import { expect, test } from "../../fixtures/test-fixtures.js";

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
  test("executes login -> workspace -> order -> get -> patch with Zod and OTel traceparent", async ({
    tenantAClient,
  }, testInfo) => {
    const { traceId, traceparent } = createTraceparentHeader();

    const wsRes = await tenantAClient.createWorkspace("Tenant A Core Workspace", { traceparent });
    expect(wsRes.status()).toBe(201);
    expect(wsRes.headers()["x-trace-id"]).toBe(traceId);
    const ws = WorkspaceSchema.parse(await wsRes.json());
    expect(ws.tenantId).toBe(tenantAClient.identity?.tenantId);

    const ordRes = await tenantAClient.createOrder(
      { workspaceId: ws.id, item: "enterprise-seat", quantity: 4 },
      { traceparent }
    );
    expect(ordRes.status()).toBe(201);
    const order = OrderSchema.parse(await ordRes.json());
    expect(order.totalPrice).toBe(100.0);

    const getRes = await tenantAClient.getOrder(order.id, { traceparent });
    expect(getRes.status()).toBe(200);
    expect(OrderSchema.parse(await getRes.json()).id).toBe(order.id);

    const patchRes = await tenantAClient.cancelOrder(order.id, "CANCELLED", { traceparent });
    expect(patchRes.status()).toBe(200);
    expect(OrderSchema.parse(await patchRes.json()).status).toBe("CANCELLED");

    const tracesRes = await tenantAClient.getTraces();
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
    tenantAClient,
  }) => {
    const ws1 = await tenantAClient.createWorkspace("Unique Workspace");
    expect(ws1.status()).toBe(201);
    const ws = WorkspaceSchema.parse(await ws1.json());

    const wsDup = await tenantAClient.createWorkspace("Unique Workspace");
    expect(wsDup.status()).toBe(409);

    const ordRes = await tenantAClient.createOrder({
      workspaceId: ws.id,
      item: "seat-pro",
      quantity: 1,
    });
    expect(ordRes.status()).toBe(201);
    const order = OrderSchema.parse(await ordRes.json());

    const badPatch = await tenantAClient.cancelOrder(order.id, "SHIPPED");
    expect(badPatch.status()).toBe(422);
  });

  for (const ddt of ddtCases) {
    test(`DDT matrix [${ddt.caseId}]: quantity=${ddt.quantity} -> HTTP ${ddt.expectedStatus}`, async ({
      tenantAClient,
    }) => {
      const wsRes = await tenantAClient.createWorkspace(`DDT Workspace ${ddt.caseId}`);
      expect(wsRes.status()).toBe(201);
      const ws = WorkspaceSchema.parse(await wsRes.json());

      const ordRes = await tenantAClient.createOrder({
        workspaceId: ws.id,
        item: ddt.item,
        quantity: ddt.quantity,
      });
      expect(ordRes.status()).toBe(ddt.expectedStatus);

      if (ddt.expectedStatus === 201 && ddt.expectedTotalPrice !== null) {
        const parsed = OrderSchema.parse(await ordRes.json());
        expect(parsed.totalPrice).toBe(ddt.expectedTotalPrice);
      }
    });
  }
});
