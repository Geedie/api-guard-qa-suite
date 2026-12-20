import { expect, test } from "@playwright/test";
import { loginAs } from "../../fixtures/auth-tokens.js";

test.describe("Gap G6: OWASP API Security Top 10 Multi-Role RBAC Matrix", () => {
  test.beforeEach(async ({ request }) => {
    await request.post("/test/reset");
  });

  test("API1 BOLA: Tenant B cannot read or mutate Tenant A order", async ({ request }) => {
    const tenantA = await loginAs(request, "tenant_a_user");
    const tenantB = await loginAs(request, "tenant_b_user");

    const wsRes = await request.post("/api/v1/workspaces", {
      headers: { Authorization: `Bearer ${tenantA.token}` },
      data: { name: "Tenant A Private WS" },
    });
    const ws = await wsRes.json();

    const ordRes = await request.post("/api/v1/orders", {
      headers: { Authorization: `Bearer ${tenantA.token}` },
      data: { workspaceId: ws.id, item: "confidential-sku", quantity: 2 },
    });
    const order = await ordRes.json();

    // Cross-tenant GET must be blocked
    const getCross = await request.get(`/api/v1/orders/${order.id}`, {
      headers: { Authorization: `Bearer ${tenantB.token}` },
    });
    expect([403, 404]).toContain(getCross.status());

    // Cross-tenant PATCH must be blocked
    const patchCross = await request.patch(`/api/v1/orders/${order.id}`, {
      headers: { Authorization: `Bearer ${tenantB.token}` },
      data: { status: "CANCELLED" },
    });
    expect([403, 404]).toContain(patchCross.status());

    // Meta-test: verify VULN_MODE=bola exposes the flaw (proving test effectiveness)
    const vulnGet = await request.get(`/api/v1/orders/${order.id}`, {
      headers: {
        Authorization: `Bearer ${tenantB.token}`,
        "x-test-vuln-mode": "bola",
      },
    });
    expect(vulnGet.status()).toBe(200);
  });

  test("API3 BOPLA: Blocks role mass-assignment and hides sensitive fields", async ({
    request,
  }) => {
    const tenantA = await loginAs(request, "tenant_a_user");

    const meRes = await request.get("/api/v1/users/me", {
      headers: { Authorization: `Bearer ${tenantA.token}` },
    });
    expect(meRes.status()).toBe(200);
    const profile = await meRes.json();
    expect(profile).not.toHaveProperty("password_hash");
    expect(profile).not.toHaveProperty("internal_notes");

    const escalateRes = await request.patch("/api/v1/users/me", {
      headers: { Authorization: `Bearer ${tenantA.token}` },
      data: { role: "ADMIN" },
    });
    expect([400, 403]).toContain(escalateRes.status());

    // Meta-test: verify VULN_MODE=bopla leaks sensitive fields
    const vulnMe = await request.get("/api/v1/users/me", {
      headers: { Authorization: `Bearer ${tenantA.token}`, "x-test-vuln-mode": "bopla" },
    });
    expect(await vulnMe.json()).toHaveProperty("password_hash");
  });

  test("API5 BFLA: Non-admin users cannot invoke admin endpoints", async ({ request }) => {
    const tenantA = await loginAs(request, "tenant_a_user");
    const admin = await loginAs(request, "admin");

    const delDenied = await request.delete("/api/v1/admin/users/user-b", {
      headers: { Authorization: `Bearer ${tenantA.token}` },
    });
    expect(delDenied.status()).toBe(403);

    const exportDenied = await request.post("/api/v1/admin/audit-export", {
      headers: { Authorization: `Bearer ${tenantA.token}` },
    });
    expect(exportDenied.status()).toBe(403);

    // Meta-test: verify VULN_MODE=bfla exposes admin endpoint
    const vulnExport = await request.post("/api/v1/admin/audit-export", {
      headers: { Authorization: `Bearer ${tenantA.token}`, "x-test-vuln-mode": "bfla" },
    });
    expect(vulnExport.status()).toBe(200);

    const exportAllowed = await request.post("/api/v1/admin/audit-export", {
      headers: { Authorization: `Bearer ${admin.token}` },
    });
    expect(exportAllowed.status()).toBe(200);
  });

  test("API2 Broken Auth: rejects missing, forged, and invalid-credential authentication", async ({
    request,
  }) => {
    const noToken = await request.get("/api/v1/workspaces");
    expect(noToken.status()).toBe(401);

    const forgedToken = await request.get("/api/v1/workspaces", {
      headers: { Authorization: "Bearer " + "forged-invalid-sig" },
    });
    expect(forgedToken.status()).toBe(401);

    const badLogin = await request.post("/auth/login", {
      data: { username: "tenant_a_user", password: "bad-pw" },
    });
    expect(badLogin.status()).toBe(401);
  });

  test("API1/API3 Extended: blocks cross-tenant workspace order creation and tenantId mass assignment", async ({
    request,
  }) => {
    const tenantA = await loginAs(request, "tenant_a_user");
    const tenantB = await loginAs(request, "tenant_b_user");

    const wsRes = await request.post("/api/v1/workspaces", {
      headers: { Authorization: `Bearer ${tenantA.token}` },
      data: { name: "Tenant A Exclusive WS" },
    });
    const ws = await wsRes.json();

    const crossOrder = await request.post("/api/v1/orders", {
      headers: { Authorization: `Bearer ${tenantB.token}` },
      data: { workspaceId: ws.id, item: "hijack-sku", quantity: 1 },
    });
    expect(crossOrder.status()).toBe(403);

    const tenantTamper = await request.patch("/api/v1/users/me", {
      headers: { Authorization: `Bearer ${tenantA.token}` },
      data: { tenantId: "tenant-b" },
    });
    expect(tenantTamper.status()).toBe(403);
  });
});
