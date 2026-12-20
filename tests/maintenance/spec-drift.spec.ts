import { expect, test } from "../../fixtures/test-fixtures.js";
import { checkSpecDrift } from "../../scripts/spec-drift-checker.js";

test.describe("Continuous Maintenance, Readiness & Security Headers", () => {
  test("exposes /health and /readyz with strict HTTP security headers", async ({ anonClient }) => {
    const healthRes = await anonClient.health();
    expect(healthRes.status()).toBe(200);
    const healthBody = (await healthRes.json()) as { status: string; version: string };
    expect(healthBody.status).toBe("ok");
    expect(healthBody.version).toBe("1.0.0");
    expect(healthRes.headers()["x-content-type-options"]).toBe("nosniff");
    expect(healthRes.headers()["x-frame-options"]).toBe("DENY");
    expect(healthRes.headers()["x-powered-by"]).toBeUndefined();

    const readyRes = await anonClient.readyz();
    expect(readyRes.status()).toBe(200);
    const readyBody = (await readyRes.json()) as { status: string; service: string };
    expect(readyBody.status).toBe("ready");
    expect(readyBody.service).toBe("api-guard-sut");
  });

  test("rejects oversized JSON payload (> 64kb) with HTTP 413", async ({ request }) => {
    const oversized = { name: "x".repeat(80_000) };
    const res = await request.post("/api/v1/workspaces", { data: oversized });
    expect(res.status()).toBe(413);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("Payload too large");
  });

  test("enforces zero spec-route-test drift across Express, OpenAPI, and Playwright suites", async () => {
    const drift = checkSpecDrift();
    expect(drift.undocumentedRoutes).toEqual([]);
    expect(drift.staleSpecRoutes).toEqual([]);
    expect(drift.untestedRoutes).toEqual([]);
    expect(drift.passed).toBe(true);
  });
});
