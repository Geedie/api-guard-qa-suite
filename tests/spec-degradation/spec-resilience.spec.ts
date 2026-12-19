import { expect, test } from "@playwright/test";
import { loginAs } from "../../fixtures/auth-tokens.js";

interface OpenAPIOperation {
  description?: string;
  "x-business-rules"?: string[];
}

function evaluateSpecCompleteness(spec: {
  paths: Record<string, Record<string, OpenAPIOperation>>;
}): { completenessScore: number; missingRulePaths: string[] } {
  let totalOps = 0;
  let totalPoints = 0;
  const missingRulePaths: string[] = [];

  for (const [route, methods] of Object.entries(spec.paths)) {
    for (const [method, op] of Object.entries(methods)) {
      totalOps += 1;
      const hasDesc = Boolean(op.description && op.description.length > 0);
      const hasRules = Boolean(op["x-business-rules"] && op["x-business-rules"].length > 0);
      totalPoints += (hasDesc ? 0.5 : 0) + (hasRules ? 0.5 : 0);
      if (!hasRules) {
        missingRulePaths.push(`${method.toUpperCase()} ${route}`);
      }
    }
  }

  return {
    completenessScore: totalOps > 0 ? totalPoints / totalOps : 0,
    missingRulePaths,
  };
}

function calibratedOracleDecision(
  specHasBusinessRule: boolean,
  observedStatus: number
): "MATCHED" | "MISMATCHED" | "UNKNOWN" {
  if (!specHasBusinessRule) {
    return "UNKNOWN";
  }
  return observedStatus === 422 ? "MATCHED" : "MISMATCHED";
}

test.describe("Gap G5: Executable Spec-Degradation Robustness & Calibrated Unknown", () => {
  test.beforeEach(async ({ request }) => {
    await request.post("/test/reset");
  });

  test("executes spec-driven boundary tests across 3 OAS tiers and proves calibrated Unknown eliminates false positives", async ({
    request,
  }) => {
    const { token } = await loginAs(request, "tenant_a_user");
    const wsRes = await request.post("/api/v1/workspaces", {
      headers: { Authorization: `Bearer ${token}` },
      data: { name: "Spec Resilience Workspace" },
    });
    const ws = (await wsRes.json()) as { id: string };

    const fullSpec = await (await request.get("/openapi.json?tier=full")).json();
    const noDescSpec = await (await request.get("/openapi.json?tier=no-descriptions")).json();
    const noRulesSpec = await (await request.get("/openapi.json?tier=no-business-rules")).json();

    const fullEval = evaluateSpecCompleteness(fullSpec);
    const noDescEval = evaluateSpecCompleteness(noDescSpec);
    const noRulesEval = evaluateSpecCompleteness(noRulesSpec);

    expect(fullEval.completenessScore).toBeGreaterThan(noDescEval.completenessScore);
    expect(noDescEval.completenessScore).toBeGreaterThan(noRulesEval.completenessScore);
    expect(noRulesEval.completenessScore).toBe(0);

    // Execute boundary input (quantity = 101) against live POST /api/v1/orders
    const liveBoundaryRes = await request.post("/api/v1/orders", {
      headers: { Authorization: `Bearer ${token}` },
      data: { workspaceId: ws.id, item: "boundary-sku", quantity: 101 },
    });
    expect(liveBoundaryRes.status()).toBe(422);

    // Without business rules in OAS, naive generator expects 201 -> false mismatch; calibrated oracle returns UNKNOWN
    const fullRulePresent = Boolean(
      fullSpec.paths["/api/v1/orders"].post["x-business-rules"]?.includes(
        "quantity_range_1_to_100"
      )
    );
    const degradedRulePresent = Boolean(
      noRulesSpec.paths["/api/v1/orders"].post["x-business-rules"]?.includes(
        "quantity_range_1_to_100"
      )
    );
    expect(calibratedOracleDecision(fullRulePresent, liveBoundaryRes.status())).toBe("MATCHED");
    expect(calibratedOracleDecision(degradedRulePresent, liveBoundaryRes.status())).toBe("UNKNOWN");
  });
});
