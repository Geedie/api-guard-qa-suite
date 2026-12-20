import assert from "node:assert/strict";
import path from "node:path";
import { MatchersV3, PactV4, SpecificationVersion } from "@pact-foundation/pact";

async function generateRealPactContract(): Promise<void> {
  const pact = new PactV4({
    consumer: "Frontend-BFF",
    provider: "Order-API-Provider",
    dir: path.resolve(process.cwd(), "contracts", "pacts"),
    spec: SpecificationVersion.SPECIFICATION_VERSION_V4,
  });

  await pact
    .addInteraction()
    .given("tenant_a_user is authenticated")
    .uponReceiving("a request to create a tenant workspace")
    .withRequest("POST", "/api/v1/workspaces", (builder) => {
      builder.headers({ "Content-Type": "application/json" });
      builder.jsonBody({ name: "Contract Workspace" });
    })
    .willRespondWith(201, (builder) => {
      builder.headers({ "Content-Type": "application/json" });
      builder.jsonBody({
        id: MatchersV3.regex("^ws-\\d+$", "ws-1"),
        name: MatchersV3.like("Contract Workspace"),
        tenantId: MatchersV3.like("tenant-a"),
      });
    })
    .executeTest(async (mockserver) => {
      const wsResp = await fetch(`${mockserver.url}/api/v1/workspaces`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "Contract Workspace" }),
      });
      assert.equal(wsResp.status, 201);
      const wsData = (await wsResp.json()) as { id: string };
      assert.match(wsData.id, /^ws-\d+$/);
    });

  await pact
    .addInteraction()
    .given("tenant_a_user has active workspace ws-1")
    .uponReceiving("a request to create an order inside ws-1")
    .withRequest("POST", "/api/v1/orders", (builder) => {
      builder.headers({ "Content-Type": "application/json" });
      builder.jsonBody({ workspaceId: "ws-1", item: "pact-sku", quantity: 2 });
    })
    .willRespondWith(201, (builder) => {
      builder.headers({ "Content-Type": "application/json" });
      builder.jsonBody({
        id: MatchersV3.regex("^ord-\\d+$", "ord-2"),
        workspaceId: MatchersV3.like("ws-1"),
        tenantId: MatchersV3.like("tenant-a"),
        item: MatchersV3.like("pact-sku"),
        quantity: MatchersV3.integer(2),
        totalPrice: MatchersV3.number(50),
        status: MatchersV3.regex("^(CREATED|CANCELLED)$", "CREATED"),
      });
    })
    .executeTest(async (mockserver) => {
      const ordResp = await fetch(`${mockserver.url}/api/v1/orders`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workspaceId: "ws-1", item: "pact-sku", quantity: 2 }),
      });
      assert.equal(ordResp.status, 201);
      const ordData = (await ordResp.json()) as { totalPrice: number; status: string };
      assert.equal(ordData.totalPrice, 50);
      assert.equal(ordData.status, "CREATED");
    });

  await pact
    .addInteraction()
    .given("tenant_a_user has active order ord-2")
    .uponReceiving("a request to fetch order ord-2")
    .withRequest("GET", "/api/v1/orders/ord-2")
    .willRespondWith(200, (builder) => {
      builder.headers({ "Content-Type": "application/json" });
      builder.jsonBody({
        id: MatchersV3.like("ord-2"),
        workspaceId: MatchersV3.like("ws-1"),
        tenantId: MatchersV3.like("tenant-a"),
        item: MatchersV3.like("pact-sku"),
        quantity: MatchersV3.integer(2),
        totalPrice: MatchersV3.number(50),
        status: MatchersV3.regex("^(CREATED|CANCELLED)$", "CREATED"),
      });
    })
    .executeTest(async (mockserver) => {
      const getResp = await fetch(`${mockserver.url}/api/v1/orders/ord-2`);
      assert.equal(getResp.status, 200);
      const body = (await getResp.json()) as { id: string };
      assert.equal(body.id, "ord-2");
    });

  await pact
    .addInteraction()
    .given("tenant_a_user has active order ord-2")
    .uponReceiving("a request to cancel order ord-2")
    .withRequest("PATCH", "/api/v1/orders/ord-2", (builder) => {
      builder.headers({ "Content-Type": "application/json" });
      builder.jsonBody({ status: "CANCELLED" });
    })
    .willRespondWith(200, (builder) => {
      builder.headers({ "Content-Type": "application/json" });
      builder.jsonBody({
        id: MatchersV3.like("ord-2"),
        status: MatchersV3.like("CANCELLED"),
      });
    })
    .executeTest(async (mockserver) => {
      const patchResp = await fetch(`${mockserver.url}/api/v1/orders/ord-2`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "CANCELLED" }),
      });
      assert.equal(patchResp.status, 200);
      const body = (await patchResp.json()) as { status: string };
      assert.equal(body.status, "CANCELLED");
    });

  console.log("Real PactV4 contract generated and consumer-verified via Pact mock server.");
}

generateRealPactContract().catch((err) => {
  console.error(err);
  process.exit(1);
});
