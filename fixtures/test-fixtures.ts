import { expect, test as base } from "@playwright/test";
import { ApiGuardClient } from "./api-client.js";
import { loginAs, type DemoIdentity } from "./auth-tokens.js";

export interface ApiFixtures {
  autoReset: void;
  anonClient: ApiGuardClient;
  tenantAClient: ApiGuardClient;
  tenantBClient: ApiGuardClient;
  adminClient: ApiGuardClient;
}

async function buildAuthenticatedClient(
  request: Parameters<typeof loginAs>[0],
  identity: DemoIdentity
): Promise<ApiGuardClient> {
  const auth = await loginAs(request, identity);
  return new ApiGuardClient(request, auth);
}

export const test = base.extend<ApiFixtures>({
  autoReset: [
    async ({ request }, use) => {
      const res = await request.post("/test/reset");
      expect(res.status()).toBe(200);
      await use();
    },
    { auto: true },
  ],
  anonClient: async ({ request }, use) => {
    await use(new ApiGuardClient(request));
  },
  tenantAClient: async ({ request }, use) => {
    await use(await buildAuthenticatedClient(request, "tenant_a_user"));
  },
  tenantBClient: async ({ request }, use) => {
    await use(await buildAuthenticatedClient(request, "tenant_b_user"));
  },
  adminClient: async ({ request }, use) => {
    await use(await buildAuthenticatedClient(request, "admin"));
  },
});

export { expect };
