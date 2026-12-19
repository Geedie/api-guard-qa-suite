import type { APIRequestContext } from "@playwright/test";
import { LoginResponseSchema } from "./schemas.js";

export type DemoIdentity = "admin" | "tenant_a_user" | "tenant_b_user";

const CREDENTIAL_ENV_MAP: Record<DemoIdentity, { user: string; pass: string }> = {
  admin: {
    user: process.env.QA_ADMIN_USER ?? "admin",
    pass: process.env.QA_ADMIN_PASS ?? "admin-secret-password",
  },
  tenant_a_user: {
    user: process.env.QA_TENANT_A_USER ?? "tenant_a_user",
    pass: process.env.QA_TENANT_A_PASS ?? "tenant-a-password",
  },
  tenant_b_user: {
    user: process.env.QA_TENANT_B_USER ?? "tenant_b_user",
    pass: process.env.QA_TENANT_B_PASS ?? "tenant-b-password",
  },
};

export async function loginAs(
  request: APIRequestContext,
  identity: DemoIdentity
): Promise<{ token: string; tenantId: string; role: "ADMIN" | "USER" }> {
  const creds = CREDENTIAL_ENV_MAP[identity];
  const resp = await request.post("/auth/login", {
    data: { username: creds.user, password: creds.pass },
  });
  if (resp.status() !== 200) {
    throw new Error(`Login failed for ${identity}: HTTP ${resp.status()}`);
  }
  const parsed = LoginResponseSchema.parse(await resp.json());
  return {
    token: parsed.access_token,
    tenantId: parsed.tenant_id,
    role: parsed.role,
  };
}
