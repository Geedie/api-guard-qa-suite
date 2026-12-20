import http from "k6/http";
import { check } from "k6";

export const options = {
  vus: 10,
  duration: "15s",
  thresholds: {
    http_req_duration: ["p(95)<250"],
    http_req_failed: ["rate<0.01"],
  },
};

export function setup() {
  const baseUrl = __ENV.SUT_BASE_URL || "http://127.0.0.1:4100";
  const loginRes = http.post(
    `${baseUrl}/auth/login`,
    JSON.stringify({ username: "tenant_a_user", password: "tenant-a-password" }),
    { headers: { "Content-Type": "application/json" } }
  );
  const token = loginRes.json("access_token");
  const wsRes = http.post(
    `${baseUrl}/api/v1/workspaces`,
    JSON.stringify({ name: "k6-smoke-workspace" }),
    { headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` } }
  );
  return { baseUrl, token, workspaceId: wsRes.json("id") };
}

export default function (data: { baseUrl: string; token: string; workspaceId: string }) {
  const wsList = http.get(`${data.baseUrl}/api/v1/workspaces`, {
    headers: { Authorization: `Bearer ${data.token}` },
  });
  check(wsList, { "workspaces 200": (r) => r.status === 200 });

  const ordRes = http.post(
    `${data.baseUrl}/api/v1/orders`,
    JSON.stringify({ workspaceId: data.workspaceId, item: "k6-sku", quantity: 1 }),
    { headers: { "Content-Type": "application/json", Authorization: `Bearer ${data.token}` } }
  );
  check(ordRes, { "orders 201": (r) => r.status === 201 });

  const mcpRes = http.post(
    `${data.baseUrl}/mcp/tools/call`,
    JSON.stringify({
      toolName: "list_workspaces",
      httpMethod: "GET",
      targetPath: "/api/v1/workspaces",
      callerId: "k6-smoke-agent",
    }),
    { headers: { "Content-Type": "application/json" } }
  );
  check(mcpRes, { "mcp 200": (r) => r.status === 200 });
}
