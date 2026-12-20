import http from "k6/http";
import { check } from "k6";

export const options = {
  stages: [
    { duration: "30s", target: 50 },
    { duration: "1m", target: 100 },
    { duration: "30s", target: 0 },
  ],
  thresholds: {
    http_req_duration: ["p(95)<250", "p(99)<400"],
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
    JSON.stringify({ name: "k6-stress-workspace" }),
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
    JSON.stringify({ workspaceId: data.workspaceId, item: "k6-stress-sku", quantity: 2 }),
    { headers: { "Content-Type": "application/json", Authorization: `Bearer ${data.token}` } }
  );
  check(ordRes, { "orders 201": (r) => r.status === 201 });
}
