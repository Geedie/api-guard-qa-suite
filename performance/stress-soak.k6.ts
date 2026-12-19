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

export default function () {
  const baseUrl = __ENV.SUT_BASE_URL || "http://127.0.0.1:4100";
  const res = http.get(`${baseUrl}/health`);
  check(res, { "status is 200": (r) => r.status === 200 });
}
