# API-Guard QA Suite

[![CI](https://github.com/Geedie/api-guard-qa-suite/actions/workflows/quality-gates.yml/badge.svg)](https://github.com/Geedie/api-guard-qa-suite/actions/workflows/quality-gates.yml)
[![GitHub Pages](https://img.shields.io/badge/Reports-GitHub%20Pages-0969da)](https://geedie.github.io/api-guard-qa-suite/)
[![Node.js 22+](https://img.shields.io/badge/node-22%2B-green.svg)](https://nodejs.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

Nền tảng kiểm thử dịch trái 5 cổng cho hệ sinh thái vi dịch vụ đa khách thuê (`multi-tenant`), bảo mật `OWASP API Top 10`, hợp đồng `PactV4`, truy vết `OpenTelemetry`, và lớp bảo vệ tác nhân `MCP` tất định ngoài mô hình (`MCPPolicyGuard`), chuẩn hóa theo **ISTQB® CT-AI v2.0 GA**, **CT-GenAI v1.1**, **CTAL-AT v2.0 GA** và **CTAL-ATT v1.1**.

- **Cổng báo cáo trực tuyến:** https://geedie.github.io/api-guard-qa-suite/
- **Báo cáo Allure HTML trực tiếp:** https://geedie.github.io/api-guard-qa-suite/allure/

---

## 1. Cài Đặt & Build (`Node.js 22+`)

```bash
npm ci
npm run build
```

---

## 2. Ứng Dụng Thực Tế (`api-guard` CLI & Express Middleware)

### 1) Dùng `api-guard` CLI trong CI hoặc repo bất kỳ
```bash
# Quét bí mật tĩnh (JWT, Bearer, API keys) trong thư mục mã nguồn/test
node dist/scripts/cli.js scan-secrets tests fixtures contracts

# Sinh HITL approval token có hạn (exp) & nonce dùng một lần
node dist/scripts/cli.js sign-hitl --tool delete_order --method DELETE --path /api/v1/orders/ord-1

# Kiểm tra một lệnh gọi MCP tool trước chính sách policy.yaml
node dist/scripts/cli.js mcp-check --tool list_orders --method GET --path /api/v1/orders
```

### 2) Nhúng `MCPPolicyGuard` trực tiếp vào Express app khác
```ts
import express from "express";
import { createMcpGuardMiddleware, signHitlApproval } from "api-guard-qa-suite";

const app = express();
app.use(express.json());
app.post("/mcp/tools/call", createMcpGuardMiddleware({ mcpApiKey: process.env.MCP_API_KEY }), (req, res) => {
  res.json({ ok: true, decision: res.locals.mcpDecision });
});
```

### 3) Chạy Docker & Quét DAST miễn phí với OWASP ZAP OSS
```bash
docker build -t api-guard-qa-suite .
docker run --rm -p 4100:4100 api-guard-qa-suite

# Hoặc chạy SUT + OWASP ZAP OpenAPI scan cục bộ
docker compose up --abort-on-container-exit
```

---

## 3. Chạy Toàn Bộ 5 Cổng Kiểm Soát Dịch Trái
```bash
npm run test:all
```

Bao gồm:
1. **Gate 1 (`typecheck`):** `tsc --noEmit` kiểm tra kiểu dữ liệu tĩnh.
2. **Gate 1b (`test:unit`):** Unit tests cho `MCPPolicyGuard`, `scanDirectoryForSecrets` và `createMcpGuardMiddleware`.
3. **Gate 2 (`test:api`):** Playwright API, suy giảm đặc tả OpenAPI 3 tầng (`G5`), `OWASP API Top 10` (`BOLA`/`BOPLA`/`BFLA`), `Secret Hygiene` (`G6`), và `MCP Red-Team` (`G7`).
4. **Gate 3 (`test:contract`):** Kiểm thử hợp đồng `PactV4` Consumer + Provider cục bộ (`$0`).
5. **Gate 4 (`test:perf:local`):** Shift-left SLO gate (`p95 < 250ms`, `error_rate < 1%`), kèm script `Grafana k6 OSS` tại `performance/*.k6.ts`.
