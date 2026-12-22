# AGENTS.md — API-Guard QA Suite (Dự án 02 — TypeScript Stack)

> **3-AI Collaboration Entry (ChatGPT / Codex — Coder + Reviewer):**
> Đọc [`_ai/RULES.md`](./_ai/RULES.md), [`_ai/ARCHITECTURE.md`](./_ai/ARCHITECTURE.md), [`_ai/TASKS.md`](./_ai/TASKS.md), và [`_ai/skills/INDEX.md`](./_ai/skills/INDEX.md) trước khi sửa mã. Chỉ đọc các file trong `Read Scope` của `_ai/tasks/<TASK-ID>/spec.md`, không tự sửa Shared Contracts (chỉ đọc), ghi file nháp vào `_ai/sandbox/gpt/`, và review chéo trong `review.md` bằng `[BLOCKER]`/`[WARN]`/`[NIT]`.

Nền tảng kiểm thử dịch trái 4 cổng cho hệ sinh thái vi dịch vụ đa khách thuê (`multi-tenant`), bảo mật `OWASP API Top 10`, `PactV4` contract testing, `OpenTelemetry`, và lớp bảo vệ tác nhân `MCP` tất định ngoài mô hình (khoảng trống nghiên cứu `G5`–`G7`).

## 1. Tech Stack & Cấu Trúc Thư Mục
- **Runtime:** `Node.js 22+`, `TypeScript 5.7` (`strict: true`, `module: NodeNext`), chạy trực tiếp qua `tsx`.
- **Thư viện chính:** `Express`, `@playwright/test`, `Zod`, `@pact-foundation/pact` (`PactV4`), `@opentelemetry/*`, `js-yaml`, `jsonwebtoken`, `allure-playwright`.
- **Cấu trúc thư mục:**
  - `sut/`: Express SUT (`server.ts`), OpenTelemetry middleware (`otel-middleware.ts`), 3 tầng đặc tả OpenAPI (`openapi/{full,no-descriptions,no-business-rules}.json`).
  - `mcp-governance/`: Lớp proxy tất định (`proxy-guard.ts`), chính sách (`policy.yaml`), bộ kiểm tra prompt (`promptfoo.yaml`).
  - `fixtures/`: `auth-tokens.ts`, `schemas.ts`, `otel-helper.ts`, `container-env.ts`, `order-ddt-matrix.json`.
  - `tests/`:
    - `functional/stateful-api.spec.ts`
    - `spec-degradation/spec-resilience.spec.ts` (`G5`)
    - `security/rbac-owasp.spec.ts`, `security/secret-hygiene.spec.ts` (`G6`)
    - `security/mcp-redteam.spec.ts` (`G7`)
  - `contracts/`: Consumer Pact test (`consumer/`), file pact sinh ra (`pacts/`), Provider verification (`provider/`).
  - `performance/`: `local-slo-runner.ts` (`p95 < 250ms`, `error_rate < 1%`), và các script `k6` (`*.k6.ts`).
  - `scripts/run-all-gates.ts`: Bộ điều phối 4 cổng xuất `reports/qa-gates-summary.{json,md}`.
  - `.playwright/agents/`: Prompt cho Planner / Generator / Healer agents.

## 2. Lệnh Chạy Các Cổng Kiểm Soát (Windows PowerShell)
```powershell
npm ci
npm run typecheck       # Cổng 1: tsc --noEmit
npm run test:unit       # Cổng 1b: Unit test MCPPolicyGuard & SUT Hardening
npm run test:api        # Cổng 2: Playwright (tự khởi chạy SUT với ALLOW_VULN_SIMULATION=true & ENABLE_TEST_ENDPOINTS=true)
npm run test:contract   # Cổng 3: PactV4 Consumer + Provider
npm run test:perf:local # Cổng 4: Shift-left SLO gate (mixed read/write/MCP)
npm run test:all        # Dọn allure-results cũ, chạy toàn bộ 5 cổng và xuất reports/qa-gates-summary.{json,md}
```

## 3. Bất Biến & Quy Ước Bắt Buộc
1. **Quy tắc import ESM (`NodeNext`):** `tsconfig.json` dùng `"module": "NodeNext"` và `"moduleResolution": "NodeNext"`. Mọi import tương đối trong file `.ts` **bắt buộc dùng đuôi `.js`** (ví dụ: `import { createSutApp } from "../sut/server.js"`).
2. **Loại trừ `k6` khỏi `tsc`:** Các file `performance/*.k6.ts` được exclude khỏi `tsconfig.json` vì dùng runtime của Grafana k6.
3. **Secret Hygiene (`tests/security/secret-hygiene.spec.ts`):** Tuyệt đối không đặt chuỗi JWT (`eyJ...`), `Bearer ...`, hoặc literal `api_key`/`secret_key` dài `>= 8` ký tự trong `tests/`, `fixtures/`, `contracts/`.
4. **Mô phỏng lỗ hổng OWASP (`ALLOW_VULN_SIMULATION`):** `rbac-owasp.spec.ts` kiểm chứng đảo ngược qua header `x-test-vuln-mode`, chỉ hoạt động khi SUT có `ALLOW_VULN_SIMULATION=true` (được `playwright.config.ts` tự truyền trong `webServer.env`).
5. **Pact Telemetry:** Luôn đặt `PACT_DO_NOT_TRACK=true` trong CI để tránh gửi telemetry ra ngoài.
6. **Chính sách Non-Profit / Zero-Cost (`$0`):** Giữ toàn bộ 5 cổng kiểm soát chạy 100% cục bộ/FOSS (dùng file Pact cục bộ, OTel/Jaeger OSS, k6/ZAP OSS); không tích hợp SaaS trả phí như PactFlow hay Cloud APM.

## 4. Lưu Ý Kỹ Thuật & Trạng Thái Cải Tiến
- `mcp-governance/proxy-guard.ts`: Đã bổ sung `exp` + `nonce` chống phát lại (`POLICY_HITL_REPLAY_BLOCKED`), khóa chặt `httpMethod` (bỏ fallback), và giới hạn `auditLog` (`maxAuditEntries=500`) (`A1`, `A2` `[DONE]`).
- `sut/server.ts`: Đã đặt `/test/*` sau cờ `ENABLE_TEST_ENDPOINTS=true` (hoặc `NODE_ENV=test`) và hỗ trợ `MCP_API_KEY` cho `/mcp/*` (`A2` `[DONE]`).
- `.github/workflows/quality-gates.yml` & `scripts/run-all-gates.ts`: Đã đồng bộ chạy `npm run test:all`, dọn `allure-results` cũ, ghi trạng thái `passed`/`failed`/`skipped` vào `qa-gates-summary.json` (`A3`, `M3` `[DONE]`).
- `playwright.config.ts`: Đã đặt `reuseExistingServer: false` và truyền `ENABLE_TEST_ENDPOINTS: "true"` (`A4` `[DONE]`).
- `performance/local-slo-runner.ts` & `tests/unit/proxy-guard.unit.ts`: Đã mở rộng tải hỗn hợp (`GET /workspaces`, `POST /orders`, `POST /mcp/tools/call`) và thêm unit test cho `MCPPolicyGuard` (`A5`, `A6` `[DONE]`).
