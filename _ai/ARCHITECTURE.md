# ARCHITECTURE.md — Bản Đồ Kiến Trúc Cho AI (`api-guard-qa-suite`)

Nền tảng kiểm thử API đa cổng (`Playwright`, `OWASP API Top 10`, `PactV4`, `OpenTelemetry`, `k6`) và lớp bảo vệ MCP 2 chiều (`TypeScript 5.7`, `Node.js 22+`, `Express`, `Zod`).

- **Chi tiết đồ thị phụ thuộc & luồng dữ liệu:** Xem [`_ai/graphify/module-map.md`](./graphify/module-map.md).
- **Tài liệu kiến trúc cho người đọc:** Xem [`docs/arch/overview.md`](../docs/arch/overview.md).

## Phân Tầng Quyền Sở Hữu (Mapping vào cấu trúc TypeScript hiện hữu)

| Tầng | Quyền sửa | Đường dẫn trong repo |
| :--- | :--- | :--- |
| **Shared Contracts** | Chỉ `Claude` tạo/sửa; `Gemini`/`Codex` chỉ đọc | `index.ts`, `fixtures/schemas.ts`, `mcp-governance/policy.yaml`, `sut/openapi/*.json`, `contracts/` |
| **Core** | Ưu tiên `Claude` | `mcp-governance/proxy-guard.ts`, `sut/server.ts`, `scripts/cli.ts`, `scripts/run-all-gates.ts` |
| **Parallel Modules** | Chia song song (`Claude` / `Gemini` / `Codex`) | `mcp-governance/{mcp-stdio-proxy,mcp-http-proxy,dlp-redactor,tool-lock,secret-scanner,express-middleware}.ts`, `scripts/{spec-drift-checker,pr-summary}.ts`, `performance/**` |
| **Tests** | Theo `Target Files` trong `spec.md` | `tests/**/*.ts` |

## Luồng Cổng Kiểm Soát (`npm run test:all`)
1. `Gate 1a–1d`: `lint` (`tsc` + `scan-secrets`) -> `test:unit` -> `build` -> `test:drift`.
2. `Gate 2`: Playwright (`functional`, `spec-degradation`, `security` OWASP & MCP red-team).
3. `Gate 3–4`: `test:contract` (PactV4) -> `test:perf:local` (SLO `p95 < 250ms`) -> `reports/qa-gates-summary.json`.
