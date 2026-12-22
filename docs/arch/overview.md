# Kiến Trúc Tổng Quan — `API-Guard QA Suite`

Tài liệu này dành cho kỹ sư/người đọc nắm toàn cảnh nền tảng kiểm thử API đa cổng và lớp bảo vệ MCP 2 chiều.

```mermaid
flowchart LR
    CLIENT["AI Agent / Client"] --> PROXY["MCP 2-Way Proxy (Stdio & Streamable HTTP/SSE)"]
    PROXY --> GUARD["MCPPolicyGuard + Tool Lock + DLP Redactor + Session Risk"]
    GUARD --> SUT["Express Multi-Tenant SUT + OTel + Security Middleware"]
    SUT --> GATES["Multi-Gate Runner (Lint, Unit, Drift, Playwright, PactV4, SLO)"]
    GATES --> OUT["Reports: qa-gates-summary.json + OCSF Audit + PR Summary"]
```

## Thành phần chính
- **MCP Governance (`mcp-governance/`):** Lớp proxy tất định ngoài mô hình (`proxy-guard.ts`, `mcp-stdio-proxy.ts`, `mcp-http-proxy.ts`), ghim SHA-256 `tools/list` (`tool-lock.ts`), ẩn PII/secret đầu ra (`dlp-redactor.ts`), và xuất log OCSF.
- **SUT & Observability (`sut/`):** Express multi-tenant server với Zod validation, W3C `traceparent` OpenTelemetry middleware, và security headers/rate-limit.
- **Multi-Gate QA (`tests/`, `contracts/`, `performance/`, `scripts/`):** Đánh giá suy giảm OpenAPI (`G5`), đảo ngược lỗ hổng OWASP API Top 10 (`G6`), MCP red-team (`G7`), hợp đồng `PactV4`, và hiệu năng SLO (`local-slo-runner.ts` + `k6`).
