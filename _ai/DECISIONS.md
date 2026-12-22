# DECISIONS.md — Nhật Ký Quyết Định Kỹ Thuật (`api-guard-qa-suite`)

| ID | Ngày | Quyết định | Lý do & Hệ quả |
| :--- | :--- | :--- | :--- |
| **ADR-001** | 2026-12 | Lớp proxy MCP tất định ngoài mô hình + HITL v2 (`exp`, `nonce`, `callerId`, `payloadHash`) | Ngăn prompt injection, tool poisoning và phát lại token HITL mà không phụ thuộc LLM tự kiểm soát. |
| **ADR-002** | 2026-12 | TypeScript `NodeNext` ESM bắt buộc `.js` + Zero-Secret Hygiene | Đảm bảo đóng gói `dist/` sạch (`npm pack --dry-run`) và quét bí mật tĩnh 0 vi phạm. |
| **ADR-003** | 2026-12 | Chuỗi cổng shift-left 100% FOSS (`$0`) | Dùng Playwright, PactV4 cục bộ, OpenTelemetry in-memory/OSS và k6/ZAP OSS; xuất `qa-gates-summary.json`. |
| **ADR-004** | 2026-12 | Streamable HTTP/SSE Proxy, Tool Schema Pinning (`mcp-lock`) & Egress DLP/OCSF | Chống tool rug-pull, mask PII/thẻ Luhn trước khi vào LLM context và xuất log chuẩn SIEM (OCSF). |
