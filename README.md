# API-Guard QA Suite (Dự án 02 — TypeScript Stack)

Nền tảng kiểm thử dịch trái đa cổng cho hệ sinh thái vi dịch vụ đa khách thuê và tác nhân `MCP`, hiện thực hóa các khoảng trống nghiên cứu **`G5`–`G7`** và chuẩn hóa theo [`../foundation/README.md`](../foundation/README.md).

## Kiến trúc 04 Cổng Kiểm soát Tự động
- **Cổng 1 — TypeScript Typecheck (`npm run typecheck`):** Kiểm tra chặt chẽ kiểu dữ liệu tĩnh toàn bộ mã nguồn kiểm thử và `SUT`.
- **Cổng 2 — Playwright API, Bảo mật & Tác nhân (`npm run test:api`):**
  - Luồng nghiệp vụ có trạng thái + xác thực `Zod` + tương quan truy vết `OpenTelemetry` (`traceparent` & `GET /test/traces`).
  - Suy giảm đặc tả `OAS` 3 tầng và cơ chế từ chối có hiệu chuẩn `Unknown` (`G5`).
  - Ma trận phân quyền đa vai trò `OWASP API Top 10` (`API1 BOLA`, `API3 BOPLA`, `API5 BFLA`) kèm kiểm chứng đảo ngược `x-test-vuln-mode` và quét bí mật tĩnh (`G6`).
  - Lớp thực thi chính sách `MCP` tất định ngoài mô hình (`HITL` HMAC, giới hạn tần suất `429`, và bộ tiêm lệnh đối kháng đạt 0% *Policy Violation Rate*, `G7`).
- **Cổng 3 — Kiểm thử Hợp đồng `Pact` (`npm run test:contract`):** Sinh hợp đồng `Consumer` và xác minh `Provider` trực tiếp (kèm kiểm chứng từ chối thay đổi phá vỡ hợp đồng).
- **Cổng 4 — Hiệu năng Dịch trái (`npm run test:perf:local` / `Grafana k6`):** Xác minh ngưỡng `p95 < 250ms` và tỷ lệ lỗi `< 1%`.

## Lệnh Chạy Toàn trình Trên Windows PowerShell
```powershell
npm run test:all
```
