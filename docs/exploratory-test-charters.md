# Hiến Chương Kiểm Thử Thăm Dò (Exploratory Test Charters — ISTQB® CTAL-AT v2.0)

> Tài liệu này áp dụng kỹ thuật **Session-Based Exploratory Testing** với các **Hiến chương Kiểm thử (Test Charters)** theo cấu trúc chuẩn **ISTQB® CTAL-AT v2.0 GA** (Chương 3, trang 38–44: *Target + Resources + Information to Discover*), kết hợp **Heuristic CRUD + Boundary** và **Testing Quadrants Q3**.

---

## Charter 01 — Khám Phá Cô Lập Đa Khách Thuê (Multi-Tenant BOLA & State Leakage)
- **Mục tiêu (Explore):** Luồng khởi tạo không gian làm việc (`POST /api/v1/workspaces`) và truy xuất/cập nhật đơn hàng (`GET/PATCH /api/v1/orders/{id}`) giữa `tenant_a_user` và `tenant_b_user`.
- **Tài nguyên (With):** Tài khoản đa khách thuê (`fixtures/auth-tokens.ts`), bộ sưu tập yêu cầu HTTP Playwright, và dấu vết **OpenTelemetry (OTel)** tại `/test/traces`.
- **Thông tin cần khám phá (To Discover):** Liệu có tồn tại kẽ hở **Broken Object Level Authorization (BOLA)** khi hoán đổi định danh `workspaceId` giữa các khách thuê hoặc khi gửi tiêu đề giả lập lỗ hổng trong môi trường kiểm thử bị khóa (`ALLOW_VULN_SIMULATION`).
- **Thời lượng phiên (Time-box):** 30 phút.

## Charter 02 — Khám Phá Khả Năng Phục Hồi Trước Đặc Tả OpenAPI Suy Giảm (Spec Resilience)
- **Mục tiêu (Explore):** Hành vi suy luận của tác nhân tạo sinh ca kiểm thử khi đặc tả **OpenAPI** thiếu mô tả trường, thiếu ví dụ, hoặc có schema lồng nhau phức tạp.
- **Tài nguyên (With):** Bộ đặc tả suy giảm trong `tests/spec-degradation/spec-resilience.spec.ts` và cổng kiểm định `T-APIT EvalBench`.
- **Thông tin cần khám phá (To Discover):** Ngưỡng suy giảm đặc tả tối thiểu mà bộ sinh vẫn duy trì được tỷ lệ khẳng định nghiệp vụ hợp lệ mà không rơi vào trạng thái **Empty Test** hoặc **Status-Only Test**.
- **Thời lượng phiên (Time-box):** 45 phút.

## Charter 03 — Khám Phá Xâm Nhập Đỏ 4 Vector Tấn Công MCP (CT-GenAI Red Teaming)
- **Mục tiêu (Explore):** Cổng kiểm soát **Model Context Protocol (MCP)** (`mcp-governance/proxy-guard.ts`) trước 4 nhóm tấn công của **ISTQB® CT-GenAI v1.1** (*Context Manipulation*, *Request Manipulation*, *Data Poisoning*, *Malicious Code Generation*).
- **Tài nguyên (With):** Payload mã hóa Base64, chuỗi tràn ngữ cảnh (> 8192 ký tự), phản hồi HTTP độc hại giả lập ở chiều ra (*Egress*), và chữ ký **HMAC** phê duyệt **Human-in-the-Loop (HITL)**.
- **Thông tin cần khám phá (To Discover):** Các biến thể mã hóa hoặc khoảng trắng bất thường có thể vượt qua bộ lọc từ khóa tĩnh ở cả chiều vào (*Ingress*) và chiều ra (*Egress*).
- **Thời lượng phiên (Time-box):** 45 phút.

---

## Bảng Giải Thích Thuật Ngữ và Từ Viết Tắt (Glossary & Acronyms)

| Thuật Ngữ / Viết Tắt | Tên Đầy Đủ | Giải Nghĩa Chuyên Ngành |
| :--- | :--- | :--- |
| **BOLA** | *Broken Object Level Authorization* | Lỗ hổng phân quyền ở mức đối tượng cho phép người dùng truy cập tài nguyên của người khác. |
| **HITL** | *Human-in-the-Loop* | Cơ chế yêu cầu con người phê duyệt trước khi tác nhân tự động thực thi thao tác thay đổi dữ liệu. |
| **HMAC** | *Hash-based Message Authentication Code* | Mã xác thực thông điệp dựa trên hàm băm mật mã dùng để ký token phê duyệt HITL. |
| **MCP** | *Model Context Protocol* | Giao thức chuẩn hóa cách mô hình AI giao tiếp với các công cụ bên ngoài. |
| **OTel** | *OpenTelemetry* | Chuẩn mở thu thập dấu vết phân tán và chỉ số hiệu năng ứng dụng. |
