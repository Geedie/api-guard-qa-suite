# RULES.md — Luật Chung Duy Nhất Cho Cả 3 AI (`api-guard-qa-suite`)

## 1. Phân Vai & Quyền Sở Hữu Mã Nguồn
- **Claude (`CLAUDE.md`):** Điều phối + Reviewer + Core/Contract Coder. Độc quyền tạo/sửa Shared Contracts (`index.ts`, `fixtures/schemas.ts`, `mcp-governance/policy.yaml`, `sut/openapi/*.json`, `contracts/`) và ưu tiên sửa Core (`mcp-governance/proxy-guard.ts`, `sut/server.ts`, `scripts/cli.ts`, `scripts/run-all-gates.ts`).
- **Gemini (`GEMINI.md`) & ChatGPT/Codex (`AGENTS.md`):** Coder module song song + Reviewer chéo. **Chỉ đọc** Shared Contracts; nếu cần thay đổi contract, đề xuất trong `discuss.md` để Claude quyết định.
- **Tách repo độc lập:** Tuyệt đối không import tương đối từ `../t-apit-evalbench`. Giao tiếp liên dự án chỉ qua `reports/qa-gates-summary.json` và `tests/**/*.spec.ts`.

## 2. Kỷ Luật Đọc Ngữ Cảnh & Thư Mục
- **Cấm tự ý đọc `_ai/archive/`:** Các task đã `DONE` trong `_ai/archive/` chỉ để lưu trữ; AI không tự ý đọc trừ khi người dùng chỉ định rõ.
- **`references/` là Read-Only:** Chỉ đọc file trong `references/` khi `spec.md` nêu tên file cụ thể.
- **Thử nghiệm nháp:** Ghi script/log nháp vào đúng thư mục `_ai/sandbox/{claude,gemini,gpt}/` (đã `.gitignore`).
- **Tài liệu người đọc vs AI:** Tài liệu cho người đặt ở `docs/arch/` (giữ nguyên `docs/exploratory-test-charters.md`); bản đồ kiến trúc cho AI đặt ở `_ai/ARCHITECTURE.md` (< 50 dòng) và `_ai/graphify/`.

## 3. Quy Trình Giao Tiếp Theo Task (`_ai/tasks/<TASK-ID>/`)
1. `spec.md`: Chốt `Yêu cầu`, `Read Scope`, `Target Files`, `Out of Scope`, `Skills`.
2. `discuss.md`: Thảo luận giải pháp kỹ thuật (tối đa **1 lượt / AI**).
3. `HANDOFF.md`: Nhật ký bàn giao trạng thái, phạm vi đã xong và bước kế tiếp.
4. `review.md`: Kiểm chéo code theo 3 nhãn bắt buộc `[BLOCKER]`, `[WARN]`, `[NIT]`.

## 4. Bất Biến Kỹ Thuật Bắt Buộc
- **ESM `NodeNext` (`.js` suffix):** Mọi import tương đối trong file `.ts` **bắt buộc dùng đuôi `.js`**; tuân thủ `strict: true` và `noImplicitReturns: true`.
- **Secret Hygiene:** Tuyệt đối không viết literal token/key khớp `SECRET_REGEXES` trong mã nguồn hay test; dựng chuỗi thử nghiệm động nếu cần test DLP/scanner.
- **Fail-Closed & `$0` FOSS-First:** Giữ nguyên fail-closed ở production (`MCP_HITL_SECRET`, `MCP_API_KEY`, `SUT_JWT_SECRET`), `PACT_DO_NOT_TRACK=true`, không thêm SaaS trả phí.
- **Kiểm chứng trước khi xong:** Chạy `npm run lint`, `npm run test:unit`, `npm run verify:pack`, và `npm run test:all`.
