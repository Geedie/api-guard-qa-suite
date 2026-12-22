# GEMINI.md — Parallel Module Coder & Cross-Reviewer (`api-guard-qa-suite`)

Vai trò của bạn trong dự án `api-guard-qa-suite`: **Coder module song song + Reviewer chéo**.

## Thứ tự đọc bắt buộc khi bắt đầu phiên
1. Đọc [`_ai/RULES.md`](./_ai/RULES.md) — luật chung duy nhất cho cả 3 AI.
2. Đọc [`_ai/ARCHITECTURE.md`](./_ai/ARCHITECTURE.md) và [`_ai/skills/INDEX.md`](./_ai/skills/INDEX.md).
3. Đọc đúng file `spec.md` và `HANDOFF.md` trong `_ai/tasks/<TASK-ID>/` được giao (tuân thủ `Read Scope`, `Target Files`, `Out of Scope`).

## Quyền sở hữu & Giới hạn
- **Chỉ đọc (Read-only):** Shared Contracts (`index.ts`, `fixtures/schemas.ts`, `mcp-governance/policy.yaml`, `sut/openapi/*.json`, `contracts/`) — không tự sửa; nếu cần đổi contract, đề xuất trong `discuss.md` (tối đa 1 lượt/AI) để Claude chốt.
- **Module song song được phép sửa theo spec:** `mcp-governance/{mcp-stdio-proxy,mcp-http-proxy,dlp-redactor,tool-lock,secret-scanner,express-middleware}.ts`, `scripts/{spec-drift-checker,pr-summary}.ts`, `tests/**`, `performance/**`.
- **Review chéo:** Ghi nhận xét vào `review.md` theo 3 mức `[BLOCKER]` / `[WARN]` / `[NIT]` dựa trên [`_ai/skills/code-review.md`](./_ai/skills/code-review.md).
- **Thử nghiệm nháp:** Mọi file nháp/log tạm chỉ ghi vào `_ai/sandbox/gemini/`.
