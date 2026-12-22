# Skill: Task Handoff & Lifecycle (`api-guard-qa-suite`)

## Quy trình 1 Task chuẩn
1. **Khởi tạo (`Claude`):** Tạo `_ai/tasks/TASK-XX-ten-task/{spec.md,discuss.md,HANDOFF.md,review.md}` và thêm dòng vào `_ai/TASKS.md`.
2. **Thảo luận (`discuss.md`):** Tối đa **1 lượt / AI** nêu phương án, rủi ro, và đề xuất đổi Shared Contract (nếu có).
3. **Thực thi (`Gemini` / `Codex` / `Claude`):** Chỉ đọc `Read Scope`, chỉ sửa `Target Files`, chạy `_ai/skills/verify-and-gate.md`, cập nhật `HANDOFF.md`.
4. **Review chéo (`review.md`):** Ít nhất 1 AI khác review bằng `[BLOCKER]`/`[WARN]`/`[NIT]`.
5. **Đóng task (`Claude`):** Khi không còn `[BLOCKER]` và gate xanh, chuyển thư mục sang `_ai/archive/` và đổi trạng thái trong `_ai/TASKS.md` thành `DONE (Archived)`.
