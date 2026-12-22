# Skill: 3-AI Cross Code Review (`api-guard-qa-suite`)

## Định dạng bắt buộc trong `_ai/tasks/<TASK-ID>/review.md`
Mỗi nhận xét phải gắn đúng 1 trong 3 nhãn:
- `[BLOCKER]`: Lỗi logic/bảo mật, thiếu đuôi `.js` trong import tương đối (`NodeNext`), vi phạm `SECRET_REGEXES`, phá vỡ fail-closed ở production, hoặc thiếu unit/red-team test cho tính năng mới. Bắt buộc sửa trước khi merge.
- `[WARN]`: Thiếu edge case, thiếu `tsconfig.build.json` entry cho module CLI mới, hoặc chưa export qua `index.ts`.
- `[NIT]`: Đề xuất đặt tên, format nhỏ (không chặn merge).

## Checklist chuyên biệt `api-guard-qa-suite`
1. Mọi import tương đối trong `.ts` có kết thúc bằng `.js` không?
2. Có literal nào khớp `SECRET_REGEXES` trong `tests/`, `fixtures/`, `contracts/`, `mcp-governance/`, `sut/`, `scripts/` không?
3. Có giữ nguyên chính sách `$0` FOSS-only và tách repo độc lập (không import từ `t-apit-evalbench`) không?
4. Có tuân thủ `Target Files` và không tự ý sửa Shared Contracts (`index.ts`, `policy.yaml`, `schemas.ts`, `sut/openapi/*.json`) khi chưa được Claude chốt?
