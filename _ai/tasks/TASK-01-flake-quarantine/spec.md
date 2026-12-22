# TASK-01-flake-quarantine — Spec (`api-guard-qa-suite`, Wave 7 `A24`)

## Yêu cầu
Xây dựng `scripts/flake-tracker.ts` để ghi nhận lịch sử pass/fail/duration của các bài kiểm thử vào `reports/test-history.jsonl`, tính `rolling_flake_rate` qua 20 lần chạy gần nhất, và hỗ trợ `quarantine.yaml` giúp các test đang cách ly vẫn chạy theo dõi nhưng không làm đỏ PR.

## Read Scope
- `_ai/RULES.md`, `_ai/ARCHITECTURE.md`
- `scripts/run-all-gates.ts`, `scripts/pr-summary.ts`

## Target Files
- `scripts/flake-tracker.ts` (tạo mới)
- `quarantine.yaml` (tạo mới ở root `api-guard-qa-suite/`)
- `tests/unit/wave7-flake-tracker.unit.ts` (tạo mới)

## Out of Scope
- Không sửa `mcp-governance/policy.yaml`, `sut/openapi/*.json`, hoặc `t-apit-evalbench/`.

## Skills
- [`_ai/skills/verify-and-gate.md`](../../skills/verify-and-gate.md)
- [`_ai/skills/code-review.md`](../../skills/code-review.md)
