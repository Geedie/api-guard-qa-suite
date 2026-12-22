# TASK-02-semver-async-contracts — Spec (`api-guard-qa-suite`, Wave 7 `A25`–`A26`)

## Yêu cầu
1. Nâng cấp `scripts/spec-drift-checker.ts` phân loại thay đổi OpenAPI theo `BREAKING` vs `NON-BREAKING`.
2. Bổ sung **PactV4 Asynchronous Message Contract** (`contracts/async/`) cho sự kiện `order.created` / `inventory.reserved` và kiểm thử **Signed Webhook Delivery** (`tests/functional/webhook-idempotency.spec.ts`).

## Read Scope
- `_ai/RULES.md`, `_ai/ARCHITECTURE.md`
- `scripts/spec-drift-checker.ts`, `contracts/consumer/order-consumer.pact.test.ts`

## Target Files
- `scripts/spec-drift-checker.ts`
- `contracts/async/*` (tạo mới — cần Claude duyệt contract)
- `tests/functional/webhook-idempotency.spec.ts` (tạo mới)

## Out of Scope
- Không sửa `t-apit-evalbench/` hoặc `mcp-governance/proxy-guard.ts`.

## Skills
- [`_ai/skills/verify-and-gate.md`](../../skills/verify-and-gate.md)
- [`_ai/skills/code-review.md`](../../skills/code-review.md)
