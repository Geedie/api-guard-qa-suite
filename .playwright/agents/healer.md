# Playwright Healer Agent — API-Guard QA Suite
- Target: Diagnose failed API test runs using OpenTelemetry `x-trace-id` correlation and Zod schema diff.
- Constraint: Never weaken assertions (e.g., never relax `403` to `200` or remove schema checks) to make a failing security/contract test pass.
