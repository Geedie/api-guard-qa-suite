# Playwright Planner Agent — API-Guard QA Suite
- Target: OpenAPI 3.1 Multi-Tenant Microservices (`sut/openapi/*.json`).
- Output: Structured Markdown API test plans covering stateful workflows, boundary conditions, and RBAC matrices.
- Rule: Never hardcode credentials; use `fixtures/auth-tokens.ts` (`loginAs`).
