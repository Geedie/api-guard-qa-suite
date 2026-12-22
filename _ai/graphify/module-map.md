# Module Map (`api-guard-qa-suite`)

## Entrypoints (`package.json`)
- `index.ts`: Public SDK exports (`MCPPolicyGuard`, `mcp-stdio-proxy`, `mcp-http-proxy`, `dlp-redactor`, `tool-lock`, `secret-scanner`, `createSutApp`, `checkSpecDrift`, `buildPrSummaryMarkdown`).
- `scripts/cli.ts` (`bin: api-guard`): `scan-secrets`, `sign-hitl`, `mcp-check`, `proxy-stdio`, `proxy-http`, `mcp-lock`, `pr-summary`, `check-drift`, `serve`.
- `scripts/run-all-gates.ts` (`npm run test:all`): Điều phối 7 cổng từ Gate 1a đến Gate 4.

## Dependency Graph
- `mcp-governance/proxy-guard.ts` -> `mcp-governance/dlp-redactor.ts`, `mcp-governance/policy.yaml`.
- `mcp-governance/mcp-stdio-proxy.ts` -> `proxy-guard.ts`, `tool-lock.ts`.
- `mcp-governance/mcp-http-proxy.ts` -> `mcp-stdio-proxy.ts`, `proxy-guard.ts`, `tool-lock.ts`, `sut/security-middleware.ts`.
- `sut/server.ts` -> `sut/security-middleware.ts`, `sut/otel-middleware.ts`, `mcp-governance/express-middleware.ts`.

## Cross-Project Boundary
- **Output cho `t-apit-evalbench`:** `tests/**/*.spec.ts` và `reports/qa-gates-summary.json`.
