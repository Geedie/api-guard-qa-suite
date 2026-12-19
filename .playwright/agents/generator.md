# Playwright Generator Agent — API-Guard QA Suite
- Target: Generate TypeScript `.spec.ts` files using `APIRequestContext` + `Zod` schemas (`fixtures/schemas.ts`).
- Observability: Attach `createTraceparentHeader()` on every request.
- Safety: Never emit `EmptyTest` or `status == 200` only assertions.
