FROM node:22-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:22-alpine AS prod-deps
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev

FROM node:22-alpine AS runtime-base
LABEL org.opencontainers.image.title="api-guard-qa-suite" \
      org.opencontainers.image.description="Multi-Gate Shift-Left API QA, OWASP Security, Contract Testing & MCP Governance Suite" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.source="https://github.com/Geedie/api-guard-qa-suite" \
      org.opencontainers.image.licenses="MIT"
WORKDIR /app
ENV NODE_ENV=production \
    HOST=0.0.0.0
RUN apk upgrade --no-cache && \
    rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx /usr/local/lib/node_modules/corepack /usr/local/bin/corepack /opt/yarn*
COPY package.json ./
COPY --from=prod-deps /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/mcp-governance/policy.yaml ./mcp-governance/policy.yaml
COPY --from=builder /app/sut/openapi ./sut/openapi
USER node

FROM runtime-base AS cli
ENTRYPOINT ["node", "dist/scripts/cli.js"]
CMD ["--help"]

FROM node:22-bookworm-slim AS qa-runner
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
ENV PACT_DO_NOT_TRACK=true
COPY package*.json ./
RUN npm ci
COPY . .
RUN mkdir -p /app/reports && chown -R node:node /app
USER node
VOLUME ["/app/reports"]
CMD ["npm", "run", "test:all"]

FROM runtime-base AS runtime
EXPOSE 4100
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD wget -qO- http://127.0.0.1:4100/readyz || exit 1
CMD ["node", "dist/sut/server.js"]
