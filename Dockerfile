# Stage 1: Build Go 1.27.5 static single binary (CGO_ENABLED=0)
FROM golang:1.27.5-bookworm AS go-builder
ARG VERSION=v2.19.0
ARG COMMIT=docker
WORKDIR /src/engine
COPY engine/go.mod engine/go.sum ./
RUN go mod download
COPY engine/ ./
COPY tests/fixtures /src/tests/fixtures
RUN CGO_ENABLED=0 go test ./... && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" -o /out/updatetls ./cmd/updatetls

# Stage 2: Build Astro SSR bundle + Starlight bilingual Wiki (includes monorepo data/ & local @fontsource fonts)
FROM node:24-bookworm-slim AS web-builder
ENV CI=true
WORKDIR /src
RUN corepack enable
COPY pnpm-workspace.yaml package.json pnpm-lock.yaml ./
COPY wiki/package.json ./wiki/package.json
RUN pnpm install --frozen-lockfile
COPY astro.config.mjs tsconfig.json ./
COPY public ./public
COPY data ./data
COPY engine/pkg/catalog/data ./engine/pkg/catalog/data
COPY src ./src
COPY wiki ./wiki
COPY scripts/build-kb.mjs scripts/merge-wiki-dist.mjs scripts/validate-data.mjs ./scripts/
RUN node scripts/validate-data.mjs && pnpm check && pnpm build && pnpm prune --prod

# Stage 3: Minimal Node 24 runtime (non-root user, read-only /app, tini PID 1, zero build tools)
FROM node:24-bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tini && \
    rm -rf /var/lib/apt/lists/* && \
    rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /opt/yarn* /usr/local/bin/yarn /usr/local/bin/yarnpkg && \
    useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin updatetls

WORKDIR /app
COPY --from=go-builder /out/updatetls /app/bin/updatetls
COPY --from=web-builder /src/dist /app/dist
COPY --from=web-builder /src/node_modules /app/node_modules
COPY --from=web-builder /src/package.json /app/package.json
COPY server.mjs /app/server.mjs
RUN chmod 0555 /app/bin/updatetls && chmod -R a-w /app

USER updatetls

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4321
ENV UPDATETLS_BIN=/app/bin/updatetls
# Fail-closed in production: set ENABLE_PUBLIC_SCANNER=true ONLY after egress isolation & Turnstile are configured
ENV ENABLE_PUBLIC_SCANNER=false

EXPOSE 4321
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||'4321')+'/en/').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["tini", "--", "node", "/app/server.mjs"]
