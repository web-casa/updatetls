# Stage 1: Build Go 1.27.5 static single binary (CGO_ENABLED=0)
FROM golang:1.27.5-bookworm AS go-builder
ARG VERSION=v2.9.0
ARG COMMIT=docker
WORKDIR /src/engine
COPY engine/go.mod engine/go.sum ./
RUN go mod download
COPY engine/ ./
COPY tests/fixtures/cbom /src/tests/fixtures/cbom
RUN CGO_ENABLED=0 go test ./... && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" -o /out/updatetls ./cmd/updatetls

# Stage 2: Build Astro SSR bundle (includes monorepo data/ & local @fontsource fonts)
FROM node:24-bookworm-slim AS web-builder
WORKDIR /src
RUN corepack enable
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY astro.config.mjs tsconfig.json ./
COPY data ./data
COPY src ./src
COPY scripts/validate-data.mjs ./scripts/validate-data.mjs
RUN pnpm check && pnpm build && pnpm prune --prod

# Stage 3: Minimal Node 24 runtime (non-root user, CA roots, zero build tools)
FROM node:24-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin updatetls

WORKDIR /app
COPY --from=go-builder /out/updatetls /app/bin/updatetls
COPY --from=web-builder /src/dist /app/dist
COPY --from=web-builder /src/node_modules /app/node_modules
COPY --from=web-builder /src/package.json /app/package.json

RUN chown -R updatetls:updatetls /app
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
CMD ["node", "/app/dist/server/entry.mjs"]
