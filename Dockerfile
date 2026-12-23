FROM --platform=$BUILDPLATFORM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY packages/core/package.json packages/core/tsconfig.json ./packages/core/
COPY apps/docker-server/package.json apps/docker-server/tsconfig.json ./apps/docker-server/

RUN npm ci --workspace=@mirageguard/core --workspace=@mirageguard/docker-server --include-workspace-root

COPY packages/core/src ./packages/core/src
COPY apps/docker-server/src ./apps/docker-server/src

RUN npm run build --workspace=@mirageguard/core && npm run build --workspace=@mirageguard/docker-server

FROM node:22-alpine AS runner
WORKDIR /app

LABEL org.opencontainers.image.title="MirageGuard" \
      org.opencontainers.image.description="Enterprise open-source active deception proxy & offensive AI agent trap" \
      org.opencontainers.image.source="https://github.com/Sh0ckFR/MirageGuard" \
      org.opencontainers.image.licenses="MIT"

ENV NODE_ENV=production
ENV PORT=8080
ENV SQLITE_PATH=/app/data/mirageguard.db

COPY --from=builder --chown=node:node /app/package.json ./
COPY --from=builder --chown=node:node /app/node_modules ./node_modules
COPY --from=builder --chown=node:node /app/packages/core/package.json ./packages/core/
COPY --from=builder --chown=node:node /app/packages/core/dist ./packages/core/dist
COPY --from=builder --chown=node:node /app/apps/docker-server/package.json ./apps/docker-server/
COPY --from=builder --chown=node:node /app/apps/docker-server/dist ./apps/docker-server/dist

RUN mkdir -p /app/data && chown -R node:node /app/data

USER node

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
CMD ["node", "apps/docker-server/dist/index.js"]
