FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json tsconfig.base.json ./
COPY packages/core/package.json packages/core/tsconfig.json ./packages/core/
COPY apps/docker-server/package.json apps/docker-server/tsconfig.json ./apps/docker-server/

RUN npm install --workspace=@mirageguard/core --workspace=@mirageguard/docker-server --include-workspace-root

COPY packages/core/src ./packages/core/src
COPY apps/docker-server/src ./apps/docker-server/src

RUN npm run build --workspace=@mirageguard/core && npm run build --workspace=@mirageguard/docker-server

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=8080

COPY --from=builder /app/package.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages/core/package.json ./packages/core/
COPY --from=builder /app/packages/core/dist ./packages/core/dist
COPY --from=builder /app/apps/docker-server/package.json ./apps/docker-server/
COPY --from=builder /app/apps/docker-server/dist ./apps/docker-server/dist

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/health || exit 1
CMD ["node", "apps/docker-server/dist/index.js"]
