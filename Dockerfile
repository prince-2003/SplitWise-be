# syntax=docker/dockerfile:1
# ── Stage 1: Build TypeScript ─────────────────────────────────────────────────
FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY tsconfig.json ./
COPY src ./src
COPY contract ./contract
COPY scripts ./scripts
RUN npm run build

# ── Stage 2: Production runtime ───────────────────────────────────────────────
FROM node:22-alpine AS runner
WORKDIR /app

# tini is PID 1: forwards SIGTERM/SIGINT to node (so the graceful-shutdown handler runs)
# and reaps zombies. wget (busybox) is used by the HEALTHCHECK.
RUN apk add --no-cache tini

ENV NODE_ENV=production

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

COPY --from=builder /app/dist ./dist

# Run as non-root user for security
USER node

EXPOSE 3000

# Readiness: Mongo connected + ping. /livez is available for liveness-only probes.
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${PORT:-3000}/readyz >/dev/null || exit 1

ENTRYPOINT ["/sbin/tini", "--"]
# Exec node directly (not `npm start`) so signals are delivered to the app process.
CMD ["node", "-r", "module-alias/register", "dist/src/index.js"]
