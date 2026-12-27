# syntax=docker/dockerfile:1

# Stage 1: build the static Astro site.
FROM node:22-alpine AS builder

WORKDIR /app

ENV ASTRO_TELEMETRY_DISABLED=1

COPY package.json package-lock.json ./
RUN npm ci

COPY astro.config.mjs ./
COPY src ./src
COPY scripts/check-build.mjs ./scripts/check-build.mjs

# Optional build-time defaults; all of these can also be overridden at container
# runtime via environment variables (SITE_HOST, SITE_ORIGIN, SITE_NAME,
# ADMIN_EMAIL, TURNSTILE_SITEKEY) without rebuilding the image.
ARG PUBLIC_SITE_HOST
ARG PUBLIC_SITE_ORIGIN
ARG PUBLIC_SITE_NAME
ARG PUBLIC_ADMIN_EMAIL
ARG PUBLIC_TURNSTILE_SITEKEY

RUN npm run build && node scripts/check-build.mjs

# Stage 2: minimal runtime image with zero third-party node_modules.
# The Node server uses only Node 22 built-ins (node:http, node:sqlite,
# node:fs, node:net, node:tls) plus the pure-JS Keyzen core.
FROM node:22-alpine AS runtime

WORKDIR /app

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8080
ENV DATA_DIR=/data
ENV DIST_DIR=/app/dist
ENV MIGRATIONS_DIR=/app/migrations

COPY package.json ./
COPY src ./src
COPY migrations ./migrations
COPY --from=builder /app/dist ./dist

RUN mkdir -p /data && chown -R node:node /data /app

USER node

VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 8080) + '/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "--no-warnings=ExperimentalWarning", "src/node/server.js"]
