# syntax=docker/dockerfile:1

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src/ ./src/
RUN npm run build

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS runtime
LABEL org.opencontainers.image.source="https://github.com/andrewjerry/agent-egress-proxy" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="UID-scoped iptables network isolation and late-bound credential-injecting egress proxy for containerized AI agents."
WORKDIR /app
RUN apk upgrade --no-cache
ENV NODE_ENV=production

COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force && \
    rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /opt/yarn-* /usr/local/bin/yarn /usr/local/bin/yarnpkg

COPY --from=builder /app/dist ./dist
COPY scripts/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# Create dedicated non-root user for single-container or non-root deployments.
# In shared-netns sidecar mode with scripts/entrypoint.sh, PROXY_UID must match
# the UID running this container.
RUN addgroup -S proxy && adduser -S -G proxy -u 10001 proxy && chown -R proxy:proxy /app
USER 10001

EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8443/_health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "dist/cli.js"]
