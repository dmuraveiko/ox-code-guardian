FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY tsconfig.json index.ts ./
COPY src src
COPY scripts scripts
RUN npm run build && npm prune --omit=dev

FROM node:24-bookworm-slim AS web
WORKDIR /web
COPY apps/web/package*.json ./
RUN npm ci
COPY apps/web ./
RUN npm run build

FROM node:24-bookworm-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0
RUN mkdir /app/reports && chown node:node /app/reports
COPY --from=build /app/node_modules node_modules
COPY --from=build /app/dist dist
COPY --from=web /web/dist apps/web/dist
COPY package.json ./
USER node
EXPOSE 3088
CMD ["node","--max-old-space-size=150","--max-semi-space-size=4","dist/index.js"]

FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy

FROM runtime AS worker
USER root
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir /app/trivy-cache && chown node:node /app/trivy-cache
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
ENV MODE=worker TRIVY_CACHE_DIR=/app/trivy-cache
USER node

FROM runtime AS api
ENV MODE=api
