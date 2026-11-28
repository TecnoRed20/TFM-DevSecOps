# syntax=docker/dockerfile:1.7
# =========================================================================
# web-react — build estático + nginx-unprivileged
# =========================================================================
FROM node:20-bookworm-slim AS build
WORKDIR /app
ENV NPM_CONFIG_FUND=false NPM_CONFIG_AUDIT=false
COPY package.json package-lock.json* tsconfig.json vite.config.ts ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci --ignore-scripts
COPY index.html ./
COPY src ./src
RUN npm run build

# ---- runtime ------------------------------------------------------------
FROM nginxinc/nginx-unprivileged:1.27-alpine AS runtime
COPY --chown=nginx:nginx --from=build /app/dist /usr/share/nginx/html
COPY --chown=nginx:nginx nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 8080
USER nginx
HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD wget -qO- http://127.0.0.1:8080/ || exit 1
