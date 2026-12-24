FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm install --no-audit --no-fund
COPY . .
RUN npm run build

FROM nginx:1.30-alpine AS runtime
RUN addgroup -S app && adduser -S app -G app && apk upgrade --no-cache && \
    mkdir -p /var/cache/nginx /tmp && \
    chown -R app:app /var/cache/nginx /etc/nginx/conf.d /usr/share/nginx/html /tmp
COPY --chown=app:app nginx-main.conf /etc/nginx/nginx.conf
COPY --chown=app:app nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder --chown=app:app /app/dist /usr/share/nginx/html
USER app:app
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
CMD ["nginx", "-g", "daemon off;"]
