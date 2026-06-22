# Sentinel Gateway — Frontend Dockerfile
# Vue3 + TypeScript app served by Nginx
FROM node:20-alpine AS builder

# 使用 npmmirror 国内源加速
RUN npm config set registry https://registry.npmmirror.com

WORKDIR /app
COPY package.json ./
RUN npm install

COPY . .
RUN npx vite build --outDir dist

FROM nginx:1.27-alpine

COPY --from=builder /app/dist /usr/share/nginx/html
COPY deploy/nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80 443
HEALTHCHECK --interval=30s --timeout=10s --retries=3 --start-period=60s CMD wget -qO- http://127.0.0.1/ || exit 1
