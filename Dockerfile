FROM node:22-alpine

ENV NODE_ENV=production \
    PORT=44435 \
    VIDEO_DIR=/videos \
    DATA_DIR=/data

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY server.js ./
COPY public ./public

RUN mkdir -p /data /videos && chown node:node /data
USER node

EXPOSE 44435
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -qO- http://127.0.0.1:${PORT}/healthz || exit 1

CMD ["node", "server.js"]
