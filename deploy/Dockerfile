# Sky Tunnel server (standalone). Build from the repository root:
#   docker build -f deploy/Dockerfile -t sky-tunnel .
#   docker run -d --name sky-tunnel -p 127.0.0.1:9000:9000 -e SKY_TUNNEL_PSK=hex:... sky-tunnel
FROM node:20-alpine

ENV NODE_ENV=production
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

COPY lib ./lib
COPY server ./server

USER node
EXPOSE 9000
ENV HOST=0.0.0.0 PORT=9000

CMD ["node", "server/standalone.js"]
