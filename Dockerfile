# Production-ready Cloud Container for Render / Koyeb / Railway / Fly.io
# Uses Node.js 24 (OpenSSL 3.5+ with native ML-KEM-1024 & Argon2id) — zero npm dependencies!
FROM node:24-alpine
WORKDIR /app
COPY package.json live-relay-server.mjs ./
COPY tests/harness ./tests/harness
ENV NODE_ENV=production
EXPOSE 8089
USER node
CMD ["node", "live-relay-server.mjs"]
