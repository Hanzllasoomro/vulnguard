# ── VulnGuard Express Gateway ────────────────────────────────────────
FROM node:20-alpine

LABEL maintainer="VulnGuard FYP"
LABEL description="VulnGuard Express/Node gateway — MERN proxy + MongoDB scan history"

WORKDIR /app

# Copy package files and install dependencies
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

# Copy server code
COPY server.js ./

# Copy the built React client (if available)
# In CI/CD, the React build is done before Docker build
COPY client/dist ./client/dist/

# Environment defaults (override via Railway dashboard)
ENV PORT=5000
ENV NODE_ENV=production

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD node -e "fetch('http://localhost:' + (process.env.PORT || '5000') + '/api/health').then(r => r.ok ? process.exit(0) : process.exit(1)).catch(() => process.exit(1))" || exit 1

CMD ["node", "server.js"]
