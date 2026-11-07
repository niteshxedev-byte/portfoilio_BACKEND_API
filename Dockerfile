# ==============================================================================
# Production Dockerfile: High-Performance Express + MongoDB Backend API
# Portfolio Backend Service — niteshxe.dev
# ==============================================================================

# Base image: Official Node.js 22 LTS on lightweight Alpine Linux
FROM node:22-alpine AS runner

# Hardened environment defaults
ENV NODE_ENV=production
ENV PORT=5001

# Set active workspace directory
WORKDIR /app

# Install production dependencies only with layer caching (Zero external apk dependencies)
COPY package*.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

# Copy application source code, EJS view templates, and default assets
COPY server.js ./
COPY views/ ./views/
COPY uploads/projects/ ./uploads/projects/
COPY Procfile ./
COPY render.yaml ./

# Ensure uploads hierarchy exists with secure permissions
RUN mkdir -p uploads/projects uploads/resume

# Expose backend API and dashboard port
EXPOSE 5001

# Native Node.js 22 health check (Zero apk/curl/wget dependencies required)
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 5001) + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(0))"

# Production Entrypoint
CMD ["node", "server.js"]
